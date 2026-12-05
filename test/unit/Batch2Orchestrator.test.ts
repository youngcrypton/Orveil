import { expect } from "chai";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { ethers } from "ethers";
import { DatabaseSync } from "node:sqlite";
import {
  orchestrateBatch2,
  orchestrateMultiBatch,
  openScopedEvmWindowLive,
  waitForChallengeWindowOnDiana,
  verifyPersistedBatchChainAgainstDiana,
  inspectWatchtowerReadiness,
  renderOrchestratorChecklist,
  estimateMultiBatchWindowRequirements,
  DEFAULT_BATCH2_DEPOSIT_WEI,
  DEFAULT_SUBSEQUENT_BATCH_DEPOSIT_WEI,
  DEFAULT_ORCHESTRATOR_WINDOW_MAX_VALUE_UQOR,
  DEFAULT_MAX_WATCHTOWER_LAG_BLOCKS,
  PersistedOrchestratorState,
  WatchtowerInspectionResult
} from "../../scripts/lib/batch2Orchestrator";
import { BATCH_1_VERIFIED_STATE } from "../../scripts/lib/batch2Simulation";
import {
  DIANA_CHAIN_ID,
  DEFAULT_EVM_WINDOW_BLOCKS
} from "../../scripts/lib/safetyGuards";
import { OreVeilSettler__factory } from "../../typechain-types/factories/contracts/OreVeilSettler__factory";
import {
  assertProviderRejectsBroadcast,
  createEphemeralV2KeyFixtures,
  createReadOnlyGuardProvider,
  EphemeralV2KeyFixtures,
  installReadOnlyEnvGuard
} from "../helpers/readOnlyOperatorGuard";

describe("Stage 7.5: Batch 2 Orchestrator & Human Approval Gates", function () {
  installReadOnlyEnvGuard();

  let sharedKeyDir: string;
  let fixtures: EphemeralV2KeyFixtures;
  let ephemeralKeyOpts: {
    dsaKeyPath: string;
    kemKeyPath: string;
    expectedDsaPublicKeyHash: string;
  };

  before(function () {
    sharedKeyDir = fs.mkdtempSync(path.join(os.tmpdir(), "oreveil-orch-keys-"));
    fixtures = createEphemeralV2KeyFixtures(sharedKeyDir, "orch-mock");
    ephemeralKeyOpts = {
      dsaKeyPath: fixtures.dsaKeyPath,
      kemKeyPath: fixtures.kemKeyPath,
      expectedDsaPublicKeyHash: fixtures.dsaPublicKeyHash
    };
  });

  after(function () {
    if (sharedKeyDir && fs.existsSync(sharedKeyDir)) {
      fs.rmSync(sharedKeyDir, { recursive: true, force: true });
    }
  });

  function makeTempDir(): string {
    return fs.mkdtempSync(path.join(os.tmpdir(), "oreveil-orch-"));
  }

  function createTempWatchtowerDb(
    dbPath: string,
    opts?: { integrityStatus?: string; alerts?: number; lagTip?: number }
  ) {
    const db = new DatabaseSync(dbPath);
    db.exec(`
      CREATE TABLE wt_sync_state (
        chain_id INTEGER, settler_address TEXT, synced_block INTEGER,
        forward_synced_through INTEGER, integrity_status TEXT,
        verification_algo_version INTEGER, updated_at TEXT
      );
      CREATE TABLE wt_trusted_checkpoint (
        trusted_height INTEGER, trusted_time_ms INTEGER,
        trusting_period_ms INTEGER, verified_algo_version INTEGER
      );
      CREATE TABLE wt_fraud_alerts (id INTEGER PRIMARY KEY AUTOINCREMENT);
      CREATE TABLE wt_verified_blocks (
        block_number INTEGER PRIMARY KEY, block_hash TEXT,
        parent_hash TEXT, verified_algo_version INTEGER
      );
      CREATE TABLE wt_batches (
        chain_id INTEGER, settler_address TEXT, batch_id INTEGER,
        prev_state_root TEXT, new_state_root TEXT, withdrawal_root TEXT,
        data_hash TEXT, prev_cutoff_block INTEGER, deposit_cutoff_block INTEGER,
        block_number INTEGER, transaction_hash TEXT, log_index INTEGER,
        da_payload_hex TEXT, verified_algo_version INTEGER
      );
    `);
    const synced = 11040000;
    db.prepare(
      `INSERT INTO wt_batches VALUES (?, ?, 1, ?, ?, ?, ?, 10845300, ?, 10862739, '0x0', 0, '0x', 2)`
    ).run(
      DIANA_CHAIN_ID,
      BATCH_1_VERIFIED_STATE.settlerAddress.toLowerCase(),
      ethers.ZeroHash,
      BATCH_1_VERIFIED_STATE.stateRoot.toLowerCase(),
      BATCH_1_VERIFIED_STATE.withdrawalRoot.toLowerCase(),
      BATCH_1_VERIFIED_STATE.dataHash.toLowerCase(),
      BATCH_1_VERIFIED_STATE.depositCutoffBlockNumber
    );
    db.prepare(
      `INSERT INTO wt_sync_state VALUES (?, ?, ?, ?, ?, 2, ?)`
    ).run(
      DIANA_CHAIN_ID,
      BATCH_1_VERIFIED_STATE.settlerAddress.toLowerCase(),
      synced,
      synced,
      opts?.integrityStatus ?? "HEALTHY_AND_VERIFIED",
      new Date().toISOString()
    );
    db.prepare(
      `INSERT INTO wt_trusted_checkpoint VALUES (?, ?, ?, 2)`
    ).run(synced, Date.now(), 86_400_000);
    for (let i = 0; i < (opts?.alerts ?? 0); i++) {
      db.prepare(`INSERT INTO wt_fraud_alerts DEFAULT VALUES`).run();
    }
    const h0 = ethers.keccak256(ethers.toUtf8Bytes("blk-0"));
    const h1 = ethers.keccak256(ethers.toUtf8Bytes("blk-1"));
    db.prepare(`INSERT INTO wt_verified_blocks VALUES (?, ?, ?, 2)`).run(synced - 1, h0, ethers.ZeroHash);
    db.prepare(`INSERT INTO wt_verified_blocks VALUES (?, ?, ?, 2)`).run(synced, h1, h0);
    db.close();
    const lockPath = path.join(path.dirname(dbPath), "wt.lock");
    if (!fs.existsSync(lockPath)) {
      fs.writeFileSync(lockPath, JSON.stringify({ pid: process.pid }));
    }
  }

  function makeMockHarness(overrides?: {
    chainId?: number;
    tip?: number;
    accountBalanceWei?: bigint;
    depositLogLen?: bigint;
    depositReceiptStatus?: number;
    omitDepositEvent?: boolean;
    staticCallRevert?: boolean;
    flipRootBeforeSettle?: boolean;
    settleReceiptStatus?: number;
    preSeededDepositBlock?: number;
  }) {
    const iface = OreVeilSettler__factory.createInterface();
    const settlerAddr = BATCH_1_VERIFIED_STATE.settlerAddress;
    const ownerAddr = BATCH_1_VERIFIED_STATE.ownerAddress;
    const depTxHash = ethers.keccak256(ethers.toUtf8Bytes("mock-deposit-tx"));
    const settleTxHash = ethers.keccak256(ethers.toUtf8Bytes("mock-settle-tx"));
    const tip = overrides?.tip ?? 11040010;

    let depositLogLen = overrides?.depositLogLen ?? 1n;
    let latestBatchId = 1n;
    let latestStateRoot: string = BATCH_1_VERIFIED_STATE.stateRoot;
    let lastCutoffBlock = BigInt(BATCH_1_VERIFIED_STATE.depositCutoffBlockNumber);
    let contractBalance = ethers.parseEther("10.01");
    let liabilities = ethers.parseEther("0.01");
    let staticCallCount = 0;
    let currentTip = tip;
    let blockTimestamp = 2_000_000n;
    const challengeWindowSec = 60n;

    const batchStateRoots = new Map<number, string>([[1, BATCH_1_VERIFIED_STATE.stateRoot]]);
    const batchWithdrawalRoots = new Map<number, string>([[1, BATCH_1_VERIFIED_STATE.withdrawalRoot]]);
    const batchDataHashes = new Map<number, string>([[1, BATCH_1_VERIFIED_STATE.dataHash]]);
    const batchTimestamps = new Map<number, bigint>([[1, 1_999_000n]]);
    const depositEntries: Array<{ user: string; asset: string; amount: bigint; blockNumber: bigint }> = [
      {
        user: ownerAddr,
        asset: ethers.ZeroAddress,
        amount: ethers.parseEther("0.02"),
        blockNumber: 10862493n
      }
    ];
    if ((overrides?.depositLogLen ?? 1n) > 1n) {
      depositEntries.push({
        user: ownerAddr,
        asset: ethers.ZeroAddress,
        amount: DEFAULT_BATCH2_DEPOSIT_WEI,
        blockNumber: BigInt(overrides?.preSeededDepositBlock ?? 10900000)
      });
    }
    const depReceipts = new Map<string, { blockNumber: number; amount: bigint }>();
    const settleReceipts = new Map<
      string,
      { batchId: number; prevRoot: string; newRoot: string; wRoot: string; dHash: string; blockNumber: number }
    >();

    const depTopic = iface.getEvent("Deposited")!.topicHash;
    const depEncoded = iface.encodeEventLog("Deposited", [
      ownerAddr,
      ethers.ZeroAddress,
      DEFAULT_BATCH2_DEPOSIT_WEI
    ]);
    let settledNewRoot = BATCH_1_VERIFIED_STATE.stateRoot;
    let settledDataHash = ethers.ZeroHash;

    const provider = {
      getNetwork: async () => ({ chainId: BigInt(overrides?.chainId ?? DIANA_CHAIN_ID) }),
      getBlockNumber: async () => currentTip,
      getLogs: async () => [],
      getBlock: async (bn: number | string) => ({
        number: typeof bn === "number" ? bn : currentTip,
        hash: ethers.keccak256(ethers.toUtf8Bytes(`blk-${bn === "latest" ? currentTip : bn}`)),
        timestamp: Number(blockTimestamp)
      }),
      getBalance: async (addr: string) => {
        if (addr.toLowerCase() === settlerAddr.toLowerCase()) return contractBalance;
        return overrides?.accountBalanceWei ?? ethers.parseEther("5.0");
      },
      getTransactionReceipt: async (hash: string) => {
        if (depReceipts.has(hash)) {
          const info = depReceipts.get(hash)!;
          const enc = iface.encodeEventLog("Deposited", [ownerAddr, ethers.ZeroAddress, info.amount]);
          return {
            status: overrides?.depositReceiptStatus ?? 1,
            blockNumber: info.blockNumber,
            blockHash: ethers.keccak256(ethers.toUtf8Bytes(`blk-${info.blockNumber}`)),
            logs: overrides?.omitDepositEvent
              ? []
              : [
                  {
                    address: settlerAddr,
                    topics: [depTopic, ...enc.topics.slice(1)],
                    data: enc.data
                  }
                ]
          };
        }
        if (hash === depTxHash) {
          return {
            status: overrides?.depositReceiptStatus ?? 1,
            blockNumber: currentTip - 1,
            blockHash: ethers.keccak256(ethers.toUtf8Bytes(`blk-${currentTip - 1}`)),
            logs: overrides?.omitDepositEvent
              ? []
              : [
                  {
                    address: settlerAddr,
                    topics: [depTopic, ...depEncoded.topics.slice(1)],
                    data: depEncoded.data
                  }
                ]
          };
        }
        if (settleReceipts.has(hash)) {
          const info = settleReceipts.get(hash)!;
          const settledEncoded = iface.encodeEventLog("BatchSettled", [
            BigInt(info.batchId),
            info.prevRoot,
            info.newRoot,
            info.wRoot,
            info.dHash
          ]);
          return {
            status: overrides?.settleReceiptStatus ?? 1,
            blockNumber: info.blockNumber,
            blockHash: ethers.keccak256(ethers.toUtf8Bytes(`blk-${info.blockNumber}`)),
            logs: [
              {
                address: settlerAddr,
                topics: settledEncoded.topics,
                data: settledEncoded.data
              }
            ]
          };
        }
        if (hash === settleTxHash) {
          const settledEncoded = iface.encodeEventLog("BatchSettled", [
            2n,
            BATCH_1_VERIFIED_STATE.stateRoot,
            settledNewRoot,
            ethers.ZeroHash,
            settledDataHash
          ]);
          return {
            status: overrides?.settleReceiptStatus ?? 1,
            blockNumber: currentTip,
            blockHash: ethers.keccak256(ethers.toUtf8Bytes(`blk-${currentTip}`)),
            logs: [
              {
                address: settlerAddr,
                topics: settledEncoded.topics,
                data: settledEncoded.data
              }
            ]
          };
        }
        return null;
      },
      call: async (tx: { data?: string }) => {
        const data = tx.data ?? "0x";
        const fn = iface.getFunction(data.slice(0, 10).toLowerCase() as any);
        if (!fn) throw new Error(`Unknown selector ${data.slice(0, 10)}`);
        switch (fn.name) {
          case "latestBatchId":
            return iface.encodeFunctionResult("latestBatchId", [latestBatchId]);
          case "latestStateRoot":
            return iface.encodeFunctionResult("latestStateRoot", [latestStateRoot]);
          case "lastDepositCutoffBlock":
            return iface.encodeFunctionResult("lastDepositCutoffBlock", [lastCutoffBlock]);
          case "getDepositLogLength":
            return iface.encodeFunctionResult("getDepositLogLength", [depositLogLen]);
          case "depositLog": {
            const [idx] = iface.decodeFunctionData("depositLog", data);
            const rec = depositEntries[Number(idx)] ?? {
              user: ownerAddr,
              asset: ethers.ZeroAddress,
              amount: DEFAULT_BATCH2_DEPOSIT_WEI,
              blockNumber: BigInt(currentTip - 1)
            };
            return iface.encodeFunctionResult("depositLog", [
              rec.user,
              rec.asset,
              rec.amount,
              rec.blockNumber
            ]);
          }
          case "sequencerStatus":
            return iface.encodeFunctionResult("sequencerStatus", [1n]);
          case "trustedFeeVault":
            return iface.encodeFunctionResult("trustedFeeVault", [ownerAddr]);
          case "totalUserLiabilitiesNative":
            return iface.encodeFunctionResult("totalUserLiabilitiesNative", [liabilities]);
          case "challengeWindow":
            return iface.encodeFunctionResult("challengeWindow", [challengeWindowSec]);
          case "batchTimestamps": {
            const [bid] = iface.decodeFunctionData("batchTimestamps", data);
            return iface.encodeFunctionResult("batchTimestamps", [batchTimestamps.get(Number(bid)) ?? 0n]);
          }
          case "batchStateRoots": {
            const [bid] = iface.decodeFunctionData("batchStateRoots", data);
            return iface.encodeFunctionResult("batchStateRoots", [
              batchStateRoots.get(Number(bid)) ?? ethers.ZeroHash
            ]);
          }
          case "batchWithdrawalRoots": {
            const [bid] = iface.decodeFunctionData("batchWithdrawalRoots", data);
            return iface.encodeFunctionResult("batchWithdrawalRoots", [
              batchWithdrawalRoots.get(Number(bid)) ?? ethers.ZeroHash
            ]);
          }
          case "batchDataHashes": {
            const [bid] = iface.decodeFunctionData("batchDataHashes", data);
            return iface.encodeFunctionResult("batchDataHashes", [
              batchDataHashes.get(Number(bid)) ?? ethers.ZeroHash
            ]);
          }
          case "settleBatch": {
            staticCallCount++;
            if (overrides?.staticCallRevert) {
              throw new Error("execution reverted: InvalidMLDSASignature");
            }
            if (overrides?.flipRootBeforeSettle && staticCallCount >= 1) {
              latestStateRoot = ethers.keccak256(ethers.toUtf8Bytes("CHANGED_ON_CHAIN"));
            }
            return "0x";
          }
          default:
            throw new Error(`Unhandled ${fn.name}`);
        }
      }
    } as unknown as ethers.Provider;

    const validWindow: any = {
      address: "qor1test",
      found: true,
      live: true,
      openedHeight: 100n,
      expiryHeight: 20000n,
      currentHeight: 1000n,
      hasWindow: true,
      allowedSettlers: [settlerAddr],
      allowedTargets: [settlerAddr],
      remainingBlocks: 5000n,
      remainingTxs: 25n,
      remainingValue: 5_000_000n,
      remainingValueUqor: 5_000_000n,
      statusText: "LIVE"
    };

    const expiredWindow: any = {
      ...validWindow,
      live: false,
      hasWindow: false,
      remainingBlocks: 0n,
      statusText: "EXPIRED"
    };

    let lastDepAmount = DEFAULT_BATCH2_DEPOSIT_WEI;

    return {
      provider: createReadOnlyGuardProvider(provider),
      validWindow,
      expiredWindow,
      depTxHash,
      settleTxHash,
      advanceBlockTime: (seconds: number) => {
        blockTimestamp += BigInt(seconds);
      },
      advanceTip: (blocks: number = 2) => {
        currentTip += blocks;
      },
      corruptLatestStateRoot: (badRoot: string) => {
        latestStateRoot = badRoot;
      },
      syncMockWatchtowerDb: (wtDbPath: string) => {
        const db = new DatabaseSync(wtDbPath);
        db.prepare("UPDATE wt_sync_state SET synced_block = ?, forward_synced_through = ?").run(
          currentTip,
          currentTip
        );
        db.prepare("UPDATE wt_trusted_checkpoint SET trusted_height = ?").run(currentTip);
        for (const [bid, sRoot] of batchStateRoots.entries()) {
          if (bid <= 1) continue;
          const exists = db.prepare("SELECT batch_id FROM wt_batches WHERE batch_id = ?").get(bid);
          if (!exists) {
            db.prepare(
              `INSERT INTO wt_batches VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, ?, '0x0', 0, '0x', 2)`
            ).run(
              DIANA_CHAIN_ID,
              settlerAddr.toLowerCase(),
              bid,
              batchStateRoots.get(bid - 1) ?? ethers.ZeroHash,
              sRoot.toLowerCase(),
              (batchWithdrawalRoots.get(bid) ?? ethers.ZeroHash).toLowerCase(),
              (batchDataHashes.get(bid) ?? ethers.ZeroHash).toLowerCase(),
              currentTip
            );
          }
        }
        db.close();
      },
      submitDepositFn: async (p?: { amountWei?: bigint }) => {
        const amt = p?.amountWei ?? DEFAULT_BATCH2_DEPOSIT_WEI;
        lastDepAmount = amt;
        currentTip += 1;
        const txHash =
          depositLogLen === 1n && amt === DEFAULT_BATCH2_DEPOSIT_WEI
            ? depTxHash
            : ethers.keccak256(ethers.toUtf8Bytes(`mock-dep-${depositLogLen}-${amt}`));
        depositEntries.push({
          user: ownerAddr,
          asset: ethers.ZeroAddress,
          amount: amt,
          blockNumber: BigInt(currentTip - 1)
        });
        depReceipts.set(txHash, { blockNumber: currentTip - 1, amount: amt });
        depositLogLen += 1n;
        contractBalance += amt;
        return { txHash };
      },
      submitSettlementFn: async (p: any) => {
        const bid = Number(p.batchId);
        currentTip += 1;
        const txHash =
          bid === 2 && depositLogLen <= 2n
            ? settleTxHash
            : ethers.keccak256(ethers.toUtf8Bytes(`mock-settle-${bid}`));
        const dHash = ethers.keccak256(p.daPayloadHex);
        latestBatchId = BigInt(bid);
        settledNewRoot = p.newStateRoot;
        settledDataHash = dHash;
        latestStateRoot = p.newStateRoot;
        batchStateRoots.set(bid, p.newStateRoot);
        batchWithdrawalRoots.set(bid, p.withdrawalRoot);
        batchDataHashes.set(bid, dHash);
        batchTimestamps.set(bid, blockTimestamp);
        liabilities += lastDepAmount;
        settleReceipts.set(txHash, {
          batchId: bid,
          prevRoot: p.prevStateRoot,
          newRoot: p.newStateRoot,
          wRoot: p.withdrawalRoot,
          dHash,
          blockNumber: currentTip
        });
        return { txHash };
      }
    };
  }

  it("1. completes full 7-stage orchestration with approval gates, deposit, dry-run, settlement, and verification", async function () {
    const tmp = makeTempDir();
    try {
      const wtDb = path.join(tmp, "wt.db");
      const wtLock = path.join(tmp, "wt.lock");
      const stateFile = path.join(tmp, "orch-state.json");
      createTempWatchtowerDb(wtDb);
      fs.writeFileSync(wtLock, JSON.stringify({ pid: process.pid }));

      const h = makeMockHarness();
      const gatesSeen: string[] = [];
      const report = await orchestrateBatch2({
        ...ephemeralKeyOpts,
        provider: h.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: wtLock,
        stateFilePath: stateFile,
        overrideWindowReport: h.expiredWindow,
        approvalGate: async (gate, _preview, digest) => {
          gatesSeen.push(gate);
          return { approved: true, approvedDigest: digest };
        },
        openWindowFn: async () => ({ txHash: "0xwin", window: h.validWindow }),
        submitDepositFn: h.submitDepositFn,
        submitSettlementFn: h.submitSettlementFn
      });

      expect(report.overallStatus).to.equal("COMPLETED");
      expect(gatesSeen).to.deep.equal([
        "OPEN_EVM_WINDOW",
        "SUBMIT_NATIVE_DEPOSIT",
        "SETTLE_BATCH_2"
      ]);
      expect(report.stages.watchtower).to.equal("VERIFIED_PROTOCOL_ACTIVITY_CATCHING_UP");
      expect(report.stages.activity).to.equal("PREPARED");
      expect(report.stages.evmWindow).to.equal("VERIFIED");
      expect(report.stages.deposit).to.equal("VERIFIED");
      expect(report.stages.dryRun).to.equal("PASSED");
      expect(report.stages.settlement).to.equal("PASSED");
      expect(report.stages.verification).to.equal("VERIFIED");
      expect(report.postSettlement?.latestBatchIdAfter).to.equal(2);
      expect(report.postSettlement?.receiptVerifiedOffline).to.be.true;
      expect(renderOrchestratorChecklist(report.stages)).to.include("OREVEIL BATCH 2 ORCHESTRATOR");
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("2. blocks on Watchtower unavailable, Watchtower divergent, and excessive lag", async function () {
    const tmp = makeTempDir();
    try {
      const h = makeMockHarness({ tip: 11045000 });
      // Unavailable DB
      const rMissing = await orchestrateBatch2({
        ...ephemeralKeyOpts,
        provider: h.provider,
        watchtowerDbPath: path.join(tmp, "missing.db"),
        watchtowerLockPath: path.join(tmp, "missing.lock")
      });
      expect(rMissing.overallStatus).to.equal("BLOCKED");
      expect(rMissing.blockerCode).to.equal("WATCHTOWER_DEGRADED");

      // Divergent DB
      const wtDb = path.join(tmp, "wt-div.db");
      createTempWatchtowerDb(wtDb, { integrityStatus: "DIVERGENT", alerts: 1 });
      const rDiv = await orchestrateBatch2({
        ...ephemeralKeyOpts,
        provider: h.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: path.join(tmp, "wt.lock")
      });
      expect(rDiv.overallStatus).to.equal("BLOCKED");
      expect(rDiv.blockerCode).to.equal("WATCHTOWER_DIVERGENT");

      // Excessive lag
      const wtLagDb = path.join(tmp, "wt-lag.db");
      createTempWatchtowerDb(wtLagDb);
      const rLag = await orchestrateBatch2({
        ...ephemeralKeyOpts,
        provider: h.provider,
        watchtowerDbPath: wtLagDb,
        watchtowerLockPath: path.join(tmp, "wt.lock"),
        maxAllowedLagBlocks: 100
      });
      expect(rLag.overallStatus).to.equal("BLOCKED");
      expect(rLag.blockerCode).to.equal("WATCHTOWER_DEGRADED");
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("3. rejects invalid chainId, wrong settler, wrong account, and insufficient balance", async function () {
    const tmp = makeTempDir();
    try {
      const wtDb = path.join(tmp, "wt.db");
      createTempWatchtowerDb(wtDb);
      const h = makeMockHarness();

      const rChain = await orchestrateBatch2({ ...ephemeralKeyOpts, chainId: 1, provider: h.provider });
      expect(rChain.blockerCode).to.equal("INVALID_CHAIN_ID");

      const rSettler = await orchestrateBatch2({
        ...ephemeralKeyOpts,
        settlerAddress: "0x1111111111111111111111111111111111111111",
        provider: h.provider
      });
      expect(rSettler.blockerCode).to.equal("INVALID_SETTLER_ADDRESS");

      const rAcct = await orchestrateBatch2({
        ...ephemeralKeyOpts,
        accountAddress: "0x1111111111111111111111111111111111111111",
        provider: h.provider
      });
      expect(rAcct.blockerCode).to.equal("INVALID_ACCOUNT");

      const hLow = makeMockHarness({ accountBalanceWei: ethers.parseEther("0.005") });
      const rBal = await orchestrateBatch2({
        ...ephemeralKeyOpts,
        provider: hLow.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: path.join(tmp, "wt.lock")
      });
      expect(rBal.blockerCode).to.equal("INSUFFICIENT_ACCOUNT_BALANCE");
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("4. enforces EVM window allowances, approval rejection/cancellation, and parameter-change invalidation", async function () {
    const tmp = makeTempDir();
    try {
      const wtDb = path.join(tmp, "wt.db");
      createTempWatchtowerDb(wtDb);
      const h = makeMockHarness();

      // Insufficient tx allowance -> requires approval
      const lowTxWin = { ...h.validWindow, remainingTxs: 1n };
      const rLowTx = await orchestrateBatch2({
        ...ephemeralKeyOpts,
        mode: "check-only",
        provider: h.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: path.join(tmp, "wt.lock"),
        overrideWindowReport: lowTxWin
      });
      expect(rLowTx.stages.evmWindow).to.equal("APPROVAL REQUIRED");

      // Insufficient value allowance -> requires approval
      const lowValWin = { ...h.validWindow, remainingValue: 100n };
      const rLowVal = await orchestrateBatch2({
        ...ephemeralKeyOpts,
        mode: "check-only",
        provider: h.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: path.join(tmp, "wt.lock"),
        overrideWindowReport: lowValWin
      });
      expect(rLowVal.stages.evmWindow).to.equal("APPROVAL REQUIRED");

      // Approval rejection
      const rReject = await orchestrateBatch2({
        ...ephemeralKeyOpts,
        provider: h.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: path.join(tmp, "wt.lock"),
        overrideWindowReport: h.expiredWindow,
        approvalGate: async () => ({ approved: false, reason: "Operator rejected" })
      });
      expect(rReject.blockerCode).to.equal("APPROVAL_REJECTED_OR_CANCELLED");

      // Changed parameters after approval (digest mismatch)
      const rChanged = await orchestrateBatch2({
        ...ephemeralKeyOpts,
        provider: h.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: path.join(tmp, "wt.lock"),
        overrideWindowReport: h.expiredWindow,
        approvalGate: async () => ({
          approved: true,
          approvedDigest: ethers.keccak256(ethers.toUtf8Bytes("stale-digest"))
        })
      });
      expect(rChanged.blockerCode).to.equal("APPROVAL_INVALIDATED_PARAMETER_CHANGE");
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("5. handles deposit receipt failure, missing event, duplicate deposit detection, and uncertain broadcast", async function () {
    const tmp = makeTempDir();
    try {
      const wtDb = path.join(tmp, "wt.db");
      createTempWatchtowerDb(wtDb);

      // Receipt status = 0
      const hFailRcpt = makeMockHarness({ depositReceiptStatus: 0 });
      const rFailRcpt = await orchestrateBatch2({
        ...ephemeralKeyOpts,
        provider: hFailRcpt.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: path.join(tmp, "wt.lock"),
        stateFilePath: path.join(tmp, "s1.json"),
        overrideWindowReport: hFailRcpt.validWindow,
        approvalGate: async (_g, _p, d) => ({ approved: true, approvedDigest: d }),
        submitDepositFn: hFailRcpt.submitDepositFn
      });
      expect(rFailRcpt.blockerCode).to.equal("DEPOSIT_RECEIPT_FAILED");

      // Missing Deposited event
      const hNoEvt = makeMockHarness({ omitDepositEvent: true });
      const rNoEvt = await orchestrateBatch2({
        ...ephemeralKeyOpts,
        provider: hNoEvt.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: path.join(tmp, "wt.lock"),
        stateFilePath: path.join(tmp, "s2.json"),
        overrideWindowReport: hNoEvt.validWindow,
        approvalGate: async (_g, _p, d) => ({ approved: true, approvedDigest: d }),
        submitDepositFn: hNoEvt.submitDepositFn
      });
      expect(rNoEvt.blockerCode).to.equal("MISSING_DEPOSIT_EVENT");

      // Uncertain broadcast blocks automatic retry on resume
      const uncStatePath = path.join(tmp, "s3.json");
      const hUnc = makeMockHarness();
      const rUnc = await orchestrateBatch2({
        ...ephemeralKeyOpts,
        provider: hUnc.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: path.join(tmp, "wt.lock"),
        stateFilePath: uncStatePath,
        overrideWindowReport: hUnc.validWindow,
        approvalGate: async (_g, _p, d) => ({ approved: true, approvedDigest: d }),
        submitDepositFn: async () => {
          throw new Error("RPC_TIMEOUT_LOST_RESPONSE");
        }
      });
      expect(rUnc.blockerCode).to.equal("UNCERTAIN_DEPOSIT_BROADCAST");

      const rResumeUnc = await orchestrateBatch2({
        ...ephemeralKeyOpts,
        mode: "resume",
        provider: hUnc.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: path.join(tmp, "wt.lock"),
        stateFilePath: uncStatePath,
        overrideWindowReport: hUnc.validWindow
      });
      expect(rResumeUnc.blockerCode).to.equal("UNCERTAIN_DEPOSIT_BROADCAST");

      // Duplicate deposit detection: existing on-chain depositLogLen=2 skips deposit Gate 2
      const hDup = makeMockHarness({ depositLogLen: 2n });
      const seenGates: string[] = [];
      const rDup = await orchestrateBatch2({
        ...ephemeralKeyOpts,
        provider: hDup.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: path.join(tmp, "wt.lock"),
        stateFilePath: path.join(tmp, "s4.json"),
        overrideWindowReport: hDup.validWindow,
        approvalGate: async (g, _p, d) => {
          seenGates.push(g);
          return { approved: true, approvedDigest: d };
        },
        submitSettlementFn: hDup.submitSettlementFn
      });
      expect(rDup.overallStatus).to.equal("COMPLETED");
      expect(seenGates).to.deep.equal(["SETTLE_BATCH_2"]);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("6. fails closed on settlement staticCall error, stale root, settlement rejection, and duplicate settlement", async function () {
    const tmp = makeTempDir();
    try {
      const wtDb = path.join(tmp, "wt.db");
      createTempWatchtowerDb(wtDb);

      // Failed staticCall
      const hStatic = makeMockHarness({ depositLogLen: 2n, staticCallRevert: true });
      const rStatic = await orchestrateBatch2({
        ...ephemeralKeyOpts,
        provider: hStatic.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: path.join(tmp, "wt.lock"),
        stateFilePath: path.join(tmp, "st1.json"),
        overrideWindowReport: hStatic.validWindow
      });
      expect(rStatic.blockerCode).to.equal("SETTLE_STATIC_CALL_FAILED");

      // Stale state root before settlement
      const hStale = makeMockHarness({ depositLogLen: 2n, flipRootBeforeSettle: true });
      const rStale = await orchestrateBatch2({
        ...ephemeralKeyOpts,
        provider: hStale.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: path.join(tmp, "wt.lock"),
        stateFilePath: path.join(tmp, "st2.json"),
        overrideWindowReport: hStale.validWindow,
        approvalGate: async (_g, _p, d) => ({ approved: true, approvedDigest: d }),
        submitSettlementFn: hStale.submitSettlementFn
      });
      expect(rStale.blockerCode).to.equal("STALE_ONCHAIN_STATE");

      // Duplicate settlement prevention after confirmed settlement
      const dupSettlePath = path.join(tmp, "st3.json");
      fs.writeFileSync(
        dupSettlePath,
        JSON.stringify({
          chainId: DIANA_CHAIN_ID,
          settlerAddress: BATCH_1_VERIFIED_STATE.settlerAddress,
          accountAddress: BATCH_1_VERIFIED_STATE.ownerAddress,
          depositStatus: "CONFIRMED",
          settleStatus: "CONFIRMED",
          settleTxHash: "0xabc",
          updatedAt: new Date().toISOString()
        })
      );
      const hDupSettle = makeMockHarness({ depositLogLen: 2n });
      const rDupSettle = await orchestrateBatch2({
        ...ephemeralKeyOpts,
        provider: hDupSettle.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: path.join(tmp, "wt.lock"),
        stateFilePath: dupSettlePath,
        overrideWindowReport: hDupSettle.validWindow
      });
      expect(rDupSettle.blockerCode).to.equal("DUPLICATE_OR_UNCERTAIN_SETTLEMENT");
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("7. completes sequential Batches 2-6 with chained verified state roots, liabilities, and fresh approvals", async function () {
    const tmp = makeTempDir();
    try {
      const wtDb = path.join(tmp, "wt.db");
      const wtLock = path.join(tmp, "wt.lock");
      const stateFile = path.join(tmp, "multi-state.json");
      createTempWatchtowerDb(wtDb);

      const h = makeMockHarness();
      const gatesSeen: string[] = [];
      const report = await orchestrateMultiBatch({
        ...ephemeralKeyOpts,
        provider: h.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: wtLock,
        stateFilePath: stateFile,
        overrideWindowReport: h.validWindow,
        waitForChallengeWindowFn: async (sec) => {
          h.advanceBlockTime(sec + 1);
        },
        approvalGate: async (gate, _preview, digest) => {
          gatesSeen.push(gate);
          return { approved: true, approvedDigest: digest };
        },
        submitDepositFn: h.submitDepositFn,
        submitSettlementFn: h.submitSettlementFn
      });

      expect(report.overallStatus).to.equal("COMPLETED");
      expect(report.batchResults).to.have.lengthOf(5);
      expect(report.batchResults!.map((b) => b.batchId)).to.deep.equal([2, 3, 4, 5, 6]);
      // Strict state-root chaining: Batch N.prevStateRoot === Batch (N-1).newStateRoot
      expect(report.batchResults![0].prevStateRoot.toLowerCase()).to.equal(
        BATCH_1_VERIFIED_STATE.stateRoot.toLowerCase()
      );
      for (let i = 1; i < 5; i++) {
        expect(report.batchResults![i].prevStateRoot.toLowerCase()).to.equal(
          report.batchResults![i - 1].newStateRoot.toLowerCase()
        );
        expect(report.batchResults![i].verified).to.be.true;
      }
      expect(report.postSettlement?.latestBatchIdAfter).to.equal(6);
      expect(gatesSeen).to.deep.equal([
        "SUBMIT_NATIVE_DEPOSIT",
        "SETTLE_BATCH_2",
        "SUBMIT_NATIVE_DEPOSIT",
        "SETTLE_BATCH_3",
        "SUBMIT_NATIVE_DEPOSIT",
        "SETTLE_BATCH_4",
        "SUBMIT_NATIVE_DEPOSIT",
        "SETTLE_BATCH_5",
        "SUBMIT_NATIVE_DEPOSIT",
        "SETTLE_BATCH_6"
      ]);
      expect(renderOrchestratorChecklist(report.stages, report.targetBatchIds)).to.include(
        "OREVEIL MULTI-BATCH ORCHESTRATOR (Batches 2-6)"
      );
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("8. enforces Stage 7.8A protocol-activity readiness: allows verified empty-block lag as VERIFIED_PROTOCOL_ACTIVITY_CATCHING_UP and blocks dead worker", async function () {
    const tmp = makeTempDir();
    try {
      const wtDb = path.join(tmp, "wt.db");
      const wtLock = path.join(tmp, "wt.lock");
      createTempWatchtowerDb(wtDb);

      // 75,000 empty blocks behind tip, all protocol activity verified, worker alive -> passes honestly as VERIFIED_PROTOCOL_ACTIVITY_CATCHING_UP
      const hLag = makeMockHarness({ tip: 11040000 + 75000 });
      const rLag = await orchestrateMultiBatch({
        ...ephemeralKeyOpts,
        mode: "check-only",
        provider: hLag.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: wtLock,
        overrideWindowReport: hLag.validWindow
      });
      expect(rLag.overallStatus).to.equal("CHECK_ONLY_COMPLETE");
      expect(rLag.stages.watchtower).to.equal("VERIFIED_PROTOCOL_ACTIVITY_CATCHING_UP");
      expect(rLag.watchtower?.status).to.equal("VERIFIED_PROTOCOL_ACTIVITY_CATCHING_UP");
      expect(rLag.watchtower?.remainingLag).to.equal(75000);
      expect(rLag.watchtower?.finalityAssumption).to.equal("COMETBFT_INSTANT_FINALITY_DIANA_9800");
      expect(rLag.watchtower?.onchainLatestBatchId).to.equal(1);
      expect(rLag.watchtower?.watchtowerIndexedBatchId).to.equal(1);

      // Dead worker even at lag=0 -> MUST block
      const hDead = makeMockHarness({ tip: 11040000 });
      const rDead = await inspectWatchtowerReadiness({
        provider: hDead.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: wtLock,
        isPidAliveFn: () => false
      });
      expect(rDead.status).to.equal("WATCHTOWER_DEGRADED");
      expect(rDead.reason).to.include("WATCHTOWER_WORKER_DEAD");
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("9. verifies uqor EVM window limits: rejects 1,000,000 uqor for 4 batches and accepts 5,000,000 uqor", async function () {
    const tmp = makeTempDir();
    try {
      const wtDb = path.join(tmp, "wt.db");
      const wtLock = path.join(tmp, "wt.lock");
      createTempWatchtowerDb(wtDb);

      const req4 = estimateMultiBatchWindowRequirements({
        remainingBatches: 4,
        gasPriceWei: 126_562_500_000n
      });
      expect(req4.minValueUqor > 1_000_000n).to.be.true;
      expect(DEFAULT_ORCHESTRATOR_WINDOW_MAX_VALUE_UQOR >= req4.minValueUqor).to.be.true;

      const h = makeMockHarness();
      const insufficientWindow = {
        ...h.validWindow,
        remainingValue: 1_000_000n,
        remainingValueUqor: 1_000_000n
      };
      const rInsufficient = await orchestrateMultiBatch({
        ...ephemeralKeyOpts,
        mode: "check-only",
        provider: h.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: wtLock,
        overrideWindowReport: insufficientWindow
      });
      expect(rInsufficient.overallStatus).to.equal("CHECK_ONLY_COMPLETE");
      expect(rInsufficient.stages.evmWindow).to.equal("APPROVAL REQUIRED");
      expect(rInsufficient.blockerCode).to.equal("EVM_WINDOW_APPROVAL_REQUIRED");
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("10. blocks Batch 3, 4, and 5 from proceeding with an unverified or mismatched preceding batch state root", async function () {
    const tmp = makeTempDir();
    try {
      const wtDb = path.join(tmp, "wt.db");
      const wtLock = path.join(tmp, "wt.lock");
      createTempWatchtowerDb(wtDb);

      // Run Batch 2 only first, then corrupt Batch 2 verificationStatus in persisted state
      const stateFile = path.join(tmp, "chain-state.json");
      const h = makeMockHarness();
      const r2 = await orchestrateMultiBatch({
        ...ephemeralKeyOpts,
        targetBatchIds: [2],
        provider: h.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: wtLock,
        stateFilePath: stateFile,
        overrideWindowReport: h.validWindow,
        approvalGate: async (_g, _p, d) => ({ approved: true, approvedDigest: d }),
        submitDepositFn: h.submitDepositFn,
        submitSettlementFn: h.submitSettlementFn
      });
      expect(r2.overallStatus).to.equal("COMPLETED");

      // Case A: Batch 2 marked unverified -> Batch 3 MUST be blocked
      h.syncMockWatchtowerDb(wtDb);
      const persisted = JSON.parse(fs.readFileSync(stateFile, "utf8")) as PersistedOrchestratorState;
      persisted.batches![2].verificationStatus = "NONE";
      fs.writeFileSync(stateFile, JSON.stringify(persisted, null, 2));

      const rBlockedB3 = await orchestrateMultiBatch({
        ...ephemeralKeyOpts,
        mode: "resume",
        provider: h.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: wtLock,
        stateFilePath: stateFile,
        overrideWindowReport: h.validWindow
      });
      expect(rBlockedB3.overallStatus).to.equal("BLOCKED");
      expect(rBlockedB3.blockerCode).to.equal("UNVERIFIED_PRECEDING_BATCH");

      // Restore Batch 2 verified, settle Batch 3, then corrupt Batch 3 verificationStatus -> Batch 4 blocked
      persisted.batches![2].verificationStatus = "VERIFIED";
      fs.writeFileSync(stateFile, JSON.stringify(persisted, null, 2));
      const r3 = await orchestrateMultiBatch({
        ...ephemeralKeyOpts,
        mode: "resume",
        targetBatchIds: [2, 3],
        provider: h.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: wtLock,
        stateFilePath: stateFile,
        overrideWindowReport: h.validWindow,
        waitForChallengeWindowFn: async (sec) => h.advanceBlockTime(sec + 1),
        approvalGate: async (_g, _p, d) => ({ approved: true, approvedDigest: d }),
        submitDepositFn: h.submitDepositFn,
        submitSettlementFn: h.submitSettlementFn
      });
      expect(r3.overallStatus).to.equal("COMPLETED");

      const persisted3 = JSON.parse(fs.readFileSync(stateFile, "utf8")) as PersistedOrchestratorState;
      h.syncMockWatchtowerDb(wtDb);
      persisted3.batches![3].verificationStatus = "FAILED";
      fs.writeFileSync(stateFile, JSON.stringify(persisted3, null, 2));
      const rBlockedB4 = await orchestrateMultiBatch({
        ...ephemeralKeyOpts,
        mode: "resume",
        provider: h.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: wtLock,
        stateFilePath: stateFile,
        overrideWindowReport: h.validWindow
      });
      expect(rBlockedB4.overallStatus).to.equal("BLOCKED");
      expect(rBlockedB4.blockerCode).to.equal("UNVERIFIED_PRECEDING_BATCH");

      // Restore Batch 3 verified, settle Batch 4, then corrupt on-chain root before Batch 5 -> Batch 5 blocked
      persisted3.batches![3].verificationStatus = "VERIFIED";
      fs.writeFileSync(stateFile, JSON.stringify(persisted3, null, 2));
      const r4 = await orchestrateMultiBatch({
        ...ephemeralKeyOpts,
        mode: "resume",
        targetBatchIds: [2, 3, 4],
        provider: h.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: wtLock,
        stateFilePath: stateFile,
        overrideWindowReport: h.validWindow,
        waitForChallengeWindowFn: async (sec) => h.advanceBlockTime(sec + 1),
        approvalGate: async (_g, _p, d) => ({ approved: true, approvedDigest: d }),
        submitDepositFn: h.submitDepositFn,
        submitSettlementFn: h.submitSettlementFn
      });
      expect(r4.overallStatus).to.equal("COMPLETED");

      h.syncMockWatchtowerDb(wtDb);
      const persisted4 = JSON.parse(fs.readFileSync(stateFile, "utf8")) as PersistedOrchestratorState;
      persisted4.batches![4].newStateRoot = ethers.keccak256(ethers.toUtf8Bytes("TAMPERED_B4_ROOT"));
      fs.writeFileSync(stateFile, JSON.stringify(persisted4, null, 2));
      const rBlockedB5 = await orchestrateMultiBatch({
        ...ephemeralKeyOpts,
        mode: "resume",
        provider: h.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: wtLock,
        stateFilePath: stateFile,
        overrideWindowReport: h.validWindow
      });
      expect(rBlockedB5.overallStatus).to.equal("BLOCKED");
      expect(rBlockedB5.blockerCode).to.equal("PRECEDING_BATCH_STATE_MISMATCH");
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("11. enforces challenge window and supports safe interruption and --resume through Batch 5", async function () {
    const tmp = makeTempDir();
    try {
      const wtDb = path.join(tmp, "wt.db");
      const wtLock = path.join(tmp, "wt.lock");
      const stateFile = path.join(tmp, "resume-state.json");
      createTempWatchtowerDb(wtDb);

      const h = makeMockHarness();
      // Interrupt at Batch 3 due to active challenge window (no waitForChallengeWindowFn)
      let calls = 0;
      const rInterrupted = await orchestrateMultiBatch({
        ...ephemeralKeyOpts,
        provider: h.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: wtLock,
        stateFilePath: stateFile,
        overrideWindowReport: h.validWindow,
        approvalGate: async (_g, _p, d) => {
          calls++;
          return { approved: true, approvedDigest: d };
        },
        submitDepositFn: h.submitDepositFn,
        submitSettlementFn: h.submitSettlementFn
      });
      expect(rInterrupted.overallStatus).to.equal("BLOCKED");
      expect(rInterrupted.blockerCode).to.equal("CHALLENGE_WINDOW_ACTIVE");
      expect(rInterrupted.batchResults?.map((b) => b.batchId)).to.deep.equal([2]);

      // Advance time past challenge window and safely --resume through Batch 6 without duplicating Batch 2 or Batch 3 deposit
      h.advanceBlockTime(61);
      h.syncMockWatchtowerDb(wtDb);
      const resumeGates: string[] = [];
      const rResumed = await orchestrateMultiBatch({
        ...ephemeralKeyOpts,
        mode: "resume",
        provider: h.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: wtLock,
        stateFilePath: stateFile,
        overrideWindowReport: h.validWindow,
        waitForChallengeWindowFn: async (sec) => h.advanceBlockTime(sec + 1),
        approvalGate: async (g, _p, d) => {
          resumeGates.push(g);
          return { approved: true, approvedDigest: d };
        },
        submitDepositFn: h.submitDepositFn,
        submitSettlementFn: h.submitSettlementFn
      });
      expect(rResumed.overallStatus).to.equal("COMPLETED");
      expect(rResumed.batchResults?.map((b) => b.batchId)).to.deep.equal([2, 3, 4, 5, 6]);
      // Batch 3's deposit was already confirmed before challenge-window pause, so only SETTLE_BATCH_3 + B4/B5/B6 gates run
      expect(resumeGates).to.deep.equal([
        "SETTLE_BATCH_3",
        "SUBMIT_NATIVE_DEPOSIT",
        "SETTLE_BATCH_4",
        "SUBMIT_NATIVE_DEPOSIT",
        "SETTLE_BATCH_5",
        "SUBMIT_NATIVE_DEPOSIT",
        "SETTLE_BATCH_6"
      ]);
      expect(DEFAULT_SUBSEQUENT_BATCH_DEPOSIT_WEI).to.equal(ethers.parseEther("0.001"));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("12. Stage 7.8A adversarial readiness: blocks unverified deposits, batches, withdrawals, root mismatches, DB corruption, expired checkpoint, gaps, and RPC failure", async function () {
    const tmp = makeTempDir();
    try {
      const wtDb = path.join(tmp, "wt.db");
      const wtLock = path.join(tmp, "wt.lock");
      createTempWatchtowerDb(wtDb);

      // 1. New deposit after cursor (tip=11040500, deposit at 11040499 > synced 11040000)
      const hNewDep = makeMockHarness({
        tip: 11040500,
        depositLogLen: 2n,
        preSeededDepositBlock: 11040499
      });
      const rNewDep = await inspectWatchtowerReadiness({
        provider: hNewDep.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: wtLock
      });
      expect(rNewDep.status).to.equal("WATCHTOWER_DEGRADED");
      expect(rNewDep.reason).to.include("WATCHTOWER_UNVERIFIED_RECENT_ACTIVITY");

      // 2. Withdrawal/BatchSettled event after cursor via getLogs
      const hEvent = makeMockHarness({ tip: 11040500 });
      (hEvent.provider as any).getLogs = async () => [{ blockNumber: 11040123 }];
      const rEvent = await inspectWatchtowerReadiness({
        provider: hEvent.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: wtLock
      });
      expect(rEvent.status).to.equal("WATCHTOWER_DEGRADED");
      expect(rEvent.reason).to.include("WATCHTOWER_UNVERIFIED_RECENT_ACTIVITY");

      // 3. RPC failure during activity query -> fail closed
      const hRpcFail = makeMockHarness({ tip: 11040500 });
      (hRpcFail.provider as any).getLogs = async () => {
        throw new Error("RPC timeout");
      };
      const rRpcFail = await inspectWatchtowerReadiness({
        provider: hRpcFail.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: wtLock
      });
      expect(rRpcFail.status).to.equal("WATCHTOWER_DEGRADED");
      expect(rRpcFail.reason).to.include("WATCHTOWER_ACTIVITY_QUERY_FAILED");

      // 4. Indexed batch ID behind Diana (on-chain batchId=2, wt_batches=1)
      const hBehindBatch = makeMockHarness({ tip: 11040500 });
      await hBehindBatch.submitSettlementFn({
        batchId: 2,
        prevStateRoot: BATCH_1_VERIFIED_STATE.stateRoot,
        newStateRoot: ethers.keccak256(ethers.toUtf8Bytes("B2_ROOT")),
        withdrawalRoot: ethers.ZeroHash,
        daPayloadHex: "0x1234"
      });
      const rBehindBatch = await inspectWatchtowerReadiness({
        provider: hBehindBatch.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: wtLock
      });
      expect(rBehindBatch.status).to.equal("WATCHTOWER_DEGRADED");
      expect(rBehindBatch.reason).to.include("WATCHTOWER_UNVERIFIED_RECENT_ACTIVITY");

      // 5. State root mismatch between Watchtower and Diana
      const hRootMismatch = makeMockHarness({ tip: 11040500 });
      hRootMismatch.corruptLatestStateRoot(ethers.keccak256(ethers.toUtf8Bytes("BAD_ROOT")));
      const rRootMismatch = await inspectWatchtowerReadiness({
        provider: hRootMismatch.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: wtLock
      });
      expect(rRootMismatch.status).to.equal("WATCHTOWER_DEGRADED");
      expect(rRootMismatch.reason).to.include("state root mismatch");

      // 6. Withdrawal root mismatch
      const wtDbBadW = path.join(tmp, "wt-badw.db");
      createTempWatchtowerDb(wtDbBadW);
      const dbW = new DatabaseSync(wtDbBadW);
      dbW.prepare("UPDATE wt_batches SET withdrawal_root = ?").run(ethers.ZeroHash);
      dbW.close();
      const rBadW = await inspectWatchtowerReadiness({
        provider: makeMockHarness({ tip: 11040010 }).provider,
        watchtowerDbPath: wtDbBadW,
        watchtowerLockPath: wtLock
      });
      expect(rBadW.status).to.equal("WATCHTOWER_DEGRADED");
      expect(rBadW.reason).to.include("withdrawal root mismatch");

      // 7. Expired checkpoint, gaps, non-V2 block -> WATCHTOWER_DEGRADED
      const wtDbExp = path.join(tmp, "wt-exp.db");
      createTempWatchtowerDb(wtDbExp);
      const dbExp = new DatabaseSync(wtDbExp);
      dbExp.prepare("UPDATE wt_trusted_checkpoint SET trusting_period_ms = 0").run();
      dbExp.close();
      const rExp = await inspectWatchtowerReadiness({
        provider: makeMockHarness({ tip: 11040010 }).provider,
        watchtowerDbPath: wtDbExp,
        watchtowerLockPath: wtLock
      });
      expect(rExp.status).to.equal("WATCHTOWER_DEGRADED");
      expect(rExp.checkpointExpired).to.be.true;

      const wtDbGap = path.join(tmp, "wt-gap.db");
      createTempWatchtowerDb(wtDbGap);
      const dbGap = new DatabaseSync(wtDbGap);
      dbGap.prepare("INSERT INTO wt_verified_blocks VALUES (11040005, '0xaa', '0xbb', 1)").run();
      dbGap.close();
      const rGap = await inspectWatchtowerReadiness({
        provider: makeMockHarness({ tip: 11040010 }).provider,
        watchtowerDbPath: wtDbGap,
        watchtowerLockPath: wtLock
      });
      expect(rGap.status).to.equal("WATCHTOWER_DEGRADED");
      expect(rGap.gaps).to.be.greaterThan(0);
      expect(rGap.nonV2Blocks).to.be.greaterThan(0);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("13. Stage 7.8C Fix 1: openScopedEvmWindowLive validates chain, contract, failed tx, and succeeds with mocked Diana response", async function () {
    const h = makeMockHarness();
    const settler = BATCH_1_VERIFIED_STATE.settlerAddress;

    // Missing openWindowFn in orchestrateMultiBatch -> throws OPEN_EVM_WINDOW_HANDLER_MISSING
    const tmp = makeTempDir();
    try {
      const wtDb = path.join(tmp, "wt.db");
      const wtLock = path.join(tmp, "wt.lock");
      createTempWatchtowerDb(wtDb);
      let threwMissing = false;
      try {
        await orchestrateMultiBatch({
          ...ephemeralKeyOpts,
          targetBatchIds: [2],
          provider: h.provider,
          watchtowerDbPath: wtDb,
          watchtowerLockPath: wtLock,
          overrideWindowReport: h.expiredWindow,
          approvalGate: async (_g, _p, d) => ({ approved: true, approvedDigest: d })
        });
      } catch (e: any) {
        threwMissing = String(e.message).includes("OPEN_EVM_WINDOW_HANDLER_MISSING");
      }
      expect(threwMissing).to.be.true;

      // Without broadcastCosmosTxFn & with scrubbed DEPLOYER_PRIVATE_KEY, openScopedEvmWindowLive fails closed without signing
      let blockedLiveOpen = false;
      try {
        await openScopedEvmWindowLive({
          chainId: DIANA_CHAIN_ID,
          cosmosAddress: "qor1test",
          targetSettler: settler,
          blocks: DEFAULT_EVM_WINDOW_BLOCKS,
          maxTxs: 25n,
          maxValueUqor: 5_000_000n,
          provider: h.provider
        });
      } catch (e: any) {
        blockedLiveOpen = String(e.message).includes("OPEN_WINDOW_SIGNER_MISSING");
      }
      expect(blockedLiveOpen).to.be.true;
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }

    // Wrong chainId rejected
    let badChain = false;
    try {
      await openScopedEvmWindowLive({
        chainId: 1,
        cosmosAddress: "qor1test",
        targetSettler: settler,
        blocks: DEFAULT_EVM_WINDOW_BLOCKS,
        maxTxs: 25n,
        maxValueUqor: 5_000_000n,
        provider: h.provider
      });
    } catch (e: any) {
      badChain = String(e.message).includes("OPEN_WINDOW_INVALID_CHAIN");
    }
    expect(badChain).to.be.true;

    // Wrong contract rejected
    let badContract = false;
    try {
      await openScopedEvmWindowLive({
        chainId: DIANA_CHAIN_ID,
        cosmosAddress: "qor1test",
        targetSettler: ethers.Wallet.createRandom().address,
        blocks: DEFAULT_EVM_WINDOW_BLOCKS,
        maxTxs: 25n,
        maxValueUqor: 5_000_000n,
        provider: h.provider
      });
    } catch (e: any) {
      badContract = String(e.message).includes("OPEN_WINDOW_INVALID_SETTLER");
    }
    expect(badContract).to.be.true;

    // Failed window tx rejected
    let failedTx = false;
    try {
      await openScopedEvmWindowLive(
        {
          chainId: DIANA_CHAIN_ID,
          cosmosAddress: "qor1test",
          targetSettler: settler,
          blocks: DEFAULT_EVM_WINDOW_BLOCKS,
          maxTxs: 25n,
          maxValueUqor: 5_000_000n,
          provider: h.provider
        },
        {
          broadcastCosmosTxFn: async () => "ABC123",
          waitForCosmosTxFn: async () => ({ height: "100", code: 5 }),
          queryWindowFn: async () => h.validWindow
        }
      );
    } catch (e: any) {
      failedTx = String(e.message).includes("OPEN_WINDOW_TX_FAILED");
    }
    expect(failedTx).to.be.true;

    // Successful window open with mocked Diana response
    const okWin = await openScopedEvmWindowLive(
      {
        chainId: DIANA_CHAIN_ID,
        cosmosAddress: "qor1test",
        targetSettler: settler,
        blocks: DEFAULT_EVM_WINDOW_BLOCKS,
        maxTxs: 25n,
        maxValueUqor: 5_000_000n,
        provider: h.provider
      },
      {
        broadcastCosmosTxFn: async () => "WIN_TX_OK",
        waitForCosmosTxFn: async () => ({ height: "100", code: 0 }),
        queryWindowFn: async () => h.validWindow
      }
    );
    expect(okWin.txHash).to.equal("WIN_TX_OK");
    expect(okWin.window.live).to.be.true;
  });

  it("14. Stage 7.8C Fix 2 & Fix 3: waitForChallengeWindowOnDiana, dynamic gas pricing, gas failure, and max spend limit", async function () {
    const tmp = makeTempDir();
    try {
      const wtDb = path.join(tmp, "wt.db");
      const wtLock = path.join(tmp, "wt.lock");
      createTempWatchtowerDb(wtDb);

      // waitForChallengeWindowOnDiana polls until Diana block timestamp advances past unlockAt
      const h = makeMockHarness();
      let polls = 0;
      const waitRes = await waitForChallengeWindowOnDiana({
        provider: h.provider,
        settlerAddress: BATCH_1_VERIFIED_STATE.settlerAddress,
        prevBatchId: 1,
        pollIntervalMs: 1,
        maxPollAttempts: 5,
        sleepFn: async () => {
          polls++;
          h.advanceBlockTime(60);
        }
      });
      expect(waitRes.challengeWindowSec).to.equal(60);
      expect(waitRes.observedBlockTimestamp >= waitRes.prevBatchTimestamp + 60).to.be.true;

      // Dynamic gas-price propagation into submitSettlementFn
      let seenGasPrice = 0n;
      const rDyn = await orchestrateMultiBatch({
        ...ephemeralKeyOpts,
        targetBatchIds: [2],
        provider: h.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: wtLock,
        stateFilePath: path.join(tmp, "dyn.json"),
        overrideWindowReport: h.validWindow,
        estimateGasPriceFn: async () => 150_000_000_000n,
        approvalGate: async (_g, _p, d) => ({ approved: true, approvedDigest: d }),
        submitDepositFn: h.submitDepositFn,
        submitSettlementFn: async (p) => {
          seenGasPrice = p.gasPriceWei;
          return h.submitSettlementFn(p);
        }
      });
      expect(rDyn.overallStatus).to.equal("COMPLETED");
      expect(seenGasPrice).to.equal(150_000_000_000n);

      // Gas price unavailable / exceeds maxGasPriceWei -> fails closed
      const rGasFail = await orchestrateMultiBatch({
        ...ephemeralKeyOpts,
        targetBatchIds: [2],
        provider: h.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: wtLock,
        estimateGasPriceFn: async () => {
          throw new Error("feemarket down");
        }
      });
      expect(rGasFail.overallStatus).to.equal("FAILED");
      expect(rGasFail.blockerCode).to.equal("GAS_PRICE_UNAVAILABLE_OR_EXCEEDED");

      const rGasCap = await orchestrateMultiBatch({
        ...ephemeralKeyOpts,
        targetBatchIds: [2],
        provider: h.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: wtLock,
        estimateGasPriceFn: async () => 900_000_000_000n
      });
      expect(rGasCap.overallStatus).to.equal("FAILED");
      expect(rGasCap.blockerCode).to.equal("GAS_PRICE_UNAVAILABLE_OR_EXCEEDED");

      // Max spending limit exceeded -> BLOCKED
      const rSpendCap = await orchestrateMultiBatch({
        ...ephemeralKeyOpts,
        targetBatchIds: [2, 3, 4, 5, 6],
        provider: h.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: wtLock,
        maxTotalSpendWei: ethers.parseEther("0.5")
      });
      expect(rSpendCap.overallStatus).to.equal("BLOCKED");
      expect(rSpendCap.blockerCode).to.equal("MAX_SPENDING_LIMIT_EXCEEDED");
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("15. Stage 7.8C Fix 4: safe resume succeeds with production wt_batches behind, and rejects tampered receipts/roots/DA/external activity", async function () {
    const tmp = makeTempDir();
    try {
      const wtDb = path.join(tmp, "wt.db");
      const wtLock = path.join(tmp, "wt.lock");
      const stateFile = path.join(tmp, "safe-resume.json");
      createTempWatchtowerDb(wtDb); // wt_batches only has Batch 1!

      const h = makeMockHarness();
      // 1. Settle Batch 2, then pause at Batch 3 due to active challenge window
      const rPause = await orchestrateMultiBatch({
        ...ephemeralKeyOpts,
        targetBatchIds: [2, 3],
        provider: h.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: wtLock,
        stateFilePath: stateFile,
        overrideWindowReport: h.validWindow,
        approvalGate: async (_g, _p, d) => ({ approved: true, approvedDigest: d }),
        submitDepositFn: h.submitDepositFn,
        submitSettlementFn: h.submitSettlementFn
      });
      expect(rPause.blockerCode).to.equal("CHALLENGE_WINDOW_ACTIVE");

      // 2. Resume WITHOUT updating wt_batches (production Watchtower still at Batch 1!) -> Fix 4 verifies Batch 2 live & completes Batch 3
      h.advanceBlockTime(61);
      const rResume = await orchestrateMultiBatch({
        ...ephemeralKeyOpts,
        mode: "resume",
        targetBatchIds: [2, 3],
        provider: h.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: wtLock,
        stateFilePath: stateFile,
        overrideWindowReport: h.validWindow,
        approvalGate: async (_g, _p, d) => ({ approved: true, approvedDigest: d }),
        submitDepositFn: h.submitDepositFn,
        submitSettlementFn: h.submitSettlementFn
      });
      expect(rResume.overallStatus).to.equal("COMPLETED");
      expect(rResume.batchResults?.map((b) => b.batchId)).to.deep.equal([2, 3]);

      // 3. Adversarial checks on verifyPersistedBatchChainAgainstDiana:
      const saved = JSON.parse(fs.readFileSync(stateFile, "utf8")) as PersistedOrchestratorState;
      const b2Good = saved.batches![2];

      // Missing DA payload -> rejected
      let errMissingDa = false;
      try {
        await verifyPersistedBatchChainAgainstDiana({
          provider: h.provider,
          settlerAddress: BATCH_1_VERIFIED_STATE.settlerAddress,
          chainId: DIANA_CHAIN_ID,
          wtLatestBatchId: 1,
          onchainLatestBatchId: 2,
          persistedBatches: { 2: { ...b2Good, daPayloadHex: undefined } },
          feeVault: BATCH_1_VERIFIED_STATE.ownerAddress
        });
      } catch (e: any) {
        errMissingDa = String(e.message).includes("missing persisted settlement evidence");
      }
      expect(errMissingDa).to.be.true;

      // Tampered dataHash / stateRoot / withdrawalRoot -> rejected
      let errBadRoot = false;
      try {
        await verifyPersistedBatchChainAgainstDiana({
          provider: h.provider,
          settlerAddress: BATCH_1_VERIFIED_STATE.settlerAddress,
          chainId: DIANA_CHAIN_ID,
          wtLatestBatchId: 1,
          onchainLatestBatchId: 2,
          persistedBatches: {
            2: { ...b2Good, newStateRoot: ethers.keccak256(ethers.toUtf8Bytes("TAMPER")) }
          },
          feeVault: BATCH_1_VERIFIED_STATE.ownerAddress
        });
      } catch (e: any) {
        errBadRoot = String(e.message).includes("on-chain roots or DA hash mismatch");
      }
      expect(errBadRoot).to.be.true;

      // Tampered receipt / missing tx -> rejected
      let errBadTx = false;
      try {
        await verifyPersistedBatchChainAgainstDiana({
          provider: h.provider,
          settlerAddress: BATCH_1_VERIFIED_STATE.settlerAddress,
          chainId: DIANA_CHAIN_ID,
          wtLatestBatchId: 1,
          onchainLatestBatchId: 2,
          persistedBatches: {
            2: { ...b2Good, settleTxHash: ethers.keccak256(ethers.toUtf8Bytes("NONEXISTENT_TX")) }
          },
          feeVault: BATCH_1_VERIFIED_STATE.ownerAddress
        });
      } catch (e: any) {
        errBadTx = String(e.message).includes("settlement receipt missing or failed");
      }
      expect(errBadTx).to.be.true;

      // Unknown external event after verified frontier -> rejected
      h.advanceTip(100);
      (h.provider as any).getLogs = async () => [{ blockNumber: 11040050 }];
      const rExternal = await inspectWatchtowerReadiness({
        provider: h.provider,
        watchtowerDbPath: wtDb,
        watchtowerLockPath: wtLock,
        persistedBatches: saved.batches
      });
      expect(rExternal.status).to.equal("WATCHTOWER_DEGRADED");
      expect(rExternal.reason).to.include("WATCHTOWER_UNVERIFIED_RECENT_ACTIVITY");
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("16. enforces read-only broadcast guard and preserves default V2 key-hash enforcement", async function () {
    const tmp = makeTempDir();
    try {
      const wtDb = path.join(tmp, "wt.db");
      const wtLock = path.join(tmp, "wt.lock");
      createTempWatchtowerDb(wtDb);
      const h = makeMockHarness();

      await assertProviderRejectsBroadcast(h.provider);

      // Omitting expectedDsaPublicKeyHash MUST still reject an ephemeral key whose hash != registered V2 hash
      let rejectedHashMismatch = false;
      try {
        await orchestrateMultiBatch({
          dsaKeyPath: fixtures.dsaKeyPath,
          kemKeyPath: fixtures.kemKeyPath,
          targetBatchIds: [2],
          provider: h.provider,
          watchtowerDbPath: wtDb,
          watchtowerLockPath: wtLock,
          overrideWindowReport: h.validWindow
        });
      } catch (e: any) {
        rejectedHashMismatch = String(e?.message ?? e).includes("V2_KEY_HASH_MISMATCH");
      }
      expect(rejectedHashMismatch).to.be.true;
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
