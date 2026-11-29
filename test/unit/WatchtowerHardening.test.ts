import { expect } from "chai";
import { ethers } from "hardhat";
import type { Provider } from "ethers";
import * as crypto from "crypto";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import {
  OreVeilWatchtower,
  buildWatchtowerCliConfig,
  parsePqcEvmWindowUsedEvents,
  evaluateEvmWindowUsage
} from "../../watchtower/watcher";
import {
  CometBftClient,
  CometSignedCommitResponse,
  CometValidatorEntry,
  CosmosRestCometBftClient,
  HttpCometBftClient,
  EvmBlockHeader,
  authenticateCometValidatorSet,
  encodeCanonicalVoteSignBytes
} from "../../sequencer/depositIngestor";
import {
  AccountLedger,
  executeBatchFBA
} from "../../sequencer/matchingEngine";

const CHAIN_ID = 9800;
const COSMOS_CHAIN_ID = "qorechain-diana";
const SETTLER = "0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0".toLowerCase();
const FEE_VAULT = "0x7DE7d6CC73002f44A76334392555C9A4dDc0B561";
const TRADER_A = "0x1111111111111111111111111111111111111111";
const TRADER_B = "0x2222222222222222222222222222222222222222";
const ASSET_B = "0x3333333333333333333333333333333333333333";

const SETTLER_EVENT_IFACE = new ethers.Interface([
  "function settleBatch(uint256 batchId, bytes32 prevStateRoot, bytes32 newStateRoot, bytes32 withdrawalRoot, bytes daPayload, bytes signature) external",
  "event Deposited(address indexed user, address indexed asset, uint256 amount)",
  "event BatchSettled(uint256 indexed batchId, bytes32 prevStateRoot, bytes32 newStateRoot, bytes32 withdrawalRoot, bytes32 dataHash)",
  "event WithdrawalExecuted(uint256 indexed batchId, uint256 indexed withdrawalIndex, address indexed recipient, address asset, uint256 amount)"
]);

function h32(label: string): string {
  return ethers.keccak256(ethers.toUtf8Bytes(label));
}

function createCometFixture(cosmosChainId: string, baseMs = Date.now() - 120_000) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const spki = publicKey.export({ format: "der", type: "spki" }) as Buffer;
  const rawPub = Buffer.from(spki.subarray(spki.length - 32));
  const address = crypto.createHash("sha256").update(rawPub).digest().subarray(0, 20).toString("hex").toUpperCase();
  const validators: CometValidatorEntry[] = [
    {
      address,
      pub_key: { type: "tendermint/PubKeyEd25519", value: rawPub.toString("base64") },
      voting_power: "100"
    }
  ];
  const auth = authenticateCometValidatorSet(validators);
  const buildCommit = (height: number, blockHash0x: string): CometSignedCommitResponse => {
    const timeIso = new Date(baseMs + height * 500).toISOString();
    const bHash = blockHash0x.replace(/^0x/, "").toUpperCase();
    const partsHash = crypto.createHash("sha256").update(`p-${height}`).digest("hex").toUpperCase();
    const signBytes = encodeCanonicalVoteSignBytes({
      chainId: cosmosChainId,
      height,
      round: 0,
      blockIdHashHex: bHash,
      partsTotal: 1,
      partsHashHex: partsHash,
      timestampIso: timeIso
    });
    const sig = Buffer.from(crypto.sign(null, signBytes, privateKey)).toString("base64");
    return {
      canonical: true,
      signed_header: {
        header: {
          chain_id: cosmosChainId,
          height: String(height),
          time: timeIso,
          validators_hash: auth.validatorsHashHexNo0x,
          next_validators_hash: auth.validatorsHashHexNo0x,
          app_hash: "AA".repeat(32)
        },
        commit: {
          height: String(height),
          round: 0,
          block_id: { hash: bHash, parts: { total: 1, hash: partsHash } },
          signatures: [{ block_id_flag: 2, validator_address: address, timestamp: timeIso, signature: sig }]
        }
      }
    };
  };
  return { validators, validatorsHashHex: auth.validatorsHashHexNo0x, buildCommit };
}

describe("Team A Watchtower Hardening Regression Suite", function () {
  it("retries transient initial sync errors in startDaemon() without skipping startBlock", async function () {
    const comet = createCometFixture(COSMOS_CHAIN_ID);
    const ledger = new AccountLedger();
    ledger.credit(TRADER_A, ethers.ZeroAddress, ethers.parseEther("50"));
    const batch1 = executeBatchFBA(
      1,
      1,
      [],
      ledger,
      [],
      CHAIN_ID,
      SETTLER,
      102,
      0n,
      FEE_VAULT,
      undefined,
      { blockNumber: 101n, blockHash: h32("blk-101") }
    );

    const depLog = SETTLER_EVENT_IFACE.encodeEventLog("Deposited", [
      TRADER_A,
      ethers.ZeroAddress,
      ethers.parseEther("50")
    ]);
    const batchLog = SETTLER_EVENT_IFACE.encodeEventLog("BatchSettled", [
      1,
      ethers.ZeroHash,
      batch1.newStateRoot,
      batch1.withdrawalRoot,
      batch1.dataHash
    ]);
    const batchCalldata = SETTLER_EVENT_IFACE.encodeFunctionData("settleBatch", [
      1,
      ethers.ZeroHash,
      batch1.newStateRoot,
      batch1.withdrawalRoot,
      batch1.daPayload!,
      "0x" + "11".repeat(64)
    ]);

    const blocks = new Map<number, EvmBlockHeader>();
    for (let bn = 100; bn <= 103; bn++) {
      blocks.set(bn, {
        number: bn,
        hash: h32(`blk-${bn}`),
        parentHash: h32(`blk-${bn - 1}`),
        timestamp: 1700000000 + bn,
        stateRoot: "0x" + "aa".repeat(32)
      });
    }

    const logs = [
      {
        address: SETTLER,
        topics: depLog.topics,
        data: depLog.data,
        blockNumber: 101,
        blockHash: h32("blk-101"),
        transactionHash: h32("tx-dep-101"),
        index: 0
      },
      {
        address: SETTLER,
        topics: batchLog.topics,
        data: batchLog.data,
        blockNumber: 102,
        blockHash: h32("blk-102"),
        transactionHash: h32("tx-b1"),
        index: 0
      }
    ];

    let failFirstGetBlock = true;
    const provider: Record<string, any> = {
      getBlockNumber: async () => 102,
      getBlock: async (bn: number) => {
        if (failFirstGetBlock && bn === 102) {
          failFirstGetBlock = false;
          throw new Error("ETIMEDOUT initial rpc hiccup");
        }
        return blocks.get(bn) ?? null;
      },
      getLogs: async (filter: any) => {
        const from = Number(filter.fromBlock ?? 0);
        const to = Number(filter.toBlock ?? 102);
        const topic0 = filter.topics?.[0]?.toLowerCase();
        return logs.filter(
          (l) => l.blockNumber >= from && l.blockNumber <= to && (!topic0 || l.topics[0].toLowerCase() === topic0)
        );
      },
      getTransaction: async () => ({ hash: h32("tx-b1"), data: batchCalldata }),
      getTransactionReceipt: async () => null
    };
    provider.provider = provider;

    const wt = new OreVeilWatchtower({
      provider: provider as unknown as Provider,
      settlerAddress: SETTLER,
      chainId: CHAIN_ID,
      startBlock: 101,
      feeVault: FEE_VAULT,
      cometClient: {
        getCommit: async (h) => comet.buildCommit(h, h32(`blk-${h}`)),
        getValidators: async () => comet.validators
      },
      cosmosChainId: COSMOS_CHAIN_ID,
      requireMptVerification: false,
      insecureTestOnlyDisableMpt: true,
      trustedCheckpoint: {
        cosmosChainId: COSMOS_CHAIN_ID,
        trustedHeight: 100,
        trustedBlockHash: h32("blk-100"),
        trustedValidatorsHash: "0x" + comet.validatorsHashHex.toLowerCase(),
        signedHeader: comet.buildCommit(100, h32("blk-100")),
        validators: comet.validators
      }
    });

    try {
      const ac = new AbortController();
      setTimeout(() => ac.abort(), 90);
      await wt.startDaemon(15, ac.signal);

      expect(failFirstGetBlock).to.be.false;
      // startBlock (101) had the deposit; if skipped, batch #1 state root would diverge
      expect(wt.latestVerifiedBatchId).to.equal(1);
      expect(wt.integrityStatus).to.equal("HEALTHY_AND_VERIFIED");
      expect(wt.getIndependentBalance("TRADER", TRADER_A, ethers.ZeroAddress)).to.equal(
        ethers.parseEther("50")
      );
    } finally {
      wt.close();
    }
  });

  it("idempotently deduplicates repeated batch scans and chunks queryFilter over chunkSize", async function () {
    const comet = createCometFixture(COSMOS_CHAIN_ID);
    const ledger = new AccountLedger();
    ledger.credit(TRADER_A, ASSET_B, 100n);
    const batch1 = executeBatchFBA(
      1,
      1,
      [],
      ledger,
      [],
      CHAIN_ID,
      SETTLER,
      104,
      0n,
      FEE_VAULT,
      undefined,
      { blockNumber: 101n, blockHash: h32("blk-101") }
    );
    const batchLog = SETTLER_EVENT_IFACE.encodeEventLog("BatchSettled", [
      1,
      ethers.ZeroHash,
      batch1.newStateRoot,
      batch1.withdrawalRoot,
      batch1.dataHash
    ]);
    const depLog = SETTLER_EVENT_IFACE.encodeEventLog("Deposited", [TRADER_A, ASSET_B, 100n]);
    const batchCalldata = SETTLER_EVENT_IFACE.encodeFunctionData("settleBatch", [
      1,
      ethers.ZeroHash,
      batch1.newStateRoot,
      batch1.withdrawalRoot,
      batch1.daPayload!,
      "0x" + "11".repeat(64)
    ]);

    const blocks = new Map<number, EvmBlockHeader>();
    for (let bn = 100; bn <= 105; bn++) {
      blocks.set(bn, {
        number: bn,
        hash: h32(`blk-${bn}`),
        parentHash: h32(`blk-${bn - 1}`),
        timestamp: 1700000000 + bn,
        stateRoot: "0x" + "aa".repeat(32)
      });
    }

    const observedSpans: number[] = [];
    const logs = [
      {
        address: SETTLER,
        topics: depLog.topics,
        data: depLog.data,
        blockNumber: 101,
        blockHash: h32("blk-101"),
        transactionHash: h32("tx-dep"),
        index: 0
      },
      {
        address: SETTLER,
        topics: batchLog.topics,
        data: batchLog.data,
        blockNumber: 104,
        blockHash: h32("blk-104"),
        transactionHash: h32("tx-b1"),
        index: 0
      }
    ];

    const provider: Record<string, any> = {
      getBlockNumber: async () => 104,
      getBlock: async (bn: number) => blocks.get(bn) ?? null,
      getLogs: async (filter: any) => {
        const from = Number(filter.fromBlock);
        const to = Number(filter.toBlock);
        observedSpans.push(to - from + 1);
        const topic0 = filter.topics?.[0]?.toLowerCase();
        return logs.filter(
          (l) => l.blockNumber >= from && l.blockNumber <= to && (!topic0 || l.topics[0].toLowerCase() === topic0)
        );
      },
      getTransaction: async () => ({ hash: h32("tx-b1"), data: batchCalldata }),
      getTransactionReceipt: async () => null
    };
    provider.provider = provider;

    const wt = new OreVeilWatchtower({
      provider: provider as unknown as Provider,
      settlerAddress: SETTLER,
      chainId: CHAIN_ID,
      startBlock: 101,
      chunkSize: 2,
      feeVault: FEE_VAULT,
      cometClient: {
        getCommit: async (h) => comet.buildCommit(h, h32(`blk-${h}`)),
        getValidators: async () => comet.validators
      },
      cosmosChainId: COSMOS_CHAIN_ID,
      requireMptVerification: false,
      insecureTestOnlyDisableMpt: true,
      trustedCheckpoint: {
        cosmosChainId: COSMOS_CHAIN_ID,
        trustedHeight: 100,
        trustedBlockHash: h32("blk-100"),
        trustedValidatorsHash: "0x" + comet.validatorsHashHex.toLowerCase(),
        signedHeader: comet.buildCommit(100, h32("blk-100")),
        validators: comet.validators
      }
    });

    try {
      const r1 = await wt.syncAndVerifyFromChain(101, 104);
      expect(r1.batchesVerified).to.equal(1);
      expect(Math.max(...observedSpans)).to.be.at.most(2);

      // Re-scanning identical range must deduplicate cleanly without DIVERGENT alert
      const r2 = await wt.syncAndVerifyFromChain(101, 104);
      expect(r2.batchesVerified).to.equal(0);
      expect(wt.integrityStatus).to.equal("HEALTHY_AND_VERIFIED");
      expect(wt.divergentBatches).to.have.lengthOf(0);
    } finally {
      wt.close();
    }
  });

  it("rejects WithdrawalExecuted logs when receipt is missing, blockNumber mismatches, or receipt logs omit the event", async function () {
    const comet = createCometFixture(COSMOS_CHAIN_ID);
    const ledger = new AccountLedger();
    ledger.credit(TRADER_B, ethers.ZeroAddress, ethers.parseEther("25"));
    const wAmount = ethers.parseEther("5");
    const batch1 = executeBatchFBA(
      1,
      1,
      [],
      ledger,
      [{ index: 0, recipient: TRADER_B, asset: ethers.ZeroAddress, amount: wAmount }],
      CHAIN_ID,
      SETTLER,
      102,
      0n,
      FEE_VAULT,
      undefined,
      { blockNumber: 101n, blockHash: h32("blk-101") }
    );
    const depLog = SETTLER_EVENT_IFACE.encodeEventLog("Deposited", [
      TRADER_B,
      ethers.ZeroAddress,
      ethers.parseEther("25")
    ]);
    const batchLog = SETTLER_EVENT_IFACE.encodeEventLog("BatchSettled", [
      1,
      ethers.ZeroHash,
      batch1.newStateRoot,
      batch1.withdrawalRoot,
      batch1.dataHash
    ]);
    const wLog = SETTLER_EVENT_IFACE.encodeEventLog("WithdrawalExecuted", [
      1,
      0,
      TRADER_B,
      ethers.ZeroAddress,
      wAmount
    ]);
    const batchCalldata = SETTLER_EVENT_IFACE.encodeFunctionData("settleBatch", [
      1,
      ethers.ZeroHash,
      batch1.newStateRoot,
      batch1.withdrawalRoot,
      batch1.daPayload!,
      "0x" + "11".repeat(64)
    ]);

    const blocks = new Map<number, EvmBlockHeader>();
    for (let bn = 100; bn <= 104; bn++) {
      blocks.set(bn, {
        number: bn,
        hash: h32(`blk-${bn}`),
        parentHash: h32(`blk-${bn - 1}`),
        timestamp: 1700000000 + bn,
        stateRoot: "0x" + "aa".repeat(32)
      });
    }

    const wTxHash = h32("tx-w-exec");
    let receiptMode: "missing" | "wrong_block" | "missing_log" | "valid" = "missing";
    const logs = [
      {
        address: SETTLER,
        topics: depLog.topics,
        data: depLog.data,
        blockNumber: 101,
        blockHash: h32("blk-101"),
        transactionHash: h32("tx-dep"),
        index: 0
      },
      {
        address: SETTLER,
        topics: batchLog.topics,
        data: batchLog.data,
        blockNumber: 102,
        blockHash: h32("blk-102"),
        transactionHash: h32("tx-b1"),
        index: 0
      },
      {
        address: SETTLER,
        topics: wLog.topics,
        data: wLog.data,
        blockNumber: 103,
        blockHash: h32("blk-103"),
        transactionHash: wTxHash,
        index: 0
      }
    ];

    const provider: Record<string, any> = {
      getBlockNumber: async () => 103,
      getBlock: async (bn: number) => blocks.get(bn) ?? null,
      getLogs: async (filter: any) => {
        const topic0 = filter.topics?.[0]?.toLowerCase();
        return logs.filter((l) => !topic0 || l.topics[0].toLowerCase() === topic0);
      },
      getTransaction: async () => ({ hash: h32("tx-b1"), data: batchCalldata }),
      getTransactionReceipt: async (hash: string) => {
        if (hash !== wTxHash || receiptMode === "missing") return null;
        if (receiptMode === "wrong_block") {
          return { transactionHash: hash, blockNumber: 999, blockHash: h32("blk-103"), status: 1, logs: [] };
        }
        if (receiptMode === "missing_log") {
          return {
            transactionHash: hash,
            blockNumber: 103,
            blockHash: h32("blk-103"),
            status: 1,
            logs: [{ address: TRADER_A, topics: ["0x" + "ff".repeat(32)], index: 0 }]
          };
        }
        return {
          transactionHash: hash,
          blockNumber: 103,
          blockHash: h32("blk-103"),
          status: 1,
          logs: [{ address: SETTLER, topics: wLog.topics, data: wLog.data, index: 0 }]
        };
      }
    };
    provider.provider = provider;

    const makeWt = () =>
      new OreVeilWatchtower({
        provider: provider as unknown as Provider,
        settlerAddress: SETTLER,
        chainId: CHAIN_ID,
        startBlock: 101,
        feeVault: FEE_VAULT,
        cometClient: {
          getCommit: async (h) => comet.buildCommit(h, h32(`blk-${h}`)),
          getValidators: async () => comet.validators
        },
        cosmosChainId: COSMOS_CHAIN_ID,
        requireMptVerification: false,
        insecureTestOnlyDisableMpt: true,
        trustedCheckpoint: {
          cosmosChainId: COSMOS_CHAIN_ID,
          trustedHeight: 100,
          trustedBlockHash: h32("blk-100"),
          trustedValidatorsHash: "0x" + comet.validatorsHashHex.toLowerCase(),
          signedHeader: comet.buildCommit(100, h32("blk-100")),
          validators: comet.validators
        }
      });

    for (const [mode, pat] of [
      ["missing", /missing receipt/],
      ["wrong_block", /blockNumber mismatch/],
      ["missing_log", /not found in transaction receipt logs/]
    ] as const) {
      receiptMode = mode;
      const wt = makeWt();
      try {
        await expect(wt.syncAndVerifyFromChain(101, 103)).to.be.rejectedWith(pat);
      } finally {
        wt.close();
      }
    }

    receiptMode = "valid";
    const wtValid = makeWt();
    try {
      const res = await wtValid.syncAndVerifyFromChain(101, 103);
      expect(res.withdrawalsExecuted).to.equal(1);

      // Direct call with wrong blockHash vs wt_verified_blocks must reject
      expect(() =>
        wtValid.recordFinalizedWithdrawalExecution({
          batchId: 1,
          withdrawalIndex: 0,
          executedTxHash: wTxHash,
          executedBlock: 103,
          executedBlockHash: h32("forged-blk-103"),
          logIndex: 0,
          receiptStatus: 1,
          logAddress: SETTLER,
          logTopics: wLog.topics,
          logData: wLog.data
        })
      ).to.throw(/wt_verified_blocks/);
    } finally {
      wtValid.close();
    }
  });

  it("buildWatchtowerCliConfig() wires V2 diana-v2.json, CosmosRestCometBftClient, and OREVEIL_FEE_VAULT", function () {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "oreveil-wt-cli-"));
    try {
      fs.writeFileSync(
        path.join(tmpDir, "diana-v2.json"),
        JSON.stringify({
          protocolVersion: "V2",
          chainId: 9800,
          contractAddress: "0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0",
          blockNumber: 10845301
        })
      );
      const mockProvider = {} as Provider;
      const cfg = buildWatchtowerCliConfig({
        deploymentsDir: tmpDir,
        provider: mockProvider,
        env: { OREVEIL_FEE_VAULT: FEE_VAULT } as NodeJS.ProcessEnv
      });
      expect(cfg.settlerAddress).to.equal("0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0");
      expect(cfg.contractVersion).to.equal("V2_ACTIVE");
      expect(cfg.startBlock).to.equal(10845301);
      expect(cfg.feeVault).to.equal(FEE_VAULT);
      expect(cfg.sequencerBondWei).to.equal(ethers.parseEther("10.0"));
      expect(cfg.cometClient).to.be.instanceOf(HttpCometBftClient);
      expect(cfg.autoChallengeEnabled).to.equal(false);

      const restCfg = buildWatchtowerCliConfig({
        deploymentsDir: tmpDir,
        provider: mockProvider,
        env: {
          OREVEIL_FEE_VAULT: FEE_VAULT,
          DIANA_COSMOS_REST: "https://api-testnet.qore.host"
        } as NodeJS.ProcessEnv
      });
      expect(restCfg.cometClient).to.be.instanceOf(CosmosRestCometBftClient);
    } finally {
      try {
        fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
      } catch {
        // Windows SQLite WAL handle release lag on temp dir
      }
    }
  });

  it("parses Diana v3.2.9 pqc_evm_window_used events (plain & base64) and flags window replacement, unexpected source, and low quota", function () {
    const b64 = (s: string) => Buffer.from(s, "utf8").toString("base64");
    const parsed = parsePqcEvmWindowUsedEvents([
      {
        type: "pqc_evm_window_used",
        attributes: [
          { key: "address", value: "qor1seq" },
          { key: "evm_address", value: "0x7DE7d6CC73002f44A76334392555C9A4dDc0B561" },
          { key: "window_open_height", value: "10848748" },
          { key: "used_txs", value: "995" },
          { key: "used_value", value: "95000000" },
          { key: "tx_value", value: "100000" },
          { key: "source", value: "evm_tx" }
        ]
      },
      {
        type: "pqc_evm_window_used",
        attributes: [
          { key: b64("address"), value: b64("qor1seq") },
          { key: b64("evm_address"), value: b64("0x7DE7d6CC73002f44A76334392555C9A4dDc0B561") },
          { key: b64("window_open_height"), value: b64("10859999") },
          { key: b64("used_txs"), value: b64("1") },
          { key: b64("used_value"), value: b64("1000") },
          { key: b64("tx_value"), value: b64("1000") },
          { key: b64("source"), value: b64("unknown_relayer") }
        ]
      }
    ]);

    expect(parsed).to.have.lengthOf(2);
    expect(parsed[1].windowOpenHeight).to.equal(10859999n);
    expect(parsed[1].source).to.equal("unknown_relayer");

    const alerts = evaluateEvmWindowUsage(parsed, {
      monitoredAddress: "qor1seq",
      expectedWindowOpenHeight: 10848748n,
      expectedSources: ["evm_tx"],
      maxTxs: 1000n,
      maxValueUqor: 100_000_000n,
      minRemainingTxs: 10n,
      minRemainingValueUqor: 10_000_000n
    });

    const alertTypes = alerts.map((a) => a.type);
    expect(alertTypes).to.include("LOW_WINDOW_QUOTA");
    expect(alertTypes).to.include("WINDOW_REPLACED");
    expect(alertTypes).to.include("UNEXPECTED_WINDOW_CONSUMPTION");
  });

  it("recovers cleanly in startDaemon() across transient RPC errors and aborts cleanly via AbortSignal", async function () {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "oreveil-wt-daemon-"));
    const dbPath = path.join(tmpDir, "watchtower.db");
    try {
      let calls = 0;
      const flakyProvider = {
        getNetwork: async () => ({ chainId: BigInt(CHAIN_ID) }),
        getBlockNumber: async () => {
          calls += 1;
          if (calls === 1) throw new Error("transient RPC timeout");
          return 100;
        },
        getBlock: async () => null
      } as unknown as Provider;

      const watchtower = new OreVeilWatchtower({
        provider: flakyProvider,
        settlerAddress: SETTLER,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        startBlock: 100,
        dbPath,
        requireCometBft: false,
        insecureTestOnlyDisableCometBft: true,
        requireMptVerification: false,
        insecureTestOnlyDisableMpt: true
      });

      const ac = new AbortController();
      setTimeout(() => ac.abort(), 120);
      await watchtower.startDaemon(30, ac.signal);
      expect(calls).to.be.greaterThanOrEqual(1);
      watchtower.close();
    } finally {
      try {
        fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
      } catch {
        // Windows SQLite WAL handle release lag on temp dir
      }
    }
  });

  it("rolls back atomic SQLite transaction cleanly on simulated mid-sync crash without partial wt_batches state", function () {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "oreveil-wt-crash-"));
    const dbPath = path.join(tmpDir, "watchtower.db");
    try {
      const watchtower = new OreVeilWatchtower({
        provider: {} as Provider,
        settlerAddress: SETTLER,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        startBlock: 100,
        dbPath,
        requireCometBft: false,
        insecureTestOnlyDisableCometBft: true,
        requireMptVerification: false,
        insecureTestOnlyDisableMpt: true
      });

      const db = (watchtower as any).wtDb;
      expect(() => {
        (watchtower as any).runWtTx(() => {
          db.prepare(
            `INSERT INTO wt_batches (chain_id, settler_address, batch_id, prev_state_root, new_state_root, withdrawal_root, data_hash, prev_cutoff_block, deposit_cutoff_block, block_number, transaction_hash, log_index, da_payload_hex)
             VALUES (?, ?, 99, '0x00', '0x11', '0x22', '0x33', 0, 100, 101, '0x44', 0, '0x')`
          ).run(CHAIN_ID, SETTLER);
          throw new Error("SIMULATED_SIGKILL_ABORT");
        });
      }).to.throw("SIMULATED_SIGKILL_ABORT");
      watchtower.close();

      // Reopen fresh instance and verify zero partial row persisted
      const reopened = new OreVeilWatchtower({
        provider: {} as Provider,
        settlerAddress: SETTLER,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        startBlock: 100,
        dbPath,
        requireCometBft: false,
        insecureTestOnlyDisableCometBft: true,
        requireMptVerification: false,
        insecureTestOnlyDisableMpt: true
      });
      const row = (reopened as any).wtDb
        .prepare(`SELECT batch_id FROM wt_batches WHERE batch_id = 99`)
        .get();
      expect(row).to.be.undefined;
      reopened.close();
    } finally {
      try {
        fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
      } catch {
        // Windows SQLite WAL handle release lag on temp dir
      }
    }
  });
});
