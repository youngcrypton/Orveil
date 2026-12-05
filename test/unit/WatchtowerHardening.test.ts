import { expect } from "chai";
import { ethers } from "hardhat";
import type { Provider } from "ethers";
import * as crypto from "crypto";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { DatabaseSync } from "node:sqlite";
import {
  OreVeilWatchtower,
  buildWatchtowerCliConfig,
  parsePqcEvmWindowUsedEvents,
  evaluateEvmWindowUsage
} from "../../watchtower/watcher";
import {
  CometBftClient,
  CometBftHeader,
  CometSignedCommitResponse,
  CometValidatorEntry,
  CosmosRestCometBftClient,
  HttpCometBftClient,
  EvmBlockHeader,
  authenticateCometValidatorSet,
  computeCometBftHeaderHash,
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
  const makeHeader = (height: number): CometBftHeader => {
    const timeIso = new Date(baseMs + height * 500).toISOString();
    const prevHashNo0x = crypto.createHash("sha256").update(`prev-${height - 1}`).digest("hex").toUpperCase();
    const prevParts = crypto.createHash("sha256").update(`pp-${height - 1}`).digest("hex").toUpperCase();
    return {
      version: { block: "11", app: "0" },
      chain_id: cosmosChainId,
      height: String(height),
      time: timeIso,
      last_block_id: { hash: prevHashNo0x, parts: { total: 1, hash: prevParts } },
      last_commit_hash: crypto.createHash("sha256").update(`lc-${height}`).digest("hex").toUpperCase(),
      data_hash: crypto.createHash("sha256").update(`data-${height}`).digest("hex").toUpperCase(),
      validators_hash: auth.validatorsHashHexNo0x,
      next_validators_hash: auth.validatorsHashHexNo0x,
      consensus_hash: crypto.createHash("sha256").update(`cons-${cosmosChainId}`).digest("hex").toUpperCase(),
      app_hash: "AA".repeat(32),
      last_results_hash: crypto.createHash("sha256").update(`res-${height}`).digest("hex").toUpperCase(),
      evidence_hash: crypto.createHash("sha256").digest("hex").toUpperCase(),
      proposer_address: address
    };
  };
  const blockHash = (height: number): string => computeCometBftHeaderHash(makeHeader(height));
  const buildCommit = (height: number, blockHash0x?: string): CometSignedCommitResponse => {
    const header = makeHeader(height);
    const timeIso = header.time;
    const bHash = (blockHash0x ?? computeCometBftHeaderHash(header)).replace(/^0x/, "").toUpperCase();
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
        header,
        commit: {
          height: String(height),
          round: 0,
          block_id: { hash: bHash, parts: { total: 1, hash: partsHash } },
          signatures: [{ block_id_flag: 2, validator_address: address, timestamp: timeIso, signature: sig }]
        }
      }
    };
  };
  return { validators, validatorsHashHex: auth.validatorsHashHexNo0x, blockHash, buildCommit };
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
      { blockNumber: 101n, blockHash: comet.blockHash(101) }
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
        hash: comet.blockHash(bn),
        parentHash: comet.blockHash(bn - 1),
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
        blockHash: comet.blockHash(101),
        transactionHash: h32("tx-dep-101"),
        index: 0
      },
      {
        address: SETTLER,
        topics: batchLog.topics,
        data: batchLog.data,
        blockNumber: 102,
        blockHash: comet.blockHash(102),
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
        getCommit: async (h) => comet.buildCommit(h),
        getValidators: async () => comet.validators
      },
      cosmosChainId: COSMOS_CHAIN_ID,
      requireMptVerification: false,
      insecureTestOnlyDisableMpt: true,
      trustedCheckpoint: {
        cosmosChainId: COSMOS_CHAIN_ID,
        trustedHeight: 100,
        trustedBlockHash: comet.blockHash(100),
        trustedValidatorsHash: "0x" + comet.validatorsHashHex.toLowerCase(),
        signedHeader: comet.buildCommit(100),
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
      { blockNumber: 101n, blockHash: comet.blockHash(101) }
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
        hash: comet.blockHash(bn),
        parentHash: comet.blockHash(bn - 1),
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
        blockHash: comet.blockHash(101),
        transactionHash: h32("tx-dep"),
        index: 0
      },
      {
        address: SETTLER,
        topics: batchLog.topics,
        data: batchLog.data,
        blockNumber: 104,
        blockHash: comet.blockHash(104),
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
        getCommit: async (h) => comet.buildCommit(h),
        getValidators: async () => comet.validators
      },
      cosmosChainId: COSMOS_CHAIN_ID,
      requireMptVerification: false,
      insecureTestOnlyDisableMpt: true,
      trustedCheckpoint: {
        cosmosChainId: COSMOS_CHAIN_ID,
        trustedHeight: 100,
        trustedBlockHash: comet.blockHash(100),
        trustedValidatorsHash: "0x" + comet.validatorsHashHex.toLowerCase(),
        signedHeader: comet.buildCommit(100),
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
      { blockNumber: 101n, blockHash: comet.blockHash(101) }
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
        hash: comet.blockHash(bn),
        parentHash: comet.blockHash(bn - 1),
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
        blockHash: comet.blockHash(101),
        transactionHash: h32("tx-dep"),
        index: 0
      },
      {
        address: SETTLER,
        topics: batchLog.topics,
        data: batchLog.data,
        blockNumber: 102,
        blockHash: comet.blockHash(102),
        transactionHash: h32("tx-b1"),
        index: 0
      },
      {
        address: SETTLER,
        topics: wLog.topics,
        data: wLog.data,
        blockNumber: 103,
        blockHash: comet.blockHash(103),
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
          return { transactionHash: hash, blockNumber: 999, blockHash: comet.blockHash(103), status: 1, logs: [] };
        }
        if (receiptMode === "missing_log") {
          return {
            transactionHash: hash,
            blockNumber: 103,
            blockHash: comet.blockHash(103),
            status: 1,
            logs: [{ address: TRADER_A, topics: ["0x" + "ff".repeat(32)], index: 0 }]
          };
        }
        return {
          transactionHash: hash,
          blockNumber: 103,
          blockHash: comet.blockHash(103),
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
          getCommit: async (h) => comet.buildCommit(h),
          getValidators: async () => comet.validators
        },
        cosmosChainId: COSMOS_CHAIN_ID,
        requireMptVerification: false,
        insecureTestOnlyDisableMpt: true,
        trustedCheckpoint: {
          cosmosChainId: COSMOS_CHAIN_ID,
          trustedHeight: 100,
          trustedBlockHash: comet.blockHash(100),
          trustedValidatorsHash: "0x" + comet.validatorsHashHex.toLowerCase(),
          signedHeader: comet.buildCommit(100),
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

  it("Stage 5B.1: blocks premature v2 promotion on partial/corrupted legacy DBs, survives interrupted re-verification, and promotes only after full historical verification", async function () {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "oreveil-wt-v2mig-"));
    const dbPath = path.join(tmpDir, "legacy-wt.db");
    try {
      const comet = createCometFixture(COSMOS_CHAIN_ID);
      const ledger = new AccountLedger();
      ledger.credit(TRADER_A, ethers.ZeroAddress, ethers.parseEther("25"));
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
        { blockNumber: 101n, blockHash: comet.blockHash(101) }
      );
      const batch2 = executeBatchFBA(
        2,
        2,
        [],
        ledger,
        [],
        CHAIN_ID,
        SETTLER,
        103,
        0n,
        FEE_VAULT,
        undefined,
        { blockNumber: 102n, blockHash: comet.blockHash(102) }
      );

      const depLog = SETTLER_EVENT_IFACE.encodeEventLog("Deposited", [
        TRADER_A,
        ethers.ZeroAddress,
        ethers.parseEther("25")
      ]);
      const b1Log = SETTLER_EVENT_IFACE.encodeEventLog("BatchSettled", [
        1,
        ethers.ZeroHash,
        batch1.newStateRoot,
        batch1.withdrawalRoot,
        batch1.dataHash
      ]);
      const b1Calldata = SETTLER_EVENT_IFACE.encodeFunctionData("settleBatch", [
        1,
        ethers.ZeroHash,
        batch1.newStateRoot,
        batch1.withdrawalRoot,
        batch1.daPayload!,
        "0x" + "11".repeat(64)
      ]);
      const b2Calldata = SETTLER_EVENT_IFACE.encodeFunctionData("settleBatch", [
        2,
        batch1.newStateRoot,
        batch2.newStateRoot,
        batch2.withdrawalRoot,
        batch2.daPayload!,
        "0x" + "22".repeat(64)
      ]);
      const blocks = new Map<number, EvmBlockHeader>();
      for (let bn = 100; bn <= 103; bn++) {
        blocks.set(bn, {
          number: bn,
          hash: comet.blockHash(bn),
          parentHash: comet.blockHash(bn - 1),
          timestamp: 1700000000 + bn,
          stateRoot: "0x" + "aa".repeat(32)
        });
      }

      // Seed a legacy v1 SQLite database (pre-verification_algo_version schema) with block #101, deposit, batch #1, and tampered checkpoint
      const legacyDb = new DatabaseSync(dbPath);
      legacyDb.exec(`
        CREATE TABLE wt_sync_state (
          chain_id INTEGER NOT NULL, settler_address TEXT NOT NULL,
          synced_block INTEGER NOT NULL, last_verified_batch_id INTEGER NOT NULL,
          last_verified_cutoff INTEGER NOT NULL, last_verified_root TEXT NOT NULL,
          integrity_status TEXT NOT NULL, updated_at TEXT NOT NULL,
          PRIMARY KEY (chain_id, settler_address)
        );
        CREATE TABLE wt_finalized_deposits (
          chain_id INTEGER NOT NULL, settler_address TEXT NOT NULL,
          tx_hash TEXT NOT NULL, log_index INTEGER NOT NULL,
          block_number INTEGER NOT NULL, block_hash TEXT NOT NULL,
          user_address TEXT NOT NULL, asset_address TEXT NOT NULL,
          amount_wei TEXT NOT NULL, applied_batch_id INTEGER,
          PRIMARY KEY (chain_id, settler_address, tx_hash, log_index)
        );
        CREATE TABLE wt_account_balances (
          chain_id INTEGER NOT NULL, settler_address TEXT NOT NULL,
          account_kind TEXT NOT NULL, account_address TEXT NOT NULL,
          asset_address TEXT NOT NULL, balance_wei TEXT NOT NULL,
          PRIMARY KEY (chain_id, settler_address, account_kind, account_address, asset_address)
        );
        CREATE TABLE wt_consumed_nonces (
          chain_id INTEGER NOT NULL, settler_address TEXT NOT NULL,
          trader_address TEXT NOT NULL, order_nonce TEXT NOT NULL, batch_id INTEGER NOT NULL,
          PRIMARY KEY (chain_id, settler_address, trader_address, order_nonce)
        );
        CREATE TABLE wt_pending_withdrawals (
          chain_id INTEGER NOT NULL, settler_address TEXT NOT NULL,
          batch_id INTEGER NOT NULL, withdrawal_index INTEGER NOT NULL,
          recipient TEXT NOT NULL, asset_address TEXT NOT NULL,
          amount_wei TEXT NOT NULL, status TEXT NOT NULL,
          executed_tx_hash TEXT, executed_block INTEGER, executed_block_hash TEXT,
          PRIMARY KEY (chain_id, settler_address, batch_id, withdrawal_index)
        );
        CREATE TABLE wt_batches (
          chain_id INTEGER NOT NULL, settler_address TEXT NOT NULL,
          batch_id INTEGER NOT NULL, prev_state_root TEXT NOT NULL,
          new_state_root TEXT NOT NULL, withdrawal_root TEXT NOT NULL,
          data_hash TEXT NOT NULL, prev_cutoff_block INTEGER NOT NULL,
          deposit_cutoff_block INTEGER NOT NULL, block_number INTEGER NOT NULL,
          transaction_hash TEXT NOT NULL, log_index INTEGER NOT NULL, da_payload_hex TEXT NOT NULL,
          PRIMARY KEY (chain_id, settler_address, batch_id)
        );
        CREATE TABLE wt_fraud_alerts (
          id INTEGER PRIMARY KEY AUTOINCREMENT, chain_id INTEGER NOT NULL,
          settler_address TEXT NOT NULL, batch_id INTEGER NOT NULL, block_number INTEGER NOT NULL,
          transaction_hash TEXT NOT NULL, on_chain_state_root TEXT NOT NULL,
          expected_state_root TEXT NOT NULL, reason TEXT NOT NULL, timestamp TEXT NOT NULL
        );
        CREATE TABLE wt_solvency_checks (
          id INTEGER PRIMARY KEY AUTOINCREMENT, chain_id INTEGER NOT NULL,
          settler_address TEXT NOT NULL, batch_id INTEGER NOT NULL, block_number INTEGER NOT NULL,
          block_hash TEXT NOT NULL, asset_address TEXT NOT NULL, token_decimals INTEGER NOT NULL,
          vault_balance_wei TEXT NOT NULL, user_liabilities_wei TEXT NOT NULL,
          fee_liabilities_wei TEXT NOT NULL, pending_withdrawals_wei TEXT NOT NULL,
          sequencer_bond_wei TEXT NOT NULL, passed INTEGER NOT NULL, created_at TEXT NOT NULL
        );
        CREATE TABLE wt_verified_blocks (
          chain_id INTEGER NOT NULL, settler_address TEXT NOT NULL,
          block_number INTEGER NOT NULL, block_hash TEXT NOT NULL,
          parent_hash TEXT NOT NULL, state_root TEXT,
          PRIMARY KEY (chain_id, settler_address, block_number)
        );
        CREATE TABLE wt_trusted_checkpoint (
          chain_id INTEGER NOT NULL, settler_address TEXT NOT NULL,
          cosmos_chain_id TEXT NOT NULL, trusted_height INTEGER NOT NULL,
          trusted_time_iso TEXT NOT NULL, trusted_time_ms INTEGER NOT NULL,
          trusted_block_hash TEXT NOT NULL, trusted_app_hash TEXT NOT NULL,
          trusted_validators_hash TEXT NOT NULL, trusted_next_validators_hash TEXT NOT NULL,
          trusted_signed_header_json TEXT NOT NULL, trusted_validators_json TEXT NOT NULL,
          trusting_period_ms INTEGER NOT NULL, trust_level_numerator INTEGER NOT NULL,
          trust_level_denominator INTEGER NOT NULL, updated_at TEXT NOT NULL,
          PRIMARY KEY (chain_id, settler_address)
        );
      `);
      legacyDb.prepare(
        `INSERT INTO wt_sync_state VALUES (?, ?, 102, 1, 101, ?, 'HEALTHY_AND_VERIFIED', '2026-11-27T00:00:00.000Z')`
      ).run(CHAIN_ID, SETTLER, batch1.newStateRoot);
      legacyDb.prepare(
        `INSERT INTO wt_account_balances VALUES (?, ?, 'TRADER', ?, ?, ?)`
      ).run(CHAIN_ID, SETTLER, TRADER_A.toLowerCase(), ethers.ZeroAddress.toLowerCase(), ethers.parseEther("25").toString());
      legacyDb.prepare(
        `INSERT INTO wt_verified_blocks VALUES (?, ?, 101, ?, ?, ?)`
      ).run(CHAIN_ID, SETTLER, comet.blockHash(101), comet.blockHash(100), "0x" + "aa".repeat(32));
      legacyDb.prepare(
        `INSERT INTO wt_verified_blocks VALUES (?, ?, 102, ?, ?, ?)`
      ).run(CHAIN_ID, SETTLER, comet.blockHash(102), comet.blockHash(101), "0x" + "aa".repeat(32));
      legacyDb.prepare(
        `INSERT INTO wt_finalized_deposits VALUES (?, ?, ?, 0, 101, ?, ?, ?, ?, 1)`
      ).run(CHAIN_ID, SETTLER, h32("tx-dep-101"), comet.blockHash(101), TRADER_A.toLowerCase(), ethers.ZeroAddress.toLowerCase(), ethers.parseEther("25").toString());
      legacyDb.prepare(
        `INSERT INTO wt_batches VALUES (?, ?, 1, ?, ?, ?, ?, 100, 101, 102, ?, 0, ?)`
      ).run(CHAIN_ID, SETTLER, ethers.ZeroHash, batch1.newStateRoot, batch1.withdrawalRoot, batch1.dataHash, h32("tx-b1"), ethers.hexlify(batch1.daPayload!));
      // Deliberately insert tampered signed header JSON in wt_trusted_checkpoint
      const cpCommit = comet.buildCommit(100);
      legacyDb.prepare(
        `INSERT INTO wt_trusted_checkpoint VALUES (?, ?, ?, 100, ?, ?, ?, ?, ?, ?, ?, ?, 86400000, 1, 3, '2026-11-27T00:00:00.000Z')`
      ).run(
        CHAIN_ID,
        SETTLER,
        COSMOS_CHAIN_ID,
        cpCommit.signed_header.header.time,
        Date.parse(cpCommit.signed_header.header.time),
        comet.blockHash(100),
        "0x" + "aa".repeat(32),
        "0x" + comet.validatorsHashHex.toLowerCase(),
        "0x" + comet.validatorsHashHex.toLowerCase(),
        "{}", // tampered empty JSON
        JSON.stringify(comet.validators)
      );
      legacyDb.close();

      let failBlock101Once = true;
      const provider: Record<string, any> = {
        getBlockNumber: async () => 102,
        getBlock: async (bn: number) => {
          if (failBlock101Once && bn === 101) {
            throw new Error("SIMULATED_INTERRUPTED_REVERIFY_101");
          }
          return blocks.get(bn) ?? null;
        },
        getLogs: async () => [],
        getTransaction: async (hash: string) =>
          hash === h32("tx-b1") ? { hash, data: b1Calldata } : { hash, data: b2Calldata },
        getTransactionReceipt: async (hash: string) => {
          if (hash === h32("tx-dep-101")) {
            return {
              transactionHash: hash,
              status: 1,
              blockNumber: 101,
              blockHash: comet.blockHash(101),
              logs: [{ address: SETTLER, topics: depLog.topics, data: depLog.data, index: 0 }]
            };
          }
          if (hash === h32("tx-b1")) {
            return {
              transactionHash: hash,
              status: 1,
              blockNumber: 102,
              blockHash: comet.blockHash(102),
              logs: [{ address: SETTLER, topics: b1Log.topics, data: b1Log.data, index: 0 }]
            };
          }
          return null;
        }
      };

      const wt1 = new OreVeilWatchtower({
        provider: provider as unknown as Provider,
        settlerAddress: SETTLER,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        startBlock: 101,
        feeVault: FEE_VAULT,
        dbPath,
        cometClient: {
          getCommit: async (h) => comet.buildCommit(h),
          getValidators: async () => comet.validators
        },
        cosmosChainId: COSMOS_CHAIN_ID,
        requireMptVerification: false,
        insecureTestOnlyDisableMpt: true
      });

      // 1. Corrupt checkpoint blocks authentication & promotion
      let threwCorrupt = false;
      try {
        await wt1.reverifyHistoricalRecordsToV2();
      } catch (e: any) {
        threwCorrupt = /CORRUPT_TRUSTED_CHECKPOINT|Malformed/i.test(String(e?.message ?? e));
      }
      expect(threwCorrupt).to.equal(true);
      expect(wt1.verificationAlgoVersion).to.equal(1);
      expect(wt1.hasUnverifiedLegacyRecords()).to.equal(true);

      // 2. Fix checkpoint JSON cleanly, then process a new batch directly -> must STILL stay v1 while historical records remain unverified
      (wt1 as any).upsertTrustedCheckpointInternal(
        {
          chainId: CHAIN_ID,
          settlerAddress: SETTLER,
          cosmosChainId: COSMOS_CHAIN_ID,
          trustedHeight: 100,
          trustedTimeIso: cpCommit.signed_header.header.time,
          trustedTimeMs: Date.parse(cpCommit.signed_header.header.time),
          trustedBlockHash: comet.blockHash(100),
          trustedAppHash: "0x" + "aa".repeat(32),
          trustedValidatorsHash: "0x" + comet.validatorsHashHex.toLowerCase(),
          trustedNextValidatorsHash: "0x" + comet.validatorsHashHex.toLowerCase(),
          trustedSignedHeaderJson: JSON.stringify(cpCommit),
          trustedValidators: comet.validators,
          trustingPeriodMs: 86_400_000,
          trustLevelNumerator: 1,
          trustLevelDenominator: 3
        },
        "2026-12-01T00:00:00.000Z"
      );
      // Force checkpoint back to verified_algo_version=1 to verify reverifyHistoricalRecordsToV2 path + interrupted block recovery
      (wt1 as any).wtDb.exec(`UPDATE wt_trusted_checkpoint SET verified_algo_version = 1;`);

      const b2Res = wt1.processBatchWithDeposits({
        batchEvent: {
          batchId: 2,
          prevStateRoot: batch1.newStateRoot,
          newStateRoot: batch2.newStateRoot,
          withdrawalRoot: batch2.withdrawalRoot,
          dataHash: batch2.dataHash,
          blockNumber: 103,
          transactionHash: h32("tx-b2"),
          logIndex: 0
        },
        daPayload: batch2.daPayload!,
        prevCutoffBlock: 101,
        depositCutoffBlock: 102,
        feeVault: FEE_VAULT
      });
      expect(b2Res.success).to.equal(true);
      // Historical batch #1 and blocks #101..102 are still v1 -> must NOT promote wt_sync_state to v2!
      expect(wt1.verificationAlgoVersion).to.equal(1);

      // Add block 103 & remove batch 2 (or add batch 2 receipt/block 103 to provider) so reverify checks full chain cleanly
      blocks.set(103, {
        number: 103,
        hash: comet.blockHash(103),
        parentHash: comet.blockHash(102),
        timestamp: 1700000103,
        stateRoot: "0x" + "aa".repeat(32)
      });
      (wt1 as any).wtDb
        .prepare(`DELETE FROM wt_batches WHERE batch_id = 2`)
        .run();
      (wt1 as any).wtDb
        .prepare(
          `UPDATE wt_sync_state SET last_verified_batch_id = 1, last_verified_cutoff = 101, last_verified_root = ?, verification_algo_version = 1`
        )
        .run(batch1.newStateRoot);

      // 3. Interrupted historical re-verification at block #101 leaves verification_algo_version === 1
      let threwMid = false;
      try {
        await wt1.reverifyHistoricalRecordsToV2();
      } catch (e: any) {
        threwMid = /SIMULATED_INTERRUPTED_REVERIFY_101/.test(String(e?.message ?? e));
      }
      expect(threwMid).to.equal(true);
      expect(wt1.verificationAlgoVersion).to.equal(1);
      expect(wt1.hasUnverifiedLegacyRecords()).to.equal(true);
      wt1.close();

      // 4. Restart after outage: resume & verify all historical records -> promotes cleanly to v2
      failBlock101Once = false;
      const wtResumed = new OreVeilWatchtower({
        provider: provider as unknown as Provider,
        settlerAddress: SETTLER,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        startBlock: 101,
        feeVault: FEE_VAULT,
        dbPath,
        cometClient: {
          getCommit: async (h) => comet.buildCommit(h),
          getValidators: async () => comet.validators
        },
        cosmosChainId: COSMOS_CHAIN_ID,
        requireMptVerification: false,
        insecureTestOnlyDisableMpt: true
      });
      expect(wtResumed.verificationAlgoVersion).to.equal(1);
      const rev = await wtResumed.reverifyHistoricalRecordsToV2();
      expect(rev.promoted).to.equal(true);
      expect(wtResumed.verificationAlgoVersion).to.equal(2);
      expect(wtResumed.hasUnverifiedLegacyRecords()).to.equal(false);

      // 5. Durable insolvency persistence to wt_sync_state & wt_fraud_alerts
      wtResumed.verifyIndependentAssetSolvency({
        assetAddress: ethers.ZeroAddress,
        tokenDecimals: 18,
        atBlockNumber: 102,
        atBlockHash: comet.blockHash(102),
        vaultBalanceWei: ethers.parseEther("1")
      });
      wtResumed.close();

      const verifyDb = new DatabaseSync(dbPath, { readOnly: true });
      const syncRow = verifyDb
        .prepare(`SELECT integrity_status FROM wt_sync_state WHERE chain_id = ? AND settler_address = ?`)
        .get(CHAIN_ID, SETTLER) as { integrity_status: string };
      const alertRows = verifyDb
        .prepare(`SELECT reason FROM wt_fraud_alerts WHERE chain_id = ? AND settler_address = ? ORDER BY id DESC LIMIT 1`)
        .get(CHAIN_ID, SETTLER) as { reason: string } | undefined;
      verifyDb.close();
      expect(syncRow.integrity_status).to.equal("DIVERGENT");
      expect(alertRows?.reason).to.include("INSOLVENCY_DETECTED");
    } finally {
      try {
        fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
      } catch {
        // Windows SQLite WAL handle release lag on temp dir
      }
    }
  });

  it("Stage 5B.1: keeps legacy DB at v1 after empty block sync and enforces fresh DB INITIALIZING -> v2 lifecycle", async function () {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "oreveil-wt-empty-fresh-"));
    try {
      const comet = createCometFixture(COSMOS_CHAIN_ID);
      const blocks = new Map<number, EvmBlockHeader>();
      for (let bn = 100; bn <= 104; bn++) {
        blocks.set(bn, {
          number: bn,
          hash: comet.blockHash(bn),
          parentHash: comet.blockHash(bn - 1),
          timestamp: 1700000000 + bn,
          stateRoot: "0x" + "aa".repeat(32)
        });
      }
      const emptyProvider: Record<string, any> = {
        getBlockNumber: async () => 104,
        getBlock: async (bn: number) => blocks.get(bn) ?? null,
        getLogs: async () => [],
        getTransaction: async () => null,
        getTransactionReceipt: async () => null
      };
      emptyProvider.provider = emptyProvider;

      // 1. Fresh DB lifecycle: starts at v1 INITIALIZING, reaches v2 ONLY after verified sync + checkpoint
      const freshPath = path.join(tmpDir, "fresh.db");
      const freshWt = new OreVeilWatchtower({
        provider: emptyProvider as unknown as Provider,
        settlerAddress: SETTLER,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        startBlock: 101,
        dbPath: freshPath,
        cometClient: {
          getCommit: async (h) => comet.buildCommit(h),
          getValidators: async () => comet.validators
        },
        cosmosChainId: COSMOS_CHAIN_ID,
        requireMptVerification: false,
        insecureTestOnlyDisableMpt: true,
        trustedCheckpoint: {
          cosmosChainId: COSMOS_CHAIN_ID,
          trustedHeight: 100,
          trustedBlockHash: comet.blockHash(100),
          trustedValidatorsHash: "0x" + comet.validatorsHashHex.toLowerCase(),
          signedHeader: comet.buildCommit(100),
          validators: comet.validators
        }
      });
      expect(freshWt.integrityStatus).to.equal("INITIALIZING");
      expect(freshWt.verificationAlgoVersion).to.equal(1);
      await freshWt.syncAndVerifyFromChain(101, 102);
      expect(freshWt.verificationAlgoVersion).to.equal(2);
      freshWt.close();

      // 2. Legacy DB with unverified historical block #101 (deleted from RPC!) must remain v1 after syncing an empty block #103
      const legacyPath = path.join(tmpDir, "legacy-empty.db");
      const ldb = new DatabaseSync(legacyPath);
      ldb.exec(`
        CREATE TABLE wt_sync_state (
          chain_id INTEGER NOT NULL, settler_address TEXT NOT NULL,
          synced_block INTEGER NOT NULL, last_verified_batch_id INTEGER NOT NULL,
          last_verified_cutoff INTEGER NOT NULL, last_verified_root TEXT NOT NULL,
          integrity_status TEXT NOT NULL, verification_algo_version INTEGER NOT NULL DEFAULT 1,
          updated_at TEXT NOT NULL, PRIMARY KEY (chain_id, settler_address)
        );
        CREATE TABLE wt_verified_blocks (
          chain_id INTEGER NOT NULL, settler_address TEXT NOT NULL,
          block_number INTEGER NOT NULL, block_hash TEXT NOT NULL,
          parent_hash TEXT NOT NULL, state_root TEXT,
          PRIMARY KEY (chain_id, settler_address, block_number)
        );
      `);
      ldb.prepare(
        `INSERT INTO wt_sync_state VALUES (?, ?, 102, 0, 100, ?, 'HEALTHY_AND_VERIFIED', 1, '2026-11-27T00:00:00.000Z')`
      ).run(CHAIN_ID, SETTLER, ethers.ZeroHash);
      ldb.prepare(
        `INSERT INTO wt_verified_blocks VALUES (?, ?, 101, ?, ?, ?)`
      ).run(CHAIN_ID, SETTLER, h32("missing-historic-blk"), comet.blockHash(100), "0x" + "aa".repeat(32));
      ldb.close();

      const legacyWt = new OreVeilWatchtower({
        provider: emptyProvider as unknown as Provider,
        settlerAddress: SETTLER,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        startBlock: 103,
        dbPath: legacyPath,
        cometClient: {
          getCommit: async (h) => comet.buildCommit(h),
          getValidators: async () => comet.validators
        },
        cosmosChainId: COSMOS_CHAIN_ID,
        requireMptVerification: false,
        insecureTestOnlyDisableMpt: true,
        trustedCheckpoint: {
          cosmosChainId: COSMOS_CHAIN_ID,
          trustedHeight: 102,
          trustedBlockHash: comet.blockHash(102),
          trustedValidatorsHash: "0x" + comet.validatorsHashHex.toLowerCase(),
          signedHeader: comet.buildCommit(102),
          validators: comet.validators
        }
      });

      let syncRejected = false;
      try {
        await legacyWt.syncAndVerifyFromChain(103, 103);
      } catch (err: any) {
        syncRejected = /HISTORICAL_REVERIFY_BLOCK_MISMATCH/.test(String(err?.message ?? err));
      }
      expect(syncRejected).to.equal(true);
      expect(legacyWt.verificationAlgoVersion).to.equal(1);
      legacyWt.close();
    } finally {
      try {
        fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
      } catch {
        // Windows SQLite WAL handle release lag
      }
    }
  });

  it("Stage 4: buildWatchtowerCliConfig() prioritizes --db over OREVEIL_WATCHTOWER_DB and rejects empty --db values", function () {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "oreveil-wt-dbflag-"));
    try {
      const mockProvider = {} as Provider;
      const defaultCfg = buildWatchtowerCliConfig({
        deploymentsDir: tmpDir,
        provider: mockProvider,
        env: { OREVEIL_WATCHTOWER_DB: "   " } as NodeJS.ProcessEnv,
        argv: []
      });
      expect(defaultCfg.dbPath).to.equal(path.join(tmpDir, "watchtower-v2.db"));

      const envDbPath = path.join(tmpDir, "env-wt.db");
      const envCfg = buildWatchtowerCliConfig({
        deploymentsDir: tmpDir,
        provider: mockProvider,
        env: { OREVEIL_WATCHTOWER_DB: envDbPath } as NodeJS.ProcessEnv,
        argv: []
      });
      expect(envCfg.dbPath).to.equal(envDbPath);

      const cliDbSpace = path.join(tmpDir, "cli-space.db");
      const cliCfg1 = buildWatchtowerCliConfig({
        deploymentsDir: tmpDir,
        provider: mockProvider,
        env: { OREVEIL_WATCHTOWER_DB: envDbPath } as NodeJS.ProcessEnv,
        argv: ["--once", "--db", cliDbSpace, "--chunk-size", "100"]
      });
      expect(cliCfg1.dbPath).to.equal(cliDbSpace);

      const cliDbEq = path.join(tmpDir, "cli-eq.db");
      const cliCfg2 = buildWatchtowerCliConfig({
        deploymentsDir: tmpDir,
        provider: mockProvider,
        env: { OREVEIL_WATCHTOWER_DB: envDbPath } as NodeJS.ProcessEnv,
        argv: [`--db=${cliDbEq}`, "--chunk-size=100"]
      });
      expect(cliCfg2.dbPath).to.equal(cliDbEq);

      for (const badArgv of [["--db"], ["--db="], ["--db", "   "], ["--db", "--once"]]) {
        expect(() =>
          buildWatchtowerCliConfig({
            deploymentsDir: tmpDir,
            provider: mockProvider,
            env: {} as NodeJS.ProcessEnv,
            argv: badArgv
          })
        ).to.throw(/--db requires a non-empty value/);
      }
    } finally {
      try {
        fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
      } catch {
        // Windows SQLite WAL handle release lag
      }
    }
  });

  it("Stage 4: isolates Watchtower --db execution and recovers cleanly across RPC outage, incomplete chunk sync, and restart", async function () {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "oreveil-wt-stage4-"));
    const deploymentsDir = path.join(tmpDir, "deployments");
    fs.mkdirSync(deploymentsDir, { recursive: true });
    const isolatedDbPath = path.join(tmpDir, "isolated", "temp-watchtower.db");
    fs.mkdirSync(path.dirname(isolatedDbPath), { recursive: true });

    try {
      const comet = createCometFixture(COSMOS_CHAIN_ID);
      const checkpoint = {
        cosmosChainId: COSMOS_CHAIN_ID,
        trustedHeight: 100,
        trustedBlockHash: comet.blockHash(100),
        trustedValidatorsHash: "0x" + comet.validatorsHashHex.toLowerCase(),
        signedHeader: comet.buildCommit(100),
        validators: comet.validators
      };
      const checkpointFile = path.join(deploymentsDir, "comet-checkpoint.json");
      fs.writeFileSync(checkpointFile, JSON.stringify(checkpoint));
      fs.writeFileSync(
        path.join(deploymentsDir, "diana-v2.json"),
        JSON.stringify({
          protocolVersion: "V2",
          chainId: CHAIN_ID,
          contractAddress: SETTLER,
          blockNumber: 101
        })
      );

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
        { blockNumber: 101n, blockHash: comet.blockHash(101) }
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
      const logs = [
        {
          address: SETTLER,
          topics: depLog.topics,
          data: depLog.data,
          blockNumber: 101,
          blockHash: comet.blockHash(101),
          transactionHash: h32("stage4-dep-101"),
          index: 0
        },
        {
          address: SETTLER,
          topics: batchLog.topics,
          data: batchLog.data,
          blockNumber: 102,
          blockHash: comet.blockHash(102),
          transactionHash: h32("stage4-b1-102"),
          index: 0
        }
      ];

      const blocks = new Map<number, EvmBlockHeader>();
      for (let bn = 100; bn <= 104; bn++) {
        blocks.set(bn, {
          number: bn,
          hash: comet.blockHash(bn),
          parentHash: comet.blockHash(bn - 1),
          timestamp: 1700000000 + bn,
          stateRoot: "0x" + "aa".repeat(32)
        });
      }
      const healthyProvider: Record<string, any> = {
        getNetwork: async () => ({ chainId: BigInt(CHAIN_ID) }),
        getBlockNumber: async () => 104,
        getBlock: async (bn: number) => blocks.get(bn) ?? null,
        getLogs: async (filter: any) => {
          const from = Number(filter.fromBlock ?? 0);
          const to = Number(filter.toBlock ?? 104);
          const topic0 = filter.topics?.[0]?.toLowerCase();
          return logs.filter(
            (l) => l.blockNumber >= from && l.blockNumber <= to && (!topic0 || l.topics[0].toLowerCase() === topic0)
          );
        },
        getTransaction: async () => ({ hash: h32("stage4-b1-102"), data: batchCalldata }),
        getTransactionReceipt: async () => null
      };
      healthyProvider.provider = healthyProvider;

      // 1. Partial bounded sync via --db + --max-chunks 1 (verifies Batch #1 at #102, stops incomplete before #103..#104)
      const cfg1 = buildWatchtowerCliConfig({
        deploymentsDir,
        provider: healthyProvider as unknown as Provider,
        env: {
          OREVEIL_START_BLOCK: "101",
          OREVEIL_FEE_VAULT: FEE_VAULT,
          OREVEIL_COMET_CHECKPOINT_PATH: checkpointFile
        } as NodeJS.ProcessEnv,
        argv: ["--once", "--db", isolatedDbPath, "--chunk-size", "2", "--max-chunks", "1"]
      });
      expect(cfg1.dbPath).to.equal(isolatedDbPath);

      const wt1 = new OreVeilWatchtower({
        ...cfg1,
        cometClient: {
          getCommit: async (h) => comet.buildCommit(h),
          getValidators: async () => comet.validators
        },
        cosmosChainId: COSMOS_CHAIN_ID,
        requireMptVerification: false,
        insecureTestOnlyDisableMpt: true
      });
      const res1 = await wt1.syncAndVerifyFromChain();
      expect(res1.complete).to.equal(false);
      expect(wt1.syncedBlock).to.equal(102);
      expect(fs.existsSync(isolatedDbPath)).to.equal(true);
      expect(fs.existsSync(path.join(deploymentsDir, "watchtower-v2.db"))).to.equal(false);
      wt1.close();

      // 2. Simulated RPC outage -> operationalStatus reaches DEGRADED while committed state at #102 stays intact
      let outageCalls = 0;
      const outageProvider: Record<string, any> = {
        getNetwork: async () => ({ chainId: BigInt(CHAIN_ID) }),
        getBlockNumber: async () => {
          outageCalls += 1;
          throw new Error("ECONNREFUSED simulated upstream outage");
        },
        getBlock: async () => null,
        getLogs: async () => [],
        getTransaction: async () => null,
        getTransactionReceipt: async () => null
      };
      const cfg2 = buildWatchtowerCliConfig({
        deploymentsDir,
        provider: outageProvider as unknown as Provider,
        env: {
          OREVEIL_START_BLOCK: "101",
          OREVEIL_FEE_VAULT: FEE_VAULT,
          OREVEIL_COMET_CHECKPOINT_PATH: checkpointFile,
          OREVEIL_WATCHTOWER_RPC_RETRIES: "0",
          OREVEIL_WATCHTOWER_RPC_RETRY_DELAY_MS: "0"
        } as NodeJS.ProcessEnv,
        argv: ["--db", isolatedDbPath, "--degraded-threshold", "1", "--poll-interval", "25"]
      });
      const wt2 = new OreVeilWatchtower({
        ...cfg2,
        cometClient: {
          getCommit: async (h) => comet.buildCommit(h),
          getValidators: async () => comet.validators
        },
        cosmosChainId: COSMOS_CHAIN_ID,
        requireMptVerification: false,
        insecureTestOnlyDisableMpt: true
      });
      const ac = new AbortController();
      setTimeout(() => ac.abort(), 110);
      await wt2.startDaemon(25, ac.signal);
      expect(outageCalls).to.be.greaterThanOrEqual(1);
      const reportOutage = await wt2.getWatchtowerReport();
      expect(reportOutage.operationalStatus).to.equal("DEGRADED");
      expect(reportOutage.integrityStatus).to.equal("HEALTHY_AND_VERIFIED");
      expect(reportOutage.verifiedHeight).to.equal(102);
      wt2.close();

      // 3. Restart after outage with healthy RPC -> resumes cleanly from 103..104 -> SYNCED & cleans lock
      const cfg3 = buildWatchtowerCliConfig({
        deploymentsDir,
        provider: healthyProvider as unknown as Provider,
        env: {
          OREVEIL_START_BLOCK: "101",
          OREVEIL_FEE_VAULT: FEE_VAULT,
          OREVEIL_COMET_CHECKPOINT_PATH: checkpointFile
        } as NodeJS.ProcessEnv,
        argv: [`--db=${isolatedDbPath}`, "--chunk-size", "2", "--max-chunks", "2"]
      });
      const wt3 = new OreVeilWatchtower({
        ...cfg3,
        cometClient: {
          getCommit: async (h) => comet.buildCommit(h),
          getValidators: async () => comet.validators
        },
        cosmosChainId: COSMOS_CHAIN_ID,
        requireMptVerification: false,
        insecureTestOnlyDisableMpt: true
      });
      expect(wt3.syncedBlock).to.equal(102);
      const res3 = await wt3.syncAndVerifyFromChain();
      expect(res3.complete).to.equal(true);
      const reportRecovered = await wt3.getWatchtowerReport();
      expect(reportRecovered.verifiedHeight).to.equal(104);
      expect(reportRecovered.remainingLagBlocks).to.equal(0);
      expect(reportRecovered.operationalStatus).to.equal("SYNCED");
      expect(reportRecovered.integrityStatus).to.equal("HEALTHY_AND_VERIFIED");
      wt3.close();

      expect(fs.existsSync(`${isolatedDbPath}.lock`)).to.equal(false);
      expect(fs.existsSync(path.join(deploymentsDir, "watchtower-v2.db"))).to.equal(false);
    } finally {
      try {
        fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
      } catch {
        // Windows SQLite WAL handle release lag
      }
    }
  });

  it("10. Stage 4 CLI Guard: fails closed on unknown CLI flags and enforces --db > OREVEIL_WATCHTOWER_DB > OREVEIL_WATCHTOWER_DB_PATH precedence", function () {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "oreveil-wt-cli-guard-"));
    try {
      const deploymentsDir = path.join(tmpDir, "deployments");
      fs.mkdirSync(deploymentsDir, { recursive: true });
      const stubProvider = { getBlockNumber: async () => 1 } as unknown as Provider;

      expect(() =>
        buildWatchtowerCliConfig({
          deploymentsDir,
          provider: stubProvider,
          env: {} as NodeJS.ProcessEnv,
          argv: ["--health", "--bogus-flag"]
        })
      ).to.throw('unknown CLI argument "--bogus-flag"');

      expect(() =>
        buildWatchtowerCliConfig({
          deploymentsDir,
          provider: stubProvider,
          env: {} as NodeJS.ProcessEnv,
          argv: ["--db-path=/tmp/x.db"]
        })
      ).to.throw('unknown CLI argument "--db-path=/tmp/x.db"');

      expect(() =>
        buildWatchtowerCliConfig({
          deploymentsDir,
          provider: stubProvider,
          env: {} as NodeJS.ProcessEnv,
          argv: ["stray-positional"]
        })
      ).to.throw('unknown CLI argument "stray-positional"');

      const dbFromPathEnv = buildWatchtowerCliConfig({
        deploymentsDir,
        provider: stubProvider,
        env: { OREVEIL_WATCHTOWER_DB_PATH: path.join(tmpDir, "from-path-env.db") } as NodeJS.ProcessEnv,
        argv: ["--health"]
      });
      expect(dbFromPathEnv.dbPath).to.equal(path.join(tmpDir, "from-path-env.db"));

      const dbFromDbEnv = buildWatchtowerCliConfig({
        deploymentsDir,
        provider: stubProvider,
        env: {
          OREVEIL_WATCHTOWER_DB: path.join(tmpDir, "from-db-env.db"),
          OREVEIL_WATCHTOWER_DB_PATH: path.join(tmpDir, "from-path-env.db")
        } as NodeJS.ProcessEnv,
        argv: ["--health"]
      });
      expect(dbFromDbEnv.dbPath).to.equal(path.join(tmpDir, "from-db-env.db"));

      const dbFromCli = buildWatchtowerCliConfig({
        deploymentsDir,
        provider: stubProvider,
        env: {
          OREVEIL_WATCHTOWER_DB: path.join(tmpDir, "from-db-env.db"),
          OREVEIL_WATCHTOWER_DB_PATH: path.join(tmpDir, "from-path-env.db")
        } as NodeJS.ProcessEnv,
        argv: ["--db", path.join(tmpDir, "from-cli.db"), "--once"]
      });
      expect(dbFromCli.dbPath).to.equal(path.join(tmpDir, "from-cli.db"));
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
