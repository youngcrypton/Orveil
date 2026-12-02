import { expect } from "chai";
import { ethers } from "hardhat";
import type { Provider } from "ethers";
import * as crypto from "crypto";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import * as rlp from "rlp";
import { DatabaseSync } from "node:sqlite";
import {
  DEFAULT_CHUNK_SIZE,
  OreVeilWatchtower,
  WatchtowerChunkProgress,
  buildWatchtowerCliConfig,
  computeEthereumMptRoot,
  encodeRpcReceiptBytes,
  encodeRpcTxBytes,
  uintToMinimalBeBytes
} from "../../watchtower/watcher";
import { AccountLedger, executeBatchFBA } from "../../sequencer/matchingEngine";
import {
  CometBftClient,
  CometBftHeader,
  CometSignedCommitResponse,
  CometValidatorEntry,
  authenticateCometValidatorSet,
  computeCometBftHeaderHash,
  encodeCanonicalVoteSignBytes
} from "../../sequencer/depositIngestor";

const CHAIN_ID = 9800;
const COSMOS_CHAIN_ID = "qorechain-diana";
const SETTLER = "0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0".toLowerCase();
const FEE_VAULT = "0x7DE7d6CC73002f44A76334392555C9A4dDc0B561";
const TRADER_A = "0x1111111111111111111111111111111111111111";
const ASSET_B = "0x3333333333333333333333333333333333333333";

const SETTLER_EVENT_IFACE = new ethers.Interface([
  "function settleBatch(uint256 batchId, bytes32 prevStateRoot, bytes32 newStateRoot, bytes32 withdrawalRoot, bytes daPayload, bytes signature) external",
  "event Deposited(address indexed user, address indexed asset, uint256 amount)",
  "event BatchSettled(uint256 indexed batchId, bytes32 prevStateRoot, bytes32 newStateRoot, bytes32 withdrawalRoot, bytes32 dataHash)",
  "event WithdrawalExecuted(uint256 indexed batchId, uint256 indexed withdrawalIndex, address indexed recipient, address asset, uint256 amount)"
]);

const EMPTY_MPT_ROOT = computeEthereumMptRoot([]).toLowerCase();

function h32(label: string): string {
  return ethers.keccak256(ethers.toUtf8Bytes(label));
}

function createCometFixture(cosmosChainId: string, baseMs = Date.now() - 300_000) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const spki = publicKey.export({ format: "der", type: "spki" }) as Buffer;
  const rawPub = Buffer.from(spki.subarray(spki.length - 32));
  const address = crypto
    .createHash("sha256")
    .update(rawPub)
    .digest()
    .subarray(0, 20)
    .toString("hex")
    .toUpperCase();
  const validators: CometValidatorEntry[] = [
    {
      address,
      pub_key: { type: "tendermint/PubKeyEd25519", value: rawPub.toString("base64") },
      voting_power: "100"
    }
  ];
  const auth = authenticateCometValidatorSet(validators);
  const makeHeader = (height: number): CometBftHeader => {
    const timeIso = new Date(baseMs + height * 50).toISOString();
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
          signatures: [
            {
              block_id_flag: 2,
              validator_address: address,
              timestamp: timeIso,
              signature: sig
            }
          ]
        }
      }
    };
  };
  return { validators, validatorsHashHex: auth.validatorsHashHexNo0x, makeHeader, blockHash, buildCommit };
}

interface BuiltChain {
  blocks: Map<number, any>;
  logs: any[];
  receiptsByTx: Map<string, any>;
  comet: ReturnType<typeof createCometFixture>;
  trustedCp: any;
  ledger: AccountLedger;
  depositAmount: bigint;
  withdrawalAmount: bigint;
}

async function buildSignedSyntheticChain(opts: {
  startHeight: number;
  endHeight: number;
  checkpointHeight?: number;
  depositBlock?: number;
  batchBlock?: number;
  batch2Block?: number;
  withdrawalBlock?: number;
}): Promise<BuiltChain> {
  const comet = createCometFixture(COSMOS_CHAIN_ID);
  const cpHeight = opts.checkpointHeight ?? opts.startHeight - 1;
  const txSigner = new ethers.Wallet(
    "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
  );

  const ledger = new AccountLedger();
  const depositAmount = ethers.parseEther("50");
  const withdrawalAmount = ethers.parseEther("10");

  const blocks = new Map<number, any>();
  const allLogs: any[] = [];
  const receiptsByTx = new Map<string, any>();

  for (let h = opts.startHeight - 1; h <= opts.endHeight; h++) {
    blocks.set(h, {
      number: h,
      hash: comet.blockHash(h),
      parentHash: comet.blockHash(h - 1),
      timestamp: 1700000000 + h,
      stateRoot: "0x" + "aa".repeat(32),
      transactionsRoot: EMPTY_MPT_ROOT,
      receiptsRoot: EMPTY_MPT_ROOT,
      transactions: [],
      receipts: []
    });
  }

  let batchDataRoot = ethers.ZeroHash;
  let batchPrevRoot = ethers.ZeroHash;
  let batchNewRoot = ethers.ZeroHash;
  let batchWithdrawalRoot = ethers.ZeroHash;
  let batchPayloadHex = "0x";

  if (opts.depositBlock !== undefined) {
    const b = opts.depositBlock;
    ledger.credit(TRADER_A, ASSET_B, depositAmount);
    const depLogEncoded = SETTLER_EVENT_IFACE.encodeEventLog("Deposited", [
      TRADER_A,
      ASSET_B,
      depositAmount
    ]);
    const signedRaw = await txSigner.signTransaction({
      type: 0,
      nonce: 1,
      gasPrice: 1000000000n,
      gasLimit: 100000n,
      to: SETTLER,
      value: 0n,
      data: "0x1234",
      chainId: CHAIN_ID
    });
    const parsedTx = ethers.Transaction.from(signedRaw);
    const rpcTx = {
      type: "0x0",
      nonce: "0x1",
      gasPrice: "0x3b9aca00",
      gas: "0x186a0",
      to: SETTLER,
      value: "0x0",
      input: "0x1234",
      v: "0x" + ((CHAIN_ID * 2 + 35) + parsedTx.signature!.yParity).toString(16),
      r: parsedTx.signature!.r,
      s: parsedTx.signature!.s,
      hash: parsedTx.hash!
    };
    const logObj = {
      address: SETTLER,
      topics: depLogEncoded.topics,
      data: depLogEncoded.data,
      blockNumber: b,
      blockHash: comet.blockHash(b),
      transactionHash: parsedTx.hash!,
      index: 0,
      logIndex: "0x0"
    };
    const rcpt = {
      type: "0x0",
      status: "0x1",
      cumulativeGasUsed: "0x5208",
      logsBloom: "0x" + "00".repeat(256),
      transactionHash: parsedTx.hash!,
      transactionIndex: "0x0",
      blockNumber: b,
      blockHash: comet.blockHash(b),
      logs: [logObj]
    };
    const encTx = encodeRpcTxBytes(rpcTx);
    blocks.set(b, {
      number: b,
      hash: comet.blockHash(b),
      parentHash: comet.blockHash(b - 1),
      timestamp: 1700000000 + b,
      stateRoot: "0x" + "aa".repeat(32),
      transactionsRoot: computeEthereumMptRoot([
        { key: rlp.encode(uintToMinimalBeBytes(0)), val: encTx.serialized }
      ]),
      receiptsRoot: computeEthereumMptRoot([
        { key: rlp.encode(uintToMinimalBeBytes(0)), val: encodeRpcReceiptBytes(rcpt) }
      ]),
      transactions: [rpcTx],
      receipts: [rcpt]
    });
    allLogs.push(logObj);
    receiptsByTx.set(parsedTx.hash!.toLowerCase(), { ...rcpt, status: 1, logs: [logObj] });
  }

  if (opts.batchBlock !== undefined) {
    const b = opts.batchBlock;
    const cutoff = opts.depositBlock ?? opts.startHeight - 1;
    batchPrevRoot = ledger.computeStateRoot("V2_ACTIVE");
    const matching = executeBatchFBA(
      1,
      1,
      [],
      ledger,
      [{ index: 0, recipient: TRADER_A, asset: ASSET_B, amount: withdrawalAmount }],
      CHAIN_ID,
      SETTLER,
      b,
      0n,
      FEE_VAULT,
      undefined,
      { blockNumber: BigInt(cutoff), blockHash: comet.blockHash(cutoff) }
    );
    batchNewRoot = matching.newStateRoot;
    batchWithdrawalRoot = matching.withdrawalRoot;
    const payload = matching.daPayload!;
    batchDataRoot = matching.dataHash;
    batchPayloadHex = ethers.hexlify(payload);

    const calldata = SETTLER_EVENT_IFACE.encodeFunctionData("settleBatch", [
      1,
      ethers.ZeroHash,
      batchNewRoot,
      batchWithdrawalRoot,
      payload,
      "0x1234"
    ]);
    const signedRaw = await txSigner.signTransaction({
      type: 0,
      nonce: 2,
      gasPrice: 1000000000n,
      gasLimit: 500000n,
      to: SETTLER,
      value: 0n,
      data: calldata,
      chainId: CHAIN_ID
    });
    const parsedTx = ethers.Transaction.from(signedRaw);
    const rpcTx = {
      type: "0x0",
      nonce: "0x2",
      gasPrice: "0x3b9aca00",
      gas: "0x7a120",
      to: SETTLER,
      value: "0x0",
      input: calldata,
      v: "0x" + ((CHAIN_ID * 2 + 35) + parsedTx.signature!.yParity).toString(16),
      r: parsedTx.signature!.r,
      s: parsedTx.signature!.s,
      hash: parsedTx.hash!
    };
    const settledEncoded = SETTLER_EVENT_IFACE.encodeEventLog("BatchSettled", [
      1,
      ethers.ZeroHash,
      batchNewRoot,
      batchWithdrawalRoot,
      batchDataRoot
    ]);
    const logObj = {
      address: SETTLER,
      topics: settledEncoded.topics,
      data: settledEncoded.data,
      blockNumber: b,
      blockHash: comet.blockHash(b),
      transactionHash: parsedTx.hash!,
      index: 0,
      logIndex: "0x0"
    };
    const rcpt = {
      type: "0x0",
      status: "0x1",
      cumulativeGasUsed: "0x5208",
      logsBloom: "0x" + "00".repeat(256),
      transactionHash: parsedTx.hash!,
      transactionIndex: "0x0",
      blockNumber: b,
      blockHash: comet.blockHash(b),
      logs: [logObj]
    };
    const encTx = encodeRpcTxBytes(rpcTx);
    blocks.set(b, {
      number: b,
      hash: comet.blockHash(b),
      parentHash: comet.blockHash(b - 1),
      timestamp: 1700000000 + b,
      stateRoot: "0x" + "aa".repeat(32),
      transactionsRoot: computeEthereumMptRoot([
        { key: rlp.encode(uintToMinimalBeBytes(0)), val: encTx.serialized }
      ]),
      receiptsRoot: computeEthereumMptRoot([
        { key: rlp.encode(uintToMinimalBeBytes(0)), val: encodeRpcReceiptBytes(rcpt) }
      ]),
      transactions: [rpcTx],
      receipts: [rcpt]
    });
    allLogs.push(logObj);
    receiptsByTx.set(parsedTx.hash!.toLowerCase(), { ...rcpt, status: 1, logs: [logObj] });
  }

  if (opts.batch2Block !== undefined) {
    const b2 = opts.batch2Block;
    const cutoff2 = opts.batchBlock ?? (opts.depositBlock ?? opts.startHeight - 1);
    const b2PrevRoot = ledger.computeStateRoot("V2_ACTIVE");
    const matching2 = executeBatchFBA(
      2,
      2,
      [],
      ledger,
      [{ index: 0, recipient: TRADER_A, asset: ASSET_B, amount: ethers.parseEther("5") }],
      CHAIN_ID,
      SETTLER,
      b2,
      0n,
      FEE_VAULT,
      undefined,
      { blockNumber: BigInt(cutoff2), blockHash: comet.blockHash(cutoff2) }
    );
    const b2NewRoot = matching2.newStateRoot;
    const b2WdRoot = matching2.withdrawalRoot;
    const payload2 = matching2.daPayload!;
    const b2DataRoot = matching2.dataHash;

    const calldata2 = SETTLER_EVENT_IFACE.encodeFunctionData("settleBatch", [
      2,
      b2PrevRoot,
      b2NewRoot,
      b2WdRoot,
      payload2,
      "0x1234"
    ]);
    const signedRaw2 = await txSigner.signTransaction({
      type: 0,
      nonce: 4,
      gasPrice: 1000000000n,
      gasLimit: 500000n,
      to: SETTLER,
      value: 0n,
      data: calldata2,
      chainId: CHAIN_ID
    });
    const parsedTx2 = ethers.Transaction.from(signedRaw2);
    const rpcTx2 = {
      type: "0x0",
      nonce: "0x4",
      gasPrice: "0x3b9aca00",
      gas: "0x7a120",
      to: SETTLER,
      value: "0x0",
      input: calldata2,
      v: "0x" + ((CHAIN_ID * 2 + 35) + parsedTx2.signature!.yParity).toString(16),
      r: parsedTx2.signature!.r,
      s: parsedTx2.signature!.s,
      hash: parsedTx2.hash!
    };
    const settledEncoded2 = SETTLER_EVENT_IFACE.encodeEventLog("BatchSettled", [
      2,
      b2PrevRoot,
      b2NewRoot,
      b2WdRoot,
      b2DataRoot
    ]);
    const logObj2 = {
      address: SETTLER,
      topics: settledEncoded2.topics,
      data: settledEncoded2.data,
      blockNumber: b2,
      blockHash: comet.blockHash(b2),
      transactionHash: parsedTx2.hash!,
      index: 0,
      logIndex: "0x0"
    };
    const rcpt2 = {
      type: "0x0",
      status: "0x1",
      cumulativeGasUsed: "0x5208",
      logsBloom: "0x" + "00".repeat(256),
      transactionHash: parsedTx2.hash!,
      transactionIndex: "0x0",
      blockNumber: b2,
      blockHash: comet.blockHash(b2),
      logs: [logObj2]
    };
    const encTx2 = encodeRpcTxBytes(rpcTx2);
    blocks.set(b2, {
      number: b2,
      hash: comet.blockHash(b2),
      parentHash: comet.blockHash(b2 - 1),
      timestamp: 1700000000 + b2,
      stateRoot: "0x" + "aa".repeat(32),
      transactionsRoot: computeEthereumMptRoot([
        { key: rlp.encode(uintToMinimalBeBytes(0)), val: encTx2.serialized }
      ]),
      receiptsRoot: computeEthereumMptRoot([
        { key: rlp.encode(uintToMinimalBeBytes(0)), val: encodeRpcReceiptBytes(rcpt2) }
      ]),
      transactions: [rpcTx2],
      receipts: [rcpt2]
    });
    allLogs.push(logObj2);
    receiptsByTx.set(parsedTx2.hash!.toLowerCase(), { ...rcpt2, status: 1, logs: [logObj2] });
  }

  if (opts.withdrawalBlock !== undefined) {
    const b = opts.withdrawalBlock;
    const wEncoded = SETTLER_EVENT_IFACE.encodeEventLog("WithdrawalExecuted", [
      1,
      0,
      TRADER_A,
      ASSET_B,
      withdrawalAmount
    ]);
    const signedRaw = await txSigner.signTransaction({
      type: 0,
      nonce: 3,
      gasPrice: 1000000000n,
      gasLimit: 120000n,
      to: SETTLER,
      value: 0n,
      data: "0x5678",
      chainId: CHAIN_ID
    });
    const parsedTx = ethers.Transaction.from(signedRaw);
    const rpcTx = {
      type: "0x0",
      nonce: "0x3",
      gasPrice: "0x3b9aca00",
      gas: "0x1d4c0",
      to: SETTLER,
      value: "0x0",
      input: "0x5678",
      v: "0x" + ((CHAIN_ID * 2 + 35) + parsedTx.signature!.yParity).toString(16),
      r: parsedTx.signature!.r,
      s: parsedTx.signature!.s,
      hash: parsedTx.hash!
    };
    const logObj = {
      address: SETTLER,
      topics: wEncoded.topics,
      data: wEncoded.data,
      blockNumber: b,
      blockHash: comet.blockHash(b),
      transactionHash: parsedTx.hash!,
      index: 0,
      logIndex: "0x0"
    };
    const rcpt = {
      type: "0x0",
      status: "0x1",
      cumulativeGasUsed: "0x5208",
      logsBloom: "0x" + "00".repeat(256),
      transactionHash: parsedTx.hash!,
      transactionIndex: "0x0",
      blockNumber: b,
      blockHash: comet.blockHash(b),
      logs: [logObj]
    };
    const encTx = encodeRpcTxBytes(rpcTx);
    blocks.set(b, {
      number: b,
      hash: comet.blockHash(b),
      parentHash: comet.blockHash(b - 1),
      timestamp: 1700000000 + b,
      stateRoot: "0x" + "aa".repeat(32),
      transactionsRoot: computeEthereumMptRoot([
        { key: rlp.encode(uintToMinimalBeBytes(0)), val: encTx.serialized }
      ]),
      receiptsRoot: computeEthereumMptRoot([
        { key: rlp.encode(uintToMinimalBeBytes(0)), val: encodeRpcReceiptBytes(rcpt) }
      ]),
      transactions: [rpcTx],
      receipts: [rcpt]
    });
    allLogs.push(logObj);
    receiptsByTx.set(parsedTx.hash!.toLowerCase(), { ...rcpt, status: 1, logs: [logObj] });
  }

  void batchPrevRoot;
  void batchPayloadHex;

  const trustedCp = {
    cosmosChainId: COSMOS_CHAIN_ID,
    trustedHeight: cpHeight,
    trustedBlockHash: comet.blockHash(cpHeight),
    trustedValidatorsHash: "0x" + comet.validatorsHashHex.toLowerCase(),
    signedHeader: comet.buildCommit(cpHeight),
    validators: comet.validators
  };

  return {
    blocks,
    logs: allLogs,
    receiptsByTx,
    comet,
    trustedCp,
    ledger,
    depositAmount,
    withdrawalAmount
  };
}

function makeInstrumentedProvider(
  chain: BuiltChain,
  head: number,
  hooks?: {
    onRpcCall?: (method: string, detail?: any) => Promise<void> | void;
    overrideBlocks?: Map<number, any>;
    omitReceiptsForEmpty?: boolean;
  }
) {
  const counts: Record<string, number> = {
    eth_blockNumber: 0,
    getBlock: 0,
    eth_getBlockByNumber: 0,
    eth_getBlockReceipts: 0,
    eth_getTransactionReceipt: 0,
    eth_getLogs: 0
  };
  const blocks = hooks?.overrideBlocks ?? chain.blocks;

  const p: Record<string, any> = {
    getBlockNumber: async () => {
      counts.eth_blockNumber++;
      await hooks?.onRpcCall?.("eth_blockNumber");
      return head;
    },
    getBlock: async (bn: number) => {
      counts.getBlock++;
      await hooks?.onRpcCall?.("getBlock", bn);
      return blocks.get(bn) ?? null;
    },
    send: async (method: string, params: any[]) => {
      if (method === "eth_getBlockByNumber") {
        counts.eth_getBlockByNumber++;
        const bn = parseInt(params[0], 16);
        await hooks?.onRpcCall?.("eth_getBlockByNumber", bn);
        return blocks.get(bn) ?? null;
      }
      if (method === "eth_getBlockReceipts") {
        counts.eth_getBlockReceipts++;
        const bn = parseInt(params[0], 16);
        await hooks?.onRpcCall?.("eth_getBlockReceipts", bn);
        const blk = blocks.get(bn);
        if (hooks?.omitReceiptsForEmpty && blk && (!blk.transactions || blk.transactions.length === 0)) {
          throw new Error("should not call eth_getBlockReceipts for empty block");
        }
        return blk?.receipts ?? [];
      }
      if (method === "eth_getTransactionReceipt") {
        counts.eth_getTransactionReceipt++;
        await hooks?.onRpcCall?.("eth_getTransactionReceipt", params[0]);
        return chain.receiptsByTx.get(String(params[0]).toLowerCase()) ?? null;
      }
      return null;
    },
    getLogs: async (filter: any) => {
      counts.eth_getLogs++;
      await hooks?.onRpcCall?.("eth_getLogs", filter);
      const from = Number(filter.fromBlock ?? 0);
      const to = Number(filter.toBlock ?? head);
      const topic0 = filter.topics?.[0]?.toLowerCase();
      return chain.logs.filter(
        (l) =>
          l.blockNumber >= from &&
          l.blockNumber <= to &&
          (!topic0 || String(l.topics[0]).toLowerCase() === topic0)
      );
    },
    getTransactionReceipt: async (hash: string) => {
      counts.eth_getTransactionReceipt++;
      await hooks?.onRpcCall?.("getTransactionReceipt", hash);
      return chain.receiptsByTx.get(hash.toLowerCase()) ?? null;
    },
    getTransaction: async () => null
  };
  p.provider = p;
  return { provider: p as unknown as Provider, counts };
}

function makeTempDb(prefix: string): { dir: string; dbPath: string; cleanup: () => void } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  return {
    dir,
    dbPath: path.join(dir, "watchtower.db"),
    cleanup: () => {
      try {
        fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
      } catch {
        // ignore Windows SQLite handle release lag
      }
    }
  };
}

describe("Stage 5D: Watchtower Bounded Synchronization Hardening Suite", function () {
  it("1. synchronizes multi-chunk range (>2 chunks) with CometBFT + MPT + zero skipped blocks", async function () {
    const chain = await buildSignedSyntheticChain({
      startHeight: 101,
      endHeight: 115,
      checkpointHeight: 100,
      depositBlock: 102,
      batchBlock: 112,
      withdrawalBlock: 114
    });
    const { provider } = makeInstrumentedProvider(chain, 115, { omitReceiptsForEmpty: true });
    const tmp = makeTempDb("oreveil-5d-multichunk-");
    const chunks: WatchtowerChunkProgress[] = [];

    try {
      const wt = new OreVeilWatchtower({
        provider,
        settlerAddress: SETTLER,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        startBlock: 101,
        chunkSize: 4,
        feeVault: FEE_VAULT,
        dbPath: tmp.dbPath,
        cometClient: {
          getCommit: async (h) => chain.comet.buildCommit(h),
          getValidators: async () => chain.comet.validators
        },
        cosmosChainId: COSMOS_CHAIN_ID,
        trustedCheckpoint: chain.trustedCp,
        onChunkCommitted: (p) => chunks.push(p)
      });

      const res = await wt.syncAndVerifyFromChain();
      expect(res.chunksProcessed).to.equal(4);
      expect(res.complete).to.be.true;
      expect(res.depositsIngested).to.equal(1);
      expect(res.batchesVerified).to.equal(1);
      expect(res.withdrawalsExecuted).to.equal(1);
      expect(chunks.map((c) => [c.chunkStart, c.chunkEnd])).to.deep.equal([
        [101, 104],
        [105, 108],
        [109, 112],
        [113, 115]
      ]);
      expect(wt.syncedBlock).to.equal(115);
      expect(wt.verificationAlgoVersion).to.equal(2);
      expect(wt.integrityStatus).to.equal("HEALTHY_AND_VERIFIED");
      expect(wt.getTrustedCheckpoint()?.trustedHeight).to.equal(115);

      const db = (wt as any).wtDb as DatabaseSync;
      const verifiedCount = db
        .prepare(
          `SELECT COUNT(*) AS c FROM wt_verified_blocks WHERE chain_id = ? AND settler_address = ? AND verified_algo_version = 2`
        )
        .get(CHAIN_ID, SETTLER) as { c: number };
      expect(verifiedCount.c).to.equal(15);
      wt.close();
    } finally {
      tmp.cleanup();
    }
  });

  it("2. preserves committed chunks on mid-chunk RPC failure and resumes cleanly from last committed synced_block", async function () {
    const chain = await buildSignedSyntheticChain({
      startHeight: 101,
      endHeight: 112,
      checkpointHeight: 100,
      depositBlock: 102,
      batchBlock: 110,
      withdrawalBlock: 112
    });
    const tmp = makeTempDb("oreveil-5d-resume-");
    const cometClient: CometBftClient = {
      getCommit: async (h) => chain.comet.buildCommit(h),
      getValidators: async () => chain.comet.validators
    };

    try {
      const failingRpc = makeInstrumentedProvider(chain, 112, {
        onRpcCall: async (method, detail) => {
          if (method === "eth_getBlockByNumber" && detail === 107) {
            throw new Error("ETIMEDOUT: hard failure inside chunk 2");
          }
        }
      });

      const wt1 = new OreVeilWatchtower({
        provider: failingRpc.provider,
        settlerAddress: SETTLER,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        startBlock: 101,
        chunkSize: 4,
        rpcMaxRetries: 1,
        rpcRetryBaseDelayMs: 5,
        feeVault: FEE_VAULT,
        dbPath: tmp.dbPath,
        cometClient,
        cosmosChainId: COSMOS_CHAIN_ID,
        trustedCheckpoint: chain.trustedCp
      });

      await expect(wt1.syncAndVerifyFromChain()).to.be.rejectedWith(/ETIMEDOUT/);
      expect(wt1.syncedBlock).to.equal(104);
      expect(wt1.getTrustedCheckpoint()?.trustedHeight).to.equal(104);
      wt1.close();

      // Restart fresh instance from persisted SQLite DB and healthy RPC
      const healthyRpc = makeInstrumentedProvider(chain, 112);
      const committedAfterRestart: WatchtowerChunkProgress[] = [];
      const wt2 = new OreVeilWatchtower({
        provider: healthyRpc.provider,
        settlerAddress: SETTLER,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        startBlock: 101,
        chunkSize: 4,
        feeVault: FEE_VAULT,
        dbPath: tmp.dbPath,
        cometClient,
        cosmosChainId: COSMOS_CHAIN_ID,
        onChunkCommitted: (p) => committedAfterRestart.push(p)
      });

      expect(wt2.syncedBlock).to.equal(104);
      const res2 = await wt2.syncAndVerifyFromChain();
      expect(res2.complete).to.be.true;
      expect(committedAfterRestart[0].chunkStart).to.equal(104);
      expect(wt2.syncedBlock).to.equal(112);
      expect(wt2.latestVerifiedBatchId).to.equal(1);
      expect(wt2.integrityStatus).to.equal("HEALTHY_AND_VERIFIED");

      const db = (wt2 as any).wtDb as DatabaseSync;
      const depRows = db
        .prepare(`SELECT COUNT(*) AS c FROM wt_finalized_deposits WHERE chain_id = ? AND settler_address = ?`)
        .get(CHAIN_ID, SETTLER) as { c: number };
      expect(depRows.c).to.equal(1);
      wt2.close();
    } finally {
      tmp.cleanup();
    }
  });

  it("3. recovers from transient RPC 429/ETIMEDOUT errors with bounded backoff and fails closed when retries exhaust", async function () {
    const chain = await buildSignedSyntheticChain({
      startHeight: 101,
      endHeight: 104,
      checkpointHeight: 100,
      depositBlock: 102
    });
    const cometClient: CometBftClient = {
      getCommit: async (h) => chain.comet.buildCommit(h),
      getValidators: async () => chain.comet.validators
    };

    const tmpOk = makeTempDb("oreveil-5d-retry-ok-");
    try {
      let flakyCount = 0;
      const { provider } = makeInstrumentedProvider(chain, 104, {
        onRpcCall: async (method, detail) => {
          if (method === "eth_getBlockByNumber" && detail === 103 && flakyCount < 3) {
            flakyCount++;
            if (flakyCount <= 2) {
              const err: any = new Error("HTTP 429 Too Many Requests");
              err.status = 429;
              throw err;
            }
            throw new Error("ETIMEDOUT: transient socket stall");
          }
        }
      });

      const wt = new OreVeilWatchtower({
        provider,
        settlerAddress: SETTLER,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        startBlock: 101,
        chunkSize: 4,
        rpcMaxRetries: 3,
        rpcRetryBaseDelayMs: 5,
        maxRpcRequestsPerSecond: 200,
        feeVault: FEE_VAULT,
        dbPath: tmpOk.dbPath,
        cometClient,
        cosmosChainId: COSMOS_CHAIN_ID,
        trustedCheckpoint: chain.trustedCp
      });
      const res = await wt.syncAndVerifyFromChain();
      expect(flakyCount).to.equal(3);
      expect(res.depositsIngested).to.equal(1);
      expect(wt.syncedBlock).to.equal(104);
      expect(wt.verificationAlgoVersion).to.equal(2);
      wt.close();
    } finally {
      tmpOk.cleanup();
    }

    const tmpFail = makeTempDb("oreveil-5d-retry-fail-");
    try {
      const { provider } = makeInstrumentedProvider(chain, 104, {
        onRpcCall: async (method) => {
          if (method === "eth_getBlockByNumber") {
            const err: any = new Error("503 Service Unavailable");
            err.status = 503;
            throw err;
          }
        }
      });
      const wtFail = new OreVeilWatchtower({
        provider,
        settlerAddress: SETTLER,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        startBlock: 101,
        chunkSize: 4,
        rpcMaxRetries: 2,
        rpcRetryBaseDelayMs: 2,
        feeVault: FEE_VAULT,
        dbPath: tmpFail.dbPath,
        cometClient,
        cosmosChainId: COSMOS_CHAIN_ID,
        trustedCheckpoint: chain.trustedCp
      });
      await expect(wtFail.syncAndVerifyFromChain()).to.be.rejectedWith(/503/);
      expect(wtFail.syncedBlock).to.equal(101);
      expect(wtFail.divergentBatches).to.have.lengthOf(0);
      wtFail.close();
    } finally {
      tmpFail.cleanup();
    }
  });

  it("4. rejects parentHash mismatch across chunk boundaries without committing partial state", async function () {
    const chain = await buildSignedSyntheticChain({
      startHeight: 101,
      endHeight: 108,
      checkpointHeight: 100
    });
    const tamperedBlocks = new Map(chain.blocks);
    // Break link between chunk 1 end (#104) and chunk 2 start (#105)
    tamperedBlocks.set(105, {
      ...tamperedBlocks.get(105),
      parentHash: h32("forged-parent-at-boundary")
    });
    const { provider } = makeInstrumentedProvider(chain, 108, { overrideBlocks: tamperedBlocks });
    const tmp = makeTempDb("oreveil-5d-parenthash-");

    try {
      const wt = new OreVeilWatchtower({
        provider,
        settlerAddress: SETTLER,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        startBlock: 101,
        chunkSize: 4,
        feeVault: FEE_VAULT,
        dbPath: tmp.dbPath,
        cometClient: {
          getCommit: async (h) => chain.comet.buildCommit(h),
          getValidators: async () => chain.comet.validators
        },
        cosmosChainId: COSMOS_CHAIN_ID,
        trustedCheckpoint: chain.trustedCp
      });

      await expect(wt.syncAndVerifyFromChain()).to.be.rejectedWith(/parentHash chain break across chunk boundary/);
      expect(wt.syncedBlock).to.equal(104);
      expect(wt.getTrustedCheckpoint()?.trustedHeight).to.equal(104);
      wt.close();
    } finally {
      tmp.cleanup();
    }
  });

  it("5. rejects invalid CometBFT Header.Hash() / forged commit on chunk endpoint immediately", async function () {
    const chain = await buildSignedSyntheticChain({
      startHeight: 101,
      endHeight: 108,
      checkpointHeight: 100
    });
    const { provider } = makeInstrumentedProvider(chain, 108);
    const tmp = makeTempDb("oreveil-5d-comet-");

    try {
      let rpcAttemptsFor108 = 0;
      const wt = new OreVeilWatchtower({
        provider,
        settlerAddress: SETTLER,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        startBlock: 101,
        chunkSize: 4,
        rpcMaxRetries: 3,
        rpcRetryBaseDelayMs: 5,
        feeVault: FEE_VAULT,
        dbPath: tmp.dbPath,
        cometClient: {
          getCommit: async (h) => {
            if (h === 108) {
              rpcAttemptsFor108++;
              const forged = chain.comet.buildCommit(108);
              // Mutate header after signing so Header.Hash() & signature disagree
              forged.signed_header.header.data_hash = "FF".repeat(32);
              return forged;
            }
            return chain.comet.buildCommit(h);
          },
          getValidators: async () => chain.comet.validators
        },
        cosmosChainId: COSMOS_CHAIN_ID,
        trustedCheckpoint: chain.trustedCp
      });

      await expect(wt.syncAndVerifyFromChain()).to.be.rejected;
      // Fatal CometBFT error must NOT trigger transient retry loops
      expect(rpcAttemptsFor108).to.equal(1);
      expect(wt.syncedBlock).to.equal(104);
      wt.close();
    } finally {
      tmp.cleanup();
    }
  });

  it("6. rejects invalid transactionsRoot and receiptsRoot (both empty and non-empty blocks)", async function () {
    const chain = await buildSignedSyntheticChain({
      startHeight: 101,
      endHeight: 108,
      checkpointHeight: 100,
      depositBlock: 106
    });
    const cometClient: CometBftClient = {
      getCommit: async (h) => chain.comet.buildCommit(h),
      getValidators: async () => chain.comet.validators
    };

    // 6a: Tampered transactionsRoot on chunk 2 tx block (#106)
    const badTxRootBlocks = new Map(chain.blocks);
    badTxRootBlocks.set(106, { ...badTxRootBlocks.get(106), transactionsRoot: h32("bad-tx-root") });
    const tmpTx = makeTempDb("oreveil-5d-txroot-");
    try {
      const { provider } = makeInstrumentedProvider(chain, 108, { overrideBlocks: badTxRootBlocks });
      const wt = new OreVeilWatchtower({
        provider,
        settlerAddress: SETTLER,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        startBlock: 101,
        chunkSize: 4,
        feeVault: FEE_VAULT,
        dbPath: tmpTx.dbPath,
        cometClient,
        cosmosChainId: COSMOS_CHAIN_ID,
        trustedCheckpoint: chain.trustedCp
      });
      await expect(wt.syncAndVerifyFromChain()).to.be.rejectedWith(/MPT_VERIFICATION_FAILED: transactionsRoot/);
      expect(wt.syncedBlock).to.equal(104);
      wt.close();
    } finally {
      tmpTx.cleanup();
    }

    // 6b: Tampered receiptsRoot on an empty-transaction block (#107) must fail EMPTY_MPT_ROOT check
    const badEmptyRcptBlocks = new Map(chain.blocks);
    badEmptyRcptBlocks.set(107, { ...badEmptyRcptBlocks.get(107), receiptsRoot: h32("bad-empty-rcpt") });
    const tmpRcpt = makeTempDb("oreveil-5d-rcptroot-");
    try {
      const { provider } = makeInstrumentedProvider(chain, 108, { overrideBlocks: badEmptyRcptBlocks });
      const wt = new OreVeilWatchtower({
        provider,
        settlerAddress: SETTLER,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        startBlock: 101,
        chunkSize: 4,
        feeVault: FEE_VAULT,
        dbPath: tmpRcpt.dbPath,
        cometClient,
        cosmosChainId: COSMOS_CHAIN_ID,
        trustedCheckpoint: chain.trustedCp
      });
      await expect(wt.syncAndVerifyFromChain()).to.be.rejectedWith(/MPT_VERIFICATION_FAILED: receiptsRoot/);
      expect(wt.syncedBlock).to.equal(104);
      wt.close();
    } finally {
      tmpRcpt.cleanup();
    }
  });

  it("7. rejects expired or unverified trusted checkpoints without blindly advancing trustedHeight", async function () {
    const chain = await buildSignedSyntheticChain({
      startHeight: 101,
      endHeight: 108,
      checkpointHeight: 100
    });
    const { provider } = makeInstrumentedProvider(chain, 108);

    // 7a: Expired trusted checkpoint fails closed (both on pin and after trustingPeriod elapses)
    const tmpExp = makeTempDb("oreveil-5d-expired-cp-");
    try {
      let clockMs = Date.parse(chain.trustedCp.signedHeader.signed_header.header.time) + 100;
      const wtExp = new OreVeilWatchtower({
        provider,
        settlerAddress: SETTLER,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        startBlock: 101,
        chunkSize: 4,
        feeVault: FEE_VAULT,
        dbPath: tmpExp.dbPath,
        cometClient: {
          getCommit: async (h) => chain.comet.buildCommit(h),
          getValidators: async () => chain.comet.validators
        },
        cosmosChainId: COSMOS_CHAIN_ID,
        trustedCheckpoint: chain.trustedCp,
        trustingPeriodMs: 1000,
        nowMs: () => clockMs
      });
      clockMs += 5_000_000;
      await expect(wtExp.syncAndVerifyFromChain()).to.be.rejectedWith(/expired/i);
      expect(wtExp.getTrustedCheckpoint()?.trustedHeight).to.equal(100);
      expect(wtExp.syncedBlock).to.equal(101);
      wtExp.close();
    } finally {
      tmpExp.cleanup();
    }

    // 7b: Unrelated validator rotation > threshold with unavailable intermediate commit rejects jump to #108
    const otherComet = createCometFixture(COSMOS_CHAIN_ID);
    const rotBlocks = new Map(chain.blocks);
    rotBlocks.set(108, {
      ...rotBlocks.get(108),
      hash: otherComet.blockHash(108)
    });
    const { provider: rotProvider } = makeInstrumentedProvider(chain, 108, { overrideBlocks: rotBlocks });
    const tmpRot = makeTempDb("oreveil-5d-rot-cp-");
    try {
      const wtRot = new OreVeilWatchtower({
        provider: rotProvider,
        settlerAddress: SETTLER,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        startBlock: 101,
        chunkSize: 4,
        feeVault: FEE_VAULT,
        dbPath: tmpRot.dbPath,
        cometClient: {
          getCommit: async (h) => (h <= 104 ? chain.comet.buildCommit(h) : otherComet.buildCommit(h)),
          getValidators: async (h) => (h <= 104 ? chain.comet.validators : otherComet.validators)
        },
        cosmosChainId: COSMOS_CHAIN_ID,
        trustedCheckpoint: chain.trustedCp
      });
      await expect(wtRot.syncAndVerifyFromChain()).to.be.rejectedWith(
        /Insufficient trusted-validator overlap|next_validators_hash mismatch/
      );
      expect(wtRot.getTrustedCheckpoint()?.trustedHeight).to.equal(104);
      wtRot.close();
    } finally {
      tmpRot.cleanup();
    }
  });

  it("8. safely migrates exact pre-v2 watchtower-v2.db snapshot schema (trusted_height > synced_block) and catches up in bounded chunks", async function () {
    const chain = await buildSignedSyntheticChain({
      startHeight: 101,
      endHeight: 120,
      checkpointHeight: 112,
      depositBlock: 103,
      batchBlock: 115,
      withdrawalBlock: 118
    });
    const { provider } = makeInstrumentedProvider(chain, 120);
    const tmp = makeTempDb("oreveil-5d-migrate-snap-");

    try {
      // Create temp DB matching the exact pre-v2 legacy DDL snapshot observed in deployments/watchtower-v2.db
      const rawDb = new DatabaseSync(tmp.dbPath);
      rawDb.exec(`
        CREATE TABLE wt_sync_state (
          chain_id INTEGER NOT NULL,
          settler_address TEXT NOT NULL,
          synced_block INTEGER NOT NULL,
          last_verified_batch_id INTEGER NOT NULL,
          last_verified_cutoff INTEGER NOT NULL,
          last_verified_root TEXT NOT NULL,
          integrity_status TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          PRIMARY KEY (chain_id, settler_address)
        );
        CREATE TABLE wt_finalized_deposits (
          chain_id INTEGER NOT NULL, settler_address TEXT NOT NULL, tx_hash TEXT NOT NULL,
          log_index INTEGER NOT NULL, block_number INTEGER NOT NULL, block_hash TEXT NOT NULL,
          user_address TEXT NOT NULL, asset_address TEXT NOT NULL, amount_wei TEXT NOT NULL,
          applied_batch_id INTEGER, PRIMARY KEY (chain_id, settler_address, tx_hash, log_index)
        );
        CREATE TABLE wt_account_balances (
          chain_id INTEGER NOT NULL, settler_address TEXT NOT NULL, account_kind TEXT NOT NULL,
          account_address TEXT NOT NULL, asset_address TEXT NOT NULL, balance_wei TEXT NOT NULL,
          PRIMARY KEY (chain_id, settler_address, account_kind, account_address, asset_address)
        );
        CREATE TABLE wt_consumed_nonces (
          chain_id INTEGER NOT NULL, settler_address TEXT NOT NULL, trader_address TEXT NOT NULL,
          order_nonce TEXT NOT NULL, batch_id INTEGER NOT NULL,
          PRIMARY KEY (chain_id, settler_address, trader_address, order_nonce)
        );
        CREATE TABLE wt_pending_withdrawals (
          chain_id INTEGER NOT NULL, settler_address TEXT NOT NULL, batch_id INTEGER NOT NULL,
          withdrawal_index INTEGER NOT NULL, recipient TEXT NOT NULL, asset_address TEXT NOT NULL,
          amount_wei TEXT NOT NULL, status TEXT NOT NULL, executed_tx_hash TEXT,
          executed_block INTEGER, executed_block_hash TEXT,
          PRIMARY KEY (chain_id, settler_address, batch_id, withdrawal_index)
        );
        CREATE TABLE wt_batches (
          chain_id INTEGER NOT NULL, settler_address TEXT NOT NULL, batch_id INTEGER NOT NULL,
          prev_state_root TEXT NOT NULL, new_state_root TEXT NOT NULL, withdrawal_root TEXT NOT NULL,
          data_hash TEXT NOT NULL, prev_cutoff_block INTEGER NOT NULL, deposit_cutoff_block INTEGER NOT NULL,
          block_number INTEGER NOT NULL, transaction_hash TEXT NOT NULL, log_index INTEGER NOT NULL,
          da_payload_hex TEXT NOT NULL, PRIMARY KEY (chain_id, settler_address, batch_id)
        );
        CREATE TABLE wt_fraud_alerts (
          id INTEGER PRIMARY KEY AUTOINCREMENT, chain_id INTEGER NOT NULL, settler_address TEXT NOT NULL,
          batch_id INTEGER NOT NULL, block_number INTEGER NOT NULL, transaction_hash TEXT NOT NULL,
          on_chain_state_root TEXT NOT NULL, expected_state_root TEXT NOT NULL, reason TEXT NOT NULL,
          timestamp TEXT NOT NULL
        );
        CREATE TABLE wt_solvency_checks (
          id INTEGER PRIMARY KEY AUTOINCREMENT, chain_id INTEGER NOT NULL, settler_address TEXT NOT NULL,
          batch_id INTEGER NOT NULL, block_number INTEGER NOT NULL, block_hash TEXT NOT NULL,
          asset_address TEXT NOT NULL, token_decimals INTEGER NOT NULL, vault_balance_wei TEXT NOT NULL,
          user_liabilities_wei TEXT NOT NULL, fee_liabilities_wei TEXT NOT NULL,
          pending_withdrawals_wei TEXT NOT NULL, sequencer_bond_wei TEXT NOT NULL, passed INTEGER NOT NULL,
          created_at TEXT NOT NULL
        );
        CREATE TABLE wt_trusted_checkpoint (
          chain_id INTEGER NOT NULL, settler_address TEXT NOT NULL, cosmos_chain_id TEXT NOT NULL,
          trusted_height INTEGER NOT NULL, trusted_time_iso TEXT NOT NULL, trusted_time_ms INTEGER NOT NULL,
          trusted_block_hash TEXT NOT NULL, trusted_app_hash TEXT NOT NULL,
          trusted_validators_hash TEXT NOT NULL, trusted_next_validators_hash TEXT NOT NULL,
          trusted_signed_header_json TEXT NOT NULL, trusted_validators_json TEXT NOT NULL,
          trusting_period_ms INTEGER NOT NULL, trust_level_numerator INTEGER NOT NULL,
          trust_level_denominator INTEGER NOT NULL, updated_at TEXT NOT NULL,
          PRIMARY KEY (chain_id, settler_address)
        );
        CREATE TABLE wt_verified_blocks (
          chain_id INTEGER NOT NULL, settler_address TEXT NOT NULL, block_number INTEGER NOT NULL,
          block_hash TEXT NOT NULL, parent_hash TEXT NOT NULL, state_root TEXT,
          PRIMARY KEY (chain_id, settler_address, block_number)
        );
      `);
      rawDb
        .prepare(
          `INSERT INTO wt_sync_state VALUES (?, ?, 101, 0, 100, ?, 'INITIALIZING', '2026-11-27T15:13:26.578Z')`
        )
        .run(CHAIN_ID, SETTLER, ethers.ZeroHash);

      const cpCommit = chain.comet.buildCommit(112);
      const cpTimeMs = Date.parse(cpCommit.signed_header.header.time);
      rawDb
        .prepare(
          `INSERT INTO wt_trusted_checkpoint VALUES (?, ?, ?, 112, ?, ?, ?, ?, ?, ?, ?, ?, 1209600000, 1, 3, '2026-11-27T15:13:26.589Z')`
        )
        .run(
          CHAIN_ID,
          SETTLER,
          COSMOS_CHAIN_ID,
          cpCommit.signed_header.header.time,
          cpTimeMs,
          chain.comet.blockHash(112).toLowerCase(),
          "0x" + cpCommit.signed_header.header.app_hash.toLowerCase(),
          "0x" + chain.comet.validatorsHashHex.toLowerCase(),
          "0x" + chain.comet.validatorsHashHex.toLowerCase(),
          JSON.stringify(cpCommit),
          JSON.stringify(chain.comet.validators)
        );
      rawDb.close();

      const wt = new OreVeilWatchtower({
        provider,
        settlerAddress: SETTLER,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        startBlock: 101,
        chunkSize: 4,
        feeVault: FEE_VAULT,
        dbPath: tmp.dbPath,
        cometClient: {
          getCommit: async (h) => chain.comet.buildCommit(h),
          getValidators: async () => chain.comet.validators
        },
        cosmosChainId: COSMOS_CHAIN_ID
      });

      expect(wt.syncedBlock).to.equal(101);
      expect(wt.verificationAlgoVersion).to.equal(1);

      // Chunk-bounded catchup anchors #112 -> #101 backwards (3 chunks), then verifies all 5 forward chunks (#101..#120)
      const res = await wt.syncAndVerifyFromChain();
      expect(res.complete).to.be.true;
      expect(res.backwardChunksProcessed).to.equal(3);
      expect(res.forwardChunksProcessed).to.equal(5);
      expect(res.chunksProcessed).to.equal(8);
      expect(res.depositsIngested).to.equal(1);
      expect(res.batchesVerified).to.equal(1);
      expect(res.withdrawalsExecuted).to.equal(1);
      expect(wt.syncedBlock).to.equal(120);
      expect(wt.verificationAlgoVersion).to.equal(2);
      expect(wt.integrityStatus).to.equal("HEALTHY_AND_VERIFIED");
      expect(wt.getTrustedCheckpoint()?.trustedHeight).to.equal(120);

      const db = (wt as any).wtDb as DatabaseSync;
      const syncCols = (db.prepare(`PRAGMA table_info(wt_sync_state)`).all() as Array<{ name: string }>).map(
        (c) => c.name
      );
      expect(syncCols).to.include("verification_algo_version");
      wt.close();
    } finally {
      tmp.cleanup();
    }
  });

  it("9. reverifyHistoricalRecordsToV2 blocks v2 promotion on corrupted legacy v1 block rows", async function () {
    const chain = await buildSignedSyntheticChain({
      startHeight: 101,
      endHeight: 105,
      checkpointHeight: 100
    });
    const { provider } = makeInstrumentedProvider(chain, 105);
    const tmp = makeTempDb("oreveil-5d-reverify-corrupt-");

    try {
      const wtSeed = new OreVeilWatchtower({
        provider,
        settlerAddress: SETTLER,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        startBlock: 103,
        chunkSize: 4,
        feeVault: FEE_VAULT,
        dbPath: tmp.dbPath,
        cometClient: {
          getCommit: async (h) => chain.comet.buildCommit(h),
          getValidators: async () => chain.comet.validators
        },
        cosmosChainId: COSMOS_CHAIN_ID,
        trustedCheckpoint: chain.trustedCp
      });
      // Inject legacy v1 verified block row with forged hash before startBlock
      (wtSeed as any).wtDb
        .prepare(
          `INSERT INTO wt_verified_blocks (chain_id, settler_address, block_number, block_hash, parent_hash, state_root, verified_algo_version)
           VALUES (?, ?, 101, ?, ?, ?, 1)`
        )
        .run(CHAIN_ID, SETTLER, h32("forged-v1-block"), chain.comet.blockHash(100), "0x" + "aa".repeat(32));
      wtSeed.close();

      const wtCheck = new OreVeilWatchtower({
        provider,
        settlerAddress: SETTLER,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        startBlock: 103,
        chunkSize: 4,
        feeVault: FEE_VAULT,
        dbPath: tmp.dbPath,
        cometClient: {
          getCommit: async (h) => chain.comet.buildCommit(h),
          getValidators: async () => chain.comet.validators
        },
        cosmosChainId: COSMOS_CHAIN_ID
      });

      await expect(wtCheck.syncAndVerifyFromChain(103, 105)).to.be.rejectedWith(
        /HISTORICAL_REVERIFY_BLOCK_MISMATCH/
      );
      expect(wtCheck.verificationAlgoVersion).to.equal(1);
      wtCheck.close();
    } finally {
      tmp.cleanup();
    }
  });

  it("10. handles duplicate/partial maxChunks runs idempotently and parses bounded CLI/env config", async function () {
    const chain = await buildSignedSyntheticChain({
      startHeight: 101,
      endHeight: 110,
      checkpointHeight: 100,
      depositBlock: 102,
      batchBlock: 108
    });
    const { provider } = makeInstrumentedProvider(chain, 110);
    const tmp = makeTempDb("oreveil-5d-idemp-");

    try {
      const wt = new OreVeilWatchtower({
        provider,
        settlerAddress: SETTLER,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        startBlock: 101,
        chunkSize: 3,
        feeVault: FEE_VAULT,
        dbPath: tmp.dbPath,
        cometClient: {
          getCommit: async (h) => chain.comet.buildCommit(h),
          getValidators: async () => chain.comet.validators
        },
        cosmosChainId: COSMOS_CHAIN_ID,
        trustedCheckpoint: chain.trustedCp
      });

      // Partial bounded run of 2 chunks ([101..103], [104..106])
      const rPart = await wt.syncAndVerifyFromChain(undefined, undefined, { maxChunks: 2 });
      expect(rPart.chunksProcessed).to.equal(2);
      expect(rPart.complete).to.be.false;
      expect(wt.syncedBlock).to.equal(106);

      // Finish remaining blocks
      const rRest = await wt.syncAndVerifyFromChain();
      expect(rRest.complete).to.be.true;
      expect(wt.syncedBlock).to.equal(110);
      expect(wt.latestVerifiedBatchId).to.equal(1);

      // Re-scan historical subrange -> must not regress syncedBlock or duplicate records
      const rDup = await wt.syncAndVerifyFromChain(101, 106);
      expect(rDup.depositsIngested).to.equal(0);
      expect(rDup.batchesVerified).to.equal(0);
      expect(wt.syncedBlock).to.equal(110);
      expect(wt.divergentBatches).to.have.lengthOf(0);
      wt.close();

      expect(DEFAULT_CHUNK_SIZE).to.equal(500);
      const cliCfg = buildWatchtowerCliConfig({
        deploymentsDir: tmp.dir,
        provider,
        argv: ["--chunk-size", "250", "--max-chunks=4"],
        env: {
          OREVEIL_WATCHTOWER_RPC_RETRIES: "5",
          OREVEIL_WATCHTOWER_RPC_RETRY_DELAY_MS: "100",
          OREVEIL_WATCHTOWER_MAX_RPC_RPS: "25"
        }
      });
      expect(cliCfg.chunkSize).to.equal(250);
      expect(cliCfg.maxChunksPerRun).to.equal(4);
      expect(cliCfg.rpcMaxRetries).to.equal(5);
      expect(cliCfg.rpcRetryBaseDelayMs).to.equal(100);
      expect(cliCfg.maxRpcRequestsPerSecond).to.equal(25);
    } finally {
      tmp.cleanup();
    }
  });

  it("11. measures local 500-block chunk throughput, RPC efficiency (~1 RPC/empty block), and bounded memory delta", async function () {
    const startHeight = 101;
    const endHeight = 1600; // 3 full 500-block chunks
    const comet = createCometFixture(COSMOS_CHAIN_ID);
    const blocks = new Map<number, any>();
    for (let h = startHeight - 1; h <= endHeight; h++) {
      blocks.set(h, {
        number: h,
        hash: comet.blockHash(h),
        parentHash: comet.blockHash(h - 1),
        timestamp: 1700000000 + h,
        stateRoot: "0x" + "aa".repeat(32),
        transactionsRoot: EMPTY_MPT_ROOT,
        receiptsRoot: EMPTY_MPT_ROOT,
        transactions: [],
        receipts: []
      });
    }
    const chain: BuiltChain = {
      blocks,
      logs: [],
      receiptsByTx: new Map(),
      comet,
      trustedCp: {
        cosmosChainId: COSMOS_CHAIN_ID,
        trustedHeight: 100,
        trustedBlockHash: comet.blockHash(100),
        trustedValidatorsHash: "0x" + comet.validatorsHashHex.toLowerCase(),
        signedHeader: comet.buildCommit(100),
        validators: comet.validators
      },
      ledger: new AccountLedger(),
      depositAmount: 0n,
      withdrawalAmount: 0n
    };
    const { provider, counts } = makeInstrumentedProvider(chain, endHeight, { omitReceiptsForEmpty: true });
    let cometCommitCalls = 0;
    let cometValCalls = 0;
    const tmp = makeTempDb("oreveil-5d-bench-");
    const chunkStats: WatchtowerChunkProgress[] = [];

    try {
      const memBefore = process.memoryUsage();
      const tStart = performance.now();
      const wt = new OreVeilWatchtower({
        provider,
        settlerAddress: SETTLER,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        startBlock: startHeight,
        chunkSize: DEFAULT_CHUNK_SIZE,
        dbPath: tmp.dbPath,
        cometClient: {
          getCommit: async (h) => {
            cometCommitCalls++;
            return chain.comet.buildCommit(h);
          },
          getValidators: async () => {
            cometValCalls++;
            return chain.comet.validators;
          }
        },
        cosmosChainId: COSMOS_CHAIN_ID,
        trustedCheckpoint: chain.trustedCp,
        onChunkCommitted: (p) => chunkStats.push(p)
      });

      const res = await wt.syncAndVerifyFromChain();
      const elapsedMs = performance.now() - tStart;
      const memAfter = process.memoryUsage();

      expect(res.chunksProcessed).to.equal(3);
      expect(res.complete).to.be.true;
      expect(wt.syncedBlock).to.equal(1600);
      expect(counts.eth_getBlockReceipts).to.equal(0);
      expect(counts.eth_getBlockByNumber).to.equal(1500);
      // Only 3 CometBFT endpoint headers + 3 getBlock calls (1 per chunk endpoint) instead of 3+ RPCs/block
      const totalRpcCalls =
        counts.eth_blockNumber +
        counts.getBlock +
        counts.eth_getBlockByNumber +
        counts.eth_getBlockReceipts +
        counts.eth_getTransactionReceipt +
        counts.eth_getLogs +
        cometCommitCalls +
        cometValCalls;
      const rpcPerBlock = totalRpcCalls / 1500;
      const heapDeltaMb = (memAfter.heapUsed - memBefore.heapUsed) / (1024 * 1024);
      const rssDeltaMb = (memAfter.rss - memBefore.rss) / (1024 * 1024);

      expect(rpcPerBlock).to.be.lessThan(1.05);
      expect(heapDeltaMb).to.be.lessThan(64);

      console.log(
        `[Stage 5D Benchmark] 1500 blocks (3 x 500): elapsed=${elapsedMs.toFixed(1)}ms, ` +
          `msPerChunk=${(elapsedMs / 3).toFixed(1)}ms, totalRpcCalls=${totalRpcCalls} (${rpcPerBlock.toFixed(4)}/block), ` +
          `getBlockByNumber=${counts.eth_getBlockByNumber}, getBlock=${counts.getBlock}, getLogs=${counts.eth_getLogs}, ` +
          `comet=${cometCommitCalls + cometValCalls}, commits=${chunkStats.length}, ` +
          `heapDeltaMB=${heapDeltaMb.toFixed(2)}, rssDeltaMB=${rssDeltaMb.toFixed(2)}`
      );
      wt.close();
    } finally {
      tmp.cleanup();
    }
  });

  it("12. Stage 5D.2: serializes concurrent RPC pacing without deadlocking on failed calls or AbortSignal", async function () {
    const tmp = makeTempDb("oreveil-5d2-pacing-");
    try {
      const wt = new OreVeilWatchtower({
        provider: {} as Provider,
        settlerAddress: SETTLER,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        dbPath: tmp.dbPath,
        maxRpcRequestsPerSecond: 10, // 100ms min interval
        rpcMaxRetries: 0,
        requireCometBft: false,
        insecureTestOnlyDisableCometBft: true,
        requireMptVerification: false,
        insecureTestOnlyDisableMpt: true
      });

      const startTimes: number[] = [];
      const t0 = Date.now();
      const results = await Promise.allSettled(
        Array.from({ length: 6 }, (_, i) =>
          (wt as any).callRpcWithRetry(async () => {
            startTimes.push(Date.now() - t0);
            if (i === 2) {
              throw new Error("Non-transient simulated RPC failure");
            }
            return i;
          }, `concurrent-${i}`)
        )
      );

      expect(results[2].status).to.equal("rejected");
      expect(results.filter((r) => r.status === "fulfilled")).to.have.lengthOf(5);
      expect(startTimes).to.have.lengthOf(6);
      // 6 calls at 100ms spacing must span at least ~450ms (5 intervals) rather than firing together
      expect(startTimes[5] - startTimes[0]).to.be.at.least(430);
      for (let i = 1; i < startTimes.length; i++) {
        expect(startTimes[i] - startTimes[i - 1]).to.be.at.least(70);
      }

      // Queue remains usable after failure and respects AbortSignal cleanly
      const ac = new AbortController();
      ac.abort();
      await expect(
        (wt as any).callRpcWithRetry(async () => "never", "aborted", ac.signal)
      ).to.be.rejectedWith(/aborted/i);

      const okAfter = await (wt as any).callRpcWithRetry(async () => 42, "post-abort");
      expect(okAfter).to.equal(42);
      wt.close();
    } finally {
      tmp.cleanup();
    }
  });

  it("13. Stage 5D.2: rebuilds all in-memory collections after mid-Phase-2 rollback and retries cleanly without duplicates", async function () {
    const chain = await buildSignedSyntheticChain({
      startHeight: 101,
      endHeight: 103,
      checkpointHeight: 100,
      depositBlock: 101,
      batchBlock: 102,
      withdrawalBlock: 103
    });
    const { provider } = makeInstrumentedProvider(chain, 103);
    const tmp = makeTempDb("oreveil-5d2-rollback-mem-");

    try {
      const wt = new OreVeilWatchtower({
        provider,
        settlerAddress: SETTLER,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        startBlock: 101,
        chunkSize: 5,
        feeVault: FEE_VAULT,
        dbPath: tmp.dbPath,
        cometClient: {
          getCommit: async (h) => chain.comet.buildCommit(h),
          getValidators: async () => chain.comet.validators
        },
        cosmosChainId: COSMOS_CHAIN_ID,
        trustedCheckpoint: chain.trustedCp
      });

      const origUpsert = (wt as any).upsertTrustedCheckpointInternal.bind(wt);
      (wt as any).upsertTrustedCheckpointInternal = () => {
        throw new Error("SIMULATED_PHASE2_COMMIT_FAILURE");
      };

      await expect(wt.syncAndVerifyFromChain()).to.be.rejectedWith(/SIMULATED_PHASE2_COMMIT_FAILURE/);

      const db = (wt as any).wtDb as DatabaseSync;
      expect((db.prepare(`SELECT COUNT(*) AS c FROM wt_batches`).get() as { c: number }).c).to.equal(0);
      expect((db.prepare(`SELECT COUNT(*) AS c FROM wt_finalized_deposits`).get() as { c: number }).c).to.equal(0);
      expect((db.prepare(`SELECT COUNT(*) AS c FROM wt_verified_blocks`).get() as { c: number }).c).to.equal(0);

      // Every mutable in-memory collection must match rolled-back SQLite state
      expect(wt.syncedBlock).to.equal(101);
      expect(wt.latestVerifiedBatchId).to.equal(0);
      expect(wt.integrityStatus).to.equal("INITIALIZING");
      expect(wt.batches.size).to.equal(0);
      expect(wt.divergentBatches).to.have.lengthOf(0);
      expect(wt.consumedFillNonces.size).to.equal(0);
      expect(wt.batchHistory.size).to.equal(0);
      expect(wt.pendingChallengeCandidates.size).to.equal(0);
      expect(wt.ledger.getBalance(TRADER_A, ASSET_B)).to.equal(0n);

      // Restore normal checkpoint write and retry on the SAME live instance
      (wt as any).upsertTrustedCheckpointInternal = origUpsert;
      const res = await wt.syncAndVerifyFromChain();
      expect(res.complete).to.be.true;
      expect(res.depositsIngested).to.equal(1);
      expect(res.batchesVerified).to.equal(1);
      expect(res.withdrawalsExecuted).to.equal(1);
      expect(wt.batches.size).to.equal(1);
      expect(wt.latestVerifiedBatchId).to.equal(1);
      expect(wt.integrityStatus).to.equal("HEALTHY_AND_VERIFIED");
      expect((db.prepare(`SELECT COUNT(*) AS c FROM wt_batches`).get() as { c: number }).c).to.equal(1);
      expect((db.prepare(`SELECT COUNT(*) AS c FROM wt_finalized_deposits`).get() as { c: number }).c).to.equal(1);
      wt.close();
    } finally {
      tmp.cleanup();
    }
  });

  it("14. Stage 5D.2: bounds backward historical anchoring with maxAnchorChunks/maxChunks and resumes cleanly", async function () {
    const chain = await buildSignedSyntheticChain({
      startHeight: 101,
      endHeight: 115,
      checkpointHeight: 112,
      depositBlock: 103,
      batchBlock: 114
    });
    const { provider } = makeInstrumentedProvider(chain, 115);
    const tmp = makeTempDb("oreveil-5d2-anchor-bound-");
    const progressEvents: WatchtowerChunkProgress[] = [];

    try {
      const wt = new OreVeilWatchtower({
        provider,
        settlerAddress: SETTLER,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        startBlock: 101,
        chunkSize: 4,
        feeVault: FEE_VAULT,
        dbPath: tmp.dbPath,
        cometClient: {
          getCommit: async (h) => chain.comet.buildCommit(h),
          getValidators: async () => chain.comet.validators
        },
        cosmosChainId: COSMOS_CHAIN_ID,
        trustedCheckpoint: chain.trustedCp,
        onChunkCommitted: (p) => progressEvents.push(p)
      });

      // 101..111 needs 3 backward chunks of size 4; cap at 2 chunks first
      const part1 = await wt.syncAndVerifyFromChain(undefined, undefined, { maxAnchorChunks: 2 });
      expect(part1.phase).to.equal("BACKWARD_ANCHORING");
      expect(part1.backwardChunksProcessed).to.equal(2);
      expect(part1.backwardBlocksAnchored).to.equal(8);
      expect(part1.forwardChunksProcessed).to.equal(0);
      expect(part1.complete).to.be.false;
      expect(wt.syncedBlock).to.equal(101);
      expect(wt.verificationAlgoVersion).to.equal(1);
      expect(progressEvents.every((p) => p.phase === "BACKWARD_ANCHORING")).to.be.true;

      // Second bounded run finishes remaining 1 backward chunk + forward chunks cleanly
      const part2 = await wt.syncAndVerifyFromChain();
      expect(part2.phase).to.equal("COMBINED");
      expect(part2.backwardChunksProcessed).to.equal(1);
      expect(part2.forwardChunksProcessed).to.equal(4);
      expect(part2.complete).to.be.true;
      expect(part2.depositsIngested).to.equal(1);
      expect(part2.batchesVerified).to.equal(1);
      expect(wt.syncedBlock).to.equal(115);
      expect(wt.verificationAlgoVersion).to.equal(2);
      expect(wt.integrityStatus).to.equal("HEALTHY_AND_VERIFIED");
      wt.close();

      const cliCfg = buildWatchtowerCliConfig({
        deploymentsDir: tmp.dir,
        provider,
        argv: ["--chunk-size", "200", "--max-chunks", "3", "--max-anchor-chunks=2"]
      });
      expect(cliCfg.chunkSize).to.equal(200);
      expect(cliCfg.maxChunksPerRun).to.equal(3);
      expect(cliCfg.maxAnchorChunksPerRun).to.equal(2);
    } finally {
      tmp.cleanup();
    }
  });

  it("15. Stage 5D.2: distinguishes verified height from chain-tip completeness in WatchtowerReport", async function () {
    const chain = await buildSignedSyntheticChain({
      startHeight: 101,
      endHeight: 110,
      checkpointHeight: 100,
      depositBlock: 102,
      batchBlock: 103
    });
    const { provider } = makeInstrumentedProvider(chain, 110);
    const tmp = makeTempDb("oreveil-5d2-health-scope-");

    try {
      const wt = new OreVeilWatchtower({
        provider,
        settlerAddress: SETTLER,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        startBlock: 101,
        chunkSize: 4,
        feeVault: FEE_VAULT,
        dbPath: tmp.dbPath,
        cometClient: {
          getCommit: async (h) => chain.comet.buildCommit(h),
          getValidators: async () => chain.comet.validators
        },
        cosmosChainId: COSMOS_CHAIN_ID,
        trustedCheckpoint: chain.trustedCp
      });

      // Partial sync of 1 chunk ([101..104]) while chain tip is #110
      const partial = await wt.syncAndVerifyFromChain(undefined, undefined, { maxChunks: 1 });
      expect(partial.complete).to.be.false;
      const partialReport = await wt.getWatchtowerReport();
      expect(partialReport.integrityStatus).to.equal("HEALTHY_AND_VERIFIED");
      expect(partialReport.verifiedHeight).to.equal(104);
      expect(partialReport.observedNetworkTip).to.equal(110);
      expect(partialReport.remainingLagBlocks).to.equal(6);
      expect(partialReport.syncComplete).to.be.false;
      expect(partialReport.verificationScope).to.equal("VERIFIED_THROUGH_SYNCED_BLOCK_BEHIND_TIP");

      // Complete sync to #110
      const done = await wt.syncAndVerifyFromChain();
      expect(done.complete).to.be.true;
      const fullReport = await wt.getWatchtowerReport();
      expect(fullReport.verifiedHeight).to.equal(110);
      expect(fullReport.observedNetworkTip).to.equal(110);
      expect(fullReport.remainingLagBlocks).to.equal(0);
      expect(fullReport.syncComplete).to.be.true;
      expect(fullReport.verificationScope).to.equal("HISTORY_VERIFIED_TO_TIP");
      expect(wt.verificationAlgoVersion).to.equal(2);
      wt.close();
    } finally {
      tmp.cleanup();
    }
  });

  describe("Stage 5D.5.2: Backward-anchoring conflict detection & atomic rollback", function () {
    async function expectRejectsAnchorConflict(fn: () => Promise<unknown>): Promise<void> {
      let errMsg = "";
      try {
        await fn();
      } catch (err) {
        errMsg = err instanceof Error ? err.message : String(err);
      }
      expect(errMsg).to.include("ANCHOR_HEADER_CONFLICT");
    }

    function openTestWatchtower(
      chain: Awaited<ReturnType<typeof buildSignedSyntheticChain>>,
      provider: Provider,
      dbPath: string
    ): OreVeilWatchtower {
      return new OreVeilWatchtower({
        provider,
        settlerAddress: SETTLER,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        startBlock: 101,
        chunkSize: 4,
        feeVault: FEE_VAULT,
        dbPath,
        cometClient: {
          getCommit: async (h) => chain.comet.buildCommit(h),
          getValidators: async () => chain.comet.validators
        },
        cosmosChainId: COSMOS_CHAIN_ID,
        trustedCheckpoint: chain.trustedCp
      });
    }

    it("16. inserts new historical headers at v2 and preserves identical existing v2 records", async function () {
      const chain = await buildSignedSyntheticChain({
        startHeight: 101,
        endHeight: 112,
        checkpointHeight: 110,
        depositBlock: 102,
        batchBlock: 111
      });
      const { provider } = makeInstrumentedProvider(chain, 112);
      const tmp = makeTempDb("oreveil-5d52-v2-insert-");

      try {
        // Initialize schema, then pre-seed an identical v2 row at #108 while #109 is absent
        const initWt = openTestWatchtower(chain, provider, tmp.dbPath);
        initWt.close();

        const b108 = chain.blocks.get(108)!;
        const db = new DatabaseSync(tmp.dbPath);
        db.prepare(
          `INSERT INTO wt_verified_blocks (chain_id, settler_address, block_number, block_hash, parent_hash, state_root, verified_algo_version)
           VALUES (?, ?, ?, ?, ?, ?, 2)`
        ).run(CHAIN_ID, SETTLER, 108, b108.hash.toLowerCase(), b108.parentHash.toLowerCase(), b108.stateRoot.toLowerCase());
        db.close();

        const wt = openTestWatchtower(chain, provider, tmp.dbPath);
        const res = await wt.syncAndVerifyFromChain(undefined, undefined, { maxAnchorChunks: 1 });
        expect(res.phase).to.equal("BACKWARD_ANCHORING");
        expect(res.backwardChunksProcessed).to.equal(1);

        const verifyDb = new DatabaseSync(tmp.dbPath, { readOnly: true });
        for (const h of [106, 107, 108, 109, 110]) {
          const row = verifyDb
            .prepare(`SELECT block_hash, parent_hash, state_root, verified_algo_version FROM wt_verified_blocks WHERE block_number = ?`)
            .get(h) as { block_hash: string; parent_hash: string; state_root: string; verified_algo_version: number };
          const expected = chain.blocks.get(h)!;
          expect(row.verified_algo_version).to.equal(2);
          expect(row.block_hash).to.equal(expected.hash.toLowerCase());
          expect(row.parent_hash).to.equal(expected.parentHash.toLowerCase());
          expect(row.state_root).to.equal(expected.stateRoot.toLowerCase());
        }
        verifyDb.close();
        wt.close();
      } finally {
        tmp.cleanup();
      }
    });

    it("17. preserves existing v1 records untouched without silent promotion to v2", async function () {
      const chain = await buildSignedSyntheticChain({
        startHeight: 101,
        endHeight: 112,
        checkpointHeight: 110,
        depositBlock: 102,
        batchBlock: 111
      });
      const { provider } = makeInstrumentedProvider(chain, 112);
      const tmp = makeTempDb("oreveil-5d52-v1-preserve-");

      try {
        const initWt = openTestWatchtower(chain, provider, tmp.dbPath);
        initWt.close();

        const b108 = chain.blocks.get(108)!;
        const db = new DatabaseSync(tmp.dbPath);
        db.prepare(
          `INSERT INTO wt_verified_blocks (chain_id, settler_address, block_number, block_hash, parent_hash, state_root, verified_algo_version)
           VALUES (?, ?, ?, ?, ?, ?, 1)`
        ).run(CHAIN_ID, SETTLER, 108, b108.hash.toLowerCase(), b108.parentHash.toLowerCase(), b108.stateRoot.toLowerCase());
        db.close();

        const wt = openTestWatchtower(chain, provider, tmp.dbPath);
        const res = await wt.syncAndVerifyFromChain(undefined, undefined, { maxAnchorChunks: 1 });
        expect(res.phase).to.equal("BACKWARD_ANCHORING");

        const verifyDb = new DatabaseSync(tmp.dbPath, { readOnly: true });
        const row108 = verifyDb
          .prepare(`SELECT verified_algo_version FROM wt_verified_blocks WHERE block_number = 108`)
          .get() as { verified_algo_version: number };
        const row109 = verifyDb
          .prepare(`SELECT verified_algo_version FROM wt_verified_blocks WHERE block_number = 109`)
          .get() as { verified_algo_version: number };
        expect(row108.verified_algo_version).to.equal(1);
        expect(row109.verified_algo_version).to.equal(2);
        verifyDb.close();
        wt.close();
      } finally {
        tmp.cleanup();
      }
    });

    it("18. rejects conflicting v2 block_hash, parent_hash, state_root, and malformed metadata with atomic rollback and resumes after repair", async function () {
      const chain = await buildSignedSyntheticChain({
        startHeight: 101,
        endHeight: 112,
        checkpointHeight: 110,
        depositBlock: 102,
        batchBlock: 111
      });
      const { provider } = makeInstrumentedProvider(chain, 112);
      const b108 = chain.blocks.get(108)!;

      const conflictCases: Array<{
        label: string;
        blockHash: string;
        parentHash: string;
        stateRoot: string | null;
        algoVersion: number | null;
      }> = [
        {
          label: "conflicting block_hash",
          blockHash: "0x" + "aa".repeat(32),
          parentHash: b108.parentHash.toLowerCase(),
          stateRoot: b108.stateRoot.toLowerCase(),
          algoVersion: 2
        },
        {
          label: "conflicting parent_hash",
          blockHash: b108.hash.toLowerCase(),
          parentHash: "0x" + "bb".repeat(32),
          stateRoot: b108.stateRoot.toLowerCase(),
          algoVersion: 2
        },
        {
          label: "conflicting state_root",
          blockHash: b108.hash.toLowerCase(),
          parentHash: b108.parentHash.toLowerCase(),
          stateRoot: "0x" + "cc".repeat(32),
          algoVersion: 2
        },
        {
          label: "zero verified_algo_version",
          blockHash: b108.hash.toLowerCase(),
          parentHash: b108.parentHash.toLowerCase(),
          stateRoot: b108.stateRoot.toLowerCase(),
          algoVersion: 0
        },
        {
          label: "negative verified_algo_version",
          blockHash: b108.hash.toLowerCase(),
          parentHash: b108.parentHash.toLowerCase(),
          stateRoot: b108.stateRoot.toLowerCase(),
          algoVersion: -1
        }
      ];

      for (const tc of conflictCases) {
        const tmp = makeTempDb("oreveil-5d52-conflict-");
        try {
          const initWt = openTestWatchtower(chain, provider, tmp.dbPath);
          initWt.close();

          const db = new DatabaseSync(tmp.dbPath);
          db.prepare(
            `INSERT INTO wt_verified_blocks (chain_id, settler_address, block_number, block_hash, parent_hash, state_root, verified_algo_version)
             VALUES (?, ?, ?, ?, ?, ?, ?)`
          ).run(CHAIN_ID, SETTLER, 108, tc.blockHash, tc.parentHash, tc.stateRoot, tc.algoVersion);
          db.close();

          const wt = openTestWatchtower(chain, provider, tmp.dbPath);
          await expectRejectsAnchorConflict(() =>
            wt.syncAndVerifyFromChain(undefined, undefined, { maxAnchorChunks: 1 })
          );
          wt.close();

          // Chunk [106..109] must have rolled back completely — zero partial inserts at 106, 107, or 109
          const verifyDb = new DatabaseSync(tmp.dbPath, { readOnly: true });
          const partialCount = (
            verifyDb
              .prepare(`SELECT COUNT(*) AS c FROM wt_verified_blocks WHERE block_number IN (106, 107, 109)`)
              .get() as { c: number }
          ).c;
          expect(partialCount, `partial chunk rows remained for ${tc.label}`).to.equal(0);
          verifyDb.close();
        } finally {
          tmp.cleanup();
        }
      }

      // Repair & resume: after deleting corrupted #108, anchoring and forward sync complete cleanly
      const tmpResume = makeTempDb("oreveil-5d52-resume-");
      try {
        const initWt = openTestWatchtower(chain, provider, tmpResume.dbPath);
        initWt.close();

        const db = new DatabaseSync(tmpResume.dbPath);
        db.prepare(
          `INSERT INTO wt_verified_blocks (chain_id, settler_address, block_number, block_hash, parent_hash, state_root, verified_algo_version)
           VALUES (?, ?, ?, ?, ?, ?, 2)`
        ).run(CHAIN_ID, SETTLER, 108, b108.hash.toLowerCase(), b108.parentHash.toLowerCase(), "0x" + "dd".repeat(32));
        db.close();

        const wtFail = openTestWatchtower(chain, provider, tmpResume.dbPath);
        await expectRejectsAnchorConflict(() =>
          wtFail.syncAndVerifyFromChain(undefined, undefined, { maxAnchorChunks: 1 })
        );
        wtFail.close();

        const repairDb = new DatabaseSync(tmpResume.dbPath);
        repairDb.prepare(`DELETE FROM wt_verified_blocks WHERE block_number = 108`).run();
        repairDb.close();

        const wtOk = openTestWatchtower(chain, provider, tmpResume.dbPath);
        const done = await wtOk.syncAndVerifyFromChain();
        expect(done.complete).to.be.true;
        expect(wtOk.syncedBlock).to.equal(112);
        expect(wtOk.integrityStatus).to.equal("HEALTHY_AND_VERIFIED");
        wtOk.close();
      } finally {
        tmpResume.cleanup();
      }
    });
  });

  describe("Stage 5D.8: Continuous Daemon, Concurrency Locks & Operational Health States", function () {
    it("19. startDaemon() never skips startBlock after partial BACKWARD_ANCHORING and catches newly produced blocks", async function () {
      const chain = await buildSignedSyntheticChain({
        startHeight: 101,
        endHeight: 112,
        checkpointHeight: 110,
        depositBlock: 101,
        batchBlock: 111
      });
      let tip = 111;
      const { provider } = makeInstrumentedProvider(chain, tip);
      const dynamicProvider = new Proxy(provider, {
        get(target, prop, receiver) {
          if (prop === "getBlockNumber") {
            return async () => tip;
          }
          return Reflect.get(target, prop, receiver);
        }
      });
      const tmp = makeTempDb("oreveil-5d8-daemon-noskip-");

      try {
        const wt = new OreVeilWatchtower({
          provider: dynamicProvider,
          settlerAddress: SETTLER,
          contractVersion: "V2_ACTIVE",
          chainId: CHAIN_ID,
          startBlock: 101,
          chunkSize: 4,
          maxChunksPerRun: 1,
          maxAnchorChunksPerRun: 1,
          pollIntervalMs: 25,
          feeVault: FEE_VAULT,
          dbPath: tmp.dbPath,
          cometClient: {
            getCommit: async (h) => chain.comet.buildCommit(h),
            getValidators: async () => chain.comet.validators
          },
          cosmosChainId: COSMOS_CHAIN_ID,
          trustedCheckpoint: chain.trustedCp
        });

        expect(wt.getNextForwardScanBlock()).to.equal(101);
        const ac = new AbortController();
        const daemonPromise = wt.startDaemon(25, ac.signal);

        // Wait until daemon finishes all backward chunks + forward sync up to #111, then produce #112
        const deadline1 = Date.now() + 10000;
        while (wt.syncedBlock < 111 && Date.now() < deadline1) {
          await new Promise((r) => setTimeout(r, 30));
        }
        expect(wt.syncedBlock).to.equal(111);

        tip = 112;
        const deadline2 = Date.now() + 5000;
        while (wt.syncedBlock < 112 && Date.now() < deadline2) {
          await new Promise((r) => setTimeout(r, 30));
        }
        ac.abort();
        await daemonPromise;

        expect(wt.syncedBlock).to.equal(112);
        expect(wt.getNextForwardScanBlock()).to.equal(113);
        expect(wt.integrityStatus).to.equal("HEALTHY_AND_VERIFIED");
        const db = new DatabaseSync(tmp.dbPath, { readOnly: true });
        const depCnt = (
          db.prepare(`SELECT COUNT(*) AS c FROM wt_finalized_deposits WHERE block_number = 101`).get() as { c: number }
        ).c;
        expect(depCnt).to.equal(1);
        db.close();
        wt.close();
      } finally {
        tmp.cleanup();
      }
    });

    it("20. enforces in-process sync mutex, live-process lock protection, and stale lock recovery", async function () {
      const chain = await buildSignedSyntheticChain({
        startHeight: 101,
        endHeight: 106,
        checkpointHeight: 100,
        depositBlock: 102,
        batchBlock: 103
      });
      const { provider } = makeInstrumentedProvider(chain, 106);
      let releaseSlow: (() => void) | null = null;
      const slowGate = new Promise<void>((resolve) => {
        releaseSlow = resolve;
      });
      let gated = true;
      const slowProvider = new Proxy(provider, {
        get(target, prop, receiver) {
          if (prop === "getBlockNumber") {
            return async () => {
              if (gated) {
                gated = false;
                await slowGate;
              }
              return 106;
            };
          }
          return Reflect.get(target, prop, receiver);
        }
      });
      const tmp = makeTempDb("oreveil-5d8-locks-");

      try {
        // Stale lock with dead PID is automatically recovered
        const lockPath = `${path.resolve(tmp.dbPath)}.lock`;
        fs.writeFileSync(
          lockPath,
          JSON.stringify({ pid: 999999, workerId: "dead-worker", acquiredAt: new Date().toISOString() }),
          "utf8"
        );

        const wt1 = new OreVeilWatchtower({
          provider: slowProvider,
          settlerAddress: SETTLER,
          contractVersion: "V2_ACTIVE",
          chainId: CHAIN_ID,
          startBlock: 101,
          chunkSize: 4,
          feeVault: FEE_VAULT,
          dbPath: tmp.dbPath,
          cometClient: {
            getCommit: async (h) => chain.comet.buildCommit(h),
            getValidators: async () => chain.comet.validators
          },
          cosmosChainId: COSMOS_CHAIN_ID,
          trustedCheckpoint: chain.trustedCp
        });

        const firstSync = wt1.syncAndVerifyFromChain();
        await new Promise((r) => setTimeout(r, 20));

        // Concurrent in-process call on same instance fails with WATCHTOWER_SYNC_IN_PROGRESS
        let inProcErr = "";
        try {
          await wt1.syncAndVerifyFromChain();
        } catch (err) {
          inProcErr = err instanceof Error ? err.message : String(err);
        }
        expect(inProcErr).to.include("WATCHTOWER_SYNC_IN_PROGRESS");

        // Second instance targeting same DB fails with WATCHTOWER_LOCK_HELD and does not delete wt1's lock
        const wt2 = new OreVeilWatchtower({
          provider,
          settlerAddress: SETTLER,
          contractVersion: "V2_ACTIVE",
          chainId: CHAIN_ID,
          startBlock: 101,
          chunkSize: 4,
          feeVault: FEE_VAULT,
          dbPath: tmp.dbPath,
          cometClient: {
            getCommit: async (h) => chain.comet.buildCommit(h),
            getValidators: async () => chain.comet.validators
          },
          cosmosChainId: COSMOS_CHAIN_ID,
          trustedCheckpoint: chain.trustedCp
        });
        let lockErr = "";
        try {
          await wt2.syncAndVerifyFromChain();
        } catch (err) {
          lockErr = err instanceof Error ? err.message : String(err);
        }
        expect(lockErr).to.include("WATCHTOWER_LOCK_HELD");
        expect(fs.existsSync(lockPath)).to.be.true;

        releaseSlow!();
        const done = await firstSync;
        expect(done.complete).to.be.true;
        expect(fs.existsSync(lockPath)).to.be.false;
        wt2.close();
        wt1.close();
      } finally {
        tmp.cleanup();
      }
    });

    it("21. reports BACKWARD_ANCHORING, INITIALIZING, CATCHING_UP, SYNCED, DEGRADED (RPC outage/stall/expiry), and recovery accurately", async function () {
      const chain = await buildSignedSyntheticChain({
        startHeight: 101,
        endHeight: 110,
        checkpointHeight: 104,
        depositBlock: 102,
        batchBlock: 103
      });
      let failTip = false;
      let currentTip = 110;
      const cpTimeMs = Date.parse(chain.trustedCp.signedHeader.signed_header.header.time);
      let fakeNow = cpTimeMs + 5_000;
      const { provider } = makeInstrumentedProvider(chain, 110);
      const flakyProvider = new Proxy(provider, {
        get(target, prop, receiver) {
          if (prop === "getBlockNumber") {
            return async () => {
              if (failTip) throw new Error("503 Service Unavailable");
              return currentTip;
            };
          }
          return Reflect.get(target, prop, receiver);
        }
      });
      const tmp = makeTempDb("oreveil-5d8-health-");

      try {
        const wt = new OreVeilWatchtower({
          provider: flakyProvider,
          settlerAddress: SETTLER,
          contractVersion: "V2_ACTIVE",
          chainId: CHAIN_ID,
          startBlock: 101,
          chunkSize: 4,
          stallThresholdMs: 30_000,
          degradedFailureThreshold: 1,
          maxLagBlocksAlert: 3,
          nowMs: () => fakeNow,
          feeVault: FEE_VAULT,
          dbPath: tmp.dbPath,
          cometClient: {
            getCommit: async (h) => chain.comet.buildCommit(h),
            getValidators: async () => chain.comet.validators
          },
          cosmosChainId: COSMOS_CHAIN_ID,
          trustedCheckpoint: chain.trustedCp
        });

        // Before anchoring: BACKWARD_ANCHORING
        const rInit = await wt.getWatchtowerReport();
        expect(rInit.operationalStatus).to.equal("BACKWARD_ANCHORING");
        expect(rInit.observedNetworkTip).to.equal(110);
        expect(rInit.syncComplete).to.be.false;

        // Complete anchoring without advancing into forward sync, then sync 1 forward chunk (#101..#104)
        await wt.syncAndVerifyFromChain(undefined, undefined, { maxAnchorChunks: 1, maxChunks: 1 });
        await wt.syncAndVerifyFromChain(undefined, undefined, { maxChunks: 1 });
        const rCatch = await wt.getWatchtowerReport();
        expect(rCatch.operationalStatus).to.equal("CATCHING_UP");
        expect(rCatch.remainingLagBlocks).to.equal(6);
        expect(rCatch.excessiveLag).to.be.true;
        expect(rCatch.syncComplete).to.be.false;

        // Finish forward sync to #110: SYNCED
        await wt.syncAndVerifyFromChain();
        const rSynced = await wt.getWatchtowerReport();
        expect(rSynced.operationalStatus).to.equal("SYNCED");
        expect(rSynced.observedNetworkTip).to.equal(110);
        expect(rSynced.remainingLagBlocks).to.equal(0);
        expect(rSynced.syncComplete).to.be.true;
        expect(rSynced.lastCometFinalizedHeight).to.equal(110);

        // RPC outage: must NEVER claim SYNCED or HISTORY_VERIFIED_TO_TIP; preserves lastObservedNetworkTip
        failTip = true;
        const rDegraded = await wt.getWatchtowerReport();
        expect(rDegraded.operationalStatus).to.equal("DEGRADED");
        expect(rDegraded.observedNetworkTip).to.be.null;
        expect(rDegraded.remainingLagBlocks).to.be.null;
        expect(rDegraded.lastObservedNetworkTip).to.equal(110);
        expect(rDegraded.lastObservedNetworkTipAt).to.be.a("string");
        expect(rDegraded.syncComplete).to.be.false;
        expect(rDegraded.verificationScope).to.equal("NETWORK_UNAVAILABLE");

        // Recovery after outage
        failTip = false;
        const rRecovered = await wt.getWatchtowerReport();
        expect(rRecovered.operationalStatus).to.equal("SYNCED");
        expect(rRecovered.consecutiveRpcFailures).to.equal(0);

        // Network stall detection when tip does not advance past stallThresholdMs
        fakeNow += 35_000;
        const rStalled = await wt.getWatchtowerReport();
        expect(rStalled.networkStalled).to.be.true;
        expect(rStalled.operationalStatus).to.equal("DEGRADED");

        // Checkpoint expiry detection
        fakeNow = wt.getTrustedCheckpoint()!.trustedTimeMs + wt.getTrustedCheckpoint()!.trustingPeriodMs + 1000;
        const rExpired = await wt.getWatchtowerReport();
        expect(rExpired.checkpointRemainingMs).to.be.lessThan(0);
        expect(rExpired.operationalStatus).to.equal("DEGRADED");

        wt.close();
      } finally {
        tmp.cleanup();
      }
    });

    it("22. wakes startDaemon() immediately on AbortSignal during long poll wait, releases lock, and validates CLI flags", async function () {
      const chain = await buildSignedSyntheticChain({
        startHeight: 101,
        endHeight: 103,
        checkpointHeight: 100,
        depositBlock: 102,
        batchBlock: 103
      });
      const { provider } = makeInstrumentedProvider(chain, 103);
      const tmp = makeTempDb("oreveil-5d8-shutdown-");

      try {
        const wt = new OreVeilWatchtower({
          provider,
          settlerAddress: SETTLER,
          contractVersion: "V2_ACTIVE",
          chainId: CHAIN_ID,
          startBlock: 101,
          chunkSize: 4,
          pollIntervalMs: 60_000,
          feeVault: FEE_VAULT,
          dbPath: tmp.dbPath,
          cometClient: {
            getCommit: async (h) => chain.comet.buildCommit(h),
            getValidators: async () => chain.comet.validators
          },
          cosmosChainId: COSMOS_CHAIN_ID,
          trustedCheckpoint: chain.trustedCp
        });

        const ac = new AbortController();
        const daemonPromise = wt.startDaemon(60_000, ac.signal);
        const waitStart = Date.now();
        while (wt.syncedBlock < 103 && Date.now() - waitStart < 5000) {
          await new Promise((r) => setTimeout(r, 25));
        }
        const abortAt = Date.now();
        ac.abort();
        await daemonPromise;
        expect(Date.now() - abortAt).to.be.lessThan(1000);
        expect(fs.existsSync(`${path.resolve(tmp.dbPath)}.lock`)).to.be.false;
        wt.close();

        const cfg = buildWatchtowerCliConfig({
          deploymentsDir: tmp.dir,
          provider,
          argv: [
            "--poll-interval",
            "5000",
            "--stall-threshold-ms=90000",
            "--degraded-threshold",
            "4",
            "--health-interval-ms",
            "30000",
            "--max-rpc-rps",
            "8"
          ]
        });
        expect(cfg.pollIntervalMs).to.equal(5000);
        expect(cfg.stallThresholdMs).to.equal(90000);
        expect(cfg.degradedFailureThreshold).to.equal(4);
        expect(cfg.healthReportIntervalMs).to.equal(30000);
        expect(cfg.maxRpcRequestsPerSecond).to.equal(8);

        expect(() =>
          buildWatchtowerCliConfig({
            deploymentsDir: tmp.dir,
            provider,
            argv: ["--poll-interval", "0"]
          })
        ).to.throw(/pollIntervalMs/);
        expect(() =>
          buildWatchtowerCliConfig({
            deploymentsDir: tmp.dir,
            provider,
            argv: ["--chunk-size", "abc"]
          })
        ).to.throw(/chunkSize/);
      } finally {
        tmp.cleanup();
      }
    });
  });

  describe("Stage 5D.10 Architecture A+: Batched JSON-RPC Block Retrieval", function () {
    it("23. fetches blocks via JSON-RPC batching, matches out-of-order IDs, and preserves full MPT + deposit/batch/withdrawal verification", async function () {
      const chain = await buildSignedSyntheticChain({
        startHeight: 101,
        endHeight: 112,
        checkpointHeight: 100,
        depositBlock: 102,
        batchBlock: 105,
        withdrawalBlock: 108
      });
      const { provider, counts } = makeInstrumentedProvider(chain, 112);
      const tmp = makeTempDb("oreveil-5d10-batch-ok-");
      let batchCalls = 0;

      try {
        const wt = new OreVeilWatchtower({
          provider,
          settlerAddress: SETTLER,
          contractVersion: "V2_ACTIVE",
          chainId: CHAIN_ID,
          startBlock: 101,
          chunkSize: 6,
          rpcBlockBatchSize: 3,
          feeVault: FEE_VAULT,
          dbPath: tmp.dbPath,
          cometClient: {
            getCommit: async (h) => chain.comet.buildCommit(h),
            getValidators: async () => chain.comet.validators
          },
          cosmosChainId: COSMOS_CHAIN_ID,
          trustedCheckpoint: chain.trustedCp,
          rpcBatchTransport: async (requests) => {
            batchCalls++;
            const items = await Promise.all(
              requests.map(async (req) => ({
                jsonrpc: "2.0",
                id: req.id,
                result: await (provider as any).send(req.method, req.params)
              }))
            );
            // Reverse order to prove ID-based matching rather than array-index matching
            return items.reverse();
          }
        });

        const res = await wt.syncAndVerifyFromChain();
        expect(res.complete).to.be.true;
        expect(res.depositsIngested).to.equal(1);
        expect(res.batchesVerified).to.equal(1);
        expect(res.withdrawalsExecuted).to.equal(1);
        expect(wt.syncedBlock).to.equal(112);
        expect(wt.latestVerifiedBatchId).to.equal(1);
        expect(wt.integrityStatus).to.equal("HEALTHY_AND_VERIFIED");
        expect(batchCalls).to.equal(4); // 12 blocks across 2 chunks of 6 with batchSize 3 => 4 batch calls
        expect(counts.eth_getBlockByNumber).to.equal(12);
        wt.close();
      } finally {
        tmp.cleanup();
      }
    });

    it("24. fails closed on missing/duplicate/unknown/mismatched/malformed batch responses, retries transient batch errors, respects AbortSignal, and validates CLI flags", async function () {
      const chain = await buildSignedSyntheticChain({
        startHeight: 101,
        endHeight: 104,
        checkpointHeight: 100,
        depositBlock: 102,
        batchBlock: 103
      });
      const { provider } = makeInstrumentedProvider(chain, 104);
      const tmp = makeTempDb("oreveil-5d10-batch-fail-");

      try {
        const mkWt = (
          rpcBatchTransport: (reqs: any[], sig?: AbortSignal) => Promise<any>,
          opts?: { rpcMaxRetries?: number }
        ) =>
          new OreVeilWatchtower({
            provider,
            settlerAddress: SETTLER,
            contractVersion: "V2_ACTIVE",
            chainId: CHAIN_ID,
            startBlock: 101,
            chunkSize: 4,
            rpcBlockBatchSize: 4,
            rpcMaxRetries: opts?.rpcMaxRetries ?? 0,
            rpcRetryBaseDelayMs: 5,
            feeVault: FEE_VAULT,
            dbPath: ":memory:",
            cometClient: {
              getCommit: async (h) => chain.comet.buildCommit(h),
              getValidators: async () => chain.comet.validators
            },
            cosmosChainId: COSMOS_CHAIN_ID,
            trustedCheckpoint: chain.trustedCp,
            rpcBatchTransport
          });

        const expectThrows = async (fn: () => Promise<unknown>, pattern: RegExp) => {
          let msg = "";
          try {
            await fn();
          } catch (err) {
            msg = err instanceof Error ? err.message : String(err);
          }
          expect(msg).to.match(pattern);
        };

        // Missing ID
        const wtMissing = mkWt(async (reqs) => {
          const r0 = await (provider as any).send(reqs[0].method, reqs[0].params);
          return [{ jsonrpc: "2.0", id: reqs[0].id, result: r0 }];
        });
        await expectThrows(() => wtMissing.fetchBlocksBatch([101, 102]), /RPC_BATCH_INCOMPLETE_RESPONSE/);
        wtMissing.close();

        // Duplicate ID
        const wtDup = mkWt(async (reqs) => {
          const r0 = await (provider as any).send(reqs[0].method, reqs[0].params);
          return [
            { jsonrpc: "2.0", id: reqs[0].id, result: r0 },
            { jsonrpc: "2.0", id: reqs[0].id, result: r0 }
          ];
        });
        await expectThrows(() => wtDup.fetchBlocksBatch([101, 102]), /RPC_BATCH_DUPLICATE_ID/);
        wtDup.close();

        // Unknown or non-number ID (reject boolean/string coercion)
        const wtUnknown = mkWt(async (reqs) => {
          const r0 = await (provider as any).send(reqs[0].method, reqs[0].params);
          return [{ jsonrpc: "2.0", id: 999, result: r0 }];
        });
        await expectThrows(() => wtUnknown.fetchBlocksBatch([101]), /RPC_BATCH_UNKNOWN_ID/);
        wtUnknown.close();

        const wtBoolId = mkWt(async (reqs) => {
          const r0 = await (provider as any).send(reqs[0].method, reqs[0].params);
          return [{ jsonrpc: "2.0", id: true, result: r0 }];
        });
        await expectThrows(() => wtBoolId.fetchBlocksBatch([101]), /RPC_BATCH_UNKNOWN_ID/);
        wtBoolId.close();

        const wtStrId = mkWt(async (reqs) => {
          const r0 = await (provider as any).send(reqs[0].method, reqs[0].params);
          return [{ jsonrpc: "2.0", id: "1", result: r0 }];
        });
        await expectThrows(() => wtStrId.fetchBlocksBatch([101]), /RPC_BATCH_UNKNOWN_ID/);
        wtStrId.close();

        // Block number mismatch
        const wtMismatch = mkWt(async (reqs) => {
          const rWrong = await (provider as any).send(reqs[0].method, ["0x" + (102).toString(16), true]);
          return [{ jsonrpc: "2.0", id: reqs[0].id, result: rWrong }];
        });
        await expectThrows(() => wtMismatch.fetchBlocksBatch([101]), /RPC_BATCH_BLOCK_MISMATCH/);
        wtMismatch.close();

        // Malformed non-array
        const wtMalformed = mkWt(async () => ({ jsonrpc: "2.0", id: 1, result: null }));
        await expectThrows(() => wtMalformed.fetchBlocksBatch([101]), /RPC_BATCH_MALFORMED/);
        wtMalformed.close();

        // Partial batch item error (non-transient)
        const wtItemErr = mkWt(async (reqs) => {
          const r0 = await (provider as any).send(reqs[0].method, reqs[0].params);
          return [
            { jsonrpc: "2.0", id: reqs[0].id, result: r0 },
            { jsonrpc: "2.0", id: reqs[1].id, error: { code: -32005, message: "missing trie node" } }
          ];
        });
        await expectThrows(() => wtItemErr.fetchBlocksBatch([101, 102]), /RPC_BATCH_ITEM_ERROR/);
        wtItemErr.close();

        // Transient error retry recovery
        let attempt = 0;
        const wtRetry = mkWt(
          async (reqs) => {
            attempt++;
            if (attempt < 3) {
              const e = new Error("503 Service Unavailable") as Error & { status?: number };
              e.status = 503;
              throw e;
            }
            return Promise.all(
              reqs.map(async (req) => ({
                jsonrpc: "2.0",
                id: req.id,
                result: await (provider as any).send(req.method, req.params)
              }))
            );
          },
          { rpcMaxRetries: 3 }
        );
        const recovered = await wtRetry.fetchBlocksBatch([101, 102]);
        expect(attempt).to.equal(3);
        expect(recovered.size).to.equal(2);
        wtRetry.close();

        // AbortSignal cancellation
        const ac = new AbortController();
        ac.abort();
        await expectThrows(() => wtRetry.fetchBlocksBatch([101, 102], ac.signal), /Watchtower sync aborted/);

        // Fallback to individual requests when no batch transport / HTTP URL is present
        const wtFallback = new OreVeilWatchtower({
          provider,
          settlerAddress: SETTLER,
          contractVersion: "V2_ACTIVE",
          chainId: CHAIN_ID,
          startBlock: 101,
          chunkSize: 4,
          rpcBlockBatchSize: 2,
          feeVault: FEE_VAULT,
          dbPath: tmp.dbPath,
          cometClient: {
            getCommit: async (h) => chain.comet.buildCommit(h),
            getValidators: async () => chain.comet.validators
          },
          cosmosChainId: COSMOS_CHAIN_ID,
          trustedCheckpoint: chain.trustedCp
        });
        const fbRes = await wtFallback.syncAndVerifyFromChain();
        expect(fbRes.complete).to.be.true;
        expect(wtFallback.syncedBlock).to.equal(104);
        wtFallback.close();

        // CLI validation for --rpc-batch-size
        const cliCfg = buildWatchtowerCliConfig({
          deploymentsDir: tmp.dir,
          provider,
          argv: ["--rpc-batch-size", "100"]
        });
        expect(cliCfg.rpcBlockBatchSize).to.equal(100);
        expect(() =>
          buildWatchtowerCliConfig({
            deploymentsDir: tmp.dir,
            provider,
            argv: ["--rpc-batch-size", "251"]
          })
        ).to.throw(/rpcBlockBatchSize/);
      } finally {
        tmp.cleanup();
      }
    });

    it("25. benchmarks batch sizes 50, 100, and 250 with full CometBFT + MPT verification enabled", async function () {
      const chain = await buildSignedSyntheticChain({
        startHeight: 101,
        endHeight: 600,
        checkpointHeight: 100,
        depositBlock: 150,
        batchBlock: 350
      });
      const results: Array<{ batchSize: number; httpBatchCalls: number; elapsedMs: number }> = [];

      for (const batchSize of [50, 100, 250]) {
        const { provider } = makeInstrumentedProvider(chain, 600);
        const tmp = makeTempDb(`oreveil-5d10-bench-${batchSize}-`);
        let httpBatchCalls = 0;

        try {
          const wt = new OreVeilWatchtower({
            provider,
            settlerAddress: SETTLER,
            contractVersion: "V2_ACTIVE",
            chainId: CHAIN_ID,
            startBlock: 101,
            chunkSize: 250,
            rpcBlockBatchSize: batchSize,
            feeVault: FEE_VAULT,
            dbPath: tmp.dbPath,
            cometClient: {
              getCommit: async (h) => chain.comet.buildCommit(h),
              getValidators: async () => chain.comet.validators
            },
            cosmosChainId: COSMOS_CHAIN_ID,
            trustedCheckpoint: chain.trustedCp,
            rpcBatchTransport: async (reqs) => {
              httpBatchCalls++;
              return Promise.all(
                reqs.map(async (req) => ({
                  jsonrpc: "2.0",
                  id: req.id,
                  result: await (provider as any).send(req.method, req.params)
                }))
              );
            }
          });

          const t0 = performance.now();
          const res = await wt.syncAndVerifyFromChain();
          const elapsedMs = Number((performance.now() - t0).toFixed(1));
          expect(res.complete).to.be.true;
          expect(res.depositsIngested).to.equal(1);
          expect(res.batchesVerified).to.equal(1);
          expect(wt.syncedBlock).to.equal(600);
          expect(wt.integrityStatus).to.equal("HEALTHY_AND_VERIFIED");
          results.push({ batchSize, httpBatchCalls, elapsedMs });
          wt.close();
        } finally {
          tmp.cleanup();
        }
      }

      console.log("[Architecture A+ Benchmark 500 blocks]", JSON.stringify(results));
      expect(results[0].httpBatchCalls).to.equal(10); // 500 / 50
      expect(results[1].httpBatchCalls).to.equal(6);  // 2 chunks * ceil(250 / 100) = 6
      expect(results[2].httpBatchCalls).to.equal(2);  // 500 / 250
    });
  });

  describe("Stage 5D.11: Persistent Watchtower Reliability & Continuous Catch-Up", function () {
    it("26. catches up to tip, polls new finalized blocks after SYNCED, shuts down gracefully, and resumes cleanly from persisted cursor", async function () {
      const chain = await buildSignedSyntheticChain({
        startHeight: 101,
        endHeight: 112,
        checkpointHeight: 100,
        depositBlock: 102,
        batchBlock: 105,
        withdrawalBlock: 108
      });
      let currentHead = 106;
      const tmp = makeTempDb("oreveil-5d11-persist-");

      const buildDynamicProvider = () => {
        const base = makeInstrumentedProvider(chain, 112).provider;
        const origSend = (base as any).send.bind(base);
        (base as any).getBlockNumber = async () => currentHead;
        (base as any).send = async (method: string, params: any[]) => {
          if (method === "eth_blockNumber") return "0x" + currentHead.toString(16);
          return origSend(method, params);
        };
        return base;
      };

      try {
        // Phase A: Start daemon at 101 -> catches up to 106 -> tip advances to 112 -> polls & syncs 107..112 -> graceful AbortSignal
        const provider1 = buildDynamicProvider();
        let batchCalls = 0;
        const wt1 = new OreVeilWatchtower({
          provider: provider1,
          settlerAddress: SETTLER,
          contractVersion: "V2_ACTIVE",
          chainId: CHAIN_ID,
          startBlock: 101,
          chunkSize: 3,
          maxChunksPerRun: 1,
          pollIntervalMs: 25,
          rpcBlockBatchSize: 2,
          feeVault: FEE_VAULT,
          dbPath: tmp.dbPath,
          cometClient: {
            getCommit: async (h) => chain.comet.buildCommit(h),
            getValidators: async () => chain.comet.validators
          },
          cosmosChainId: COSMOS_CHAIN_ID,
          trustedCheckpoint: chain.trustedCp,
          rpcBatchTransport: async (reqs) => {
            batchCalls++;
            return Promise.all(
              reqs.map(async (req) => ({
                jsonrpc: "2.0",
                id: req.id,
                result: await (provider1 as any).send(req.method, req.params)
              }))
            );
          }
        });

        const ac1 = new AbortController();
        const daemon1 = wt1.startDaemon(25, ac1.signal);
        const waitForSynced = async (wt: OreVeilWatchtower, target: number) => {
          const deadline = Date.now() + 8000;
          while (Date.now() < deadline) {
            if (wt.syncedBlock >= target) return;
            await new Promise((r) => setTimeout(r, 20));
          }
          throw new Error(`Timed out waiting for syncedBlock >= ${target} (got ${wt.syncedBlock})`);
        };

        await waitForSynced(wt1, 106);
        const midReport = await wt1.getWatchtowerReport();
        expect(midReport.operationalStatus).to.equal("SYNCED");
        expect(midReport.verifiedHeight).to.equal(106);

        // Advance network tip while daemon is running
        currentHead = 110;
        await waitForSynced(wt1, 110);
        ac1.abort();
        await daemon1;
        expect(wt1.syncedBlock).to.equal(110);
        expect(batchCalls).to.be.greaterThan(0);
        wt1.close();

        // Phase B: Restart a new worker on the same DB after tip advances to 112
        currentHead = 112;
        const provider2 = buildDynamicProvider();
        const wt2 = new OreVeilWatchtower({
          provider: provider2,
          settlerAddress: SETTLER,
          contractVersion: "V2_ACTIVE",
          chainId: CHAIN_ID,
          startBlock: 101,
          chunkSize: 3,
          pollIntervalMs: 25,
          rpcBlockBatchSize: 2,
          feeVault: FEE_VAULT,
          dbPath: tmp.dbPath,
          cometClient: {
            getCommit: async (h) => chain.comet.buildCommit(h),
            getValidators: async () => chain.comet.validators
          },
          cosmosChainId: COSMOS_CHAIN_ID,
          trustedCheckpoint: chain.trustedCp,
          rpcBatchTransport: async (reqs) =>
            Promise.all(
              reqs.map(async (req) => ({
                jsonrpc: "2.0",
                id: req.id,
                result: await (provider2 as any).send(req.method, req.params)
              }))
            )
        });

        expect(wt2.syncedBlock).to.equal(110);
        expect(wt2.getNextForwardScanBlock()).to.equal(111);
        const ac2 = new AbortController();
        const daemon2 = wt2.startDaemon(25, ac2.signal);
        await waitForSynced(wt2, 112);
        const finalReport = await wt2.getWatchtowerReport();
        expect(finalReport.operationalStatus).to.equal("SYNCED");
        expect(finalReport.integrityStatus).to.equal("HEALTHY_AND_VERIFIED");
        expect(finalReport.totalBatchesProcessed).to.equal(1);
        ac2.abort();
        await daemon2;
        wt2.close();
      } finally {
        tmp.cleanup();
      }
    });

    it("27. recovers from temporary CometBFT unavailability in daemon poll loop without skipping blocks and tracks totalRpcRetries", async function () {
      const chain = await buildSignedSyntheticChain({
        startHeight: 101,
        endHeight: 106,
        checkpointHeight: 100,
        depositBlock: 102,
        batchBlock: 104
      });
      let currentHead = 103;
      let cometDown = false;
      const tmp = makeTempDb("oreveil-5d11-comet-recover-");

      try {
        const { provider } = makeInstrumentedProvider(chain, 106);
        const origSend = (provider as any).send.bind(provider);
        (provider as any).getBlockNumber = async () => currentHead;
        (provider as any).send = async (method: string, params: any[]) => {
          if (method === "eth_blockNumber") return "0x" + currentHead.toString(16);
          return origSend(method, params);
        };

        const wt = new OreVeilWatchtower({
          provider,
          settlerAddress: SETTLER,
          contractVersion: "V2_ACTIVE",
          chainId: CHAIN_ID,
          startBlock: 101,
          chunkSize: 3,
          pollIntervalMs: 25,
          degradedFailureThreshold: 1,
          rpcMaxRetries: 1,
          rpcRetryBaseDelayMs: 5,
          rpcBlockBatchSize: 3,
          feeVault: FEE_VAULT,
          dbPath: tmp.dbPath,
          cometClient: {
            getCommit: async (h) => {
              if (cometDown) {
                const e = new Error("503 CometBFT temporarily unavailable") as Error & { status?: number };
                e.status = 503;
                throw e;
              }
              return chain.comet.buildCommit(h);
            },
            getValidators: async () => chain.comet.validators
          },
          cosmosChainId: COSMOS_CHAIN_ID,
          trustedCheckpoint: chain.trustedCp
        });

        const ac = new AbortController();
        const daemon = wt.startDaemon(25, ac.signal);

        const waitFor = async (cond: () => boolean) => {
          const deadline = Date.now() + 8000;
          while (Date.now() < deadline) {
            if (cond()) return;
            await new Promise((r) => setTimeout(r, 20));
          }
          throw new Error("Timed out waiting for condition");
        };

        try {
          await waitFor(() => wt.syncedBlock === 103);

          // Simulate CometBFT outage when tip advances
          cometDown = true;
          currentHead = 106;
          await waitFor(() => (wt as any).consecutiveSyncFailures >= 1);
          const degradedReport = await wt.getWatchtowerReport();
          expect(degradedReport.operationalStatus).to.equal("DEGRADED");
          expect(degradedReport.verifiedHeight).to.equal(103);
          expect(degradedReport.totalRpcRetries ?? 0).to.be.greaterThan(0);

          // Restore CometBFT and confirm recovery to SYNCED at 106
          cometDown = false;
          await waitFor(() => wt.syncedBlock === 106);
          const recoveredReport = await wt.getWatchtowerReport();
          expect(recoveredReport.operationalStatus).to.equal("SYNCED");
          expect(recoveredReport.integrityStatus).to.equal("HEALTHY_AND_VERIFIED");
          expect(recoveredReport.totalBatchesProcessed).to.equal(1);
        } finally {
          ac.abort();
          await daemon.catch(() => { });
          wt.close();
        }
      } finally {
        tmp.cleanup();
      }
    });

    it("28. verifies Batch 1 -> Batch 2 transition with strict CometBFT + Ethereum MPT + Architecture A+ batching enabled", async function () {
      const chain = await buildSignedSyntheticChain({
        startHeight: 101,
        endHeight: 112,
        checkpointHeight: 100,
        depositBlock: 102,
        batchBlock: 105,
        batch2Block: 109
      });
      const { provider } = makeInstrumentedProvider(chain, 112);
      const tmp = makeTempDb("oreveil-5d11-batch2-strict-");

      try {
        const wt = new OreVeilWatchtower({
          provider,
          settlerAddress: SETTLER,
          contractVersion: "V2_ACTIVE",
          chainId: CHAIN_ID,
          startBlock: 101,
          chunkSize: 6,
          rpcBlockBatchSize: 50,
          feeVault: FEE_VAULT,
          dbPath: tmp.dbPath,
          cometClient: {
            getCommit: async (h) => chain.comet.buildCommit(h),
            getValidators: async () => chain.comet.validators
          },
          cosmosChainId: COSMOS_CHAIN_ID,
          trustedCheckpoint: chain.trustedCp,
          rpcBatchTransport: async (reqs) =>
            Promise.all(
              reqs.map(async (req) => ({
                jsonrpc: "2.0",
                id: req.id,
                result: await (provider as any).send(req.method, req.params)
              }))
            )
        });

        const res = await wt.syncAndVerifyFromChain();
        expect(res.complete).to.be.true;
        expect(res.depositsIngested).to.equal(1);
        expect(res.batchesVerified).to.equal(2);
        expect(wt.latestVerifiedBatchId).to.equal(2);
        expect(wt.integrityStatus).to.equal("HEALTHY_AND_VERIFIED");
        expect(wt.divergentBatches.length).to.equal(0);
        wt.close();
      } finally {
        tmp.cleanup();
      }
    });

    it("29. encodes EIP-7702 (type 0x4) transactions with authorizationList (Diana #11018446 vector), verifies MPT root, and fails closed on tampering", async function () {
      const diana11018446Tx0 = {
        type: "0x4",
        chainId: "0x2648",
        nonce: "0x2e",
        maxPriorityFeePerGas: "0x0",
        maxFeePerGas: "0x19d81d9600",
        gas: "0x493e0",
        to: "0x688259af12f6326ae97f7fea444b5456c3f88f88",
        value: "0x0",
        input: "0x",
        accessList: [],
        authorizationList: [
          {
            chainId: "0x2648",
            address: "0x0000000000000000000000000000000000000000",
            nonce: "0x2f",
            yParity: "0x1",
            r: "0xc61c2262a9b0926b438f9dc9566e3c44fb7e9faacf16e0d6bbb0d1275f2699b2",
            s: "0x4562c40f34dc39025627678d8fe217f8e319e9494d6a0bf11250a12598774d80"
          }
        ],
        v: "0x0",
        yParity: "0x0",
        r: "0x68acf8f11ab4e6091305f73664e970e67e10e9c33ae89e7e9f7c2502090e8abf",
        s: "0x62be6a8ae3ce66fbc11c8f491ee9b86e97a291ac9268c8a97be9fc25c996ce38",
        hash: "0x0438d7a2ac41e2b49903e89793085d545329d613eb3cd075da5e2c6d7d6f81bd"
      };

      const enc = encodeRpcTxBytes(diana11018446Tx0);
      expect(enc.hash.toLowerCase()).to.equal(diana11018446Tx0.hash.toLowerCase());
      const computedRoot = computeEthereumMptRoot([
        { key: rlp.encode(uintToMinimalBeBytes(0)), val: enc.serialized }
      ]);
      expect(computedRoot.toLowerCase()).to.equal(
        "0x760bffbd1f7bd9e06425e16c4975c888837b9b120182c5cdbf8e8253c49ef97f"
      );

      // Tampered authorizationList must produce a different hash (fails closed)
      const tamperedAuth = encodeRpcTxBytes({
        ...diana11018446Tx0,
        authorizationList: [
          { ...diana11018446Tx0.authorizationList[0], nonce: "0x30" }
        ]
      });
      expect(tamperedAuth.hash.toLowerCase()).to.not.equal(diana11018446Tx0.hash.toLowerCase());

      // Malformed authorizationList entry throws fail-closed MPT error
      expect(() =>
        encodeRpcTxBytes({ ...diana11018446Tx0, authorizationList: [{}] })
      ).to.throw(/MPT_VERIFICATION_FAILED/);

      // Legacy (type 0) & EIP-1559 (type 2) continue to encode & match
      const signer = new ethers.Wallet(
        "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
      );
      const legacySigned = await signer.signTransaction({
        type: 0,
        nonce: 1,
        gasPrice: 1000000000n,
        gasLimit: 21000n,
        to: SETTLER,
        value: 0n,
        data: "0x",
        chainId: CHAIN_ID
      });
      const legacyParsed = ethers.Transaction.from(legacySigned);
      const legacyEnc = encodeRpcTxBytes({
        type: "0x0",
        nonce: "0x1",
        gasPrice: "0x3b9aca00",
        gas: "0x5208",
        to: SETTLER,
        value: "0x0",
        input: "0x",
        v: "0x" + ((CHAIN_ID * 2 + 35) + legacyParsed.signature!.yParity).toString(16),
        r: legacyParsed.signature!.r,
        s: legacyParsed.signature!.s,
        hash: legacyParsed.hash!
      });
      expect(legacyEnc.hash.toLowerCase()).to.equal(legacyParsed.hash!.toLowerCase());

      const eip1559Signed = await signer.signTransaction({
        type: 2,
        nonce: 2,
        maxPriorityFeePerGas: 1000000000n,
        maxFeePerGas: 2000000000n,
        gasLimit: 21000n,
        to: SETTLER,
        value: 0n,
        data: "0x",
        chainId: CHAIN_ID,
        accessList: []
      });
      const eip1559Parsed = ethers.Transaction.from(eip1559Signed);
      const eip1559Enc = encodeRpcTxBytes({
        type: "0x2",
        chainId: "0x" + CHAIN_ID.toString(16),
        nonce: "0x2",
        maxPriorityFeePerGas: "0x3b9aca00",
        maxFeePerGas: "0x77359400",
        gas: "0x5208",
        to: SETTLER,
        value: "0x0",
        input: "0x",
        accessList: [],
        v: "0x" + eip1559Parsed.signature!.yParity.toString(16),
        yParity: "0x" + eip1559Parsed.signature!.yParity.toString(16),
        r: eip1559Parsed.signature!.r,
        s: eip1559Parsed.signature!.s,
        hash: eip1559Parsed.hash!
      });
      expect(eip1559Enc.hash.toLowerCase()).to.equal(eip1559Parsed.hash!.toLowerCase());
    });
  });
});
