import { expect } from "chai";
import * as crypto from "crypto";
import * as fs from "fs";
import * as http from "http";
import * as os from "os";
import * as path from "path";
import { DatabaseSync } from "node:sqlite";
import { ethers } from "ethers";
import { pqKeyFromSeed, pqSign } from "@qorechain/qoresign";
import { createOreVeilUiServer, DIANA_CHAIN_ID, V2_SETTLER_ADDRESS } from "../../ui/server";
import {
  PortableSettlementReceipt,
  PQC_STATUS_PRECOMPILE,
  SETTLEMENT_RECEIPT_SCHEMA,
  verifySettlementReceiptOffline,
  verifySettlementReceiptOnChain
} from "../../scripts/lib/settlementReceipt";
import { CANONICAL_DA_VERSION, computeCanonicalDataHash, encodeBatchDA } from "../../sequencer/batchEncoding";
import { BatchSequencer } from "../../sequencer/batchSequencer";
import { computeWithdrawalLeaf, WithdrawalTree } from "../../scripts/lib/withdrawalTreePipeline";
import { encodeCanonicalVoteSignBytes, authenticateCometValidatorSet, computeCometBftHeaderHash } from "../../sequencer/depositIngestor";
import { OreVeilSettler__factory } from "../../typechain-types/factories/contracts/OreVeilSettler__factory";

const SETTLER_IFACE = OreVeilSettler__factory.createInterface();
const PQC_STATUS_IFACE = new ethers.Interface([
  "function pqcKeyStatus(address target) external view returns (bool registered, uint8 algorithmId, bytes pubkey, bool possessionProven)"
]);

function h32(label: string): string {
  return ethers.keccak256(ethers.toUtf8Bytes(label));
}

function createSignedTestReceipt(overrides?: Partial<PortableSettlementReceipt> & { batchId?: number }): {
  receipt: PortableSettlementReceipt;
  pkBytes: Uint8Array;
  skBytes: Uint8Array;
  settleCalldata: string;
} {
  const seed = crypto.createHash("sha256").update("oreveil-ui-server-test-seq").digest();
  const kp = pqKeyFromSeed(seed);
  const batchId = overrides?.batchId ?? 1;
  const chainId = overrides?.chainId ?? DIANA_CHAIN_ID;
  const settlerAddress = ethers.getAddress(overrides?.settlerAddress ?? V2_SETTLER_ADDRESS);
  const feeVault = ethers.getAddress(overrides?.feeVault ?? "0x7DE7d6CC73002f44A76334392555C9A4dDc0B561");
  const sequencerAddress = ethers.getAddress(
    overrides?.sequencerAddress ?? "0x" + "12".repeat(20)
  );
  const depositCutoffBlockNumber = overrides?.depositCutoffBlockNumber ?? 100;
  const depositCutoffBlockHash = overrides?.depositCutoffBlockHash ?? h32("cutoff-100");
  const postAccountCount = overrides?.postAccountCount ?? 2;
  const prevStateRoot = overrides?.prevStateRoot ?? h32(`prev-${batchId}`);
  const newStateRoot = overrides?.newStateRoot ?? h32(`state-${batchId}`);
  const withdrawalRoot = overrides?.withdrawalRoot ?? h32(`wd-${batchId}`);

  const daBytes = encodeBatchDA({
    version: CANONICAL_DA_VERSION,
    batchId: BigInt(batchId),
    epochId: BigInt(batchId),
    feeVault,
    depositCutoffBlockNumber: BigInt(depositCutoffBlockNumber),
    depositCutoffBlockHash,
    postAccountCount,
    markets: [],
    withdrawals: overrides?.withdrawalProof
      ? [
          {
            index: overrides.withdrawalProof.withdrawalIndex,
            recipient: overrides.withdrawalProof.recipient,
            asset: overrides.withdrawalProof.asset,
            amount: BigInt(overrides.withdrawalProof.amountWei)
          }
        ]
      : []
  });
  const dataHash = computeCanonicalDataHash(daBytes);

  const commitHash = BatchSequencer.computeCommitmentHash(
    chainId,
    settlerAddress,
    batchId,
    prevStateRoot,
    newStateRoot,
    withdrawalRoot,
    dataHash,
    feeVault,
    BigInt(depositCutoffBlockNumber),
    depositCutoffBlockHash,
    postAccountCount
  );
  const sigBytes = pqSign(kp.secretKey, ethers.getBytes(commitHash));
  const sigHex = ethers.hexlify(sigBytes);
  const daPayload = ethers.hexlify(daBytes);

  const receipt: PortableSettlementReceipt = {
    schemaVersion: SETTLEMENT_RECEIPT_SCHEMA,
    network: "qorechain-diana",
    chainId,
    settlerAddress,
    batchId,
    settleTxHash: h32(`settle-tx-${batchId}`),
    l1BlockNumber: 105,
    l1BlockHash: h32("blk-105"),
    prevStateRoot,
    newStateRoot,
    withdrawalRoot,
    dataHash,
    daPayload,
    mlDsaSignature: sigHex,
    sequencerAddress,
    sequencerPublicKey: ethers.hexlify(kp.publicKey),
    sequencerPublicKeyHash: ethers.keccak256(kp.publicKey),
    feeVault,
    depositCutoffBlockNumber,
    depositCutoffBlockHash,
    postAccountCount,
    challengeWindowSeconds: 60,
    generatedAt: "2026-12-01T00:00:00.000Z",
    ...overrides
  };

  const settleCalldata = SETTLER_IFACE.encodeFunctionData("settleBatch", [
    receipt.batchId,
    receipt.prevStateRoot,
    receipt.newStateRoot,
    receipt.withdrawalRoot,
    receipt.daPayload,
    receipt.mlDsaSignature
  ]);

  return { receipt, pkBytes: kp.publicKey, skBytes: kp.secretKey, settleCalldata };
}

interface MockL1State {
  chainId: number;
  snapshotBlockNumber: number;
  snapshotTimestamp: number;
  snapshotNull?: boolean;
  latestBatchId?: number;
  settlerCode: string;
  challenged: boolean;
  batchTimestamp: number;
  challengeWindow: number;
  sequencerStatus: number;
  sequencerAddress: string;
  sequencerPublicKey: string;
  pqcRegistered: boolean;
  pqcAlgorithmId: number;
  pqcPubKey: string;
  pqcPossessionProven: boolean;
  txTo: string | null;
  txData: string;
  txStatus: number;
  txBlockNumber: number;
  txBlockHash: string;
  emitBatchSettledLog: boolean;
  overrideFeeVault?: string;
  overrideCutoffBlock?: number;
  overridePostAccounts?: number;
  withdrawalExecuted?: boolean;
  withdrawalReceipt?: any;
  archivalAtBatchBlock?: {
    sequencerStatus: number;
    sequencerAddress: string;
    sequencerPublicKey: string;
    pqcRegistered: boolean;
    pqcAlgorithmId: number;
    pqcPubKey: string;
    pqcPossessionProven: boolean;
  } | "PRUNED";
  rotationLogs?: any[];
  unbondLogs?: any[];
  throwOnLatestBatchId?: boolean;
}

function makeMockL1Provider(receipt: PortableSettlementReceipt, settleCalldata: string, partial: Partial<MockL1State> = {}): ethers.Provider {
  const s: MockL1State = {
    chainId: receipt.chainId,
    snapshotBlockNumber: 200,
    snapshotTimestamp: 1800000200,
    settlerCode: "0x6080604052",
    challenged: false,
    batchTimestamp: 1800000000,
    challengeWindow: receipt.challengeWindowSeconds,
    sequencerStatus: 1,
    sequencerAddress: receipt.sequencerAddress,
    sequencerPublicKey: receipt.sequencerPublicKey,
    pqcRegistered: true,
    pqcAlgorithmId: 1,
    pqcPubKey: receipt.sequencerPublicKey,
    pqcPossessionProven: true,
    txTo: receipt.settlerAddress,
    txData: settleCalldata,
    txStatus: 1,
    txBlockNumber: receipt.l1BlockNumber,
    txBlockHash: receipt.l1BlockHash,
    emitBatchSettledLog: true,
    ...partial
  };

  const batchSettledLog = SETTLER_IFACE.encodeEventLog("BatchSettled", [
    receipt.batchId,
    receipt.prevStateRoot,
    receipt.newStateRoot,
    receipt.withdrawalRoot,
    receipt.dataHash
  ]);

  const mockProvider: Record<string, any> = {
    getNetwork: async () => ({ chainId: BigInt(s.chainId) }),
    getBlockNumber: async () => s.snapshotBlockNumber,
    getCode: async (addr: string) =>
      ethers.getAddress(addr).toLowerCase() === ethers.getAddress(receipt.settlerAddress).toLowerCase()
        ? s.settlerCode
        : "0x",
    getBlock: async (bn: number) => {
      if (bn === s.snapshotBlockNumber) {
        if (s.snapshotNull) return null;
        return { number: bn, hash: h32(`blk-${bn}`), timestamp: s.snapshotTimestamp };
      }
      if (bn === receipt.l1BlockNumber) {
        return { number: bn, hash: receipt.l1BlockHash, timestamp: s.batchTimestamp };
      }
      return null;
    },
    getLogs: async (filter: any) => {
      const topic0 = String(filter?.topics?.[0] ?? "").toLowerCase();
      const rotTopic = SETTLER_IFACE.getEvent("KeyRotationActivated")!.topicHash.toLowerCase();
      const unbondTopic = SETTLER_IFACE.getEvent("SequencerUnbondingInitiated")!.topicHash.toLowerCase();
      if (topic0 === rotTopic) return s.rotationLogs ?? [];
      if (topic0 === unbondTopic) return s.unbondLogs ?? [];
      return [];
    },
    getTransaction: async (hash: string) => {
      if (hash.toLowerCase() !== receipt.settleTxHash.toLowerCase()) return null;
      return { hash, to: s.txTo, data: s.txData, value: 0n };
    },
    getTransactionReceipt: async (hash: string) => {
      if (
        receipt.withdrawalProof?.withdrawalTxHash &&
        hash.toLowerCase() === receipt.withdrawalProof.withdrawalTxHash.toLowerCase()
      ) {
        return s.withdrawalReceipt ?? null;
      }
      if (hash.toLowerCase() !== receipt.settleTxHash.toLowerCase()) return null;
      return {
        transactionHash: hash,
        status: s.txStatus,
        blockNumber: s.txBlockNumber,
        blockHash: s.txBlockHash,
        logs: s.emitBatchSettledLog
          ? [{ address: receipt.settlerAddress, topics: batchSettledLog.topics, data: batchSettledLog.data, index: 0 }]
          : []
      };
    },
    call: async (tx: { to?: string; data?: string; blockTag?: number | string }) => {
      const to = ethers.getAddress(String(tx.to)).toLowerCase();
      const data = String(tx.data || "0x");
      const isHistBlock =
        tx.blockTag !== undefined && Number(tx.blockTag) === receipt.l1BlockNumber;
      if (isHistBlock && s.archivalAtBatchBlock === "PRUNED") {
        throw new Error("missing trie node: historical state pruned");
      }
      if (to === PQC_STATUS_PRECOMPILE.toLowerCase()) {
        if (isHistBlock && s.archivalAtBatchBlock && s.archivalAtBatchBlock !== "PRUNED") {
          return PQC_STATUS_IFACE.encodeFunctionResult("pqcKeyStatus", [
            s.archivalAtBatchBlock.pqcRegistered,
            s.archivalAtBatchBlock.pqcAlgorithmId,
            s.archivalAtBatchBlock.pqcPubKey,
            s.archivalAtBatchBlock.pqcPossessionProven
          ]);
        }
        return PQC_STATUS_IFACE.encodeFunctionResult("pqcKeyStatus", [
          s.pqcRegistered,
          s.pqcAlgorithmId,
          s.pqcPubKey,
          s.pqcPossessionProven
        ]);
      }
      const parsed = SETTLER_IFACE.parseTransaction({ data });
      if (!parsed) throw new Error(`Unsupported mock call selector: ${data.slice(0, 10)}`);
      switch (parsed.name) {
        case "latestBatchId":
          if (s.throwOnLatestBatchId) throw new Error("SENSITIVE_DB_INTERNAL_RPC_SECRET_TOKEN_XYZ");
          return SETTLER_IFACE.encodeFunctionResult("latestBatchId", [s.latestBatchId ?? receipt.batchId]);
        case "batchStateRoots":
          return SETTLER_IFACE.encodeFunctionResult("batchStateRoots", [receipt.newStateRoot]);
        case "batchPrevStateRoots":
          return SETTLER_IFACE.encodeFunctionResult("batchPrevStateRoots", [receipt.prevStateRoot]);
        case "batchWithdrawalRoots":
          return SETTLER_IFACE.encodeFunctionResult("batchWithdrawalRoots", [receipt.withdrawalRoot]);
        case "batchDataHashes":
          return SETTLER_IFACE.encodeFunctionResult("batchDataHashes", [receipt.dataHash]);
        case "batchFeeVaults":
          return SETTLER_IFACE.encodeFunctionResult("batchFeeVaults", [s.overrideFeeVault ?? receipt.feeVault]);
        case "batchDepositCutoffBlocks":
          return SETTLER_IFACE.encodeFunctionResult("batchDepositCutoffBlocks", [
            s.overrideCutoffBlock ?? receipt.depositCutoffBlockNumber
          ]);
        case "batchDepositCutoffHashes":
          return SETTLER_IFACE.encodeFunctionResult("batchDepositCutoffHashes", [receipt.depositCutoffBlockHash]);
        case "batchPostAccountCounts":
          return SETTLER_IFACE.encodeFunctionResult("batchPostAccountCounts", [
            s.overridePostAccounts ?? receipt.postAccountCount
          ]);
        case "batchTimestamps":
          return SETTLER_IFACE.encodeFunctionResult("batchTimestamps", [s.batchTimestamp]);
        case "batchChallenged":
          return SETTLER_IFACE.encodeFunctionResult("batchChallenged", [s.challenged]);
        case "challengeWindow":
          return SETTLER_IFACE.encodeFunctionResult("challengeWindow", [s.challengeWindow]);
        case "executedWithdrawals":
          return SETTLER_IFACE.encodeFunctionResult("executedWithdrawals", [Boolean(s.withdrawalExecuted)]);
        case "sequencerAddress":
          if (isHistBlock && s.archivalAtBatchBlock && s.archivalAtBatchBlock !== "PRUNED") {
            return SETTLER_IFACE.encodeFunctionResult("sequencerAddress", [s.archivalAtBatchBlock.sequencerAddress]);
          }
          return SETTLER_IFACE.encodeFunctionResult("sequencerAddress", [s.sequencerAddress]);
        case "sequencerStatus":
          if (isHistBlock && s.archivalAtBatchBlock && s.archivalAtBatchBlock !== "PRUNED") {
            return SETTLER_IFACE.encodeFunctionResult("sequencerStatus", [s.archivalAtBatchBlock.sequencerStatus]);
          }
          return SETTLER_IFACE.encodeFunctionResult("sequencerStatus", [s.sequencerStatus]);
        case "sequencerPublicKey":
          if (isHistBlock && s.archivalAtBatchBlock && s.archivalAtBatchBlock !== "PRUNED") {
            return SETTLER_IFACE.encodeFunctionResult("sequencerPublicKey", [s.archivalAtBatchBlock.sequencerPublicKey]);
          }
          return SETTLER_IFACE.encodeFunctionResult("sequencerPublicKey", [s.sequencerPublicKey]);
        default:
          throw new Error(`Unhandled mock function ${parsed.name}`);
      }
    }
  };
  return mockProvider as unknown as ethers.Provider;
}

function createTempWatchtowerDb(
  dbPath: string,
  opts: {
    includeAlgoCol?: boolean;
    algoVersion?: number;
    includeCheckpoint?: boolean;
    integrityStatus?: string;
    syncedBlock?: number;
    updatedAt?: string;
    batchesCount?: number;
    batchesInTable?: number;
    batchRootOverride?: Record<number, string>;
    depositsCount?: number;
    withdrawalsCount?: number;
    withdrawalsExecuted?: number;
    fraudAlerts?: Array<{ batchId: number; alertType: string; reason: string; resolved?: number }>;
    isSolvent?: boolean;
    multiAssetInsolvent?: boolean;
    settlerOverride?: string;
    chainIdOverride?: number;
  }
): void {
  const db = new DatabaseSync(dbPath);
  try {
    const algoColDef = opts.includeAlgoCol === false ? "" : "verification_algo_version INTEGER NOT NULL DEFAULT 2,";
    db.exec(`
      CREATE TABLE wt_sync_state (
        chain_id                 INTEGER NOT NULL,
        settler_address          TEXT NOT NULL,
        synced_block             INTEGER NOT NULL,
        last_verified_batch_id   INTEGER NOT NULL,
        last_verified_cutoff     INTEGER NOT NULL,
        last_verified_root       TEXT NOT NULL,
        integrity_status         TEXT NOT NULL,
        ${algoColDef}
        updated_at               TEXT NOT NULL,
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
      CREATE TABLE wt_batches (
        chain_id INTEGER NOT NULL, settler_address TEXT NOT NULL,
        batch_id INTEGER NOT NULL, prev_state_root TEXT NOT NULL,
        new_state_root TEXT NOT NULL, withdrawal_root TEXT NOT NULL,
        data_hash TEXT NOT NULL, prev_cutoff_block INTEGER NOT NULL,
        deposit_cutoff_block INTEGER NOT NULL, block_number INTEGER NOT NULL,
        transaction_hash TEXT NOT NULL, log_index INTEGER NOT NULL,
        da_payload_hex TEXT NOT NULL,
        PRIMARY KEY (chain_id, settler_address, batch_id)
      );
      CREATE TABLE wt_pending_withdrawals (
        chain_id INTEGER NOT NULL, settler_address TEXT NOT NULL,
        batch_id INTEGER NOT NULL, withdrawal_index INTEGER NOT NULL,
        recipient TEXT NOT NULL, asset_address TEXT NOT NULL,
        amount_wei TEXT NOT NULL, status TEXT NOT NULL,
        executed_tx_hash TEXT, executed_block INTEGER, executed_block_hash TEXT,
        PRIMARY KEY (chain_id, settler_address, batch_id, withdrawal_index)
      );
      CREATE TABLE wt_fraud_alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        chain_id INTEGER NOT NULL, settler_address TEXT NOT NULL,
        batch_id INTEGER NOT NULL, block_number INTEGER NOT NULL,
        transaction_hash TEXT NOT NULL, on_chain_state_root TEXT NOT NULL,
        expected_state_root TEXT NOT NULL, reason TEXT NOT NULL,
        timestamp TEXT NOT NULL
      );
      CREATE TABLE wt_solvency_checks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        chain_id INTEGER NOT NULL, settler_address TEXT NOT NULL,
        batch_id INTEGER NOT NULL, block_number INTEGER NOT NULL,
        block_hash TEXT NOT NULL, asset_address TEXT NOT NULL,
        token_decimals INTEGER NOT NULL, vault_balance_wei TEXT NOT NULL,
        user_liabilities_wei TEXT NOT NULL, fee_liabilities_wei TEXT NOT NULL,
        pending_withdrawals_wei TEXT NOT NULL, sequencer_bond_wei TEXT NOT NULL,
        passed INTEGER NOT NULL, created_at TEXT NOT NULL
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
        trusted_time_iso TEXT NOT NULL, trusted_block_hash TEXT NOT NULL,
        trusted_validators_hash TEXT NOT NULL, trusted_next_validators_hash TEXT NOT NULL,
        trusted_signed_header_json TEXT NOT NULL, trusted_validators_json TEXT NOT NULL,
        trusting_period_ms INTEGER NOT NULL, trust_level_numerator INTEGER NOT NULL,
        trust_level_denominator INTEGER NOT NULL, updated_at TEXT NOT NULL,
        PRIMARY KEY (chain_id, settler_address)
      );
    `);

    const syncedBlock = opts.syncedBlock ?? 10863250;
    const updatedAt = opts.updatedAt ?? "2026-12-01T00:00:00.000Z";
    const chainId = opts.chainIdOverride ?? DIANA_CHAIN_ID;
    const settlerLower = (opts.settlerOverride ?? V2_SETTLER_ADDRESS).toLowerCase();
    const batchesCount = opts.batchesCount ?? 0;
    const batchesInTable = opts.batchesInTable ?? batchesCount;

    if (opts.includeAlgoCol === false) {
      db.prepare(
        `INSERT INTO wt_sync_state (
           chain_id, settler_address, synced_block, last_verified_batch_id,
           last_verified_cutoff, last_verified_root, integrity_status, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        chainId,
        settlerLower,
        syncedBlock,
        batchesCount,
        syncedBlock - 1,
        h32("root"),
        opts.integrityStatus ?? "INITIALIZING",
        updatedAt
      );
    } else {
      db.prepare(
        `INSERT INTO wt_sync_state (
           chain_id, settler_address, synced_block, last_verified_batch_id,
           last_verified_cutoff, last_verified_root, integrity_status, verification_algo_version, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        chainId,
        settlerLower,
        syncedBlock,
        batchesCount,
        syncedBlock - 1,
        h32("root"),
        opts.integrityStatus ?? "HEALTHY_AND_VERIFIED",
        opts.algoVersion ?? 2,
        updatedAt
      );
    }

    const shouldInsertCheckpoint =
      opts.includeCheckpoint ?? (opts.includeAlgoCol !== false && (opts.algoVersion ?? 2) >= 2);
    if (shouldInsertCheckpoint) {
      db.prepare(
        `INSERT INTO wt_trusted_checkpoint VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        chainId,
        settlerLower,
        "qorechain-diana",
        syncedBlock,
        updatedAt,
        h32("cp-blk"),
        h32("cp-vals"),
        h32("cp-next-vals"),
        "{}",
        "[]",
        86_400_000,
        1,
        3,
        updatedAt
      );
    }

    const deposits = opts.depositsCount ?? 0;
    for (let i = 0; i < deposits; i++) {
      db.prepare(
        `INSERT INTO wt_finalized_deposits VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        chainId,
        settlerLower,
        h32(`dep-${i}`),
        0,
        10863000 + i,
        h32(`blk-dep-${i}`),
        ethers.ZeroAddress,
        ethers.ZeroAddress,
        "1000",
        1
      );
    }
    for (let b = 1; b <= batchesInTable; b++) {
      db.prepare(
        `INSERT INTO wt_batches VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        chainId,
        settlerLower,
        b,
        ethers.ZeroHash,
        opts.batchRootOverride?.[b] ?? h32(`sr-${b}`),
        h32(`wr-${b}`),
        h32(`dh-${b}`),
        10863000 + b - 1,
        10863000 + b,
        10863010 + b,
        h32(`txb-${b}`),
        0,
        "0x00"
      );
      db.prepare(`INSERT INTO wt_verified_blocks VALUES (?, ?, ?, ?, ?, ?)`).run(
        chainId,
        settlerLower,
        10863000 + b,
        h32(`vb-${b}`),
        h32(`vbp-${b}`),
        h32(`vsr-${b}`)
      );
    }
    const wTotal = opts.withdrawalsCount ?? 0;
    const wExec = opts.withdrawalsExecuted ?? 0;
    for (let w = 0; w < wTotal; w++) {
      db.prepare(
        `INSERT INTO wt_pending_withdrawals VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        chainId,
        settlerLower,
        1,
        w,
        ethers.ZeroAddress,
        ethers.ZeroAddress,
        "100",
        w < wExec ? "EXECUTED" : "PENDING",
        w < wExec ? h32(`wtx-${w}`) : null,
        w < wExec ? 10863020 + w : null,
        w < wExec ? h32(`wblk-${w}`) : null
      );
    }
    for (const a of opts.fraudAlerts ?? []) {
      db.prepare(
        `INSERT INTO wt_fraud_alerts (chain_id, settler_address, batch_id, block_number, transaction_hash, on_chain_state_root, expected_state_root, reason, timestamp)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        chainId,
        settlerLower,
        a.batchId,
        syncedBlock,
        h32(`ftx-${a.batchId}`),
        h32(`onsr-${a.batchId}`),
        h32(`exsr-${a.batchId}`),
        a.reason,
        updatedAt
      );
    }
    if (opts.multiAssetInsolvent) {
      db.prepare(
        `INSERT INTO wt_solvency_checks (
           chain_id, settler_address, batch_id, block_number, block_hash, asset_address,
           token_decimals, vault_balance_wei, user_liabilities_wei, fee_liabilities_wei,
           pending_withdrawals_wei, sequencer_bond_wei, passed, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        chainId,
        settlerLower,
        batchesCount,
        syncedBlock,
        h32("solv-blk-a"),
        "0x" + "aa".repeat(20),
        18,
        "500",
        "1200",
        "0",
        "0",
        "0",
        0,
        updatedAt
      );
      db.prepare(
        `INSERT INTO wt_solvency_checks (
           chain_id, settler_address, batch_id, block_number, block_hash, asset_address,
           token_decimals, vault_balance_wei, user_liabilities_wei, fee_liabilities_wei,
           pending_withdrawals_wei, sequencer_bond_wei, passed, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        chainId,
        settlerLower,
        batchesCount,
        syncedBlock,
        h32("solv-blk-b"),
        ethers.ZeroAddress,
        18,
        "1000",
        "900",
        "0",
        "0",
        "10000",
        1,
        updatedAt
      );
    } else if (opts.isSolvent !== undefined) {
      db.prepare(
        `INSERT INTO wt_solvency_checks (
           chain_id, settler_address, batch_id, block_number, block_hash, asset_address,
           token_decimals, vault_balance_wei, user_liabilities_wei, fee_liabilities_wei,
           pending_withdrawals_wei, sequencer_bond_wei, passed, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      ).run(
        chainId,
        settlerLower,
        batchesCount,
        syncedBlock,
        h32("solv-blk"),
        ethers.ZeroAddress,
        18,
        "1000",
        opts.isSolvent ? "900" : "1200",
        "0",
        "0",
        "10000",
        opts.isSolvent ? 1 : 0,
        updatedAt
      );
    }
  } finally {
    db.close();
  }
}

async function httpRequestJson(
  port: number,
  method: string,
  reqPath: string,
  rawBody?: string
): Promise<{ status: number; body: any; headers: http.IncomingHttpHeaders }> {
  return await new Promise((resolve, reject) => {
    const req = http.request(
      {
        host: "127.0.0.1",
        port,
        method,
        path: reqPath,
        headers:
          rawBody !== undefined
            ? {
                "Content-Type": "application/json",
                "Content-Length": Buffer.byteLength(rawBody)
              }
            : undefined
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let parsed: any = text;
          try {
            parsed = JSON.parse(text);
          } catch {
            // keep text
          }
          resolve({ status: res.statusCode ?? 0, body: parsed, headers: res.headers });
              });
      }
    );
    req.on("error", reject);
    if (rawBody !== undefined) {
      req.write(rawBody);
    }
    req.end();
  });
}

describe("Stage 5B: UI Server Watchtower Integrity & Receipt Verifier Correctness (Zero Live RPC)", function () {
  this.timeout(60000);

  const mockFetchJson = async (url: string) => {
    if (url.endsWith("/status")) {
      return {
        result: {
          node_info: { network: "qorechain-diana" },
          sync_info: {
            latest_block_height: "10863260",
            latest_block_hash: "AA".repeat(32),
            latest_block_time: "2026-12-01T00:00:05Z",
            catching_up: false
          }
        }
      };
    }
    return { found: false };
  };

  let tempDirs: string[] = [];

  function makeTempDir(): string {
    const d = fs.mkdtempSync(path.join(os.tmpdir(), "oreveil-ui-5b-"));
    tempDirs.push(d);
    return d;
  }

  afterEach(() => {
    for (const d of tempDirs) {
      fs.rmSync(d, { recursive: true, force: true });
    }
    tempDirs = [];
  });

  async function withServer(
    opts: Parameters<typeof createOreVeilUiServer>[0],
    fn: (port: number) => Promise<void>
  ): Promise<void> {
    const server = createOreVeilUiServer({
      host: "127.0.0.1",
      port: 0,
      fetchJson: mockFetchJson,
      ...opts
          });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const addr = server.address();
    if (!addr || typeof addr === "string") {
      throw new Error("Expected ephemeral numeric server port");
    }
    try {
      await fn(addr.port);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  }

  describe("1. Watchtower API SQLite Integrity & Read-Only Safety", () => {
    it("returns UNAVAILABLE when Watchtower SQLite DB is missing (never fabricated counts)", async () => {
      const dir = makeTempDir();
      await withServer(
        {
          deploymentsDir: dir,
          watchtowerDbPath: path.join(dir, "missing-watchtower.db")
        },
        async (port) => {
          const res = await httpRequestJson(port, "GET", "/api/watchtower");
          expect(res.status).to.equal(200);
          expect(res.body.publicVerification.dbAvailable).to.equal(false);
          expect(res.body.publicVerification.integrityStatus).to.equal("UNAVAILABLE");
          expect(res.body.publicVerification.lastVerifiedAuditSummary).to.be.null;
          expect(fs.existsSync(path.join(dir, "missing-watchtower.db"))).to.be.false;
        }
      );
          });

    it("reads an INITIALIZING Watchtower DB strictly read-only without mutation and reports real INITIALIZING state", async () => {
      const dir = makeTempDir();
      const initDbPath = path.join(dir, "wt-initializing.db");
      createTempWatchtowerDb(initDbPath, {
        includeAlgoCol: false,
        integrityStatus: "INITIALIZING",
        syncedBlock: 10845300,
        batchesCount: 0,
        depositsCount: 0,
        includeCheckpoint: false
      });
      const beforeStat = fs.statSync(initDbPath);
      await withServer(
        {
          deploymentsDir: dir,
          watchtowerDbPath: initDbPath
        },
        async (port) => {
          const res = await httpRequestJson(port, "GET", "/api/watchtower");
          expect(res.status).to.equal(200);
          expect(res.body.publicVerification.dbAvailable).to.equal(true);
          expect(res.body.publicVerification.integrityStatus).to.equal("INITIALIZING");
          const summary = res.body.publicVerification.lastVerifiedAuditSummary;
          expect(summary.batchesVerified).to.equal(0);
          expect(summary.depositsIngested).to.equal(0);
          expect(summary.requiresReverification).to.equal(true);
          expect(summary.continuityValid).to.equal(false);
        }
      );
      const afterStat = fs.statSync(initDbPath);
      expect(afterStat.size).to.equal(beforeStat.size);
      expect(afterStat.mtimeMs).to.equal(beforeStat.mtimeMs);
    });

    it("returns HEALTHY_AND_VERIFIED with real counts for fresh v2 Watchtower DB", async () => {
      const dir = makeTempDir();
      const dbPath = path.join(dir, "wt-v2.db");
      const fixedNow = Date.parse("2026-12-01T00:00:10.000Z");
      createTempWatchtowerDb(dbPath, {
        includeAlgoCol: true,
        algoVersion: 2,
        integrityStatus: "HEALTHY_AND_VERIFIED",
        syncedBlock: 10863250,
        updatedAt: "2026-12-01T00:00:00.000Z",
        depositsCount: 4,
        batchesCount: 3,
        withdrawalsCount: 2,
        withdrawalsExecuted: 1,
        isSolvent: true
            });
      await withServer(
        {
          deploymentsDir: dir,
          watchtowerDbPath: dbPath,
          nowMs: () => fixedNow
        },
        async (port) => {
          const res = await httpRequestJson(port, "GET", "/api/watchtower");
          expect(res.status).to.equal(200);
          expect(res.body.publicVerification.integrityStatus).to.equal("HEALTHY_AND_VERIFIED");
          const summary = res.body.publicVerification.lastVerifiedAuditSummary;
          expect(summary.depositsIngested).to.equal(4);
          expect(summary.batchesVerified).to.equal(3);
          expect(summary.withdrawalsTracked).to.equal(2);
          expect(summary.withdrawalsExecuted).to.equal(1);
          expect(summary.blockRange).to.equal("#10863001..#10863003");
          expect(summary.continuityValid).to.equal(true);
          expect(summary.requiresReverification).to.equal(false);
        }
      );
          });

    it("marks legacy pre-Header.Hash HEALTHY_AND_VERIFIED DB as AUTHENTICATION_INCOMPLETE requiring re-verification", async () => {
      const dir = makeTempDir();
      const dbPath = path.join(dir, "wt-legacy.db");
      const fixedNow = Date.parse("2026-12-01T00:00:10.000Z");
      createTempWatchtowerDb(dbPath, {
        includeAlgoCol: false,
        integrityStatus: "HEALTHY_AND_VERIFIED",
        syncedBlock: 10863250,
        updatedAt: "2026-12-01T00:00:00.000Z",
        batchesCount: 1,
        isSolvent: true
            });
      await withServer(
        {
          deploymentsDir: dir,
          watchtowerDbPath: dbPath,
          nowMs: () => fixedNow
        },
        async (port) => {
          const res = await httpRequestJson(port, "GET", "/api/watchtower");
          expect(res.status).to.equal(200);
          expect(res.body.publicVerification.integrityStatus).to.equal("AUTHENTICATION_INCOMPLETE");
          const summary = res.body.publicVerification.lastVerifiedAuditSummary;
          expect(summary.requiresReverification).to.equal(true);
          expect(summary.verificationAlgoVersion).to.equal(1);
          expect(summary.continuityValid).to.equal(false);
        }
      );
          });

    it("reports STALE when v2 DB exceeds freshness age or trails CometBFT head past lag limit", async () => {
      const dir = makeTempDir();
      const dbPath = path.join(dir, "wt-stale.db");
      const fixedNow = Date.parse("2026-12-01T02:00:00.000Z");
      createTempWatchtowerDb(dbPath, {
        includeAlgoCol: true,
        algoVersion: 2,
        integrityStatus: "HEALTHY_AND_VERIFIED",
        syncedBlock: 10863250,
        updatedAt: "2026-12-01T00:00:00.000Z",
        batchesCount: 2,
        isSolvent: true
            });
      await withServer(
        {
          deploymentsDir: dir,
          watchtowerDbPath: dbPath,
          nowMs: () => fixedNow,
          staleThresholdMs: 60_000
        },
        async (port) => {
          const res = await httpRequestJson(port, "GET", "/api/watchtower");
          expect(res.status).to.equal(200);
          expect(res.body.publicVerification.integrityStatus).to.equal("STALE");
          expect(res.body.publicVerification.lastVerifiedAuditSummary.stale).to.equal(true);
          expect(res.body.publicVerification.lastVerifiedAuditSummary.continuityValid).to.equal(false);
        }
      );
          });

    it("reports DIVERGENT with fraud alerts when Watchtower recorded divergence", async () => {
      const dir = makeTempDir();
      const dbPath = path.join(dir, "wt-divergent.db");
      const fixedNow = Date.parse("2026-12-01T00:00:10.000Z");
      createTempWatchtowerDb(dbPath, {
        includeAlgoCol: true,
        algoVersion: 2,
        integrityStatus: "DIVERGENT",
        syncedBlock: 10863250,
        updatedAt: "2026-12-01T00:00:00.000Z",
        batchesCount: 1,
        fraudAlerts: [{ batchId: 2, alertType: "StateTransitionMismatch", reason: "stateRoot diverged", resolved: 0 }],
        isSolvent: true
            });
      await withServer(
        {
          deploymentsDir: dir,
          watchtowerDbPath: dbPath,
          nowMs: () => fixedNow
        },
        async (port) => {
          const res = await httpRequestJson(port, "GET", "/api/watchtower");
          expect(res.status).to.equal(200);
          expect(res.body.publicVerification.integrityStatus).to.equal("DIVERGENT");
          const summary = res.body.publicVerification.lastVerifiedAuditSummary;
          expect(summary.divergentBatches).to.equal(1);
          expect(summary.recentAlerts).to.have.lengthOf(1);
          expect(summary.recentAlerts[0].batchId).to.equal(2);
          expect(summary.continuityValid).to.equal(false);
        }
      );
          });
  });

  describe("2. Dynamic Multi-Batch Receipt Discovery & POST /api/receipt/verify Input Hardening", () => {
    it("discovers receipt-v2-batch*.json safely, ignores mismatched/non-receipt files, and enforces valid batchId routing", async () => {
      const dir = makeTempDir();
      const b1 = createSignedTestReceipt({ batchId: 1 });
      const b2 = createSignedTestReceipt({ batchId: 2 });
      fs.writeFileSync(path.join(dir, "receipt-v2-batch1.json"), JSON.stringify(b1.receipt));
      fs.writeFileSync(path.join(dir, "receipt-v2-batch2.json"), JSON.stringify(b2.receipt));
      // Mismatched batchId in filename vs JSON payload must be ignored
      fs.writeFileSync(
        path.join(dir, "receipt-v2-batch99.json"),
        JSON.stringify({ ...b1.receipt, batchId: 1 })
      );
      fs.writeFileSync(path.join(dir, "unrelated.json"), JSON.stringify({ hello: "world" }));

      await withServer({ deploymentsDir: dir, watchtowerDbPath: path.join(dir, "none.db") }, async (port) => {
        const r1 = await httpRequestJson(port, "GET", "/api/receipt/1?offline=1");
        const r2 = await httpRequestJson(port, "GET", "/api/receipt/2?offline=1");
        const r99 = await httpRequestJson(port, "GET", "/api/receipt/99?offline=1");
        const rBad = await httpRequestJson(port, "GET", "/api/receipt/abc?offline=1");

        expect(r1.status).to.equal(200);
        expect(r1.body.receipt.batchId).to.equal(1);
        expect(r2.status).to.equal(200);
        expect(r2.body.receipt.batchId).to.equal(2);
        expect(r99.status).to.equal(404);
        expect(rBad.status).to.equal(400);
            });
          });

    it("rejects malformed JSON (400), missing fields (400), unsupported schema (400), and >1 MiB payload (413)", async () => {
      const dir = makeTempDir();
      await withServer({ deploymentsDir: dir, watchtowerDbPath: path.join(dir, "none.db") }, async (port) => {
        const badJson = await httpRequestJson(port, "POST", "/api/receipt/verify", "{not-json");
        expect(badJson.status).to.equal(400);

        const missingFields = await httpRequestJson(
          port,
          "POST",
          "/api/receipt/verify",
          JSON.stringify({ schemaVersion: SETTLEMENT_RECEIPT_SCHEMA, batchId: 1 })
        );
        expect(missingFields.status).to.equal(400);

        const { receipt } = createSignedTestReceipt({ batchId: 1 });
        const badSchema = await httpRequestJson(
          port,
          "POST",
          "/api/receipt/verify",
          JSON.stringify({ ...receipt, schemaVersion: "wrong-schema-v99" })
        );
        expect(badSchema.status).to.equal(400);

        const oversized = "x".repeat(1_048_600);
        const res413 = await httpRequestJson(port, "POST", "/api/receipt/verify", oversized);
        expect(res413.status).to.equal(413);
            });
          });

    it("labels offline self-signed receipt accurately and rejects tampered signatures with structured report", async () => {
      const dir = makeTempDir();
      const { receipt } = createSignedTestReceipt({ batchId: 3 });

      await withServer({ deploymentsDir: dir, watchtowerDbPath: path.join(dir, "none.db") }, async (port) => {
        const okRes = await httpRequestJson(
          port,
          "POST",
          "/api/receipt/verify",
          JSON.stringify({ receipt, checkOnChain: false })
        );
        expect(okRes.status).to.equal(200);
        expect(okRes.body.offlineReport.valid).to.equal(true);
        expect(okRes.body.offlineReport.summary.classification).to.equal("SELF_SIGNED_OFFLINE_ONLY");
        expect(okRes.body.offlineReport.summary.daSource).to.equal("EMBEDDED_RECEIPT_DA_ONLY");
        expect(okRes.body.offlineReport.summary.l1Authenticated).to.be.null;
        expect(okRes.body.onChainReport).to.be.null;

        const tampered = { ...receipt, newStateRoot: h32("forged-root") };
        const badRes = await httpRequestJson(
          port,
          "POST",
          "/api/receipt/verify",
          JSON.stringify({ receipt: tampered, checkOnChain: false })
        );
        expect(badRes.status).to.equal(200);
        expect(badRes.body.offlineReport.valid).to.equal(false);
        expect(badRes.body.offlineReport.summary.classification).to.equal("INVALID");
            });
          });
  });

  describe("3. On-Chain Receipt Authentication (0x0a02, Calldata DA, V2 Storage, Challenged/Window Finality)", () => {
    it("authenticates genuine L1 receipt via POST /api/receipt/verify (checkOnChain: true) and distinguishes elapsed window vs CometBFT finality", async () => {
      const dir = makeTempDir();
      const { receipt, settleCalldata } = createSignedTestReceipt({ batchId: 1 });
      const mockProv = makeMockL1Provider(receipt, settleCalldata, {
        snapshotTimestamp: 1800000120, // 1800000000 + 60 < 1800000120 (window elapsed)
            });

      await withServer(
        { deploymentsDir: dir, watchtowerDbPath: path.join(dir, "none.db"), provider: mockProv },
        async (port) => {
          const res = await httpRequestJson(
            port,
            "POST",
            "/api/receipt/verify",
            JSON.stringify({ receipt, checkOnChain: true })
          );
          expect(res.status).to.equal(200);
          expect(res.body.onChainReport.valid).to.equal(true);
          expect(res.body.onChainReport.summary.classification).to.equal("L1_AUTHENTICATED");
          expect(res.body.onChainReport.summary.daSource).to.equal("CROSS_CHECKED_WITH_L1_SETTLE_TX_CALLDATA");
          expect(res.body.onChainReport.summary.settleTxVerified).to.equal(true);
          expect(res.body.onChainReport.summary.challengerFinalityState).to.equal(
            "CHALLENGE_WINDOW_ELAPSED_ON_EVM_UNPROVEN_COMET_FINALITY"
          );
          expect(res.body.onChainReport.summary.caveats.join(" ")).to.include("does NOT prove CometBFT consensus finality");
        }
      );
          });

    it("detects active challenge window accurately and rejects all 6 on-chain forgery/tampering scenarios", async () => {
      const { receipt, settleCalldata } = createSignedTestReceipt({ batchId: 4 });

      // Active challenge window
      const activeProv = makeMockL1Provider(receipt, settleCalldata, {
        snapshotTimestamp: 1800000020 // < 1800000000 + 60
            });
      const activeReport = await verifySettlementReceiptOnChain(receipt, activeProv);
      expect(activeReport.valid).to.equal(true);
      expect(activeReport.summary.challengerFinalityState).to.equal("CHALLENGE_WINDOW_ACTIVE");

      // 1. Target settler contract missing code
      const noCodeProv = makeMockL1Provider(receipt, settleCalldata, { settlerCode: "0x" });
      expect((await verifySettlementReceiptOnChain(receipt, noCodeProv)).valid).to.equal(false);

      // 2. Self-signed receipt using rogue ML-DSA key that is NOT registered/PoP-proven on 0x0a02
      const unregProv = makeMockL1Provider(receipt, settleCalldata, { pqcRegistered: false });
      const unregRep = await verifySettlementReceiptOnChain(receipt, unregProv);
      expect(unregRep.valid).to.equal(false);
      expect(unregRep.summary.classification).to.equal("INVALID");

      // 3. Challenged batch on L1
      const challengedProv = makeMockL1Provider(receipt, settleCalldata, { challenged: true });
      const challengedRep = await verifySettlementReceiptOnChain(receipt, challengedProv);
      expect(challengedRep.valid).to.equal(false);
      expect(challengedRep.summary.challengerFinalityState).to.equal("CHALLENGED_OR_INVALID");

      // 4. Failed or missing settlement tx receipt
      const revertedTxProv = makeMockL1Provider(receipt, settleCalldata, { txStatus: 0 });
      expect((await verifySettlementReceiptOnChain(receipt, revertedTxProv)).valid).to.equal(false);

      // 5. Calldata DA mismatch between tx.data and receipt.daPayload
      const badCalldataProv = makeMockL1Provider(receipt, SETTLER_IFACE.encodeFunctionData("settleBatch", [
        receipt.batchId,
        receipt.prevStateRoot,
        receipt.newStateRoot,
        receipt.withdrawalRoot,
        "0xdeadbeef",
        receipt.mlDsaSignature
      ]));
      expect((await verifySettlementReceiptOnChain(receipt, badCalldataProv)).valid).to.equal(false);

      // 6. V2 storage metadata mismatch (batchFeeVaults / cutoff)
      const badMetaProv = makeMockL1Provider(receipt, settleCalldata, {
        overrideFeeVault: "0x000000000000000000000000000000000000dEaD"
            });
      expect((await verifySettlementReceiptOnChain(receipt, badMetaProv)).valid).to.equal(false);
          });

    it("authenticates real deployments/receipt-v2-batch1.json offline with SELF_SIGNED_OFFLINE_ONLY classification", () => {
      const receiptPath = path.resolve(__dirname, "../../deployments/receipt-v2-batch1.json");
      const liveReceipt = JSON.parse(fs.readFileSync(receiptPath, "utf8")) as PortableSettlementReceipt;
      const rep = verifySettlementReceiptOffline(liveReceipt);
      expect(rep.valid).to.equal(true);
      expect(rep.summary.classification).to.equal("SELF_SIGNED_OFFLINE_ONLY");
      expect(rep.summary.daSource).to.equal("EMBEDDED_RECEIPT_DA_ONLY");
          });
  });

  describe("4. Stage 5B.1 Hardening: DB Scoping, Finality Separation, Checkpoint Auth, Withdrawal Logs & Key Rotation", () => {
    it("fails closed on missing wt_trusted_checkpoint, multi-asset insolvency, wrong settler DB, malformed updated_at, and inconsistent batch counts", async () => {
      const fixedNow = Date.parse("2026-12-01T00:00:10.000Z");

      // Missing wt_trusted_checkpoint
      {
        const dir = makeTempDir();
        const dbPath = path.join(dir, "no-cp.db");
        createTempWatchtowerDb(dbPath, {
          includeAlgoCol: true,
          algoVersion: 2,
          includeCheckpoint: false,
          integrityStatus: "HEALTHY_AND_VERIFIED",
          updatedAt: "2026-12-01T00:00:00.000Z",
          batchesCount: 1,
          isSolvent: true
              });
        await withServer({ deploymentsDir: dir, watchtowerDbPath: dbPath, nowMs: () => fixedNow }, async (port) => {
          const res = await httpRequestJson(port, "GET", "/api/watchtower");
          expect(res.body.publicVerification.integrityStatus).to.equal("AUTHENTICATION_INCOMPLETE");
          expect(res.body.publicVerification.statusReason).to.include("wt_trusted_checkpoint");
              });
      }

      // Multi-asset solvency check: older asset A failed (passed=0), newer asset B passed (passed=1)
      {
        const dir = makeTempDir();
        const dbPath = path.join(dir, "multi-asset.db");
        createTempWatchtowerDb(dbPath, {
          includeAlgoCol: true,
          algoVersion: 2,
          integrityStatus: "HEALTHY_AND_VERIFIED",
          updatedAt: "2026-12-01T00:00:00.000Z",
          batchesCount: 1,
          multiAssetInsolvent: true
              });
        await withServer({ deploymentsDir: dir, watchtowerDbPath: dbPath, nowMs: () => fixedNow }, async (port) => {
          const res = await httpRequestJson(port, "GET", "/api/watchtower");
          expect(res.body.publicVerification.integrityStatus).to.equal("DIVERGENT");
          expect(res.body.publicVerification.lastVerifiedAuditSummary.latestSolvency.isSolvent).to.equal(false);
              });
      }

      // Multiple settlers in the SAME SQLite DB: wrong settler must NOT contaminate V2 settler metrics
      {
        const dir = makeTempDir();
        const dbPath = path.join(dir, "multi-settler.db");
        createTempWatchtowerDb(dbPath, {
          settlerOverride: "0xdeadbeef0000000000000000000000000000dead",
          integrityStatus: "DIVERGENT",
          updatedAt: "2026-12-01T00:00:00.000Z",
          batchesCount: 5,
          depositsCount: 9,
          fraudAlerts: [{ batchId: 5, alertType: "Fraud", reason: "rogue settler", resolved: 0 }]
              });
        const appendDb = new DatabaseSync(dbPath);
        appendDb.prepare(
          `INSERT INTO wt_sync_state VALUES (?, ?, 10863250, 1, 10863249, ?, 'HEALTHY_AND_VERIFIED', 2, '2026-12-01T00:00:00.000Z')`
        ).run(DIANA_CHAIN_ID, V2_SETTLER_ADDRESS.toLowerCase(), h32("v2-root"));
        appendDb.prepare(
          `INSERT INTO wt_trusted_checkpoint VALUES (?, ?, 'qorechain-diana', 10863250, '2026-12-01T00:00:00.000Z', ?, ?, ?, '{}', '[]', 86400000, 1, 3, '2026-12-01T00:00:00.000Z')`
        ).run(DIANA_CHAIN_ID, V2_SETTLER_ADDRESS.toLowerCase(), h32("v2-cp"), h32("v2-vals"), h32("v2-nvals"));
        appendDb.prepare(
          `INSERT INTO wt_batches VALUES (?, ?, 1, ?, ?, ?, ?, 10863000, 10863001, 10863011, ?, 0, '0x00')`
        ).run(DIANA_CHAIN_ID, V2_SETTLER_ADDRESS.toLowerCase(), ethers.ZeroHash, h32("v2-root"), h32("wr"), h32("dh"), h32("tx1"));
        appendDb.close();

        await withServer({ deploymentsDir: dir, watchtowerDbPath: dbPath, nowMs: () => fixedNow }, async (port) => {
          const res = await httpRequestJson(port, "GET", "/api/watchtower");
          expect(res.body.publicVerification.integrityStatus).to.equal("HEALTHY_AND_VERIFIED");
          expect(res.body.publicVerification.lastVerifiedAuditSummary.batchesVerified).to.equal(1);
          expect(res.body.publicVerification.lastVerifiedAuditSummary.depositsIngested).to.equal(0);
          expect(res.body.publicVerification.lastVerifiedAuditSummary.fraudAlertCount).to.equal(0);
              });
      }

      // Partial schema DB (wt_sync_state only, missing wt_trusted_checkpoint/wt_batches) fails closed
      {
        const dir = makeTempDir();
        const dbPath = path.join(dir, "partial-schema.db");
        const pdb = new DatabaseSync(dbPath);
        pdb.exec(`
          CREATE TABLE wt_sync_state (
            chain_id INTEGER NOT NULL, settler_address TEXT NOT NULL,
            synced_block INTEGER NOT NULL, last_verified_batch_id INTEGER NOT NULL,
            last_verified_cutoff INTEGER NOT NULL, last_verified_root TEXT NOT NULL,
            integrity_status TEXT NOT NULL, verification_algo_version INTEGER NOT NULL,
            updated_at TEXT NOT NULL
          );
        `);
        pdb.prepare(
          `INSERT INTO wt_sync_state VALUES (?, ?, 10863250, 1, 10863249, ?, 'HEALTHY_AND_VERIFIED', 2, '2026-12-01T00:00:00.000Z')`
        ).run(DIANA_CHAIN_ID, V2_SETTLER_ADDRESS.toLowerCase(), h32("root"));
        pdb.close();
        await withServer({ deploymentsDir: dir, watchtowerDbPath: dbPath, nowMs: () => fixedNow }, async (port) => {
          const res = await httpRequestJson(port, "GET", "/api/watchtower");
          expect(res.body.publicVerification.integrityStatus).to.equal("AUTHENTICATION_INCOMPLETE");
              });
      }

      // Wrong settler_address row must NOT leak via unscoped fallback
      {
        const dir = makeTempDir();
        const dbPath = path.join(dir, "wrong-settler.db");
        createTempWatchtowerDb(dbPath, {
          settlerOverride: "0xdeadbeef0000000000000000000000000000dead",
          integrityStatus: "HEALTHY_AND_VERIFIED",
          updatedAt: "2026-12-01T00:00:00.000Z",
          batchesCount: 4,
          depositsCount: 7
              });
        await withServer({ deploymentsDir: dir, watchtowerDbPath: dbPath, nowMs: () => fixedNow }, async (port) => {
          const res = await httpRequestJson(port, "GET", "/api/watchtower");
          expect(res.body.publicVerification.integrityStatus).to.equal("INITIALIZING");
          expect(res.body.publicVerification.lastVerifiedAuditSummary.batchesVerified).to.equal(0);
          expect(res.body.publicVerification.lastVerifiedAuditSummary.depositsIngested).to.equal(0);
              });
      }

      // Malformed updated_at and inconsistent batch counts
      {
        const dir = makeTempDir();
        const dbPath = path.join(dir, "bad-ts.db");
        createTempWatchtowerDb(dbPath, {
          integrityStatus: "HEALTHY_AND_VERIFIED",
          updatedAt: "not-a-valid-iso-timestamp",
          batchesCount: 1
              });
        await withServer({ deploymentsDir: dir, watchtowerDbPath: dbPath, nowMs: () => fixedNow }, async (port) => {
          const res = await httpRequestJson(port, "GET", "/api/watchtower");
          expect(res.body.publicVerification.integrityStatus).to.equal("AUTHENTICATION_INCOMPLETE");
              });
      }
      {
        const dir = makeTempDir();
        const dbPath = path.join(dir, "inconsistent-batches.db");
        createTempWatchtowerDb(dbPath, {
          integrityStatus: "HEALTHY_AND_VERIFIED",
          updatedAt: "2026-12-01T00:00:00.000Z",
          batchesCount: 2,
          batchesInTable: 0
              });
        await withServer({ deploymentsDir: dir, watchtowerDbPath: dbPath, nowMs: () => fixedNow }, async (port) => {
          const res = await httpRequestJson(port, "GET", "/api/watchtower");
          expect(res.body.publicVerification.integrityStatus).to.equal("AUTHENTICATION_INCOMPLETE");
              });
      }
          });

    it("separates EVM challenge-window expiry from CometBFT consensus finality in /api/batches", async () => {
      const fixedNow = Date.parse("2026-12-01T00:00:10.000Z");
      const dir = makeTempDir();
      const { receipt, settleCalldata } = createSignedTestReceipt({ batchId: 1 });
      const elapsedProv = makeMockL1Provider(receipt, settleCalldata, {
        snapshotTimestamp: 1800000120, // elapsed past 1800000000 + 60
        latestBatchId: 1
            });

      // Without healthy Watchtower DB -> CHALLENGE_WINDOW_ELAPSED_UNPROVEN_COMET (never FINALIZED)
      await withServer(
        {
          deploymentsDir: dir,
          watchtowerDbPath: path.join(dir, "absent.db"),
          provider: elapsedProv,
          nowMs: () => fixedNow
        },
        async (port) => {
          const res = await httpRequestJson(port, "GET", "/api/batches");
          expect(res.status).to.equal(200);
          expect(res.body.batches[0].finalityStatus).to.equal("CHALLENGE_WINDOW_ELAPSED_UNPROVEN_COMET");
        }
      );

      // With healthy v2 Watchtower DB verifying batch 1 root -> WATCHTOWER_COMET_VERIFIED
      const healthyDb = path.join(dir, "wt-healthy.db");
      createTempWatchtowerDb(healthyDb, {
        integrityStatus: "HEALTHY_AND_VERIFIED",
        algoVersion: 2,
        updatedAt: "2026-12-01T00:00:00.000Z",
        batchesCount: 1,
        batchRootOverride: { 1: receipt.newStateRoot },
        isSolvent: true
            });
      await withServer(
        {
          deploymentsDir: dir,
          watchtowerDbPath: healthyDb,
          provider: elapsedProv,
          nowMs: () => fixedNow
        },
        async (port) => {
          const res = await httpRequestJson(port, "GET", "/api/batches");
          expect(res.status).to.equal(200);
          expect(res.body.batches[0].finalityStatus).to.equal("WATCHTOWER_COMET_VERIFIED");
        }
      );

      // Active challenge window -> CHALLENGE_WINDOW_ACTIVE
      const activeProv = makeMockL1Provider(receipt, settleCalldata, {
        snapshotTimestamp: 1800000020,
        latestBatchId: 1
      });
      await withServer(
        { deploymentsDir: dir, watchtowerDbPath: healthyDb, provider: activeProv, nowMs: () => fixedNow },
        async (port) => {
          const res = await httpRequestJson(port, "GET", "/api/batches");
          expect(res.body.batches[0].finalityStatus).to.equal("CHALLENGE_WINDOW_ACTIVE");
        }
      );

      // Challenged batch -> CHALLENGED
      const challengedProv = makeMockL1Provider(receipt, settleCalldata, {
        challenged: true,
        latestBatchId: 1
      });
      await withServer(
        { deploymentsDir: dir, watchtowerDbPath: healthyDb, provider: challengedProv, nowMs: () => fixedNow },
        async (port) => {
          const res = await httpRequestJson(port, "GET", "/api/batches");
          expect(res.body.batches[0].finalityStatus).to.equal("CHALLENGED");
        }
      );

      // Unsettled / zero timestamp -> UNKNOWN
      const unknownProv = makeMockL1Provider(receipt, settleCalldata, {
        batchTimestamp: 0,
        latestBatchId: 1
      });
      await withServer(
        { deploymentsDir: dir, watchtowerDbPath: healthyDb, provider: unknownProv, nowMs: () => fixedNow },
        async (port) => {
          const res = await httpRequestJson(port, "GET", "/api/batches");
          expect(res.body.batches[0].finalityStatus).to.equal("UNKNOWN");
        }
      );
    });

    it("cryptographically verifies comet-checkpoint.json in /api/watchtower and hardens HTTP 413, 500, leading-zero filenames & symlinks", async () => {
      const dir = makeTempDir();
      const { receipt, settleCalldata } = createSignedTestReceipt({ batchId: 1 });

      // Valid vs tampered comet-checkpoint.json using a real Ed25519 CometBFT validator set
      const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
      const spki = publicKey.export({ format: "der", type: "spki" }) as Buffer;
      const rawPub = Buffer.from(spki.subarray(spki.length - 32));
      const valAddr = crypto.createHash("sha256").update(rawPub).digest().subarray(0, 20).toString("hex").toUpperCase();
      const validators = [
        { address: valAddr, pub_key: { type: "tendermint/PubKeyEd25519", value: rawPub.toString("base64") }, voting_power: "100" }
      ];
      const authVals = authenticateCometValidatorSet(validators);
      const timeIso = "2026-12-01T00:00:00.000Z";
      const header = {
        version: { block: "11", app: "0" },
        chain_id: "qorechain-diana",
        height: "10863250",
        time: timeIso,
        last_block_id: { hash: "11".repeat(32), parts: { total: 1, hash: "22".repeat(32) } },
        last_commit_hash: "33".repeat(32),
        data_hash: "44".repeat(32),
        validators_hash: authVals.validatorsHashHexNo0x,
        next_validators_hash: authVals.validatorsHashHexNo0x,
        consensus_hash: "55".repeat(32),
        app_hash: "66".repeat(32),
        last_results_hash: "77".repeat(32),
        evidence_hash: "88".repeat(32),
        proposer_address: valAddr
      };
      const blockHash0x = computeCometBftHeaderHash(header);
      const blockIdHex = blockHash0x.replace(/^0x/, "").toUpperCase();
      const partsHashHex = "99".repeat(32);
      const signBytes = encodeCanonicalVoteSignBytes({
        chainId: "qorechain-diana",
        height: "10863250",
        round: 0,
        blockIdHashHex: blockIdHex,
        partsTotal: 1,
        partsHashHex,
        timestampIso: timeIso
            });
      const sigB64 = Buffer.from(crypto.sign(null, signBytes, privateKey)).toString("base64");
      const validCp = {
        cosmosChainId: "qorechain-diana",
        trustedHeight: 10863250,
        trustedBlockHash: blockHash0x,
        trustedValidatorsHash: authVals.validatorsHash0x,
        validators,
        signedHeader: {
          signed_header: {
            header,
            commit: {
              height: "10863250",
              round: 0,
              block_id: { hash: blockIdHex, parts: { total: 1, hash: partsHashHex } },
              signatures: [{ block_id_flag: 2, validator_address: valAddr, timestamp: timeIso, signature: sigB64 }]
            }
          }
        }
      };
      fs.writeFileSync(path.join(dir, "comet-checkpoint.json"), JSON.stringify(validCp));

      // Leading-zero receipt filename must be rejected
      fs.writeFileSync(path.join(dir, "receipt-v2-batch01.json"), JSON.stringify(receipt));

      const failingProv = makeMockL1Provider(receipt, settleCalldata, { throwOnLatestBatchId: true });
      await withServer(
        { deploymentsDir: dir, watchtowerDbPath: path.join(dir, "none.db"), provider: failingProv },
        async (port) => {
          const wtOk = await httpRequestJson(port, "GET", "/api/watchtower");
          expect(wtOk.body.publicVerification.cometCheckpoint.checkpointVerified).to.equal(true);
          expect(wtOk.body.publicVerification.cometCheckpoint.checkpointVerificationError).to.be.null;

          // Leading-zero filename ignored -> 404
          const zeroLead = await httpRequestJson(port, "GET", "/api/receipt/1?offline=1");
          expect(zeroLead.status).to.equal(404);

          // 500 sanitized (must NOT expose internal secret error string)
          const err500 = await httpRequestJson(port, "GET", "/api/batches");
          expect(err500.status).to.equal(500);
          expect(err500.body.error).to.equal("Internal server error");
          expect(JSON.stringify(err500.body)).to.not.include("SENSITIVE_DB_INTERNAL_RPC_SECRET_TOKEN_XYZ");

          // 413 sets Connection: close
          const oversized = "x".repeat(1_048_600);
          const res413 = await httpRequestJson(port, "POST", "/api/receipt/verify", oversized);
          expect(res413.status).to.equal(413);
          expect(String(res413.headers.connection ?? "").toLowerCase()).to.equal("close");
        }
      );

      // Tampered checkpoint fails verification
      fs.writeFileSync(
        path.join(dir, "comet-checkpoint.json"),
        JSON.stringify({ ...validCp, trustedBlockHash: h32("forged-cp") })
      );
      await withServer(
        { deploymentsDir: dir, watchtowerDbPath: path.join(dir, "none.db") },
        async (port) => {
          const wtBad = await httpRequestJson(port, "GET", "/api/watchtower");
          expect(wtBad.body.publicVerification.cometCheckpoint.checkpointVerified).to.equal(false);
          expect(wtBad.body.publicVerification.cometCheckpoint.checkpointVerificationError).to.be.a("string");
        }
      );

      // serveStaticFile rejects symlinks / junctions inside workspace
      const wsRoot = makeTempDir();
      const pubDir = path.join(wsRoot, "ui", "public");
      const extDir = path.join(wsRoot, "outside");
      fs.mkdirSync(pubDir, { recursive: true });
      fs.mkdirSync(extDir, { recursive: true });
      fs.writeFileSync(path.join(extDir, "secret.txt"), "top-secret");
      let symlinkCreated = false;
      try {
        fs.symlinkSync(extDir, path.join(pubDir, "linked"), "junction");
        symlinkCreated = true;
      } catch {
        // Fallback if OS policy forbids symlinks/junctions
      }
      if (symlinkCreated) {
        await withServer(
          { workspaceRoot: wsRoot, deploymentsDir: dir, watchtowerDbPath: path.join(dir, "none.db") },
          async (port) => {
            const symRes = await httpRequestJson(port, "GET", "/linked/secret.txt");
            expect(symRes.status).to.be.oneOf([403, 404]);
          }
        );
      }
          });

    it("enforces null snapshot fail-closed, WithdrawalExecuted log verification, and safe archival historical sequencer rotation", async () => {
      const { receipt, settleCalldata } = createSignedTestReceipt({ batchId: 5 });

      // 1. Null snapshot block fails closed (NOT_CHECKED)
      const nullSnapProv = makeMockL1Provider(receipt, settleCalldata, { snapshotNull: true });
      const nullRep = await verifySettlementReceiptOnChain(receipt, nullSnapProv);
      expect(nullRep.valid).to.equal(false);
      expect(nullRep.summary.challengerFinalityState).to.equal("NOT_CHECKED");

      // 2. WithdrawalExecuted strict log validation
      const recipient = ethers.getAddress("0x" + "77".repeat(20));
      const asset = ethers.ZeroAddress;
      const amountWei = ethers.parseEther("1.5").toString();
      const leafHash = computeWithdrawalLeaf(
        receipt.chainId,
        receipt.settlerAddress,
        receipt.batchId,
        0,
        recipient,
        asset,
        BigInt(amountWei)
      );
      const wdTree = new WithdrawalTree(
        [{ withdrawalIndex: 0, recipient, asset, amount: BigInt(amountWei) }],
        receipt.chainId,
        receipt.settlerAddress,
        receipt.batchId
      );
      const wdTxHash = h32("wd-tx-5");
      const { receipt: wdReceipt, settleCalldata: wdSettleCalldata } = createSignedTestReceipt({
        batchId: 5,
        withdrawalRoot: wdTree.getRoot(),
        withdrawalProof: {
          withdrawalIndex: 0,
          recipient,
          asset,
          amountWei,
          leafHash,
          merkleProof: wdTree.getProof(0),
          withdrawalTxHash: wdTxHash,
          withdrawalBlockNumber: 120
        }
            });
      const validWdLog = SETTLER_IFACE.encodeEventLog("WithdrawalExecuted", [
        wdReceipt.batchId,
        0,
        recipient,
        asset,
        BigInt(amountWei)
      ]);
      const okWdProv = makeMockL1Provider(wdReceipt, wdSettleCalldata, {
        withdrawalExecuted: true,
        withdrawalReceipt: {
          transactionHash: wdTxHash,
          status: 1,
          to: wdReceipt.settlerAddress,
          blockNumber: 120,
          logs: [{ address: wdReceipt.settlerAddress, topics: validWdLog.topics, data: validWdLog.data, index: 0 }]
        }
            });
      const okWdRep = await verifySettlementReceiptOnChain(wdReceipt, okWdProv);
      expect(okWdRep.valid).to.equal(true);

      // Unrelated settler tx (empty logs) must fail check
      const bogusWdProv = makeMockL1Provider(wdReceipt, wdSettleCalldata, {
        withdrawalExecuted: true,
        withdrawalReceipt: {
          transactionHash: wdTxHash,
          status: 1,
          to: wdReceipt.settlerAddress,
          blockNumber: 120,
          logs: []
        }
            });
      const bogusWdRep = await verifySettlementReceiptOnChain(wdReceipt, bogusWdProv);
      expect(bogusWdRep.valid).to.equal(false);

      // Mismatched WithdrawalExecuted amount/recipient or wrong blockNumber must fail check
      const mismatchedWdLog = SETTLER_IFACE.encodeEventLog("WithdrawalExecuted", [
        wdReceipt.batchId,
        0,
        "0x" + "88".repeat(20),
        asset,
        BigInt(amountWei)
      ]);
      const wrongArgsWdProv = makeMockL1Provider(wdReceipt, wdSettleCalldata, {
        withdrawalExecuted: true,
        withdrawalReceipt: {
          transactionHash: wdTxHash,
          status: 1,
          to: wdReceipt.settlerAddress,
          blockNumber: 120,
          logs: [{ address: wdReceipt.settlerAddress, topics: mismatchedWdLog.topics, data: mismatchedWdLog.data, index: 0 }]
        }
      });
      expect((await verifySettlementReceiptOnChain(wdReceipt, wrongArgsWdProv)).valid).to.equal(false);

      // 3. Historical sequencer key rotation: archival L1 lookup passes cleanly with caveat
      const rotatedSeed = crypto.createHash("sha256").update("oreveil-rotated-key").digest();
      const rotatedKp = pqKeyFromSeed(rotatedSeed);
      const rotatedPkHex = ethers.hexlify(rotatedKp.publicKey);
      const archivalProv = makeMockL1Provider(receipt, settleCalldata, {
        sequencerStatus: 3, // UNBONDED later
        sequencerPublicKey: rotatedPkHex,
        pqcPubKey: rotatedPkHex,
        archivalAtBatchBlock: {
          sequencerStatus: 1,
          sequencerAddress: receipt.sequencerAddress,
          sequencerPublicKey: receipt.sequencerPublicKey,
          pqcRegistered: true,
          pqcAlgorithmId: 1,
          pqcPubKey: receipt.sequencerPublicKey,
          pqcPossessionProven: true
        }
            });
      const archivalRep = await verifySettlementReceiptOnChain(receipt, archivalProv);
      expect(archivalRep.valid).to.equal(true);
      expect(archivalRep.summary.caveats.join(" ")).to.include("archival L1 state");

      // HALTED sequencer is NEVER forgiven even with archival match
      const haltedProv = makeMockL1Provider(receipt, settleCalldata, {
        sequencerStatus: 4,
        archivalAtBatchBlock: {
          sequencerStatus: 1,
          sequencerAddress: receipt.sequencerAddress,
          sequencerPublicKey: receipt.sequencerPublicKey,
          pqcRegistered: true,
          pqcAlgorithmId: 1,
          pqcPubKey: receipt.sequencerPublicKey,
          pqcPossessionProven: true
        }
            });
      expect((await verifySettlementReceiptOnChain(receipt, haltedProv)).valid).to.equal(false);

      // Pruned RPC with KeyRotationActivated event distinguishes rotation caveat
      const rotLog = SETTLER_IFACE.encodeEventLog("KeyRotationActivated", [rotatedPkHex, h32("kem-new")]);
      const prunedRotProv = makeMockL1Provider(receipt, settleCalldata, {
        sequencerStatus: 1,
        sequencerPublicKey: rotatedPkHex,
        pqcPubKey: rotatedPkHex,
        archivalAtBatchBlock: "PRUNED",
        rotationLogs: [{ address: receipt.settlerAddress, topics: rotLog.topics, data: rotLog.data, blockNumber: 150 }]
            });
      const prunedRotRep = await verifySettlementReceiptOnChain(receipt, prunedRotProv);
      expect(prunedRotRep.valid).to.equal(false);
      expect(prunedRotRep.summary.caveats.join(" ")).to.include("HISTORICAL_ROTATED_OR_UNBONDED_UNVERIFIED_ARCHIVAL");

      // Pruned RPC with UNBONDED sequencer & SequencerUnbondingInitiated event also flags explicit caveat
      const unbondLog = SETTLER_IFACE.encodeEventLog("SequencerUnbondingInitiated", [
        receipt.sequencerAddress,
        receipt.batchId,
        1800000100
      ]);
      const prunedUnbondProv = makeMockL1Provider(receipt, settleCalldata, {
        sequencerStatus: 3, // UNBONDED
        archivalAtBatchBlock: "PRUNED",
        unbondLogs: [{ address: receipt.settlerAddress, topics: unbondLog.topics, data: unbondLog.data, blockNumber: 160 }]
      });
      const prunedUnbondRep = await verifySettlementReceiptOnChain(receipt, prunedUnbondProv);
      expect(prunedUnbondRep.valid).to.equal(false);
      expect(prunedUnbondRep.summary.caveats.join(" ")).to.include("HISTORICAL_ROTATED_OR_UNBONDED_UNVERIFIED_ARCHIVAL");
    });

    it("enforces HTTP 400 validation on /api/sandbox/* routes and maintains ui/public asset parity", async () => {
      const dir = makeTempDir();
      await withServer({ deploymentsDir: dir }, async (port) => {
        // 1. Valid seal-preview request returns 200 matching SealPreviewResponse schema
        const okSeal = await httpRequestJson(
          port,
          "POST",
          "/api/sandbox/seal-preview",
          JSON.stringify({ side: "BUY", amount: 5, limitPrice: 2.5, epochId: 7, orderNonce: 3 })
        );
        expect(okSeal.status).to.equal(200);
        expect(okSeal.body.mode).to.equal("LOCAL_SANDBOX_NO_BROADCAST");
        expect(okSeal.body.roundTripVerified).to.equal(true);
        expect(okSeal.body.dimensions.mlKem1024CiphertextBytes).to.equal(1568);
        expect(okSeal.body.dimensions.mlDsa44PublicKeyBytes).to.equal(1312);
        expect(okSeal.body.dimensions.mlDsa44SignatureBytes).to.equal(2420);
        expect(okSeal.body.envelopePreview.chainId).to.equal(DIANA_CHAIN_ID);
        expect(okSeal.body.envelopePreview.settlerAddress.toLowerCase()).to.equal(V2_SETTLER_ADDRESS.toLowerCase());

        // 2. Invalid seal-preview inputs strictly return HTTP 400 (never 500)
        const invalidSealPayloads = [
          "{}",
          JSON.stringify({ side: "INVALID", amount: 5, limitPrice: 2.5 }),
          JSON.stringify({ side: "BUY", amount: -1, limitPrice: 2.5 }),
          JSON.stringify({ side: "BUY", amount: "1.1234567890123456789", limitPrice: 2.5 }),
          JSON.stringify({ side: "BUY", amount: 5, limitPrice: 0 }),
          JSON.stringify({ side: "BUY", amount: 5, limitPrice: 2.5, epochId: 0 }),
          JSON.stringify({ side: "BUY", amount: 5, limitPrice: 2.5, orderNonce: -2 }),
          JSON.stringify(["not-an-object"])
        ];
        for (const payload of invalidSealPayloads) {
          const res = await httpRequestJson(port, "POST", "/api/sandbox/seal-preview", payload);
          expect(res.status, `Expected HTTP 400 for seal payload: ${payload}`).to.equal(400);
          expect(res.body.error).to.be.a("string").and.not.be.empty;
        }

        // 3. Valid clear-preview (empty object -> default demo book, plus custom order list)
        const okDefaultClear = await httpRequestJson(port, "POST", "/api/sandbox/clear-preview", "{}");
        expect(okDefaultClear.status).to.equal(200);
        expect(okDefaultClear.body.mode).to.equal("LOCAL_FBA_SIMULATOR_DEMO_DATA");
        expect(okDefaultClear.body.fillsCount).to.be.greaterThan(0);
        expect(Array.isArray(okDefaultClear.body.curve)).to.equal(true);
        expect(Array.isArray(okDefaultClear.body.fills)).to.equal(true);

        const okCustomClear = await httpRequestJson(
          port,
          "POST",
          "/api/sandbox/clear-preview",
          JSON.stringify({
            orders: [
              { side: "BUY", amount: 4, limitPrice: 3.1 },
              { side: "SELL", amount: 4, limitPrice: 3.0 }
            ]
          })
        );
        expect(okCustomClear.status).to.equal(200);
        expect(okCustomClear.body.fillsCount).to.equal(2);

        // 4. Invalid clear-preview inputs strictly return HTTP 400 (never 500)
        const tooManyOrders = Array.from({ length: 25 }, () => ({ side: "BUY", amount: 1, limitPrice: 2 }));
        const invalidClearPayloads = [
          JSON.stringify({ orders: [] }),
          JSON.stringify({ orders: "not-an-array" }),
          JSON.stringify({ orders: [{ side: "HOLD", amount: 5, limitPrice: 2 }] }),
          JSON.stringify({ orders: [{ side: "BUY", amount: 0, limitPrice: 2 }] }),
          JSON.stringify({ orders: [{ side: "SELL", amount: 1, limitPrice: -4 }] }),
          JSON.stringify({ orders: tooManyOrders }),
          JSON.stringify(["not-an-object"])
        ];
        for (const payload of invalidClearPayloads) {
          const res = await httpRequestJson(port, "POST", "/api/sandbox/clear-preview", payload);
          expect(res.status, `Expected HTTP 400 for clear payload: ${payload}`).to.equal(400);
          expect(res.body.error).to.be.a("string").and.not.be.empty;
        }
      });

      // 5. Built ui/public/ asset parity check
      const publicDir = path.join(process.cwd(), "ui", "public");
      const htmlPath = path.join(publicDir, "index.html");
      expect(fs.existsSync(htmlPath)).to.equal(true);
      expect(fs.existsSync(path.join(publicDir, "app.js"))).to.equal(true);
      expect(fs.existsSync(path.join(process.cwd(), "assets", "brand", "oreveil-logo-only.jpg"))).to.equal(true);

      const html = fs.readFileSync(htmlPath, "utf8");
      const jsMatch = html.match(/src="\/react-assets\/([^"]+\.js)"/);
      const cssMatch = html.match(/href="\/react-assets\/([^"]+\.css)"/);
      expect(jsMatch, "index.html missing JS bundle reference").to.not.be.null;
      expect(cssMatch, "index.html missing CSS bundle reference").to.not.be.null;

      const builtJsPath = path.join(publicDir, "react-assets", jsMatch![1]);
      const builtCssPath = path.join(publicDir, "react-assets", cssMatch![1]);
      expect(fs.existsSync(builtJsPath)).to.equal(true);
      expect(fs.existsSync(builtCssPath)).to.equal(true);

      const builtJs = fs.readFileSync(builtJsPath, "utf8");
      expect(builtJs).to.include("Planned / Preview Endpoints Only");
      expect(builtJs).to.not.include("Scheduled Next Stage");
    });

    it("retries transient cold-start read-only failures on /api/overview and /api/watchtower without retrying 4xx", async () => {
      const dir = makeTempDir();
      let blockCalls = 0;
      const { receipt, settleCalldata } = createSignedTestReceipt({ batchId: 1 });
      const baseProvider = makeMockL1Provider(receipt, settleCalldata);
      const bondWei = ethers.parseEther("10");
      const liabWei = ethers.parseEther("0.01");
      const flakyProvider = {
        ...baseProvider,
        getBalance: async () => bondWei + liabWei,
        getBlockNumber: async () => {
          blockCalls++;
          if (blockCalls === 1) {
            const err: any = new Error("getaddrinfo ENOTFOUND evm-testnet.qore.host");
            err.code = "ENOTFOUND";
            throw err;
          }
          return baseProvider.getBlockNumber();
        },
        call: async (tx: { to?: string; data?: string; blockTag?: number | string }) => {
          const data = String(tx.data || "0x");
          const fn = SETTLER_IFACE.parseTransaction({ data });
          if (fn) {
            switch (fn.name) {
              case "latestBatchId": return SETTLER_IFACE.encodeFunctionResult("latestBatchId", [1n]);
              case "latestStateRoot": return SETTLER_IFACE.encodeFunctionResult("latestStateRoot", [receipt.newStateRoot]);
              case "sequencerRefundAddress": return SETTLER_IFACE.encodeFunctionResult("sequencerRefundAddress", [receipt.sequencerAddress]);
              case "sequencerBond": return SETTLER_IFACE.encodeFunctionResult("sequencerBond", [bondWei]);
              case "sequencerKemKeyHash": return SETTLER_IFACE.encodeFunctionResult("sequencerKemKeyHash", [h32("kem")]);
              case "trustedFeeVault": return SETTLER_IFACE.encodeFunctionResult("trustedFeeVault", [receipt.feeVault]);
              case "livenessTimeout": return SETTLER_IFACE.encodeFunctionResult("livenessTimeout", [3600n]);
              case "lastSequencerActivityTime": return SETTLER_IFACE.encodeFunctionResult("lastSequencerActivityTime", [1800000000n]);
              case "rotationPending": return SETTLER_IFACE.encodeFunctionResult("rotationPending", [false]);
              case "totalNativeDeposited": return SETTLER_IFACE.encodeFunctionResult("totalNativeDeposited", [ethers.parseEther("0.02")]);
              case "totalNativeWithdrawn": return SETTLER_IFACE.encodeFunctionResult("totalNativeWithdrawn", [ethers.parseEther("0.01")]);
              case "totalUserLiabilitiesNative": return SETTLER_IFACE.encodeFunctionResult("totalUserLiabilitiesNative", [liabWei]);
              case "getDepositLogLength": return SETTLER_IFACE.encodeFunctionResult("getDepositLogLength", [0n]);
              case "lastDepositCutoffBlock": return SETTLER_IFACE.encodeFunctionResult("lastDepositCutoffBlock", [100n]);
            }
          }
          return (baseProvider as any).call(tx);
        }
      };

      const fetchAttempts: Record<string, number> = {};
      const flakyFetch = async (url: string) => {
        fetchAttempts[url] = (fetchAttempts[url] ?? 0) + 1;
        if (url.includes("/status") && fetchAttempts[url] === 1) {
          throw new Error("fetch failed");
        }
        if (url.includes("/rdk/v1/params")) {
          const err: any = new Error("HTTP 404 from " + url);
          err.name = "HttpStatusError";
          err.status = 404;
          throw err;
        }
        if (url.includes("/status")) {
          return {
            result: {
              node_info: { network: "qorechain-diana" },
              sync_info: {
                latest_block_height: "11288821",
                latest_block_hash: "aa".repeat(32),
                latest_block_time: "2026-12-04T22:00:00Z",
                catching_up: false
              }
            }
          };
        }
        return { found: false };
      };

      await withServer(
        {
          deploymentsDir: dir,
          provider: flakyProvider as any,
          fetchJson: flakyFetch,
          readRetryMaxAttempts: 3,
          readRetryBaseDelayMs: 1
        },
        async (port) => {
          const ov = await httpRequestJson(port, "GET", "/api/overview");
          expect(ov.status).to.equal(200);
          expect(blockCalls).to.equal(2);
          expect(ov.body.custody.solvencyExact).to.equal(true);

          const wt = await httpRequestJson(port, "GET", "/api/watchtower");
          expect(wt.status).to.equal(200);
          expect(wt.body.publicVerification.cometLive.reachable).to.equal(true);
          expect(wt.body.publicVerification.cometLive.latestBlockHeight).to.equal(11288821);
          const statusUrl = Object.keys(fetchAttempts).find((u) => u.includes("/status"))!;
          expect(fetchAttempts[statusUrl]).to.equal(2);
          const rdkUrl = Object.keys(fetchAttempts).find((u) => u.includes("/rdk/v1/params"))!;
          expect(fetchAttempts[rdkUrl]).to.equal(1);
        }
      );
    });
  });
});
