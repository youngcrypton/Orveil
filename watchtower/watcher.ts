import { ethers } from "ethers";
import { DatabaseSync } from "node:sqlite";
import * as crypto from "crypto";
import * as fs from "fs";
import * as path from "path";
import * as rlp from "rlp";
import {
  decodeBatchDA,
  computeCanonicalDataHash,
  CanonicalBatchDAPayload
} from "../sequencer/batchEncoding";
import {
  CometBftClient,
  CosmosRestCometBftClient,
  HttpCometBftClient,
  TrustedCometCheckpointInput,
  TrustedCheckpointRecord,
  TrustedCometValidatorSnapshot,
  verifyAndBuildTrustedCheckpoint,
  advanceCometBftLightClient,
  DEFAULT_TRUSTING_PERIOD_MS,
  DEFAULT_MAX_CLOCK_DRIFT_MS,
  DEFAULT_TRUST_LEVEL_NUMERATOR,
  DEFAULT_TRUST_LEVEL_DENOMINATOR
} from "../sequencer/depositIngestor";
import type { EvmWindow } from "@qorechain/sdk";
import {
  ChallengeAttemptResult,
  ChallengeCandidate,
  ChallengeLifecycleEvent,
  ChallengeLifecycleStage,
  ChallengeMethod,
  ChallengeStatus,
  DEFAULT_MIN_CHALLENGER_BALANCE_WEI,
  classifyProvableChallengeMethod,
  computeWithdrawalRootFromDA,
  isTransientChallengeError,
  resolveOnChainDepositSlice,
  validateChallengerAuthorization
} from "./autoChallenger";

export type {
  ChallengeAttemptResult,
  ChallengeCandidate,
  ChallengeLifecycleEvent,
  ChallengeLifecycleStage,
  ChallengeMethod,
  ChallengeStatus
};

/**
 * Independent Watchtower balance & state-root ledger.
 * Does NOT import or delegate to sequencer/matchingEngine.ts AccountLedger.
 */
export class WatchtowerIndependentLedger {
  private balances: Map<string, bigint> = new Map();
  private consumedFillNonces: Map<string, Set<bigint>> = new Map();

  private key(account: string, asset: string): string {
    return `${account.toLowerCase()}:${asset.toLowerCase()}`;
  }

  public getBalance(account: string, asset: string): bigint {
    return this.balances.get(this.key(account, asset)) ?? 0n;
  }

  public credit(account: string, asset: string, amount: bigint): void {
    if (amount < 0n) throw new Error(`WatchtowerIndependentLedger: negative credit ${amount}`);
    const k = this.key(account, asset);
    this.balances.set(k, (this.balances.get(k) ?? 0n) + amount);
  }

  public debit(account: string, asset: string, amount: bigint): void {
    if (amount < 0n) throw new Error(`WatchtowerIndependentLedger: negative debit ${amount}`);
    const k = this.key(account, asset);
    const cur = this.balances.get(k) ?? 0n;
    if (cur < amount) {
      throw new Error(
        `WatchtowerIndependentLedger: insufficient balance for ${account} asset ${asset}: has ${cur}, needs ${amount}`
      );
    }
    this.balances.set(k, cur - amount);
  }

  public isFillNonceConsumed(trader: string, nonce: number | bigint): boolean {
    const set = this.consumedFillNonces.get(trader.toLowerCase());
    return set ? set.has(BigInt(nonce)) : false;
  }

  public consumeFillNonce(trader: string, nonce: number | bigint): void {
    const k = trader.toLowerCase();
    let set = this.consumedFillNonces.get(k);
    if (!set) {
      set = new Set<bigint>();
      this.consumedFillNonces.set(k, set);
    }
    set.add(BigInt(nonce));
  }

  public unconsumeFillNonce(trader: string, nonce: number | bigint): void {
    const set = this.consumedFillNonces.get(trader.toLowerCase());
    if (set) set.delete(BigInt(nonce));
  }

  public getBalancesSnapshot(): Map<string, bigint> {
    return new Map(this.balances);
  }

  public restoreBalances(snapshot: Map<string, bigint>): void {
    this.balances = new Map(snapshot);
  }

  public getConsumedNoncesSnapshot(): Map<string, Set<bigint>> {
    const copy = new Map<string, Set<bigint>>();
    for (const [k, v] of this.consumedFillNonces.entries()) {
      copy.set(k, new Set(v));
    }
    return copy;
  }

  public restoreConsumedNonces(snapshot: Map<string, Set<bigint>>): void {
    const copy = new Map<string, Set<bigint>>();
    for (const [k, v] of snapshot.entries()) {
      copy.set(k, new Set(v));
    }
    this.consumedFillNonces = copy;
  }

  public getAllAccounts(): { trader: string; asset: string; balance: bigint }[] {
    const result: { trader: string; asset: string; balance: bigint }[] = [];
    for (const [k, balance] of this.balances.entries()) {
      const [trader, asset] = k.split(":");
      result.push({ trader, asset, balance });
    }
    result.sort((a, b) => {
      const ta = a.trader.toLowerCase();
      const tb = b.trader.toLowerCase();
      if (ta < tb) return -1;
      if (ta > tb) return 1;
      const aa = a.asset.toLowerCase();
      const ab = b.asset.toLowerCase();
      if (aa < ab) return -1;
      if (aa > ab) return 1;
      return 0;
    });
    return result;
  }

  public getNonZeroSortedAccounts(): { trader: string; asset: string; balance: bigint }[] {
    return this.getAllAccounts().filter((a) => a.balance > 0n);
  }

  public computeStateRootV1(): string {
    const accounts = this.getNonZeroSortedAccounts();
    if (accounts.length === 0) return ethers.ZeroHash;
    let layer = accounts.map((acc) =>
      ethers.solidityPackedKeccak256(
        ["address", "address", "uint256"],
        [acc.trader, acc.asset, acc.balance]
      )
    );
    while (layer.length > 1) {
      const next: string[] = [];
      for (let i = 0; i < layer.length; i += 2) {
        if (i + 1 < layer.length) {
          const a = BigInt(layer[i]);
          const b = BigInt(layer[i + 1]);
          next.push(
            a <= b
              ? ethers.keccak256(ethers.concat([layer[i], layer[i + 1]]))
              : ethers.keccak256(ethers.concat([layer[i + 1], layer[i]]))
          );
        } else {
          next.push(layer[i]);
        }
      }
      layer = next;
    }
    return layer[0];
  }

  public computeStateRootV2(): string {
    const accounts = this.getNonZeroSortedAccounts();
    if (accounts.length === 0) return ethers.ZeroHash;
    let layer = accounts.map((acc) =>
      ethers.solidityPackedKeccak256(
        ["uint8", "string", "address", "address", "uint256"],
        [0x00, "OREVEIL_ACCT_V2", acc.trader, acc.asset, acc.balance]
      )
    );
    while (layer.length > 1) {
      const next: string[] = [];
      for (let i = 0; i < layer.length; i += 2) {
        if (i + 1 < layer.length) {
          const a = BigInt(layer[i]);
          const b = BigInt(layer[i + 1]);
          next.push(
            a <= b
              ? ethers.solidityPackedKeccak256(["uint8", "bytes32", "bytes32"], [0x01, layer[i], layer[i + 1]])
              : ethers.solidityPackedKeccak256(["uint8", "bytes32", "bytes32"], [0x01, layer[i + 1], layer[i]])
          );
        } else {
          next.push(layer[i]);
        }
      }
      layer = next;
    }
    return ethers.solidityPackedKeccak256(
      ["string", "uint256", "bytes32"],
      ["OREVEIL_STATE_ROOT_V2", BigInt(accounts.length), layer[0]]
    );
  }

  public computeStateRoot(version: "V1_READONLY" | "V2_ACTIVE" = "V2_ACTIVE"): string {
    if (version === "V1_READONLY") return this.computeStateRootV1();
    if (version === "V2_ACTIVE") return this.computeStateRootV2();
    throw new Error(`WatchtowerIndependentLedger: unsupported state root version ${String(version)}`);
  }
}

export const DEFAULT_DIANA_RPC = "https://evm-testnet.qore.host";
export const DEFAULT_SETTLER_ADDRESS = "0xc6dcb4577c1b36b78721f9ac656df684f89a6e44";
export const DEFAULT_DIANA_CHAIN_ID = 9800;
export const DEFAULT_COSMOS_CHAIN_ID = "qorechain-diana";
export const DEFAULT_START_BLOCK = 10438000;
export const DEFAULT_CHUNK_SIZE = 5000;

export interface WatchtowerConfig {
  provider?: ethers.Provider | string;
  settlerAddress?: string;
  contractVersion?: "V1_READONLY" | "V2_ACTIVE";
  startBlock?: number;
  chunkSize?: number;
  chainId?: number;
  dbPath?: string;
  feeVault?: string;
  sequencerBondWei?: bigint;
  cometClient?: CometBftClient;
  cosmosChainId?: string;
  requireCometBft?: boolean;
  insecureTestOnlyDisableCometBft?: boolean;
  requireMptVerification?: boolean;
  insecureTestOnlyDisableMpt?: boolean;
  verifyAppHashMatch?: boolean;
  trustedCheckpoint?: TrustedCometCheckpointInput;
  trustingPeriodMs?: number;
  maxClockDriftMs?: number;
  trustLevelNumerator?: number;
  trustLevelDenominator?: number;
  nowMs?: () => number;
  autoChallengeEnabled?: boolean;
  challengerSigner?: ethers.Signer;
  expectedSettlerAddress?: string;
  minChallengerBalanceWei?: bigint;
  challengeMaxRetries?: number;
  challengeRetryBackoffMs?: number;
  challengeMaxTxCount?: number;
  allowSameSignerAsSequencer?: boolean;
  insecureTestOnlyAllowSendTransactionFallback?: boolean;
  requireEvmWindowCheck?: boolean;
  windowRestUrl?: string;
  minRemainingWindowBlocks?: bigint;
  challengerGasLimit?: bigint;
  windowFetcher?: (restUrl: string, cosmosAddress: string) => Promise<EvmWindow>;
  onChallengeEvent?: (event: ChallengeLifecycleEvent) => void;
}

export interface WatchtowerDepositEvent {
  txHash: string;
  logIndex: number;
  blockNumber: number;
  blockHash: string;
  userAddress: string;
  assetAddress: string;
  amountWei: bigint;
}

export interface WatchtowerSolvencyReport {
  assetAddress: string;
  tokenDecimals: number;
  atBatchId: number;
  atBlockNumber: number;
  atBlockHash: string;
  vaultBalanceWei: bigint;
  userLiabilitiesWei: bigint;
  feeLiabilitiesWei: bigint;
  pendingWithdrawalsWei: bigint;
  sequencerBondWei: bigint;
  totalLiabilitiesWei: bigint;
  surplusWei: bigint;
  passed: boolean;
}

export interface ParsedBatchSettledEvent {
  batchId: number;
  prevStateRoot: string;
  newStateRoot: string;
  withdrawalRoot: string;
  dataHash: string;
  blockNumber: number;
  transactionHash: string;
  logIndex: number;
  daPayload?: string;
}

export interface ContinuityReport {
  valid: boolean;
  checkedBatches: number;
  errors: string[];
}

export interface ReplayResult {
  success: boolean;
  verifiedBatches: number;
  finalStateRoot: string;
  divergentBatchId?: number;
  divergenceReason?: string;
}

export interface FraudAlert {
  batchId: number;
  blockNumber: number;
  transactionHash: string;
  onChainStateRoot: string;
  expectedStateRoot: string;
  reason: string;
  timestamp: string;
}

// ============================================================================
// ETHEREUM MERKLE PATRICIA TRIE (MPT) VERIFICATION HELPERS
// ============================================================================

function bytesToNibbles(bytes: Uint8Array): number[] {
  const nibs: number[] = [];
  for (let i = 0; i < bytes.length; i++) {
    nibs.push((bytes[i] >> 4) & 0x0f, bytes[i] & 0x0f);
  }
  return nibs;
}

function compactEncodeNibbles(nibbles: number[], isLeaf: boolean): Uint8Array {
  const odd = nibbles.length % 2;
  const prefix = (isLeaf ? 2 : 0) + odd;
  const out: number[] = [];
  if (odd) {
    out.push((prefix << 4) | nibbles[0]);
    for (let i = 1; i < nibbles.length; i += 2) {
      out.push((nibbles[i] << 4) | nibbles[i + 1]);
    }
  } else {
    out.push(prefix << 4);
    for (let i = 0; i < nibbles.length; i += 2) {
      out.push((nibbles[i] << 4) | nibbles[i + 1]);
    }
  }
  return new Uint8Array(out);
}

function commonNibblePrefixLen(a: number[], b: number[]): number {
  let i = 0;
  while (i < a.length && i < b.length && a[i] === b[i]) i++;
  return i;
}

export function uintToMinimalBeBytes(n: number | bigint): Uint8Array {
  const big = BigInt(n);
  if (big === 0n) return new Uint8Array(0);
  let hex = big.toString(16);
  if (hex.length % 2 !== 0) hex = "0" + hex;
  return ethers.getBytes("0x" + hex);
}

export function computeEthereumMptRoot(
  entries: Array<{ key: Uint8Array; val: Uint8Array }>
): string {
  if (entries.length === 0) {
    return ethers.keccak256(rlp.encode(new Uint8Array(0)));
  }
  const items = entries.map((e) => ({ nibs: bytesToNibbles(e.key), val: e.val }));

  const encodeOrHash = (node: any): any => {
    const encoded = rlp.encode(node);
    if (encoded.length >= 32) {
      return ethers.getBytes(ethers.keccak256(encoded));
    }
    return node;
  };

  const buildNode = (group: Array<{ nibs: number[]; val: Uint8Array }>, depth: number): any => {
    if (group.length === 0) return new Uint8Array(0);
    if (group.length === 1) {
      return [compactEncodeNibbles(group[0].nibs.slice(depth), true), group[0].val];
    }
    let minPrefix = group[0].nibs.length - depth;
    for (let i = 1; i < group.length; i++) {
      minPrefix = Math.min(
        minPrefix,
        commonNibblePrefixLen(group[0].nibs.slice(depth), group[i].nibs.slice(depth))
      );
    }
    if (minPrefix > 0) {
      const shared = group[0].nibs.slice(depth, depth + minPrefix);
      const child = buildNode(group, depth + minPrefix);
      return [compactEncodeNibbles(shared, false), encodeOrHash(child)];
    }
    const branch: any[] = Array.from({ length: 17 }, () => new Uint8Array(0));
    const buckets: Array<Array<{ nibs: number[]; val: Uint8Array }>> = Array.from(
      { length: 16 },
      () => []
    );
    for (const item of group) {
      if (item.nibs.length === depth) {
        branch[16] = item.val;
      } else {
        buckets[item.nibs[depth]].push(item);
      }
    }
    for (let i = 0; i < 16; i++) {
      if (buckets[i].length > 0) {
        branch[i] = encodeOrHash(buildNode(buckets[i], depth + 1));
      }
    }
    return branch;
  };

  return ethers.keccak256(rlp.encode(buildNode(items, 0)));
}

export function encodeRpcTxBytes(tx: Record<string, any>): { hash: string; serialized: Uint8Array } {
  const typeNum = Number(tx.type ?? 0);
  const sigV = tx.v !== undefined ? BigInt(tx.v) : undefined;
  const sig = {
    r: String(tx.r),
    s: String(tx.s),
    v: sigV,
    yParity: tx.yParity !== undefined ? (Number(tx.yParity) as 0 | 1) : undefined
  } as ethers.SignatureLike;
  const txObj = ethers.Transaction.from({
    type: typeNum,
    to: tx.to || null,
    nonce: Number(tx.nonce),
    gasLimit: BigInt(tx.gas ?? tx.gasLimit),
    gasPrice: tx.gasPrice !== undefined ? BigInt(tx.gasPrice) : undefined,
    maxPriorityFeePerGas:
      tx.maxPriorityFeePerGas !== undefined ? BigInt(tx.maxPriorityFeePerGas) : undefined,
    maxFeePerGas: tx.maxFeePerGas !== undefined ? BigInt(tx.maxFeePerGas) : undefined,
    data: tx.input ?? tx.data ?? "0x",
    value: BigInt(tx.value ?? 0),
    chainId:
      tx.chainId !== undefined
        ? BigInt(tx.chainId)
        : typeNum === 0 && sigV !== undefined && sigV >= 35n
          ? (sigV - 35n) / 2n
          : 0n,
    accessList: tx.accessList ?? undefined,
    signature: sig
  });
  return { hash: txObj.hash!, serialized: ethers.getBytes(txObj.serialized) };
}

export function encodeRpcReceiptBytes(rcpt: Record<string, any>): Uint8Array {
  const statusVal =
    rcpt.status === "0x1" || rcpt.status === 1 ? uintToMinimalBeBytes(1) : new Uint8Array(0);
  const cumGas = uintToMinimalBeBytes(BigInt(rcpt.cumulativeGasUsed ?? 0));
  const bloom = ethers.getBytes(rcpt.logsBloom);
  const logs = (rcpt.logs ?? []).map((l: any) => [
    ethers.getBytes(l.address),
    (l.topics ?? []).map((t: string) => ethers.getBytes(t)),
    ethers.getBytes(l.data ?? "0x")
  ]);
  const rlpPayload = rlp.encode([statusVal, cumGas, bloom, logs]);
  const typeNum = Number(rcpt.type ?? 0);
  if (typeNum === 0) return rlpPayload;
  const out = new Uint8Array(1 + rlpPayload.length);
  out[0] = typeNum;
  out.set(rlpPayload, 1);
  return out;
}

export interface PqcEvmWindowUsedEvent {
  address: string;
  evmAddress: string;
  windowOpenHeight: bigint;
  usedTxs: bigint;
  usedValue: bigint;
  txValue: bigint;
  source: string;
}

export interface EvmWindowMonitorAlert {
  type: "WINDOW_REPLACED" | "UNEXPECTED_WINDOW_CONSUMPTION" | "LOW_WINDOW_QUOTA";
  severity: "CRITICAL" | "WARNING";
  address: string;
  evmAddress: string;
  windowOpenHeight: bigint;
  details: string;
}

export interface CosmosEventAttributeLike {
  key: string;
  value?: string | null;
}

export interface CosmosEventLike {
  type: string;
  attributes?: CosmosEventAttributeLike[];
}

function decodeMaybeBase64Attr(raw: string | null | undefined, expectAsciiKey = false): string {
  if (!raw) return "";
  if (expectAsciiKey && raw.includes("_")) return raw;
  if (!expectAsciiKey && (raw.startsWith("qor1") || raw.startsWith("0x") || /^\d+$/.test(raw))) {
    return raw;
  }
  if (raw.length >= 4 && raw.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(raw)) {
    try {
      const decoded = Buffer.from(raw, "base64").toString("utf8");
      if (/^[\x20-\x7e]+$/.test(decoded) && Buffer.from(decoded, "utf8").toString("base64") === raw) {
        return decoded;
      }
    } catch {
      // not base64
    }
  }
  return raw;
}

/**
 * Parses Diana v3.2.9 `pqc_evm_window_used` events from Cosmos/CometBFT tx or block events.
 */
export function parsePqcEvmWindowUsedEvents(events: CosmosEventLike[]): PqcEvmWindowUsedEvent[] {
  const parsed: PqcEvmWindowUsedEvent[] = [];
  for (const ev of events) {
    if (ev.type !== "pqc_evm_window_used" || !Array.isArray(ev.attributes)) continue;
    const attrs = new Map<string, string>();
    for (const a of ev.attributes) {
      const k = decodeMaybeBase64Attr(a.key, true).trim();
      const v = decodeMaybeBase64Attr(a.value, false).trim();
      if (k) attrs.set(k, v);
    }
    const address = attrs.get("address") ?? "";
    const evmAddress = attrs.get("evm_address") ?? "";
    if (!address && !evmAddress) continue;
    parsed.push({
      address,
      evmAddress,
      windowOpenHeight: BigInt(attrs.get("window_open_height") || "0"),
      usedTxs: BigInt(attrs.get("used_txs") || "0"),
      usedValue: BigInt(attrs.get("used_value") || "0"),
      txValue: BigInt(attrs.get("tx_value") || "0"),
      source: attrs.get("source") ?? ""
    });
  }
  return parsed;
}

/**
 * Evaluates parsed `pqc_evm_window_used` events against expected sequencer window invariants.
 */
export function evaluateEvmWindowUsage(
  events: PqcEvmWindowUsedEvent[],
  opts: {
    monitoredAddress?: string;
    monitoredEvmAddress?: string;
    expectedWindowOpenHeight?: bigint;
    expectedSources?: string[];
    maxTxs?: bigint;
    maxValueUqor?: bigint;
    minRemainingTxs?: bigint;
    minRemainingValueUqor?: bigint;
  }
): EvmWindowMonitorAlert[] {
  const alerts: EvmWindowMonitorAlert[] = [];
  const normCosmos = opts.monitoredAddress?.toLowerCase();
  const normEvm = opts.monitoredEvmAddress?.toLowerCase();
  const allowedSources = opts.expectedSources?.map((s) => s.toLowerCase());

  for (const ev of events) {
    if (normCosmos && ev.address.toLowerCase() !== normCosmos) continue;
    if (normEvm && ev.evmAddress.toLowerCase() !== normEvm) continue;

    if (
      opts.expectedWindowOpenHeight !== undefined &&
      ev.windowOpenHeight !== opts.expectedWindowOpenHeight
    ) {
      alerts.push({
        type: "WINDOW_REPLACED",
        severity: "CRITICAL",
        address: ev.address,
        evmAddress: ev.evmAddress,
        windowOpenHeight: ev.windowOpenHeight,
        details: `EVM authorization window replaced: expected window_open_height=${opts.expectedWindowOpenHeight}, observed=${ev.windowOpenHeight}`
      });
    }

    if (allowedSources && allowedSources.length > 0 && !allowedSources.includes(ev.source.toLowerCase())) {
      alerts.push({
        type: "UNEXPECTED_WINDOW_CONSUMPTION",
        severity: "CRITICAL",
        address: ev.address,
        evmAddress: ev.evmAddress,
        windowOpenHeight: ev.windowOpenHeight,
        details: `Unexpected EVM window consumption source="${ev.source}" (tx_value=${ev.txValue})`
      });
    }

    if (opts.maxTxs !== undefined && opts.minRemainingTxs !== undefined) {
      const remTxs = opts.maxTxs - ev.usedTxs;
      if (remTxs <= opts.minRemainingTxs) {
        alerts.push({
          type: "LOW_WINDOW_QUOTA",
          severity: "WARNING",
          address: ev.address,
          evmAddress: ev.evmAddress,
          windowOpenHeight: ev.windowOpenHeight,
          details: `Low remaining EVM window transactions: remaining=${remTxs} (used=${ev.usedTxs}/${opts.maxTxs})`
        });
      }
    }

    if (opts.maxValueUqor !== undefined && opts.minRemainingValueUqor !== undefined) {
      const remVal = opts.maxValueUqor - ev.usedValue;
      if (remVal <= opts.minRemainingValueUqor) {
        alerts.push({
          type: "LOW_WINDOW_QUOTA",
          severity: "WARNING",
          address: ev.address,
          evmAddress: ev.evmAddress,
          windowOpenHeight: ev.windowOpenHeight,
          details: `Low remaining EVM window value: remaining=${remVal} uqor (used=${ev.usedValue}/${opts.maxValueUqor})`
        });
      }
    }
  }
  return alerts;
}

export interface WatchtowerReport {
  chainId: number;
  settlerAddress: string;
  syncedBlock: number;
  latestBlock: number;
  totalBatchesProcessed: number;
  latestVerifiedBatchId: number;
  latestVerifiedStateRoot: string;
  integrityStatus: "HEALTHY_AND_VERIFIED" | "DIVERGENT" | "INITIALIZING";
  divergentBatches: FraudAlert[];
}

const SETTLER_ABI = [
  "event Deposited(address indexed user, address indexed asset, uint256 amount)",
  "event BatchSettled(uint256 indexed batchId, bytes32 prevStateRoot, bytes32 newStateRoot, bytes32 withdrawalRoot, bytes32 dataHash)",
  "event BatchDataPublished(uint256 indexed batchId, bytes32 indexed dataHash, uint256 dataLength)",
  "event WithdrawalExecuted(uint256 indexed batchId, uint256 indexed withdrawalIndex, address indexed recipient, address asset, uint256 amount)",
  "event BatchChallenged(uint256 indexed batchId, address indexed challenger, uint8 reasonCode)",
  "event SequencerSlashed(address indexed sequencer, address indexed challenger, uint256 challengerReward, uint256 burnedAmount)",
  "function settleBatch(uint256 batchId, bytes32 prevStateRoot, bytes32 newStateRoot, bytes32 withdrawalRoot, bytes calldata daPayload, bytes calldata signature)",
  "function challengeBatch(uint256 batchId, bytes calldata daPayload, uint256 priorBatchId, bytes calldata priorDaPayload)",
  "function challengeStateTransition(uint256 batchId, bytes calldata daPayload, tuple(address trader, address asset, uint256 balance)[] prevAccounts, uint256 startDepositIdx, uint256 endDepositIdx)",
  "function getDepositLogLength() external view returns (uint256)",
  "function depositLog(uint256) external view returns (address user, address asset, uint256 amount, uint64 blockNumber)",
  "function batchDepositCutoffBlocks(uint256) external view returns (uint64)",
  "function batchTimestamps(uint256) external view returns (uint256)",
  "function batchChallenged(uint256) external view returns (bool)",
  "function batchDataHashes(uint256) external view returns (bytes32)",
  "function batchPostAccountCounts(uint256) external view returns (uint32)",
  "function challengeWindow() external view returns (uint256)",
  "function latestBatchId() external view returns (uint256)",
  "function latestStateRoot() external view returns (bytes32)",
  "function batchStateRoots(uint256) external view returns (bytes32)",
  "function batchWithdrawalRoots(uint256) external view returns (bytes32)",
  "function sequencerAddress() external view returns (address)",
  "function sequencerPublicKey() external view returns (bytes)"
];

/**
 * OreVeilWatchtower
 * 
 * Autonomous, non-custodial monitoring engine for the OreVeil FBA Rollup.
 * Connects to QoreChain Diana Testnet, audits on-chain BatchSettled events,
 * validates state continuity invariants, deterministically replays state transitions,
 * and produces structured fraud alerts upon detecting invalid commitments.
 */
export class OreVeilWatchtower {
  public provider: ethers.Provider;
  public settlerAddress: string;
  public readonly contractVersion: "V1_READONLY" | "V2_ACTIVE";
  public settlerContract: ethers.Contract;
  public startBlock: number;
  public chunkSize: number;
  public chainId: number;

  public syncedBlock: number;
  public feeVault?: string;
  public sequencerBondWei: bigint;
  public cometClient?: CometBftClient;
  public cosmosChainId: string;
  public requireCometBft: boolean;
  public insecureTestOnlyDisableCometBft: boolean;
  public requireMptVerification: boolean;
  public insecureTestOnlyDisableMpt: boolean;
  public verifyAppHashMatch: boolean;
  public trustingPeriodMs: number;
  public maxClockDriftMs: number;
  public trustLevelNumerator: number;
  public trustLevelDenominator: number;
  public nowMs: () => number;
  public readonly dbPath: string;
  private readonly wtDb: DatabaseSync;
  public lastVerifiedCutoffBlock: number = 0;

  public autoChallengeEnabled: boolean;
  public challengerSigner?: ethers.Signer;
  public expectedSettlerAddress?: string;
  public minChallengerBalanceWei: bigint;
  public challengeMaxRetries: number;
  public challengeRetryBackoffMs: number;
  public challengeMaxTxCount: number;
  public allowSameSignerAsSequencer: boolean;
  private readonly insecureTestOnlyAllowSendTransactionFallback: boolean;
  public requireEvmWindowCheck?: boolean;
  public windowRestUrl?: string;
  public minRemainingWindowBlocks?: bigint;
  public challengerGasLimit: bigint;
  public windowFetcher?: (restUrl: string, cosmosAddress: string) => Promise<EvmWindow>;
  public onChallengeEvent?: (event: ChallengeLifecycleEvent) => void;
  public pendingChallengeCandidates: Map<number, ChallengeCandidate> = new Map();
  public inFlightChallengeBatches: Set<number> = new Set();
  public challengeTxCount: number = 0;
  public challengeEvents: ChallengeLifecycleEvent[] = [];
  public readonly workerId: string = crypto.randomUUID();

  public batches: Map<number, ParsedBatchSettledEvent> = new Map();
  public ledger: WatchtowerIndependentLedger = new WatchtowerIndependentLedger();
  public latestVerifiedBatchId: number = 0;
  public latestVerifiedStateRoot: string = ethers.ZeroHash;
  public integrityStatus: "HEALTHY_AND_VERIFIED" | "DIVERGENT" | "INITIALIZING" = "INITIALIZING";
  public divergentBatches: FraudAlert[] = [];
  public consumedFillNonces: Map<string, Set<bigint>> = new Map();
  public batchHistory: Map<number, {
    event: ParsedBatchSettledEvent;
    daPayload?: Uint8Array;
    consumedNonces: { trader: string; nonce: bigint }[];
    balancesSnapshot: Map<string, bigint>;
    noncesSnapshot: Map<string, Set<bigint>>;
  }> = new Map();

  public isFillNonceConsumed(trader: string, nonce: number | bigint): boolean {
    const set = this.consumedFillNonces.get(trader.toLowerCase());
    return set ? set.has(BigInt(nonce)) : false;
  }

  public consumeFillNonce(trader: string, nonce: number | bigint): void {
    const key = trader.toLowerCase();
    let set = this.consumedFillNonces.get(key);
    if (!set) {
      set = new Set<bigint>();
      this.consumedFillNonces.set(key, set);
    }
    set.add(BigInt(nonce));
  }

  public unconsumeFillNonce(trader: string, nonce: number | bigint): void {
    const key = trader.toLowerCase();
    const set = this.consumedFillNonces.get(key);
    if (set) {
      set.delete(BigInt(nonce));
    }
  }

  constructor(config: WatchtowerConfig = {}) {
    if (typeof config.provider === "string") {
      this.provider = new ethers.JsonRpcProvider(config.provider);
    } else if (config.provider) {
      this.provider = config.provider;
    } else {
      this.provider = new ethers.JsonRpcProvider(DEFAULT_DIANA_RPC);
    }

    this.settlerAddress = (config.settlerAddress ?? DEFAULT_SETTLER_ADDRESS).toLowerCase();
    const resolvedVersion =
      config.contractVersion ??
      (this.settlerAddress === DEFAULT_SETTLER_ADDRESS ? "V1_READONLY" : "V2_ACTIVE");
    if (resolvedVersion !== "V1_READONLY" && resolvedVersion !== "V2_ACTIVE") {
      throw new Error(`OreVeilWatchtower: unsupported contractVersion=${String(resolvedVersion)}`);
    }
    this.contractVersion = resolvedVersion;
    this.settlerContract = new ethers.Contract(this.settlerAddress, SETTLER_ABI, this.provider);
    this.startBlock = config.startBlock ?? DEFAULT_START_BLOCK;
    this.chunkSize = config.chunkSize ?? DEFAULT_CHUNK_SIZE;
    this.chainId = config.chainId ?? DEFAULT_DIANA_CHAIN_ID;
    this.syncedBlock = this.startBlock;
    this.feeVault = config.feeVault ? ethers.getAddress(config.feeVault).toLowerCase() : undefined;
    this.sequencerBondWei = config.sequencerBondWei ?? 0n;
    this.cometClient = config.cometClient;
    this.cosmosChainId = config.cosmosChainId ?? DEFAULT_COSMOS_CHAIN_ID;
    this.requireCometBft = config.requireCometBft ?? true;
    this.insecureTestOnlyDisableCometBft = config.insecureTestOnlyDisableCometBft ?? false;
    this.requireMptVerification = config.requireMptVerification ?? true;
    this.insecureTestOnlyDisableMpt = config.insecureTestOnlyDisableMpt ?? false;
    this.verifyAppHashMatch = config.verifyAppHashMatch ?? true;
    this.trustingPeriodMs =
      config.trustedCheckpoint?.trustingPeriodMs ??
      config.trustingPeriodMs ??
      DEFAULT_TRUSTING_PERIOD_MS;
    this.maxClockDriftMs = config.maxClockDriftMs ?? DEFAULT_MAX_CLOCK_DRIFT_MS;
    this.trustLevelNumerator =
      config.trustedCheckpoint?.trustLevelNumerator ??
      config.trustLevelNumerator ??
      DEFAULT_TRUST_LEVEL_NUMERATOR;
    this.trustLevelDenominator =
      config.trustedCheckpoint?.trustLevelDenominator ??
      config.trustLevelDenominator ??
      DEFAULT_TRUST_LEVEL_DENOMINATOR;
    this.nowMs = config.nowMs ?? (() => Date.now());
    this.autoChallengeEnabled = config.autoChallengeEnabled ?? false;
    this.challengerSigner = config.challengerSigner;
    this.expectedSettlerAddress = config.expectedSettlerAddress?.toLowerCase();
    this.minChallengerBalanceWei = config.minChallengerBalanceWei ?? DEFAULT_MIN_CHALLENGER_BALANCE_WEI;
    this.challengeMaxRetries = config.challengeMaxRetries ?? 3;
    this.challengeRetryBackoffMs = config.challengeRetryBackoffMs ?? 500;
    this.challengeMaxTxCount = config.challengeMaxTxCount ?? 5;
    this.allowSameSignerAsSequencer = config.allowSameSignerAsSequencer ?? false;
    this.insecureTestOnlyAllowSendTransactionFallback =
      config.insecureTestOnlyAllowSendTransactionFallback ?? false;
    if (this.insecureTestOnlyAllowSendTransactionFallback && this.chainId === DEFAULT_DIANA_CHAIN_ID) {
      throw new Error(
        "OreVeilWatchtower: insecureTestOnlyAllowSendTransactionFallback cannot be enabled on Diana (chainId=9800)"
      );
    }
    this.requireEvmWindowCheck = config.requireEvmWindowCheck;
    this.windowRestUrl = config.windowRestUrl;
    this.minRemainingWindowBlocks = config.minRemainingWindowBlocks;
    this.challengerGasLimit = config.challengerGasLimit ?? 5_500_000n;
    this.windowFetcher = config.windowFetcher;
    this.onChallengeEvent = config.onChallengeEvent;
    if (!this.requireCometBft && !this.insecureTestOnlyDisableCometBft) {
      throw new Error(
        "OreVeilWatchtower: disabling CometBFT finality requires insecureTestOnlyDisableCometBft=true"
      );
    }
    if (!this.requireMptVerification && !this.insecureTestOnlyDisableMpt) {
      throw new Error(
        "OreVeilWatchtower: disabling EVM MPT inclusion verification requires insecureTestOnlyDisableMpt=true"
      );
    }

    this.dbPath = config.dbPath ?? ":memory:";
    if (this.dbPath !== ":memory:") {
      const dir = path.dirname(path.resolve(this.dbPath));
      if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
    }
    this.wtDb = new DatabaseSync(this.dbPath);
    this.initWatchtowerSchema();
    this.hydrateFromWatchtowerDb();
    if (config.trustedCheckpoint) {
      this.pinTrustedCheckpoint(config.trustedCheckpoint);
    }
  }

  public close(): void {
    if (this.wtDb.isOpen) {
      this.wtDb.close();
    }
  }

  private initWatchtowerSchema(): void {
    this.wtDb.exec("PRAGMA busy_timeout = 5000;");
    if (this.dbPath !== ":memory:") {
      this.wtDb.exec("PRAGMA journal_mode = WAL;");
      this.wtDb.exec("PRAGMA synchronous = FULL;");
    }
    this.wtDb.exec(`
      CREATE TABLE IF NOT EXISTS wt_sync_state (
        chain_id                 INTEGER NOT NULL,
        settler_address          TEXT NOT NULL,
        synced_block             INTEGER NOT NULL,
        last_verified_batch_id   INTEGER NOT NULL,
        last_verified_cutoff     INTEGER NOT NULL,
        last_verified_root       TEXT NOT NULL,
        integrity_status         TEXT NOT NULL,
        updated_at               TEXT NOT NULL,
        PRIMARY KEY (chain_id, settler_address)
      );

      CREATE TABLE IF NOT EXISTS wt_finalized_deposits (
        chain_id          INTEGER NOT NULL,
        settler_address   TEXT NOT NULL,
        tx_hash           TEXT NOT NULL,
        log_index         INTEGER NOT NULL,
        block_number      INTEGER NOT NULL,
        block_hash        TEXT NOT NULL,
        user_address      TEXT NOT NULL,
        asset_address     TEXT NOT NULL,
        amount_wei        TEXT NOT NULL,
        applied_batch_id  INTEGER,
        PRIMARY KEY (chain_id, settler_address, tx_hash, log_index)
      );

      CREATE TABLE IF NOT EXISTS wt_account_balances (
        chain_id          INTEGER NOT NULL,
        settler_address   TEXT NOT NULL,
        account_kind      TEXT NOT NULL CHECK (account_kind IN ('TRADER', 'FEE_VAULT')),
        account_address   TEXT NOT NULL,
        asset_address     TEXT NOT NULL,
        balance_wei       TEXT NOT NULL,
        PRIMARY KEY (chain_id, settler_address, account_kind, account_address, asset_address)
      );

      CREATE TABLE IF NOT EXISTS wt_consumed_nonces (
        chain_id          INTEGER NOT NULL,
        settler_address   TEXT NOT NULL,
        trader_address    TEXT NOT NULL,
        order_nonce       TEXT NOT NULL,
        batch_id          INTEGER NOT NULL,
        PRIMARY KEY (chain_id, settler_address, trader_address, order_nonce)
      );

      CREATE TABLE IF NOT EXISTS wt_pending_withdrawals (
        chain_id            INTEGER NOT NULL,
        settler_address     TEXT NOT NULL,
        batch_id            INTEGER NOT NULL,
        withdrawal_index    INTEGER NOT NULL,
        recipient           TEXT NOT NULL,
        asset_address       TEXT NOT NULL,
        amount_wei          TEXT NOT NULL,
        status              TEXT NOT NULL CHECK (status IN ('UNCLAIMED', 'EXECUTED')),
        executed_tx_hash    TEXT,
        executed_block      INTEGER,
        executed_block_hash TEXT,
        PRIMARY KEY (chain_id, settler_address, batch_id, withdrawal_index)
      );

      CREATE TABLE IF NOT EXISTS wt_batches (
        chain_id             INTEGER NOT NULL,
        settler_address      TEXT NOT NULL,
        batch_id             INTEGER NOT NULL,
        prev_state_root      TEXT NOT NULL,
        new_state_root       TEXT NOT NULL,
        withdrawal_root      TEXT NOT NULL,
        data_hash            TEXT NOT NULL,
        prev_cutoff_block    INTEGER NOT NULL,
        deposit_cutoff_block INTEGER NOT NULL,
        block_number         INTEGER NOT NULL,
        transaction_hash     TEXT NOT NULL,
        log_index            INTEGER NOT NULL,
        da_payload_hex       TEXT NOT NULL,
        PRIMARY KEY (chain_id, settler_address, batch_id)
      );

      CREATE TABLE IF NOT EXISTS wt_fraud_alerts (
        id                   INTEGER PRIMARY KEY AUTOINCREMENT,
        chain_id             INTEGER NOT NULL,
        settler_address      TEXT NOT NULL,
        batch_id             INTEGER NOT NULL,
        block_number         INTEGER NOT NULL,
        transaction_hash     TEXT NOT NULL,
        on_chain_state_root  TEXT NOT NULL,
        expected_state_root  TEXT NOT NULL,
        reason               TEXT NOT NULL,
        timestamp            TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS wt_solvency_checks (
        id                       INTEGER PRIMARY KEY AUTOINCREMENT,
        chain_id                 INTEGER NOT NULL,
        settler_address          TEXT NOT NULL,
        batch_id                 INTEGER NOT NULL,
        block_number             INTEGER NOT NULL,
        block_hash               TEXT NOT NULL,
        asset_address            TEXT NOT NULL,
        token_decimals           INTEGER NOT NULL,
        vault_balance_wei        TEXT NOT NULL,
        user_liabilities_wei     TEXT NOT NULL,
        fee_liabilities_wei      TEXT NOT NULL,
        pending_withdrawals_wei  TEXT NOT NULL,
        sequencer_bond_wei       TEXT NOT NULL,
        passed                   INTEGER NOT NULL CHECK (passed IN (0, 1)),
        created_at               TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS wt_trusted_checkpoint (
        chain_id                     INTEGER NOT NULL,
        settler_address              TEXT NOT NULL,
        cosmos_chain_id              TEXT NOT NULL,
        trusted_height               INTEGER NOT NULL CHECK (trusted_height >= 0),
        trusted_time_iso             TEXT NOT NULL,
        trusted_time_ms              INTEGER NOT NULL CHECK (trusted_time_ms >= 0),
        trusted_block_hash           TEXT NOT NULL,
        trusted_app_hash             TEXT NOT NULL,
        trusted_validators_hash      TEXT NOT NULL,
        trusted_next_validators_hash TEXT NOT NULL,
        trusted_signed_header_json   TEXT NOT NULL,
        trusted_validators_json      TEXT NOT NULL,
        trusting_period_ms           INTEGER NOT NULL CHECK (trusting_period_ms > 0),
        trust_level_numerator        INTEGER NOT NULL CHECK (trust_level_numerator >= 1),
        trust_level_denominator      INTEGER NOT NULL CHECK (trust_level_denominator > trust_level_numerator),
        updated_at                   TEXT NOT NULL,
        PRIMARY KEY (chain_id, settler_address)
      );

      CREATE TABLE IF NOT EXISTS wt_verified_blocks (
        chain_id        INTEGER NOT NULL,
        settler_address TEXT NOT NULL,
        block_number    INTEGER NOT NULL,
        block_hash      TEXT NOT NULL,
        parent_hash     TEXT NOT NULL,
        state_root      TEXT,
        PRIMARY KEY (chain_id, settler_address, block_number)
      );

      CREATE TABLE IF NOT EXISTS wt_challenge_submissions (
        chain_id        INTEGER NOT NULL,
        settler_address TEXT NOT NULL,
        batch_id        INTEGER NOT NULL,
        status          TEXT NOT NULL,
        method          TEXT,
        tx_hash         TEXT,
        nonce           INTEGER,
        tx_to           TEXT,
        tx_data         TEXT,
        tx_gas_limit    TEXT,
        tx_gas_price    TEXT,
        worker_id       TEXT,
        attempts        INTEGER NOT NULL DEFAULT 0,
        last_error      TEXT,
        updated_at      TEXT NOT NULL,
        PRIMARY KEY (chain_id, settler_address, batch_id)
      );
    `);

    const subCols = this.wtDb
      .prepare("PRAGMA table_info(wt_challenge_submissions)")
      .all() as Array<{ name: string }>;
    const existingColNames = new Set(subCols.map((c) => c.name));
    for (const col of ["tx_to", "tx_data", "tx_gas_limit", "tx_gas_price"]) {
      if (!existingColNames.has(col)) {
        this.wtDb.exec(`ALTER TABLE wt_challenge_submissions ADD COLUMN ${col} TEXT;`);
      }
    }
  }

  public pinTrustedCheckpoint(cp: TrustedCometCheckpointInput): TrustedCheckpointRecord {
    const built = verifyAndBuildTrustedCheckpoint(cp, {
      chainId: this.chainId,
      settlerAddress: this.settlerAddress,
      cosmosChainId: this.cosmosChainId,
      trustingPeriodMs: this.trustingPeriodMs,
      maxClockDriftMs: this.maxClockDriftMs,
      trustLevelNumerator: this.trustLevelNumerator,
      trustLevelDenominator: this.trustLevelDenominator,
      nowMs: this.nowMs()
    });
    return this.runWtTx(() => {
      const existing = this.getTrustedCheckpoint();
      if (existing) {
        if (existing.cosmosChainId !== built.cosmosChainId) {
          throw new Error(
            `Watchtower trusted checkpoint cosmosChainId mismatch: stored=${existing.cosmosChainId}, requested=${built.cosmosChainId}`
          );
        }
        if (
          existing.trustedHeight === built.trustedHeight &&
          (existing.trustedBlockHash !== built.trustedBlockHash ||
            existing.trustedValidatorsHash !== built.trustedValidatorsHash)
        ) {
          throw new Error(
            `Watchtower pinned checkpoint conflict at #${built.trustedHeight}: stored=(${existing.trustedBlockHash}, ${existing.trustedValidatorsHash}), requested=(${built.trustedBlockHash}, ${built.trustedValidatorsHash})`
          );
        }
        return existing;
      }
      this.upsertTrustedCheckpointInternal(built, new Date().toISOString());
      return this.getTrustedCheckpoint()!;
    });
  }

  public getTrustedCheckpoint(): TrustedCheckpointRecord | null {
    const r = this.wtDb
      .prepare(
        `SELECT * FROM wt_trusted_checkpoint WHERE chain_id = ? AND settler_address = ?`
      )
      .get(this.chainId, this.settlerAddress);
    if (!r) return null;
    return {
      chainId: Number(r.chain_id),
      settlerAddress: String(r.settler_address),
      cosmosChainId: String(r.cosmos_chain_id),
      trustedHeight: Number(r.trusted_height),
      trustedTimeIso: String(r.trusted_time_iso),
      trustedTimeMs: Number(r.trusted_time_ms),
      trustedBlockHash: String(r.trusted_block_hash),
      trustedAppHash: String(r.trusted_app_hash),
      trustedValidatorsHash: String(r.trusted_validators_hash),
      trustedNextValidatorsHash: String(r.trusted_next_validators_hash),
      trustedSignedHeaderJson: String(r.trusted_signed_header_json),
      trustedValidators: JSON.parse(String(r.trusted_validators_json)) as TrustedCometValidatorSnapshot[],
      trustingPeriodMs: Number(r.trusting_period_ms),
      trustLevelNumerator: Number(r.trust_level_numerator),
      trustLevelDenominator: Number(r.trust_level_denominator),
      updatedAt: String(r.updated_at)
    };
  }

  private upsertTrustedCheckpointInternal(
    cp: Omit<TrustedCheckpointRecord, "updatedAt">,
    nowIso: string
  ): void {
    this.wtDb
      .prepare(
        `INSERT INTO wt_trusted_checkpoint (
           chain_id, settler_address, cosmos_chain_id,
           trusted_height, trusted_time_iso, trusted_time_ms,
           trusted_block_hash, trusted_app_hash,
           trusted_validators_hash, trusted_next_validators_hash,
           trusted_signed_header_json, trusted_validators_json,
           trusting_period_ms, trust_level_numerator, trust_level_denominator, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (chain_id, settler_address) DO UPDATE SET
           cosmos_chain_id = excluded.cosmos_chain_id,
           trusted_height = excluded.trusted_height,
           trusted_time_iso = excluded.trusted_time_iso,
           trusted_time_ms = excluded.trusted_time_ms,
           trusted_block_hash = excluded.trusted_block_hash,
           trusted_app_hash = excluded.trusted_app_hash,
           trusted_validators_hash = excluded.trusted_validators_hash,
           trusted_next_validators_hash = excluded.trusted_next_validators_hash,
           trusted_signed_header_json = excluded.trusted_signed_header_json,
           trusted_validators_json = excluded.trusted_validators_json,
           trusting_period_ms = excluded.trusting_period_ms,
           trust_level_numerator = excluded.trust_level_numerator,
           trust_level_denominator = excluded.trust_level_denominator,
           updated_at = excluded.updated_at`
      )
      .run(
        this.chainId,
        this.settlerAddress,
        cp.cosmosChainId,
        cp.trustedHeight,
        cp.trustedTimeIso,
        cp.trustedTimeMs,
        cp.trustedBlockHash,
        cp.trustedAppHash,
        cp.trustedValidatorsHash,
        cp.trustedNextValidatorsHash,
        cp.trustedSignedHeaderJson,
        JSON.stringify(cp.trustedValidators),
        cp.trustingPeriodMs,
        cp.trustLevelNumerator,
        cp.trustLevelDenominator,
        nowIso
      );
  }

  private hydrateFromWatchtowerDb(): void {
    const stateRow = this.wtDb
      .prepare(
        `SELECT synced_block, last_verified_batch_id, last_verified_cutoff, last_verified_root, integrity_status
         FROM wt_sync_state WHERE chain_id = ? AND settler_address = ?`
      )
      .get(this.chainId, this.settlerAddress);

    if (stateRow) {
      this.syncedBlock = Number(stateRow.synced_block);
      this.latestVerifiedBatchId = Number(stateRow.last_verified_batch_id);
      this.lastVerifiedCutoffBlock = Number(stateRow.last_verified_cutoff);
      this.latestVerifiedStateRoot = String(stateRow.last_verified_root);
      this.integrityStatus = String(stateRow.integrity_status) as
        | "HEALTHY_AND_VERIFIED"
        | "DIVERGENT"
        | "INITIALIZING";
    } else {
      this.wtDb
        .prepare(
          `INSERT INTO wt_sync_state (
             chain_id, settler_address, synced_block, last_verified_batch_id,
             last_verified_cutoff, last_verified_root, integrity_status, updated_at
           ) VALUES (?, ?, ?, 0, ?, ?, 'INITIALIZING', ?)`
        )
        .run(
          this.chainId,
          this.settlerAddress,
          this.syncedBlock,
          this.startBlock > 0 ? this.startBlock - 1 : 0,
          ethers.ZeroHash,
          new Date().toISOString()
        );
      this.lastVerifiedCutoffBlock = this.startBlock > 0 ? this.startBlock - 1 : 0;
    }

    // Hydrate ledger balances
    const balRows = this.wtDb
      .prepare(
        `SELECT account_address, asset_address, balance_wei
         FROM wt_account_balances WHERE chain_id = ? AND settler_address = ?`
      )
      .all(this.chainId, this.settlerAddress);
    const balMap = new Map<string, bigint>();
    for (const r of balRows) {
      const val = BigInt(String(r.balance_wei));
      if (val > 0n) {
        balMap.set(`${String(r.account_address).toLowerCase()}:${String(r.asset_address).toLowerCase()}`, val);
      }
    }
    this.ledger.restoreBalances(balMap);

    // Hydrate consumed nonces
    const nonceRows = this.wtDb
      .prepare(
        `SELECT trader_address, order_nonce FROM wt_consumed_nonces
         WHERE chain_id = ? AND settler_address = ?`
      )
      .all(this.chainId, this.settlerAddress);
    for (const r of nonceRows) {
      this.consumeFillNonce(String(r.trader_address), BigInt(String(r.order_nonce)));
      this.ledger.consumeFillNonce(String(r.trader_address), BigInt(String(r.order_nonce)));
    }

    // Hydrate batches
    const batchRows = this.wtDb
      .prepare(
        `SELECT * FROM wt_batches WHERE chain_id = ? AND settler_address = ? ORDER BY batch_id ASC`
      )
      .all(this.chainId, this.settlerAddress);
    for (const r of batchRows) {
      this.batches.set(Number(r.batch_id), {
        batchId: Number(r.batch_id),
        prevStateRoot: String(r.prev_state_root),
        newStateRoot: String(r.new_state_root),
        withdrawalRoot: String(r.withdrawal_root),
        dataHash: String(r.data_hash),
        blockNumber: Number(r.block_number),
        transactionHash: String(r.transaction_hash),
        logIndex: Number(r.log_index),
        daPayload: String(r.da_payload_hex)
      });
    }

    // Hydrate fraud alerts
    const alertRows = this.wtDb
      .prepare(
        `SELECT * FROM wt_fraud_alerts WHERE chain_id = ? AND settler_address = ? ORDER BY id ASC`
      )
      .all(this.chainId, this.settlerAddress);
    for (const r of alertRows) {
      this.divergentBatches.push({
        batchId: Number(r.batch_id),
        blockNumber: Number(r.block_number),
        transactionHash: String(r.transaction_hash),
        onChainStateRoot: String(r.on_chain_state_root),
        expectedStateRoot: String(r.expected_state_root),
        reason: String(r.reason),
        timestamp: String(r.timestamp)
      });
    }
  }

  private runWtTx<T>(fn: () => T): T {
    this.wtDb.exec("BEGIN IMMEDIATE;");
    try {
      const res = fn();
      this.wtDb.exec("COMMIT;");
      return res;
    } catch (err) {
      if (this.wtDb.isTransaction) {
        this.wtDb.exec("ROLLBACK;");
      }
      throw err;
    }
  }

  /**
   * Synchronize BatchSettled event logs across Diana Testnet blocks using chunked queries.
   */
  public async syncBatchEvents(
    fromBlock?: number,
    toBlock?: number
  ): Promise<ParsedBatchSettledEvent[]> {
    const start = fromBlock ?? this.syncedBlock;
    const end = toBlock ?? (await this.provider.getBlockNumber());

    if (start > end) {
      return Array.from(this.batches.values()).sort((a, b) => a.batchId - b.batchId);
    }

    const filter = this.settlerContract.filters.BatchSettled();
    const discovered: ParsedBatchSettledEvent[] = [];

    for (let current = start; current <= end; current += this.chunkSize) {
      const chunkEnd = Math.min(current + this.chunkSize - 1, end);
      const rawEvents = await this.settlerContract.queryFilter(filter, current, chunkEnd);

      for (const log of rawEvents) {
        const parsed = this.parseLog(log);
        if (parsed) {
          discovered.push(parsed);
          this.batches.set(parsed.batchId, parsed);
        }
      }
    }

    this.syncedBlock = end;

    // Update verified tracker if batches found and unbroken
    const sorted = Array.from(this.batches.values()).sort((a, b) => a.batchId - b.batchId);
    if (sorted.length > 0) {
      const latest = sorted[sorted.length - 1];
      this.latestVerifiedBatchId = latest.batchId;
      this.latestVerifiedStateRoot = latest.newStateRoot;
      if (this.divergentBatches.length === 0) {
        this.integrityStatus = "HEALTHY_AND_VERIFIED";
      }
    }

    return sorted;
  }

  /**
   * Parse a raw ethers Log / EventLog into a strongly-typed ParsedBatchSettledEvent.
   */
  public parseLog(log: ethers.Log): ParsedBatchSettledEvent | null {
    try {
      const parsed = this.settlerContract.interface.parseLog({
        topics: log.topics as string[],
        data: log.data
      });

      if (!parsed || parsed.name !== "BatchSettled") return null;

      return {
        batchId: Number(parsed.args.batchId),
        prevStateRoot: parsed.args.prevStateRoot,
        newStateRoot: parsed.args.newStateRoot,
        withdrawalRoot: parsed.args.withdrawalRoot,
        dataHash: parsed.args.dataHash,
        blockNumber: log.blockNumber,
        transactionHash: log.transactionHash,
        logIndex: log.index
      };
    } catch {
      return null;
    }
  }

  /**
   * Verifies monotonic sequence and state continuity across an array of batch events.
   * Asserts batchId_k = batchId_{k-1} + 1 and prevStateRoot_k = newStateRoot_{k-1}.
   */
  public verifyBatchContinuity(events?: ParsedBatchSettledEvent[]): ContinuityReport {
    const list = events ?? Array.from(this.batches.values()).sort((a, b) => a.batchId - b.batchId);
    const errors: string[] = [];

    if (list.length === 0) {
      return { valid: true, checkedBatches: 0, errors: [] };
    }

    // Genesis check: Batch #1 must start from zero root
    if (list[0].batchId === 1 && list[0].prevStateRoot !== ethers.ZeroHash) {
      errors.push(`Batch #1 prevStateRoot must equal ZeroHash, received ${list[0].prevStateRoot}`);
    }

    for (let i = 1; i < list.length; i++) {
      const prev = list[i - 1];
      const curr = list[i];

      if (curr.batchId !== prev.batchId + 1) {
        errors.push(
          `Sequence gap detected: Batch #${curr.batchId} immediately follows Batch #${prev.batchId} (expected #${prev.batchId + 1})`
        );
      }

      if (curr.prevStateRoot.toLowerCase() !== prev.newStateRoot.toLowerCase()) {
        errors.push(
          `State root continuity broken at Batch #${curr.batchId}: expected prevStateRoot ${prev.newStateRoot}, found ${curr.prevStateRoot}`
        );
      }
    }

    const valid = errors.length === 0;
    if (!valid && this.divergentBatches.length === 0) {
      this.integrityStatus = "DIVERGENT";
    }

    return {
      valid,
      checkedBatches: list.length,
      errors
    };
  }

  /**
   * Extract daPayload directly from Layer 1 transaction calldata.
   */
  public async extractDAPayloadFromTx(transactionHash: string): Promise<Uint8Array | null> {
    try {
      const tx = await this.provider.getTransaction(transactionHash);
      if (!tx || !tx.data || tx.data === "0x") return null;
      const decoded = this.settlerContract.interface.decodeFunctionData("settleBatch", tx.data);
      if (!decoded || !decoded.daPayload) return null;
      return ethers.getBytes(decoded.daPayload);
    } catch {
      return null;
    }
  }

  /**
   * Replays state transitions for a single batch from canonical DA payload.
   * Updates internal ledger and asserts computed state root equals on-chain commitment.
   */
  public replayBatchFromDA(
    batchId: number,
    daPayload: Uint8Array,
    expectedDataHash?: string
  ): { success: boolean; computedStateRoot: string; divergenceReason?: string } {
    // 1. Verify data hash integrity
    const computedDataHash = computeCanonicalDataHash(daPayload);
    if (expectedDataHash && computedDataHash.toLowerCase() !== expectedDataHash.toLowerCase()) {
      return {
        success: false,
        computedStateRoot: this.ledger.computeStateRoot(),
        divergenceReason: `DataHashMismatch: on-chain ${expectedDataHash} vs computed ${computedDataHash}`
      };
    }

    // 2. Decode DA Payload
    let decoded: CanonicalBatchDAPayload;
    try {
      decoded = decodeBatchDA(daPayload);
    } catch (err: any) {
      return {
        success: false,
        computedStateRoot: this.ledger.computeStateRoot(),
        divergenceReason: `MALFORMED_DA_PAYLOAD: ${err.message}`
      };
    }

    if (Number(decoded.batchId) !== batchId) {
      return {
        success: false,
        computedStateRoot: this.ledger.computeStateRoot(),
        divergenceReason: `BatchIdMismatch: expected ${batchId}, got ${decoded.batchId}`
      };
    }

    // 3. Apply state transitions to ledger and track consumed fill nonces (Model A)
    const noncesConsumedInBatch: { trader: string; nonce: bigint }[] = [];
    for (const market of decoded.markets) {
      for (const fill of market.fills) {
        const nonceBig = BigInt(fill.orderNonce);
        if (this.isFillNonceConsumed(fill.trader, nonceBig)) {
          return {
            success: false,
            computedStateRoot: this.ledger.computeStateRoot(),
            divergenceReason: `REPLAYED_FILL_NONCE: Trader ${fill.trader} orderNonce ${fill.orderNonce} was already executed in a prior fill`
          };
        }
        this.consumeFillNonce(fill.trader, nonceBig);
        this.ledger.consumeFillNonce(fill.trader, nonceBig);
        noncesConsumedInBatch.push({ trader: fill.trader.toLowerCase(), nonce: nonceBig });

        if (fill.side === "BUY") {
          this.ledger.debit(fill.trader, market.quoteToken, fill.quoteAmountFilled);
          this.ledger.credit(fill.trader, market.baseToken, fill.baseAmountFilled);
        } else {
          this.ledger.debit(fill.trader, market.baseToken, fill.baseAmountFilled);
          this.ledger.credit(fill.trader, market.quoteToken, fill.quoteAmountFilled);
        }
      }
    }

    for (const withdrawal of decoded.withdrawals) {
      this.ledger.debit(withdrawal.recipient, withdrawal.asset, withdrawal.amount);
    }

    const replayVersion: "V1_READONLY" | "V2_ACTIVE" =
      decoded.version === 1 ? "V1_READONLY" : "V2_ACTIVE";
    const computedStateRoot = this.ledger.computeStateRoot(replayVersion);

    // Record snapshot in batchHistory
    this.batchHistory.set(batchId, {
      event: {
        batchId,
        prevStateRoot: "",
        newStateRoot: computedStateRoot,
        withdrawalRoot: "",
        dataHash: expectedDataHash ?? computedDataHash,
        blockNumber: 0,
        transactionHash: "",
        logIndex: 0
      },
      daPayload,
      consumedNonces: noncesConsumedInBatch,
      balancesSnapshot: this.ledger.getBalancesSnapshot(),
      noncesSnapshot: this.ledger.getConsumedNoncesSnapshot()
    });

    return {
      success: true,
      computedStateRoot
    };
  }

  /**
   * Reorganize / roll back watchtower state to a specific target batch.
   * Un-consumes all nonces consumed in orphaned batches > targetBatchId,
   * rolls back account ledger balances, and resets verified batch trackers.
   */
  public rollbackToBatch(targetBatchId: number): void {
    const batchIds = Array.from(this.batches.keys())
      .filter((id) => id > targetBatchId)
      .sort((a, b) => b - a); // descending order

    for (const id of batchIds) {
      const history = this.batchHistory.get(id);
      if (history) {
        for (const item of history.consumedNonces) {
          this.unconsumeFillNonce(item.trader, item.nonce);
          this.ledger.unconsumeFillNonce(item.trader, item.nonce);
        }
        this.batchHistory.delete(id);
      }
      this.batches.delete(id);
    }

    if (targetBatchId === 0) {
      this.ledger = new WatchtowerIndependentLedger();
      this.consumedFillNonces.clear();
      this.latestVerifiedBatchId = 0;
      this.latestVerifiedStateRoot = ethers.ZeroHash;
    } else {
      const targetHistory = this.batchHistory.get(targetBatchId);
      if (targetHistory) {
        this.ledger.restoreBalances(targetHistory.balancesSnapshot);
        this.ledger.restoreConsumedNonces(targetHistory.noncesSnapshot);
        this.consumedFillNonces = targetHistory.noncesSnapshot;
        this.latestVerifiedBatchId = targetBatchId;
        this.latestVerifiedStateRoot = targetHistory.event.newStateRoot;
      }
    }

    this.divergentBatches = this.divergentBatches.filter((a) => a.batchId <= targetBatchId);
    if (this.divergentBatches.length === 0) {
      this.integrityStatus = "HEALTHY_AND_VERIFIED";
    }
  }

  /**
   * Autonomous Chain Reorganization Handler:
   * Detects fork point k_fork between incoming canonical events and existing state,
   * rolls back orphaned batches to k_fork - 1, un-consumes orphaned nonces,
   * and replays canonical batches. Flags missing DA with a structured alert.
   */
  public async handleReorg(
    canonicalEvents: ParsedBatchSettledEvent[],
    daPayloads?: Map<number, Uint8Array>
  ): Promise<ReplayResult> {
    const sortedCanonical = [...canonicalEvents].sort((a, b) => a.batchId - b.batchId);
    if (sortedCanonical.length === 0) {
      return { success: true, verifiedBatches: 0, finalStateRoot: this.latestVerifiedStateRoot };
    }

    // 1. Identify fork point
    let forkBatchId = sortedCanonical[0].batchId;
    for (const canonical of sortedCanonical) {
      const existing = this.batches.get(canonical.batchId);
      if (existing) {
        const matches =
          existing.newStateRoot.toLowerCase() === canonical.newStateRoot.toLowerCase() &&
          existing.dataHash.toLowerCase() === canonical.dataHash.toLowerCase() &&
          existing.transactionHash.toLowerCase() === canonical.transactionHash.toLowerCase();
        if (!matches) {
          forkBatchId = canonical.batchId;
          break;
        } else {
          forkBatchId = canonical.batchId + 1;
        }
      } else {
        forkBatchId = canonical.batchId;
        break;
      }
    }

    // 2. Roll back state to forkBatchId - 1
    const rollbackTarget = forkBatchId - 1;
    this.rollbackToBatch(rollbackTarget);

    // 3. Replay canonical batches from forkBatchId onwards
    const batchesToReplay = sortedCanonical.filter((b) => b.batchId >= forkBatchId);

    for (const batch of batchesToReplay) {
      const daBytes =
        daPayloads?.get(batch.batchId) ??
        (batch.daPayload ? ethers.getBytes(batch.daPayload) : undefined) ??
        (batch.transactionHash ? await this.extractDAPayloadFromTx(batch.transactionHash) : null);

      if (!daBytes) {
        const divergenceReason = `MISSING_DA_ON_REORG: DA payload unavailable for canonical batch #${batch.batchId}`;
        this.detectAdversarialDivergence(
          batch.batchId,
          batch.newStateRoot,
          this.latestVerifiedStateRoot,
          { blockNumber: batch.blockNumber, transactionHash: batch.transactionHash }
        );
        this.integrityStatus = "DIVERGENT";
        return {
          success: false,
          verifiedBatches: batch.batchId - 1,
          finalStateRoot: this.latestVerifiedStateRoot,
          divergentBatchId: batch.batchId,
          divergenceReason
        };
      }

      const replay = this.replayBatchFromDA(batch.batchId, daBytes, batch.dataHash);
      if (!replay.success) {
        this.integrityStatus = "DIVERGENT";
        return {
          success: false,
          verifiedBatches: batch.batchId - 1,
          finalStateRoot: this.latestVerifiedStateRoot,
          divergentBatchId: batch.batchId,
          divergenceReason: replay.divergenceReason
        };
      }

      this.batches.set(batch.batchId, batch);
      const historyEntry = this.batchHistory.get(batch.batchId);
      if (historyEntry) {
        historyEntry.event = batch;
      }

      this.latestVerifiedBatchId = batch.batchId;
      this.latestVerifiedStateRoot = batch.newStateRoot;
    }

    this.integrityStatus = "HEALTHY_AND_VERIFIED";
    return {
      success: true,
      verifiedBatches: sortedCanonical.length,
      finalStateRoot: this.latestVerifiedStateRoot
    };
  }

  /**
   * Deterministically replays state transitions across all synced batches.
   * Compares the computed state progression with on-chain commitments.
   * If DA payloads are available (either per-batch or extracted from calldata),
   * state transitions are re-executed from calldata.
   */
  public async replayStateTransitions(
    events?: ParsedBatchSettledEvent[],
    expectedRootOverride?: Map<number, string>,
    daPayloads?: Map<number, Uint8Array>
  ): Promise<ReplayResult> {
    const list = events ?? Array.from(this.batches.values()).sort((a, b) => a.batchId - b.batchId);
    if (list.length === 0) {
      return {
        success: true,
        verifiedBatches: 0,
        finalStateRoot: ethers.ZeroHash
      };
    }

    const continuity = this.verifyBatchContinuity(list);
    if (!continuity.valid) {
      const firstError = continuity.errors[0];
      return {
        success: false,
        verifiedBatches: 0,
        finalStateRoot: list[0].prevStateRoot,
        divergenceReason: firstError
      };
    }

    let currentState = list[0].prevStateRoot;

    for (const batch of list) {
      // 1. Check if DA payload is supplied or available
      const daBytes = daPayloads?.get(batch.batchId) ?? (batch.daPayload ? ethers.getBytes(batch.daPayload) : undefined);
      if (daBytes) {
        const daReplay = this.replayBatchFromDA(batch.batchId, daBytes, batch.dataHash);
        if (!daReplay.success) {
          const alert = this.detectAdversarialDivergence(
            batch.batchId,
            batch.newStateRoot,
            daReplay.computedStateRoot,
            { blockNumber: batch.blockNumber, transactionHash: batch.transactionHash }
          );
          return {
            success: false,
            verifiedBatches: batch.batchId - 1,
            finalStateRoot: currentState,
            divergentBatchId: batch.batchId,
            divergenceReason: daReplay.divergenceReason ?? alert?.reason
          };
        }
      }

      // 2. Check on-chain commitment continuity
      const expectedRoot = expectedRootOverride?.get(batch.batchId) ?? batch.newStateRoot;

      if (batch.newStateRoot.toLowerCase() !== expectedRoot.toLowerCase()) {
        const alert = this.detectAdversarialDivergence(
          batch.batchId,
          batch.newStateRoot,
          expectedRoot,
          { blockNumber: batch.blockNumber, transactionHash: batch.transactionHash }
        );

        return {
          success: false,
          verifiedBatches: batch.batchId - 1,
          finalStateRoot: currentState,
          divergentBatchId: batch.batchId,
          divergenceReason: alert?.reason
        };
      }

      currentState = batch.newStateRoot;
    }

    this.latestVerifiedBatchId = list[list.length - 1].batchId;
    this.latestVerifiedStateRoot = currentState;
    if (this.divergentBatches.length === 0) {
      this.integrityStatus = "HEALTHY_AND_VERIFIED";
    }

    return {
      success: true,
      verifiedBatches: list.length,
      finalStateRoot: currentState
    };
  }

  /**
   * Adversarial detection engine: detects state root divergence and generates a structured FraudAlert.
   */
  public detectAdversarialDivergence(
    batchId: number,
    onChainRoot: string,
    simulatedRoot: string,
    meta: { blockNumber?: number; transactionHash?: string } = {}
  ): FraudAlert | null {
    if (onChainRoot.toLowerCase() === simulatedRoot.toLowerCase()) {
      return null;
    }

    const alert: FraudAlert = {
      batchId,
      blockNumber: meta.blockNumber ?? 0,
      transactionHash: meta.transactionHash ?? ethers.ZeroHash,
      onChainStateRoot: onChainRoot,
      expectedStateRoot: simulatedRoot,
      reason: `StateTransitionMismatch: On-chain root ${onChainRoot} diverges from recomputed honest root ${simulatedRoot}`,
      timestamp: new Date().toISOString()
    };

    this.divergentBatches.push(alert);
    this.integrityStatus = "DIVERGENT";
    return alert;
  }

  /**
   * Compile and export structured telemetry status for UI, CLI, and MCP servers.
   */
  public async getWatchtowerReport(): Promise<WatchtowerReport> {
    let latestBlock = this.syncedBlock;
    try {
      latestBlock = await this.provider.getBlockNumber();
    } catch {
      // Fall back to syncedBlock if network call fails
    }

    return {
      chainId: this.chainId,
      settlerAddress: this.settlerAddress,
      syncedBlock: this.syncedBlock,
      latestBlock,
      totalBatchesProcessed: this.batches.size,
      latestVerifiedBatchId: this.latestVerifiedBatchId,
      latestVerifiedStateRoot: this.latestVerifiedStateRoot,
      integrityStatus: this.integrityStatus,
      divergentBatches: [...this.divergentBatches]
    };
  }

  /**
   * Independently ingests finalized L1 deposit events into Watchtower's own persistent store.
   * Rejects conflicting re-deliveries with different attributes; deduplicates identical ones.
   */
  public ingestFinalizedDeposits(deposits: WatchtowerDepositEvent[]): {
    inserted: number;
    deduplicated: number;
  } {
    return this.runWtTx(() => {
      let inserted = 0;
      let deduplicated = 0;
      const sorted = [...deposits].sort((a, b) => {
        if (a.blockNumber !== b.blockNumber) return a.blockNumber - b.blockNumber;
        if (a.logIndex !== b.logIndex) return a.logIndex - b.logIndex;
        return a.txHash.toLowerCase().localeCompare(b.txHash.toLowerCase());
      });

      for (const dep of sorted) {
        if (dep.amountWei <= 0n) {
          throw new Error(`Watchtower deposit amount must be > 0, got ${dep.amountWei}`);
        }
        const txHash = dep.txHash.toLowerCase();
        const blockHash = dep.blockHash.toLowerCase();
        const user = ethers.getAddress(dep.userAddress).toLowerCase();
        const asset = ethers.getAddress(dep.assetAddress).toLowerCase();
        const amountStr = dep.amountWei.toString(10);

        const existing = this.wtDb
          .prepare(
            `SELECT block_number, block_hash, user_address, asset_address, amount_wei
             FROM wt_finalized_deposits
             WHERE chain_id = ? AND settler_address = ? AND tx_hash = ? AND log_index = ?`
          )
          .get(this.chainId, this.settlerAddress, txHash, dep.logIndex);

        if (existing) {
          if (
            Number(existing.block_number) !== dep.blockNumber ||
            String(existing.block_hash) !== blockHash ||
            String(existing.user_address) !== user ||
            String(existing.asset_address) !== asset ||
            String(existing.amount_wei) !== amountStr
          ) {
            throw new Error(
              `Watchtower deposit conflict at (${txHash}:${dep.logIndex}): canonical attributes mismatch`
            );
          }
          deduplicated++;
          continue;
        }

        this.wtDb
          .prepare(
            `INSERT INTO wt_finalized_deposits (
               chain_id, settler_address, tx_hash, log_index, block_number, block_hash,
               user_address, asset_address, amount_wei, applied_batch_id
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)`
          )
          .run(
            this.chainId,
            this.settlerAddress,
            txHash,
            dep.logIndex,
            dep.blockNumber,
            blockHash,
            user,
            asset,
            amountStr
          );
        inserted++;
      }

      return { inserted, deduplicated };
    });
  }

  /**
   * Independent Watchtower batch verification & reconstruction:
   * Never reads or copies sequencer's ledger_balances.
   * Atomically:
   *  1. Validates dataHash, DA payload, batchId continuity, prevStateRoot continuity.
   *  2. Credits unassigned finalized deposits in (prevCutoffBlock, depositCutoffBlock]
   *     in deterministic (blockNumber, logIndex, txHash) order.
   *  3. Applies decoded market fills, fee vault credits, and consumed fill nonces.
   *  4. Applies decoded withdrawals and records UNCLAIMED withdrawal obligations.
   *  5. Computes independent state root and compares against batchEvent.newStateRoot.
   *  6. On ANY divergence, rolls back the batch accounting transaction, persists a FraudAlert,
   *     and sets integrityStatus = "DIVERGENT".
   */
  public processBatchWithDeposits(params: {
    batchEvent: ParsedBatchSettledEvent;
    daPayload: Uint8Array;
    prevCutoffBlock: number;
    depositCutoffBlock: number;
    feeVault?: string;
  }): { success: boolean; computedStateRoot: string; divergenceReason?: string } {
    const { batchEvent, daPayload, prevCutoffBlock, depositCutoffBlock } = params;
    const feeVault = (params.feeVault ?? this.feeVault)?.toLowerCase();
    const recordDivergence = (computedRoot: string, reason: string) => {
      const alert: FraudAlert = {
        batchId: batchEvent.batchId,
        blockNumber: batchEvent.blockNumber,
        transactionHash: batchEvent.transactionHash,
        onChainStateRoot: batchEvent.newStateRoot,
        expectedStateRoot: computedRoot,
        reason,
        timestamp: new Date().toISOString()
      };
      this.divergentBatches.push(alert);
      this.integrityStatus = "DIVERGENT";
      this.runWtTx(() => {
        this.wtDb
          .prepare(
            `INSERT INTO wt_fraud_alerts (
               chain_id, settler_address, batch_id, block_number, transaction_hash,
               on_chain_state_root, expected_state_root, reason, timestamp
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
          )
          .run(
            this.chainId,
            this.settlerAddress,
            alert.batchId,
            alert.blockNumber,
            alert.transactionHash,
            alert.onChainStateRoot,
            alert.expectedStateRoot,
            alert.reason,
            alert.timestamp
          );
        this.wtDb
          .prepare(
            `UPDATE wt_sync_state SET integrity_status = 'DIVERGENT', updated_at = ?
             WHERE chain_id = ? AND settler_address = ?`
          )
          .run(alert.timestamp, this.chainId, this.settlerAddress);
      });

      const prevAccounts = this.ledger.getNonZeroSortedAccounts();
      let priorBatchId: number | undefined;
      let priorDaPayload: Uint8Array | undefined;
      if (batchEvent.batchId > 1) {
        const priorRow = this.wtDb
          .prepare(
            `SELECT batch_id, da_payload_hex FROM wt_batches
             WHERE chain_id = ? AND settler_address = ? AND batch_id < ?
             ORDER BY batch_id DESC LIMIT 1`
          )
          .get(this.chainId, this.settlerAddress, batchEvent.batchId) as
          | { batch_id?: number; da_payload_hex?: string }
          | undefined;
        if (priorRow?.batch_id && priorRow?.da_payload_hex) {
          priorBatchId = Number(priorRow.batch_id);
          priorDaPayload = ethers.getBytes(String(priorRow.da_payload_hex));
        }
      }
      this.pendingChallengeCandidates.set(batchEvent.batchId, {
        batchId: batchEvent.batchId,
        blockNumber: batchEvent.blockNumber,
        transactionHash: batchEvent.transactionHash,
        reason,
        daPayload: new Uint8Array(daPayload),
        prevAccounts,
        priorBatchId,
        priorDaPayload
      });
      this.emitChallengeEvent({
        stage: "FRAUD_DETECTED",
        batchId: batchEvent.batchId,
        reason,
        timestamp: alert.timestamp
      });

      return { success: false, computedStateRoot: computedRoot, divergenceReason: reason };
    };

    if (depositCutoffBlock < prevCutoffBlock) {
      return recordDivergence(
        this.latestVerifiedStateRoot,
        `Invalid cutoff interval: (${prevCutoffBlock}, ${depositCutoffBlock}]`
      );
    }

    if (batchEvent.batchId !== this.latestVerifiedBatchId + 1) {
      return recordDivergence(
        this.latestVerifiedStateRoot,
        `Batch sequence gap: expected #${this.latestVerifiedBatchId + 1}, got #${batchEvent.batchId}`
      );
    }

    if (batchEvent.prevStateRoot.toLowerCase() !== this.latestVerifiedStateRoot.toLowerCase()) {
      return recordDivergence(
        this.latestVerifiedStateRoot,
        `prevStateRoot mismatch at batch #${batchEvent.batchId}: expected ${this.latestVerifiedStateRoot}, got ${batchEvent.prevStateRoot}`
      );
    }

    const computedDataHash = computeCanonicalDataHash(daPayload);
    if (computedDataHash.toLowerCase() !== batchEvent.dataHash.toLowerCase()) {
      return recordDivergence(
        this.latestVerifiedStateRoot,
        `DataHashMismatch: on-chain ${batchEvent.dataHash} vs computed ${computedDataHash}`
      );
    }

    let decoded: CanonicalBatchDAPayload;
    try {
      decoded = decodeBatchDA(daPayload);
    } catch (err: any) {
      return recordDivergence(
        this.latestVerifiedStateRoot,
        `MALFORMED_DA_PAYLOAD: ${err.message}`
      );
    }

    if (Number(decoded.batchId) !== batchEvent.batchId) {
      return recordDivergence(
        this.latestVerifiedStateRoot,
        `BatchIdMismatch in DA: expected ${batchEvent.batchId}, got ${decoded.batchId}`
      );
    }

    const expectedFeeVault = params.feeVault ?? this.feeVault;
    if (expectedFeeVault && decoded.feeVault) {
      if (decoded.feeVault.toLowerCase() !== expectedFeeVault.toLowerCase()) {
        return recordDivergence(
          this.latestVerifiedStateRoot,
          `FEE_VAULT_MISMATCH: expected ${expectedFeeVault}, got ${decoded.feeVault}`
        );
      }
    }

    if (this.contractVersion === "V2_ACTIVE") {
      // Reason 2: Market conservation & clearing invariants
      for (const market of decoded.markets) {
        if (market.fills.length > 0 && (market.clearingPrice === 0n || market.baseToken.toLowerCase() === market.quoteToken.toLowerCase())) {
          return recordDivergence(
            this.latestVerifiedStateRoot,
            `MARKET_CONSERVATION_VIOLATION: invalid clearingPrice=${market.clearingPrice} or identical tokens`
          );
        }
        let buyerBaseSum = 0n;
        let sellerBaseSum = 0n;
        let buyerQuoteSum = 0n;
        let sellerGrossQuoteSum = 0n;
        for (const fill of market.fills) {
          if (fill.side === "BUY") {
            if (fill.feeAmount !== 0n) {
              return recordDivergence(
                this.latestVerifiedStateRoot,
                `MARKET_CONSERVATION_VIOLATION: buyer fill has non-zero fee ${fill.feeAmount}`
              );
            }
            buyerBaseSum += fill.baseAmountFilled;
            buyerQuoteSum += fill.quoteAmountFilled;
          } else {
            sellerBaseSum += fill.baseAmountFilled;
            sellerGrossQuoteSum += fill.quoteAmountFilled + fill.feeAmount;
          }
        }
        if (
          buyerBaseSum !== sellerBaseSum ||
          buyerBaseSum !== market.totalVolume ||
          buyerQuoteSum !== sellerGrossQuoteSum
        ) {
          return recordDivergence(
            this.latestVerifiedStateRoot,
            `MARKET_CONSERVATION_VIOLATION: base(${buyerBaseSum}/${sellerBaseSum}/${market.totalVolume}) or quote(${buyerQuoteSum}/${sellerGrossQuoteSum})`
          );
        }
      }

      // Reason 4: Withdrawal Merkle root parity
      const expectedWithdrawalRoot = computeWithdrawalRootFromDA({
        chainId: this.chainId,
        settlerAddress: ethers.getAddress(this.settlerAddress),
        batchId: batchEvent.batchId,
        withdrawals: decoded.withdrawals
      });
      if (expectedWithdrawalRoot.toLowerCase() !== batchEvent.withdrawalRoot.toLowerCase()) {
        return recordDivergence(
          this.latestVerifiedStateRoot,
          `WITHDRAWAL_ROOT_MISMATCH: expected ${expectedWithdrawalRoot}, on-chain ${batchEvent.withdrawalRoot}`
        );
      }
    }

    const daCutoffBlock =
      decoded.depositCutoffBlockNumber !== undefined ? Number(decoded.depositCutoffBlockNumber) : depositCutoffBlock;
    const daCutoffHash = (decoded.depositCutoffBlockHash ?? ethers.ZeroHash).toLowerCase();
    if (daCutoffBlock > 0) {
      if (batchEvent.blockNumber > 0 && daCutoffBlock >= batchEvent.blockNumber) {
        return recordDivergence(
          this.latestVerifiedStateRoot,
          `INVALID_CUTOFF_BLOCK: cutoff ${daCutoffBlock} >= batch block ${batchEvent.blockNumber}`
        );
      }
      const verifiedCutoffRow = this.wtDb
        .prepare(
          `SELECT block_hash FROM wt_verified_blocks WHERE chain_id = ? AND settler_address = ? AND block_number = ?`
        )
        .get(this.chainId, this.settlerAddress, daCutoffBlock) as { block_hash?: string } | undefined;
      const cp = this.getTrustedCheckpoint();
      const anchorHash =
        verifiedCutoffRow?.block_hash ??
        (cp && cp.trustedHeight === daCutoffBlock ? cp.trustedBlockHash : undefined);
      if (!anchorHash) {
        return recordDivergence(
          this.latestVerifiedStateRoot,
          `CUTOFF_HISTORY_UNAVAILABLE: authenticated block #${daCutoffBlock} missing from wt_verified_blocks`
        );
      }
      if (String(anchorHash).toLowerCase() !== daCutoffHash) {
        return recordDivergence(
          this.latestVerifiedStateRoot,
          `CUTOFF_BLOCK_HASH_MISMATCH: verified #${daCutoffBlock}=${anchorHash}, DA=${daCutoffHash}`
        );
      }
    }

    // Snapshot in-memory ledger & nonces so we can roll back cleanly on failure
    const balSnapshot = this.ledger.getBalancesSnapshot();
    const nonceSnapshot = this.ledger.getConsumedNoncesSnapshot();
    const wtNonceSnapshot = new Map<string, Set<bigint>>();
    for (const [k, v] of this.consumedFillNonces.entries()) {
      wtNonceSnapshot.set(k, new Set(v));
    }

    try {
      const computedRoot = this.runWtTx(() => {
        // 1. Credit finalized unassigned deposits in (prevCutoffBlock, depositCutoffBlock]
        const deposits = this.wtDb
          .prepare(
            `SELECT tx_hash, log_index, user_address, asset_address, amount_wei, applied_batch_id
             FROM wt_finalized_deposits
             WHERE chain_id = ? AND settler_address = ?
               AND block_number > ? AND block_number <= ?
             ORDER BY block_number ASC, log_index ASC, tx_hash ASC`
          )
          .all(this.chainId, this.settlerAddress, prevCutoffBlock, depositCutoffBlock);

        for (const d of deposits) {
          if (d.applied_batch_id !== null) {
            throw new Error(
              `Deposit (${d.tx_hash}:${d.log_index}) already assigned to batch #${d.applied_batch_id}`
            );
          }
          const user = String(d.user_address).toLowerCase();
          const asset = String(d.asset_address).toLowerCase();
          const amt = BigInt(String(d.amount_wei));
          this.ledger.credit(user, asset, amt);
          this.upsertWtBalance("TRADER", user, asset, this.ledger.getBalance(user, asset));
          this.wtDb
            .prepare(
              `UPDATE wt_finalized_deposits SET applied_batch_id = ?
               WHERE chain_id = ? AND settler_address = ? AND tx_hash = ? AND log_index = ?`
            )
            .run(batchEvent.batchId, this.chainId, this.settlerAddress, String(d.tx_hash), Number(d.log_index));
        }

        // 2. Apply decoded fills, fee vault credits, and consumed nonces
        for (const market of decoded.markets) {
          const baseToken = market.baseToken.toLowerCase();
          const quoteToken = market.quoteToken.toLowerCase();
          for (const fill of market.fills) {
            const trader = fill.trader.toLowerCase();
            const nonceBig = BigInt(fill.orderNonce);
            if (this.isFillNonceConsumed(trader, nonceBig)) {
              throw new Error(
                `REPLAYED_FILL_NONCE: Trader ${trader} orderNonce ${nonceBig} already consumed`
              );
            }
            this.consumeFillNonce(trader, nonceBig);
            this.ledger.consumeFillNonce(trader, nonceBig);
            this.wtDb
              .prepare(
                `INSERT INTO wt_consumed_nonces (chain_id, settler_address, trader_address, order_nonce, batch_id)
                 VALUES (?, ?, ?, ?, ?)`
              )
              .run(this.chainId, this.settlerAddress, trader, nonceBig.toString(), batchEvent.batchId);

            if (fill.side === "BUY") {
              this.ledger.debit(trader, quoteToken, fill.quoteAmountFilled);
              this.ledger.credit(trader, baseToken, fill.baseAmountFilled);
            } else {
              this.ledger.debit(trader, baseToken, fill.baseAmountFilled);
              this.ledger.credit(trader, quoteToken, fill.quoteAmountFilled);
              if (fill.feeAmount > 0n) {
                if (!feeVault) {
                  throw new Error(`Watchtower feeVault not configured for non-zero fee ${fill.feeAmount}`);
                }
                this.ledger.credit(feeVault, quoteToken, fill.feeAmount);
                this.upsertWtBalance("FEE_VAULT", feeVault, quoteToken, this.ledger.getBalance(feeVault, quoteToken));
              }
            }
            this.upsertWtBalance("TRADER", trader, baseToken, this.ledger.getBalance(trader, baseToken));
            this.upsertWtBalance("TRADER", trader, quoteToken, this.ledger.getBalance(trader, quoteToken));
          }
        }

        // 3. Apply decoded withdrawals & record UNCLAIMED obligations
        for (const w of decoded.withdrawals) {
          const recipient = w.recipient.toLowerCase();
          const asset = w.asset.toLowerCase();
          this.ledger.debit(recipient, asset, w.amount);
          this.upsertWtBalance("TRADER", recipient, asset, this.ledger.getBalance(recipient, asset));
          this.wtDb
            .prepare(
              `INSERT INTO wt_pending_withdrawals (
                 chain_id, settler_address, batch_id, withdrawal_index, recipient,
                 asset_address, amount_wei, status, executed_tx_hash, executed_block, executed_block_hash
               ) VALUES (?, ?, ?, ?, ?, ?, ?, 'UNCLAIMED', NULL, NULL, NULL)`
            )
            .run(
              this.chainId,
              this.settlerAddress,
              batchEvent.batchId,
              w.index,
              recipient,
              asset,
              w.amount.toString(10)
            );
        }

        // 4. Compare independent computedStateRoot & postAccountCount vs sequencer's on-chain commitment
        const postAccountCount = this.ledger.getNonZeroSortedAccounts().length;
        if (
          decoded.postAccountCount !== undefined &&
          decoded.postAccountCount !== postAccountCount
        ) {
          throw new Error(
            `ACCOUNT_COUNT_MISMATCH: DA postAccountCount=${decoded.postAccountCount}, Watchtower=${postAccountCount}`
          );
        }
        const stateRoot = this.ledger.computeStateRoot(this.contractVersion);
        if (stateRoot.toLowerCase() !== batchEvent.newStateRoot.toLowerCase()) {
          throw new Error(
            `StateTransitionMismatch: On-chain root ${batchEvent.newStateRoot} diverges from Watchtower root ${stateRoot}`
          );
        }

        // 5. Persist batch & advance Watchtower sync state
        this.wtDb
          .prepare(
            `INSERT INTO wt_batches (
               chain_id, settler_address, batch_id, prev_state_root, new_state_root,
               withdrawal_root, data_hash, prev_cutoff_block, deposit_cutoff_block,
               block_number, transaction_hash, log_index, da_payload_hex
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          )
          .run(
            this.chainId,
            this.settlerAddress,
            batchEvent.batchId,
            batchEvent.prevStateRoot,
            batchEvent.newStateRoot,
            batchEvent.withdrawalRoot,
            batchEvent.dataHash,
            prevCutoffBlock,
            depositCutoffBlock,
            batchEvent.blockNumber,
            batchEvent.transactionHash,
            batchEvent.logIndex,
            ethers.hexlify(daPayload)
          );

        const now = new Date().toISOString();
        this.wtDb
          .prepare(
            `UPDATE wt_sync_state
             SET last_verified_batch_id = ?, last_verified_cutoff = ?, last_verified_root = ?,
                 integrity_status = 'HEALTHY_AND_VERIFIED', updated_at = ?
             WHERE chain_id = ? AND settler_address = ?`
          )
          .run(
            batchEvent.batchId,
            depositCutoffBlock,
            stateRoot,
            now,
            this.chainId,
            this.settlerAddress
          );

        return stateRoot;
      });

      this.batches.set(batchEvent.batchId, {
        ...batchEvent,
        daPayload: ethers.hexlify(daPayload)
      });
      this.latestVerifiedBatchId = batchEvent.batchId;
      this.lastVerifiedCutoffBlock = depositCutoffBlock;
      this.latestVerifiedStateRoot = computedRoot;
      this.integrityStatus = "HEALTHY_AND_VERIFIED";
      return { success: true, computedStateRoot: computedRoot };
    } catch (err: any) {
      // Restore in-memory state on SQLite rollback
      this.ledger.restoreBalances(balSnapshot);
      this.ledger.restoreConsumedNonces(nonceSnapshot);
      this.consumedFillNonces = wtNonceSnapshot;
      return recordDivergence(this.ledger.computeStateRoot(), err.message ?? String(err));
    }
  }

  private upsertWtBalance(
    accountKind: "TRADER" | "FEE_VAULT",
    accountAddress: string,
    assetAddress: string,
    balanceWei: bigint
  ): void {
    this.wtDb
      .prepare(
        `INSERT INTO wt_account_balances (
           chain_id, settler_address, account_kind, account_address, asset_address, balance_wei
         ) VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT (chain_id, settler_address, account_kind, account_address, asset_address)
         DO UPDATE SET balance_wei = excluded.balance_wei`
      )
      .run(
        this.chainId,
        this.settlerAddress,
        accountKind,
        accountAddress.toLowerCase(),
        assetAddress.toLowerCase(),
        balanceWei.toString(10)
      );
  }

  public getIndependentBalance(
    accountKind: "TRADER" | "FEE_VAULT",
    accountAddress: string,
    assetAddress: string
  ): bigint {
    const row = this.wtDb
      .prepare(
        `SELECT balance_wei FROM wt_account_balances
         WHERE chain_id = ? AND settler_address = ? AND account_kind = ? AND account_address = ? AND asset_address = ?`
      )
      .get(
        this.chainId,
        this.settlerAddress,
        accountKind,
        accountAddress.toLowerCase(),
        assetAddress.toLowerCase()
      );
    return row ? BigInt(String(row.balance_wei)) : 0n;
  }

  public recordFinalizedWithdrawalExecution(params: {
    batchId: number;
    withdrawalIndex: number;
    executedTxHash: string;
    executedBlock: number;
    executedBlockHash: string;
    logIndex: number;
    receiptStatus: number;
    logAddress: string;
    logTopics: readonly string[];
    logData: string;
  }): void {
    if (params.receiptStatus !== 1) {
      throw new Error(
        `Watchtower withdrawal (batch=${params.batchId}, index=${params.withdrawalIndex}) rejected: receipt status=${params.receiptStatus} != 1`
      );
    }
    if (!ethers.isHexString(params.executedTxHash, 32)) {
      throw new Error(`Watchtower invalid executedTxHash: ${params.executedTxHash}`);
    }
    if (!ethers.isHexString(params.executedBlockHash, 32)) {
      throw new Error(`Watchtower invalid executedBlockHash: ${params.executedBlockHash}`);
    }
    if (!Number.isSafeInteger(params.executedBlock) || params.executedBlock < 0) {
      throw new Error(`Watchtower invalid executedBlock: ${params.executedBlock}`);
    }
    const logAddr = ethers.getAddress(params.logAddress).toLowerCase();
    if (logAddr !== this.settlerAddress) {
      throw new Error(
        `Watchtower WithdrawalExecuted contract mismatch: expected=${this.settlerAddress}, got=${logAddr}`
      );
    }
    let parsedLog: ethers.LogDescription | null = null;
    try {
      parsedLog = this.settlerContract.interface.parseLog({
        topics: params.logTopics as string[],
        data: params.logData
      });
    } catch {
      parsedLog = null;
    }
    if (!parsedLog || parsedLog.name !== "WithdrawalExecuted") {
      throw new Error(
        `Watchtower invalid WithdrawalExecuted log at (${params.executedTxHash}:${params.logIndex})`
      );
    }
    const evtBatchId = Number(parsedLog.args.batchId);
    const evtWIdx = Number(parsedLog.args.withdrawalIndex);
    const evtRecipient = ethers.getAddress(String(parsedLog.args.recipient)).toLowerCase();
    const evtAsset = ethers.getAddress(String(parsedLog.args.asset)).toLowerCase();
    const evtAmount = BigInt(parsedLog.args.amount).toString(10);

    if (evtBatchId !== params.batchId || evtWIdx !== params.withdrawalIndex) {
      throw new Error(
        `Watchtower WithdrawalExecuted identity mismatch: expected (${params.batchId}, ${params.withdrawalIndex}), got (${evtBatchId}, ${evtWIdx})`
      );
    }

    this.runWtTx(() => {
      const verifiedBlk = this.wtDb
        .prepare(
          `SELECT block_hash FROM wt_verified_blocks
           WHERE chain_id = ? AND settler_address = ? AND block_number = ?`
        )
        .get(this.chainId, this.settlerAddress, params.executedBlock) as
        | { block_hash?: string }
        | undefined;
      if (
        verifiedBlk?.block_hash &&
        String(verifiedBlk.block_hash).toLowerCase() !== params.executedBlockHash.toLowerCase()
      ) {
        throw new Error(
          `Watchtower WithdrawalExecuted blockHash mismatch vs wt_verified_blocks #${params.executedBlock}: verified=${verifiedBlk.block_hash}, received=${params.executedBlockHash}`
        );
      }
      const row = this.wtDb
        .prepare(
          `SELECT status, recipient, asset_address, amount_wei FROM wt_pending_withdrawals
           WHERE chain_id = ? AND settler_address = ? AND batch_id = ? AND withdrawal_index = ?`
        )
        .get(this.chainId, this.settlerAddress, params.batchId, params.withdrawalIndex);
      if (!row) {
        throw new Error(
          `Watchtower withdrawal (batch=${params.batchId}, index=${params.withdrawalIndex}) not found`
        );
      }
      if (String(row.status) === "EXECUTED") {
        throw new Error(
          `Watchtower withdrawal (batch=${params.batchId}, index=${params.withdrawalIndex}) already EXECUTED`
        );
      }
      if (
        String(row.recipient) !== evtRecipient ||
        String(row.asset_address) !== evtAsset ||
        String(row.amount_wei) !== evtAmount
      ) {
        throw new Error(
          `Watchtower WithdrawalExecuted attributes mismatch stored obligation: ` +
          `stored=(${row.recipient}, ${row.asset_address}, ${row.amount_wei}), ` +
          `event=(${evtRecipient}, ${evtAsset}, ${evtAmount})`
        );
      }
      this.wtDb
        .prepare(
          `UPDATE wt_pending_withdrawals
           SET status = 'EXECUTED', executed_tx_hash = ?, executed_block = ?, executed_block_hash = ?
           WHERE chain_id = ? AND settler_address = ? AND batch_id = ? AND withdrawal_index = ?`
        )
        .run(
          params.executedTxHash.toLowerCase(),
          params.executedBlock,
          params.executedBlockHash.toLowerCase(),
          this.chainId,
          this.settlerAddress,
          params.batchId,
          params.withdrawalIndex
        );
    });
  }

  public verifyIndependentAssetSolvency(params: {
    assetAddress: string;
    tokenDecimals: number;
    vaultBalanceWei: bigint;
    atBlockNumber: number;
    atBlockHash: string;
    sequencerBondWei?: bigint;
  }): WatchtowerSolvencyReport {
    const asset = ethers.getAddress(params.assetAddress).toLowerCase();
    const bondWei = params.sequencerBondWei ?? this.sequencerBondWei;
    const traderRows = this.wtDb
      .prepare(
        `SELECT balance_wei FROM wt_account_balances
         WHERE chain_id = ? AND settler_address = ? AND account_kind = 'TRADER' AND asset_address = ?`
      )
      .all(this.chainId, this.settlerAddress, asset);
    let userLiabilitiesWei = 0n;
    for (const r of traderRows) {
      const v = BigInt(String(r.balance_wei));
      if (v > 0n) userLiabilitiesWei += v;
    }

    const feeRows = this.wtDb
      .prepare(
        `SELECT balance_wei FROM wt_account_balances
         WHERE chain_id = ? AND settler_address = ? AND account_kind = 'FEE_VAULT' AND asset_address = ?`
      )
      .all(this.chainId, this.settlerAddress, asset);
    let feeLiabilitiesWei = 0n;
    for (const r of feeRows) {
      const v = BigInt(String(r.balance_wei));
      if (v > 0n) feeLiabilitiesWei += v;
    }

    const wRows = this.wtDb
      .prepare(
        `SELECT amount_wei FROM wt_pending_withdrawals
         WHERE chain_id = ? AND settler_address = ? AND asset_address = ? AND status = 'UNCLAIMED'`
      )
      .all(this.chainId, this.settlerAddress, asset);
    let pendingWithdrawalsWei = 0n;
    for (const r of wRows) {
      const v = BigInt(String(r.amount_wei));
      if (v > 0n) pendingWithdrawalsWei += v;
    }

    const totalLiabilitiesWei =
      userLiabilitiesWei + feeLiabilitiesWei + pendingWithdrawalsWei + bondWei;
    const surplusWei = params.vaultBalanceWei - totalLiabilitiesWei;
    const passed = params.vaultBalanceWei >= totalLiabilitiesWei;

    this.runWtTx(() => {
      this.wtDb
        .prepare(
          `INSERT INTO wt_solvency_checks (
             chain_id, settler_address, batch_id, block_number, block_hash, asset_address,
             token_decimals, vault_balance_wei, user_liabilities_wei, fee_liabilities_wei,
             pending_withdrawals_wei, sequencer_bond_wei, passed, created_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          this.chainId,
          this.settlerAddress,
          this.latestVerifiedBatchId,
          params.atBlockNumber,
          params.atBlockHash.toLowerCase(),
          asset,
          params.tokenDecimals,
          params.vaultBalanceWei.toString(10),
          userLiabilitiesWei.toString(10),
          feeLiabilitiesWei.toString(10),
          pendingWithdrawalsWei.toString(10),
          bondWei.toString(10),
          passed ? 1 : 0,
          new Date().toISOString()
        );
    });

    if (!passed) {
      this.detectAdversarialDivergence(
        this.latestVerifiedBatchId,
        params.vaultBalanceWei.toString(10),
        totalLiabilitiesWei.toString(10),
        { blockNumber: params.atBlockNumber }
      );
    }

    return {
      assetAddress: asset,
      tokenDecimals: params.tokenDecimals,
      atBatchId: this.latestVerifiedBatchId,
      atBlockNumber: params.atBlockNumber,
      atBlockHash: params.atBlockHash.toLowerCase(),
      vaultBalanceWei: params.vaultBalanceWei,
      userLiabilitiesWei,
      feeLiabilitiesWei,
      pendingWithdrawalsWei,
      sequencerBondWei: bondWei,
      totalLiabilitiesWei,
      surplusWei,
      passed
    };
  }

  /**
   * Authenticates the target finalized EVM block via Watchtower's pinned trusted
   * CometBFT checkpoint (trusting period, clock drift, ValidatorSet.Hash(),
   * adjacent next_validators_hash, overlap skipping, and bisection).
   * Fails closed if no pinned trusted checkpoint exists or cometClient is absent.
   */
  public async authenticateFinalizedHeight(targetHeight: number): Promise<{
    finalizedHeight: number;
    nextTrustedCheckpoint: TrustedCheckpointRecord | null;
    finalEvmBlock: { number: number; hash: string; parentHash: string; timestamp: number; stateRoot?: string };
  }> {
    const evmBlk = await this.provider.getBlock(targetHeight);
    if (!evmBlk || !evmBlk.hash) {
      throw new Error(`OreVeilWatchtower: EVM block #${targetHeight} not found`);
    }
    const normalizedEvm = {
      number: evmBlk.number,
      hash: evmBlk.hash.toLowerCase(),
      parentHash: evmBlk.parentHash.toLowerCase(),
      timestamp: evmBlk.timestamp,
      stateRoot: (evmBlk as unknown as { stateRoot?: string }).stateRoot?.toLowerCase()
    };

    if (!this.requireCometBft) {
      if (!this.insecureTestOnlyDisableCometBft) {
        throw new Error(
          "OreVeilWatchtower: CometBFT finality cannot be disabled without insecureTestOnlyDisableCometBft=true"
        );
      }
      return { finalizedHeight: targetHeight, nextTrustedCheckpoint: null, finalEvmBlock: normalizedEvm };
    }
    if (!this.cometClient) {
      throw new Error(
        "OreVeilWatchtower: cometClient is required for authenticated CometBFT finality (fail-closed)"
      );
    }
    const startingTrusted = this.getTrustedCheckpoint();
    if (!startingTrusted) {
      throw new Error(
        "OreVeilWatchtower: no pinned trusted CometBFT checkpoint; refusing unanchored RPC tip"
      );
    }
    const advanced = await advanceCometBftLightClient({
      startingTrusted,
      targetHeight,
      expectedEvmBlock: normalizedEvm,
      cometClient: this.cometClient,
      cosmosChainId: this.cosmosChainId,
      verifyAppHashMatch: this.verifyAppHashMatch,
      maxClockDriftMs: this.maxClockDriftMs,
      referenceNowMs: this.nowMs(),
      allowVerifiedHistoricalAtOrBelowCheckpoint: (h, blk) => {
        const stored = this.wtDb
          .prepare(
            `SELECT block_hash FROM wt_verified_blocks WHERE chain_id = ? AND settler_address = ? AND block_number = ?`
          )
          .get(this.chainId, this.settlerAddress, h);
        return Boolean(stored && String(stored.block_hash).toLowerCase() === blk.hash.toLowerCase());
      }
    });
    return {
      finalizedHeight: targetHeight,
      nextTrustedCheckpoint: advanced.nextTrustedCheckpoint,
      finalEvmBlock: normalizedEvm
    };
  }

  /**
   * Full daemon-grade chain sync & independent reconstruction:
   *  1. Authenticates `finalizedEnd` via Watchtower's pinned trusted CometBFT checkpoint
   *     (adjacent continuity / overlap skipping / bisection + trusting period + clock drift).
   *  2. Verifies the parentHash chain of intermediate blocks in [start, finalizedEnd] backwards
   *     from the CometBFT-authenticated `finalizedEnd` header, and checks every log's blockHash.
   *  3. Ingests finalized Deposited logs, verifies BatchSettled + DA calldata, and verifies
   *     WithdrawalExecuted logs + receipts.
   *  4. Atomically commits advanced wt_trusted_checkpoint, wt_verified_blocks, and synced_block.
   */
  public async syncAndVerifyFromChain(
    fromBlock?: number,
    toBlock?: number
  ): Promise<{ depositsIngested: number; batchesVerified: number; withdrawalsExecuted: number }> {
    const start = fromBlock ?? this.syncedBlock;
    const head = await this.provider.getBlockNumber();
    const targetHeight = toBlock ?? head;
    if (start > targetHeight) {
      return { depositsIngested: 0, batchesVerified: 0, withdrawalsExecuted: 0 };
    }

    const auth = await this.authenticateFinalizedHeight(targetHeight);
    const finalizedEnd = auth.finalizedHeight;
    if (start > finalizedEnd) {
      return { depositsIngested: 0, batchesVerified: 0, withdrawalsExecuted: 0 };
    }

    // Verify contiguous parentHash chain backwards from CometBFT-authenticated finalizedEnd
    const verifiedBlocks = new Map<
      number,
      {
        number: number;
        hash: string;
        parentHash: string;
        stateRoot?: string;
        transactionsRoot?: string;
        receiptsRoot?: string;
      }
    >();
    verifiedBlocks.set(finalizedEnd, auth.finalEvmBlock);
    for (let bn = finalizedEnd - 1; bn >= start; bn--) {
      const child = verifiedBlocks.get(bn + 1)!;
      const blk = await this.provider.getBlock(bn);
      if (!blk || !blk.hash || blk.hash.toLowerCase() !== child.parentHash.toLowerCase()) {
        throw new Error(
          `OreVeilWatchtower: parentHash chain break at #${bn}: child(${bn + 1}).parentHash=${child.parentHash}, block(${bn}).hash=${blk?.hash ?? "null"}`
        );
      }
      verifiedBlocks.set(bn, {
        number: blk.number,
        hash: blk.hash.toLowerCase(),
        parentHash: blk.parentHash.toLowerCase(),
        stateRoot: (blk as unknown as { stateRoot?: string }).stateRoot?.toLowerCase()
      });
    }

    const verifiedTxsByHash = new Map<string, { blockNumber: number; data: string }>();
    const verifiedReceiptsByTxHash = new Map<string, Record<string, any>>();
    const mptExpectedEventKeys = new Set<string>();
    const watchedTopics = new Set<string>([
      this.settlerContract.interface.getEvent("Deposited")!.topicHash.toLowerCase(),
      this.settlerContract.interface.getEvent("BatchSettled")!.topicHash.toLowerCase(),
      this.settlerContract.interface.getEvent("WithdrawalExecuted")!.topicHash.toLowerCase()
    ]);

    if (this.requireMptVerification) {
      const sendFn = (this.provider as unknown as { send?: (m: string, p: any[]) => Promise<any> }).send;
      if (typeof sendFn !== "function") {
        throw new Error(
          "MPT_VERIFICATION_FAILED: provider.send is required for transactionsRoot/receiptsRoot verification"
        );
      }
      for (let bn = start; bn <= finalizedEnd; bn++) {
        const vb = verifiedBlocks.get(bn)!;
        const bnHex = "0x" + bn.toString(16);
        const rawBlk = (await sendFn.call(this.provider, "eth_getBlockByNumber", [bnHex, true])) as Record<string, any> | null;
        if (!rawBlk || !rawBlk.hash || rawBlk.hash.toLowerCase() !== vb.hash.toLowerCase()) {
          throw new Error(`MPT_VERIFICATION_FAILED: full block #${bn} missing or hash mismatch`);
        }
        if (rawBlk.parentHash && String(rawBlk.parentHash).toLowerCase() !== vb.parentHash) {
          throw new Error(
            `MPT_VERIFICATION_FAILED: full block #${bn} parentHash mismatch`
          );
        }
        if (
          vb.stateRoot &&
          (!rawBlk.stateRoot || String(rawBlk.stateRoot).toLowerCase() !== vb.stateRoot)
        ) {
          throw new Error(
            `MPT_VERIFICATION_FAILED: full block #${bn} stateRoot mismatch vs CometBFT-checked header`
          );
        }
        if (!rawBlk.transactionsRoot || !rawBlk.receiptsRoot) {
          throw new Error(
            `MPT_VERIFICATION_FAILED: block #${bn} missing transactionsRoot or receiptsRoot`
          );
        }
        vb.transactionsRoot = String(rawBlk.transactionsRoot).toLowerCase();
        vb.receiptsRoot = String(rawBlk.receiptsRoot).toLowerCase();

        const rawTxs = (rawBlk.transactions ?? []) as Array<Record<string, any>>;
        const txEntries: Array<{ key: Uint8Array; val: Uint8Array }> = [];
        for (let i = 0; i < rawTxs.length; i++) {
          const tx = rawTxs[i];
          const enc = encodeRpcTxBytes(tx);
          if (enc.hash.toLowerCase() !== String(tx.hash).toLowerCase()) {
            throw new Error(
              `MPT_VERIFICATION_FAILED: tx[${i}] hash mismatch in block #${bn}: rpc=${tx.hash}, computed=${enc.hash}`
            );
          }
          txEntries.push({ key: rlp.encode(uintToMinimalBeBytes(i)), val: enc.serialized });
          verifiedTxsByHash.set(enc.hash.toLowerCase(), {
            blockNumber: bn,
            data: String(tx.input ?? tx.data ?? "0x")
          });
        }
        const computedTxRoot = computeEthereumMptRoot(txEntries).toLowerCase();
        if (computedTxRoot !== vb.transactionsRoot) {
          throw new Error(
            `MPT_VERIFICATION_FAILED: transactionsRoot mismatch at #${bn}: header=${vb.transactionsRoot}, computed=${computedTxRoot}`
          );
        }

        let rawReceipts = (await sendFn
          .call(this.provider, "eth_getBlockReceipts", [bnHex])
          .catch(() => null)) as Array<Record<string, any>> | null;
        if (!Array.isArray(rawReceipts)) {
          rawReceipts = [];
          for (const tx of rawTxs) {
            const rcpt = await sendFn.call(this.provider, "eth_getTransactionReceipt", [tx.hash]);
            if (!rcpt) {
              throw new Error(
                `MPT_VERIFICATION_FAILED: missing receipt for tx ${tx.hash} in block #${bn}`
              );
            }
            rawReceipts.push(rcpt);
          }
        }
        if (rawReceipts.length !== rawTxs.length) {
          throw new Error(
            `MPT_VERIFICATION_FAILED: receipt count (${rawReceipts.length}) != tx count (${rawTxs.length}) at #${bn}`
          );
        }
        const rcptEntries: Array<{ key: Uint8Array; val: Uint8Array }> = [];
        for (let i = 0; i < rawReceipts.length; i++) {
          const rcpt = rawReceipts[i];
          rcptEntries.push({
            key: rlp.encode(uintToMinimalBeBytes(i)),
            val: encodeRpcReceiptBytes(rcpt)
          });
          const rTxHash = String(rcpt.transactionHash ?? rawTxs[i].hash).toLowerCase();
          verifiedReceiptsByTxHash.set(rTxHash, rcpt);
          for (const l of rcpt.logs ?? []) {
            if (
              String(l.address).toLowerCase() === this.settlerAddress &&
              l.topics?.[0] &&
              watchedTopics.has(String(l.topics[0]).toLowerCase())
            ) {
              const logIdx = Number(l.logIndex ?? l.index ?? 0);
              mptExpectedEventKeys.add(
                `${bn}:${rTxHash}:${logIdx}:${String(l.topics[0]).toLowerCase()}`
              );
            }
          }
        }
        const computedRcptRoot = computeEthereumMptRoot(rcptEntries).toLowerCase();
        if (computedRcptRoot !== vb.receiptsRoot) {
          throw new Error(
            `MPT_VERIFICATION_FAILED: receiptsRoot mismatch at #${bn}: header=${vb.receiptsRoot}, computed=${computedRcptRoot}`
          );
        }
      }
    }

    const assertLogBlockVerified = (log: ethers.Log, label: string) => {
      const vb = verifiedBlocks.get(log.blockNumber);
      if (!vb) {
        throw new Error(`Watchtower ${label} log block #${log.blockNumber} outside verified range [${start}, ${finalizedEnd}]`);
      }
      if (log.blockHash && log.blockHash.toLowerCase() !== vb.hash.toLowerCase()) {
        throw new Error(
          `Watchtower ${label} log blockHash mismatch at #${log.blockNumber}: log=${log.blockHash}, verified=${vb.hash}`
        );
      }
      if (this.requireMptVerification) {
        const key = `${log.blockNumber}:${log.transactionHash.toLowerCase()}:${log.index}:${String(log.topics[0]).toLowerCase()}`;
        if (!mptExpectedEventKeys.has(key)) {
          throw new Error(
            `MPT_VERIFICATION_FAILED: ${label} log (${key}) not present in MPT-verified block receipts`
          );
        }
      }
      return vb;
    };

    const queryLogsChunked = async (filter: ethers.ContractEventName): Promise<ethers.Log[]> => {
      const step = Math.min(Math.max(this.chunkSize, 1), 9000);
      const out: ethers.Log[] = [];
      for (let cur = start; cur <= finalizedEnd; cur += step) {
        const chunkTo = Math.min(cur + step - 1, finalizedEnd);
        const part = await this.settlerContract.queryFilter(filter, cur, chunkTo);
        for (const l of part) out.push(l as ethers.Log);
      }
      return out;
    };

    const depLogs = await queryLogsChunked(this.settlerContract.filters.Deposited());
    const deposits: WatchtowerDepositEvent[] = [];
    for (const log of depLogs) {
      const parsed = this.settlerContract.interface.parseLog({
        topics: log.topics as string[],
        data: log.data
      });
      if (parsed && parsed.name === "Deposited") {
        const vb = assertLogBlockVerified(log, "Deposited");
        deposits.push({
          txHash: log.transactionHash,
          logIndex: log.index,
          blockNumber: log.blockNumber,
          blockHash: vb.hash,
          userAddress: parsed.args.user,
          assetAddress: parsed.args.asset,
          amountWei: BigInt(parsed.args.amount)
        });
      }
    }
    const depRes = this.ingestFinalizedDeposits(deposits);

    const batchLogs = await queryLogsChunked(this.settlerContract.filters.BatchSettled());
    let batchesVerified = 0;
    const parsedBatches = batchLogs
      .map((l) => {
        assertLogBlockVerified(l, "BatchSettled");
        return this.parseLog(l);
      })
      .filter((x): x is ParsedBatchSettledEvent => x !== null)
      .sort((a, b) => a.batchId - b.batchId);

    // Persist authenticated block headers before batch replay so cutoff authentication queries wt_verified_blocks
    this.runWtTx(() => {
      const blkStmt = this.wtDb.prepare(
        `INSERT INTO wt_verified_blocks (chain_id, settler_address, block_number, block_hash, parent_hash, state_root)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT (chain_id, settler_address, block_number) DO UPDATE SET
           block_hash = excluded.block_hash,
           parent_hash = excluded.parent_hash,
           state_root = excluded.state_root`
      );
      for (const vb of verifiedBlocks.values()) {
        blkStmt.run(
          this.chainId,
          this.settlerAddress,
          vb.number,
          vb.hash,
          vb.parentHash,
          vb.stateRoot ?? null
        );
      }
    });

    for (const b of parsedBatches) {
      if (b.batchId <= this.latestVerifiedBatchId) {
        const existing = this.batches.get(b.batchId);
        if (
          existing &&
          existing.prevStateRoot.toLowerCase() === b.prevStateRoot.toLowerCase() &&
          existing.newStateRoot.toLowerCase() === b.newStateRoot.toLowerCase() &&
          existing.withdrawalRoot.toLowerCase() === b.withdrawalRoot.toLowerCase() &&
          existing.dataHash.toLowerCase() === b.dataHash.toLowerCase()
        ) {
          continue;
        }
      }
      let daBytes: Uint8Array | null = null;
      if (this.requireMptVerification) {
        const verifiedTx = verifiedTxsByHash.get(b.transactionHash.toLowerCase());
        if (!verifiedTx) {
          throw new Error(
            `MPT_VERIFICATION_FAILED: BatchSettled tx ${b.transactionHash} not found in MPT-verified block transactions`
          );
        }
        try {
          const decoded = this.settlerContract.interface.decodeFunctionData("settleBatch", verifiedTx.data);
          daBytes = decoded?.daPayload ? ethers.getBytes(decoded.daPayload) : null;
        } catch {
          daBytes = null;
        }
      } else {
        daBytes = await this.extractDAPayloadFromTx(b.transactionHash);
      }
      if (!daBytes) {
        const alert = this.detectAdversarialDivergence(
          b.batchId,
          b.newStateRoot,
          this.latestVerifiedStateRoot,
          {
            blockNumber: b.blockNumber,
            transactionHash: b.transactionHash
          }
        );
        if (alert) {
          this.runWtTx(() => {
            this.wtDb
              .prepare(
                `INSERT INTO wt_fraud_alerts (
                   chain_id, settler_address, batch_id, block_number, transaction_hash,
                   on_chain_state_root, expected_state_root, reason, timestamp
                 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
              )
              .run(
                this.chainId,
                this.settlerAddress,
                alert.batchId,
                alert.blockNumber,
                alert.transactionHash,
                alert.onChainStateRoot,
                alert.expectedStateRoot,
                "MISSING_DA_PAYLOAD",
                alert.timestamp
              );
            this.wtDb
              .prepare(
                `UPDATE wt_sync_state SET integrity_status = 'DIVERGENT', updated_at = ?
                 WHERE chain_id = ? AND settler_address = ?`
              )
              .run(alert.timestamp, this.chainId, this.settlerAddress);
          });
        }
        break;
      }
      let effectiveCutoff = b.blockNumber > 0 ? b.blockNumber - 1 : 0;
      try {
        const decodedHeader = decodeBatchDA(daBytes);
        if (decodedHeader.depositCutoffBlockNumber !== undefined) {
          effectiveCutoff = Number(decodedHeader.depositCutoffBlockNumber);
        }
      } catch {
        // Handled cleanly inside processBatchWithDeposits
      }
      const res = this.processBatchWithDeposits({
        batchEvent: b,
        daPayload: daBytes,
        prevCutoffBlock: this.lastVerifiedCutoffBlock,
        depositCutoffBlock: effectiveCutoff,
        feeVault: this.feeVault
      });
      if (!res.success) break;
      batchesVerified++;
    }

    const wLogs = await queryLogsChunked(this.settlerContract.filters.WithdrawalExecuted());
    const withdrawalTopic0 = this.settlerContract.interface.getEvent("WithdrawalExecuted")!.topicHash.toLowerCase();
    let withdrawalsExecuted = 0;
    for (const log of wLogs) {
      const parsed = this.settlerContract.interface.parseLog({
        topics: log.topics as string[],
        data: log.data
      });
      if (parsed && parsed.name === "WithdrawalExecuted") {
        const vb = assertLogBlockVerified(log, "WithdrawalExecuted");
        const receipt = await this.provider.getTransactionReceipt(log.transactionHash);
        if (!receipt) {
          throw new Error(
            `Watchtower WithdrawalExecuted missing receipt for tx ${log.transactionHash}`
          );
        }
        if (receipt.blockNumber !== log.blockNumber) {
          throw new Error(
            `Watchtower WithdrawalExecuted receipt blockNumber mismatch at #${log.blockNumber}: receipt=${receipt.blockNumber}`
          );
        }
        if (receipt.blockHash && receipt.blockHash.toLowerCase() !== vb.hash.toLowerCase()) {
          throw new Error(
            `Watchtower WithdrawalExecuted receipt blockHash mismatch at #${log.blockNumber}: receipt=${receipt.blockHash}, verified=${vb.hash}`
          );
        }
        if (Array.isArray(receipt.logs) && receipt.logs.length > 0) {
          const matchedInReceipt = receipt.logs.some(
            (rl: any) =>
              String(rl.address).toLowerCase() === this.settlerAddress &&
              Number(rl.index ?? rl.logIndex ?? -1) === log.index &&
              String(rl.topics?.[0] ?? "").toLowerCase() === withdrawalTopic0
          );
          if (!matchedInReceipt) {
            throw new Error(
              `Watchtower WithdrawalExecuted log (${log.transactionHash}:${log.index}) not found in transaction receipt logs`
            );
          }
        }
        this.recordFinalizedWithdrawalExecution({
          batchId: Number(parsed.args.batchId),
          withdrawalIndex: Number(parsed.args.withdrawalIndex),
          executedTxHash: log.transactionHash,
          executedBlock: log.blockNumber,
          executedBlockHash: vb.hash,
          logIndex: log.index,
          receiptStatus: receipt.status ?? 0,
          logAddress: log.address,
          logTopics: log.topics,
          logData: log.data
        });
        withdrawalsExecuted++;
      }
    }

    if (this.requireMptVerification) {
      const seenEventKeys = new Set<string>();
      for (const d of deposits) {
        seenEventKeys.add(
          `${d.blockNumber}:${d.txHash.toLowerCase()}:${d.logIndex}:${this.settlerContract.interface.getEvent("Deposited")!.topicHash.toLowerCase()}`
        );
      }
      for (const b of parsedBatches) {
        seenEventKeys.add(
          `${b.blockNumber}:${b.transactionHash.toLowerCase()}:${b.logIndex}:${this.settlerContract.interface.getEvent("BatchSettled")!.topicHash.toLowerCase()}`
        );
      }
      for (const l of wLogs) {
        seenEventKeys.add(
          `${l.blockNumber}:${l.transactionHash.toLowerCase()}:${l.index}:${String(l.topics[0]).toLowerCase()}`
        );
      }
      for (const expectedKey of mptExpectedEventKeys) {
        if (!seenEventKeys.has(expectedKey)) {
          throw new Error(
            `MPT_VERIFICATION_FAILED: RPC omitted Settler log (${expectedKey}) present in MPT-verified receipts`
          );
        }
      }
    }

    this.syncedBlock = finalizedEnd;
    this.runWtTx(() => {
      const now = new Date().toISOString();
      const blkStmt = this.wtDb.prepare(
        `INSERT INTO wt_verified_blocks (chain_id, settler_address, block_number, block_hash, parent_hash, state_root)
         VALUES (?, ?, ?, ?, ?, ?)
         ON CONFLICT (chain_id, settler_address, block_number) DO UPDATE SET
           block_hash = excluded.block_hash,
           parent_hash = excluded.parent_hash,
           state_root = excluded.state_root`
      );
      for (const vb of verifiedBlocks.values()) {
        blkStmt.run(
          this.chainId,
          this.settlerAddress,
          vb.number,
          vb.hash,
          vb.parentHash,
          vb.stateRoot ?? null
        );
      }
      if (auth.nextTrustedCheckpoint) {
        this.upsertTrustedCheckpointInternal(auth.nextTrustedCheckpoint, now);
      }
      this.wtDb
        .prepare(
          `UPDATE wt_sync_state SET synced_block = ?, updated_at = ? WHERE chain_id = ? AND settler_address = ?`
        )
        .run(finalizedEnd, now, this.chainId, this.settlerAddress);
    });

    if (this.pendingChallengeCandidates.size > 0 || this.hasPendingBroadcastChallenges()) {
      try {
        await this.evaluateAndSubmitChallenges();
      } catch (challengeErr: any) {
        console.error(`[Watchtower] Challenge evaluation error (sync preserved): ${challengeErr?.message ?? challengeErr}`);
      }
    }

    return {
      depositsIngested: depRes.inserted,
      batchesVerified,
      withdrawalsExecuted
    };
  }

  /**
   * Run the watchtower monitoring daemon in continuous polling mode.
   * Supports AbortSignal for clean programmatic shutdown in integration tests.
   */
  public async startDaemon(
    pollIntervalMs: number = 10000,
    signal?: AbortSignal
  ): Promise<void> {
    console.log("================================================================================");
    console.log(" OreVeil Watchtower Daemon — Continuous Diana L1 State Monitoring");
    console.log(` Target Settler: ${this.settlerAddress}`);
    console.log(` Chain ID:       ${this.chainId}`);
    console.log(` Starting Block: ${this.startBlock}`);
    console.log(` Poll Interval:  ${pollIntervalMs}ms`);
    console.log("================================================================================");

    let running = !signal?.aborted;
    let initialSyncCompleted = false;

    const stopHandler = () => {
      console.log("\n[Watchtower] Shutdown signal received. Halting daemon loop cleanly...");
      running = false;
    };

    process.on("SIGINT", stopHandler);
    process.on("SIGTERM", stopHandler);
    signal?.addEventListener("abort", stopHandler, { once: true });

    try {
      // Initial sync with authenticated finality & independent custody reconstruction
      if (running) {
        try {
          await this.syncAndVerifyFromChain();
          initialSyncCompleted = true;
          const report = await this.getWatchtowerReport();
          console.log(
            `[Watchtower] Initial sync complete. Processed ${report.totalBatchesProcessed} batches up to block #${this.syncedBlock}. Status: ${report.integrityStatus}`
          );
          if (this.pendingChallengeCandidates.size > 0) {
            try {
              await this.evaluateAndSubmitChallenges();
            } catch (challengeErr: any) {
              console.error(`[Watchtower] Challenge evaluation error (continuing monitor): ${challengeErr?.message ?? challengeErr}`);
            }
          }
        } catch (initErr: any) {
          console.error(`[Watchtower] Initial sync error (will retry in poll loop): ${initErr?.message ?? initErr}`);
        }
      }

      while (running) {
        await new Promise<void>((resolve) => {
          const timer = setTimeout(resolve, pollIntervalMs);
          if (signal) {
            signal.addEventListener(
              "abort",
              () => {
                clearTimeout(timer);
                resolve();
              },
              { once: true }
            );
          }
        });
        if (!running) break;

        try {
          const currentBlock = await this.provider.getBlockNumber();
          const scanFrom = initialSyncCompleted ? this.syncedBlock + 1 : this.syncedBlock;
          if (currentBlock >= scanFrom) {
            const res = await this.syncAndVerifyFromChain(scanFrom, currentBlock);
            initialSyncCompleted = true;
            if (res.batchesVerified > 0 || res.depositsIngested > 0 || res.withdrawalsExecuted > 0) {
              console.log(
                `[Watchtower] Synced up to #${this.syncedBlock}: +${res.depositsIngested} deposits, +${res.batchesVerified} batches, +${res.withdrawalsExecuted} withdrawals. Status: ${this.integrityStatus}`
              );
            }
            if (this.integrityStatus === "DIVERGENT") {
              console.error(`[Watchtower ALERT] Divergence detected! Alerts: ${this.divergentBatches.length}`);
            }
            if (this.pendingChallengeCandidates.size > 0) {
              try {
                await this.evaluateAndSubmitChallenges();
              } catch (challengeErr: any) {
                console.error(`[Watchtower] Challenge evaluation error (continuing monitor): ${challengeErr?.message ?? challengeErr}`);
              }
            }
          }
        } catch (err: any) {
          console.error(`[Watchtower] Polling error: ${err.message ?? err}`);
        }
      }
    } finally {
      process.off("SIGINT", stopHandler);
      process.off("SIGTERM", stopHandler);
      signal?.removeEventListener("abort", stopHandler);
    }

    console.log("[Watchtower] Daemon stopped successfully.");
  }

  /**
   * Computes the exact [startDepositIdx, endDepositIdx) slice in on-chain depositLog
   * for the interval (prevCutoff, cutoff] and submits challengeStateTransition(...) on-chain.
   */
  public async submitStateTransitionChallenge(
    signer: ethers.Signer,
    batchId: number,
    daPayload: Uint8Array | string,
    prevAccounts: Array<{ trader: string; asset: string; balance: bigint }>,
    depositSlice?: { startDepositIdx: number; endDepositIdx: number }
  ): Promise<ethers.TransactionReceipt> {
    const connected = this.settlerContract.connect(signer) as ethers.Contract;
    let startIdx = depositSlice?.startDepositIdx ?? 0;
    let endIdx = depositSlice?.endDepositIdx ?? 0;

    if (!depositSlice) {
      const prevCutoff =
        batchId > 1 ? Number(await connected.batchDepositCutoffBlocks(BigInt(batchId - 1))) : 0;
      const cutoff = Number(await connected.batchDepositCutoffBlocks(BigInt(batchId)));
      const totalDeposits = Number(await connected.getDepositLogLength());
      startIdx = totalDeposits;
      endIdx = totalDeposits;
      for (let i = 0; i < totalDeposits; i++) {
        const rec = await connected.depositLog(BigInt(i));
        const bn = Number(rec.blockNumber);
        if (bn > prevCutoff && startIdx === totalDeposits) {
          startIdx = i;
        }
        if (bn > cutoff) {
          endIdx = i;
          break;
        }
      }
      if (startIdx > endIdx) startIdx = endIdx;
    }

    const sortedPrev = [...prevAccounts]
      .filter((a) => a.balance > 0n)
      .sort((a, b) => {
        const ta = a.trader.toLowerCase();
        const tb = b.trader.toLowerCase();
        if (ta < tb) return -1;
        if (ta > tb) return 1;
        const aa = a.asset.toLowerCase();
        const ab = b.asset.toLowerCase();
        return aa < ab ? -1 : aa > ab ? 1 : 0;
      });

    const tx = await connected.challengeStateTransition(
      BigInt(batchId),
      daPayload,
      sortedPrev.map((a) => ({ trader: a.trader, asset: a.asset, balance: a.balance })),
      BigInt(startIdx),
      BigInt(endIdx)
    );
    const receipt = await tx.wait();
    if (!receipt) {
      throw new Error(`Watchtower submitStateTransitionChallenge: transaction ${tx.hash} was not mined`);
    }
    return receipt;
  }

  /**
   * Submits an on-chain deterministic fraud challenge (`challengeBatch`) to OreVeilSettler.
   */
  public async submitChallenge(
    signer: ethers.Signer,
    batchId: number,
    daPayload: Uint8Array | string,
    priorBatchId: number = 0,
    priorDaPayload: Uint8Array | string = "0x"
  ): Promise<ethers.TransactionReceipt> {
    const connected = this.settlerContract.connect(signer) as ethers.Contract;
    const tx = await connected.challengeBatch(
      BigInt(batchId),
      daPayload,
      BigInt(priorBatchId),
      priorDaPayload
    );
    const receipt = await tx.wait();
    if (!receipt) {
      throw new Error(`Watchtower submitChallenge: transaction ${tx.hash} was not mined`);
    }
    return receipt;
  }

  private emitChallengeEvent(evt: ChallengeLifecycleEvent): void {
    this.challengeEvents.push(evt);
    console.log(
      `[Watchtower:${evt.stage}] batch=#${evt.batchId}${evt.method ? ` method=${evt.method}` : ""}${evt.txHash ? ` tx=${evt.txHash}` : ""} — ${evt.reason}`
    );
    this.onChallengeEvent?.(evt);
  }

  public getChallengeSubmission(batchId: number): {
    status: ChallengeStatus;
    method: string | null;
    txHash: string | null;
    attempts: number;
    lastError: string | null;
  } | null {
    const row = this.wtDb
      .prepare(
        `SELECT status, method, tx_hash, attempts, last_error
         FROM wt_challenge_submissions
         WHERE chain_id = ? AND settler_address = ? AND batch_id = ?`
      )
      .get(this.chainId, this.settlerAddress, batchId) as Record<string, any> | undefined;
    if (!row) return null;
    return {
      status: String(row.status) as ChallengeStatus,
      method: row.method ? String(row.method) : null,
      txHash: row.tx_hash ? String(row.tx_hash) : null,
      attempts: Number(row.attempts ?? 0),
      lastError: row.last_error ? String(row.last_error) : null
    };
  }

  private recordChallengeSubmission(params: {
    batchId: number;
    status: ChallengeStatus;
    method?: ChallengeMethod;
    txHash?: string;
    nonce?: number;
    txTo?: string;
    txData?: string;
    txGasLimit?: string;
    txGasPrice?: string;
    attempts: number;
    lastError?: string;
  }): void {
    this.wtDb
      .prepare(
        `INSERT INTO wt_challenge_submissions (
           chain_id, settler_address, batch_id, status, method, tx_hash, nonce, tx_to, tx_data, tx_gas_limit, tx_gas_price, worker_id, attempts, last_error, updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT (chain_id, settler_address, batch_id) DO UPDATE SET
           status = excluded.status,
           method = COALESCE(excluded.method, wt_challenge_submissions.method),
           tx_hash = COALESCE(excluded.tx_hash, wt_challenge_submissions.tx_hash),
           nonce = COALESCE(excluded.nonce, wt_challenge_submissions.nonce),
           tx_to = COALESCE(excluded.tx_to, wt_challenge_submissions.tx_to),
           tx_data = COALESCE(excluded.tx_data, wt_challenge_submissions.tx_data),
           tx_gas_limit = COALESCE(excluded.tx_gas_limit, wt_challenge_submissions.tx_gas_limit),
           tx_gas_price = COALESCE(excluded.tx_gas_price, wt_challenge_submissions.tx_gas_price),
           worker_id = excluded.worker_id,
           attempts = excluded.attempts,
           last_error = excluded.last_error,
           updated_at = excluded.updated_at`
      )
      .run(
        this.chainId,
        this.settlerAddress,
        params.batchId,
        params.status,
        params.method ?? null,
        params.txHash ?? null,
        params.nonce ?? null,
        params.txTo ?? null,
        params.txData ?? null,
        params.txGasLimit ?? null,
        params.txGasPrice ?? null,
        this.workerId,
        params.attempts,
        params.lastError ?? null,
        new Date().toISOString()
      );
  }

  public hasPendingBroadcastChallenges(): boolean {
    const row = this.wtDb
      .prepare(
        `SELECT 1 AS found FROM wt_challenge_submissions
         WHERE chain_id = ? AND settler_address = ? AND status IN ('SIGNED_OUTBOX', 'BROADCAST_PENDING') LIMIT 1`
      )
      .get(this.chainId, this.settlerAddress) as { found?: number } | undefined;
    return Boolean(row?.found);
  }

  /**
   * Atomically reserves a batch for challenge submission across concurrent workers/processes.
   * Returns false if another worker/process reserved it or if it is already SIGNED_OUTBOX / BROADCAST_PENDING / CONFIRMED / EXTERNALLY_CHALLENGED / EXPIRED.
   */
  private tryReserveChallengeBatch(batchId: number, method: ChallengeMethod): boolean {
    return this.runWtTx(() => {
      const existing = this.wtDb
        .prepare(
          `SELECT status, worker_id FROM wt_challenge_submissions
           WHERE chain_id = ? AND settler_address = ? AND batch_id = ?`
        )
        .get(this.chainId, this.settlerAddress, batchId) as
        | { status?: string; worker_id?: string }
        | undefined;
      if (
        existing &&
        (existing.status === "CONFIRMED" ||
          existing.status === "EXTERNALLY_CHALLENGED" ||
          existing.status === "EXPIRED" ||
          existing.status === "SIGNED_OUTBOX" ||
          existing.status === "BROADCAST_PENDING" ||
          existing.status === "RESERVED")
      ) {
        return false;
      }
      this.recordChallengeSubmission({
        batchId,
        status: "RESERVED",
        method,
        attempts: 0
      });
      return true;
    });
  }

  /**
   * Strictly verifies a challenge transaction receipt:
   * - receipt.status === 1
   * - receipt.to matches this.settlerAddress
   * - BatchChallenged event from this.settlerAddress matches batchId & expectedChallenger
   * - SequencerSlashed event from this.settlerAddress matches expectedChallenger
   */
  private verifyChallengeReceipt(
    receipt: ethers.TransactionReceipt,
    batchId: number,
    expectedChallenger?: string
  ): {
    attributedToUs: boolean;
    externalChallenger?: string;
    reasonCode?: number;
    challengerRewardWei?: bigint;
    burnedWei?: bigint;
    error?: string;
  } {
    if (receipt.status !== 1) {
      return { attributedToUs: false, error: `Receipt status=${receipt.status}` };
    }
    if (!receipt.to || receipt.to.toLowerCase() !== this.settlerAddress.toLowerCase()) {
      return {
        attributedToUs: false,
        error: `Receipt target mismatch: to=${receipt.to ?? "null"}, expected=${this.settlerAddress}`
      };
    }

    let foundBatchEvent = false;
    let eventChallenger: string | undefined;
    let reasonCode: number | undefined;
    let foundSlashedEvent = false;
    let slashedChallenger: string | undefined;
    let challengerRewardWei: bigint | undefined;
    let burnedWei: bigint | undefined;

    for (const log of receipt.logs) {
      if (log.address.toLowerCase() !== this.settlerAddress.toLowerCase()) {
        continue;
      }
      try {
        const parsed = this.settlerContract.interface.parseLog({
          topics: log.topics as string[],
          data: log.data
        });
        if (parsed?.name === "BatchChallenged" && Number(parsed.args.batchId) === batchId) {
          foundBatchEvent = true;
          eventChallenger = String(parsed.args.challenger).toLowerCase();
          reasonCode = Number(parsed.args.reasonCode);
        } else if (parsed?.name === "SequencerSlashed") {
          foundSlashedEvent = true;
          slashedChallenger = String(parsed.args.challenger).toLowerCase();
          challengerRewardWei = BigInt(parsed.args.challengerReward);
          burnedWei = BigInt(parsed.args.burnedAmount);
        }
      } catch {
        // Ignore unrelated logs
      }
    }

    if (!foundBatchEvent || !foundSlashedEvent) {
      return {
        attributedToUs: false,
        error: `Missing required BatchChallenged/SequencerSlashed events for batch #${batchId}`
      };
    }

    if (expectedChallenger) {
      const exp = expectedChallenger.toLowerCase();
      if (eventChallenger !== exp || slashedChallenger !== exp) {
        return {
          attributedToUs: false,
          externalChallenger: eventChallenger,
          reasonCode,
          challengerRewardWei,
          burnedWei,
          error: `Challenge attributed to external account ${eventChallenger}, not our challenger ${expectedChallenger}`
        };
      }
    }

    return {
      attributedToUs: true,
      reasonCode,
      challengerRewardWei,
      burnedWei
    };
  }

  /**
   * Recovers any SIGNED_OUTBOX or BROADCAST_PENDING challenge transactions persisted before a crash/restart.
   * Polls receipt by tx_hash and never attributes an external account's challenge to this Watchtower.
   */
  public async recoverPendingChallengeTransactions(): Promise<ChallengeAttemptResult[]> {
    const rows = this.wtDb
      .prepare(
        `SELECT batch_id, status, method, tx_hash, nonce, tx_to, tx_data, tx_gas_limit, tx_gas_price, attempts
         FROM wt_challenge_submissions
         WHERE chain_id = ? AND settler_address = ? AND status IN ('SIGNED_OUTBOX', 'BROADCAST_PENDING')`
      )
      .all(this.chainId, this.settlerAddress) as Array<Record<string, any>>;

    const expectedChallenger = this.challengerSigner
      ? await this.challengerSigner.getAddress()
      : undefined;

    const recovered: ChallengeAttemptResult[] = [];
    for (const row of rows) {
      const batchId = Number(row.batch_id);
      const rowStatus = String(row.status);
      const method = (row.method ? String(row.method) : undefined) as ChallengeMethod | undefined;
      const txHash = row.tx_hash ? String(row.tx_hash) : undefined;
      const persistedNonce = row.nonce !== null && row.nonce !== undefined ? Number(row.nonce) : undefined;
      const txTo = row.tx_to ? String(row.tx_to) : undefined;
      const txData = row.tx_data ? String(row.tx_data) : undefined;
      const txGasLimit = row.tx_gas_limit ? String(row.tx_gas_limit) : undefined;
      const txGasPrice = row.tx_gas_price ? String(row.tx_gas_price) : undefined;
      const attempts = Number(row.attempts ?? 1);

      this.emitChallengeEvent({
        stage: "CHALLENGE_RECOVERY_RESUMED",
        batchId,
        method,
        txHash,
        reason: `Recovering ${rowStatus} challenge tx after restart`,
        timestamp: new Date().toISOString()
      });

      if (txHash) {
        const receipt = await this.provider.getTransactionReceipt(txHash);
        if (receipt) {
          const verified = this.verifyChallengeReceipt(receipt, batchId, expectedChallenger);
          if (verified.attributedToUs) {
            this.recordChallengeSubmission({
              batchId,
              status: "CONFIRMED",
              method,
              txHash,
              nonce: persistedNonce,
              attempts
            });
            this.pendingChallengeCandidates.delete(batchId);
            this.emitChallengeEvent({
              stage: "CHALLENGE_TX_CONFIRMED",
              batchId,
              method,
              txHash,
              reason: `Recovered confirmed challenge tx (reasonCode=${verified.reasonCode ?? "unknown"})`,
              timestamp: new Date().toISOString()
            });
            recovered.push({
              batchId,
              submitted: false,
              status: "CONFIRMED",
              method,
              txHash,
              attempts,
              reasonCode: verified.reasonCode,
              challengerRewardWei: verified.challengerRewardWei,
              burnedWei: verified.burnedWei
            });
            continue;
          } else if (verified.externalChallenger) {
            this.recordChallengeSubmission({
              batchId,
              status: "EXTERNALLY_CHALLENGED",
              method,
              txHash,
              nonce: persistedNonce,
              attempts,
              lastError: verified.error
            });
            this.pendingChallengeCandidates.delete(batchId);
            this.emitChallengeEvent({
              stage: "CHALLENGE_EXTERNALLY_CHALLENGED",
              batchId,
              method,
              txHash,
              reason: verified.error ?? "Externally challenged",
              timestamp: new Date().toISOString()
            });
            recovered.push({
              batchId,
              submitted: false,
              status: "EXTERNALLY_CHALLENGED",
              method,
              txHash,
              attempts,
              error: verified.error
            });
            continue;
          } else {
            const revMsg = verified.error ?? `Recovered challenge tx ${txHash} reverted (status=${receipt.status})`;
            this.recordChallengeSubmission({
              batchId,
              status: "REVERTED",
              method,
              txHash,
              nonce: persistedNonce,
              attempts,
              lastError: revMsg
            });
            this.emitChallengeEvent({
              stage: "CHALLENGE_TX_REVERTED",
              batchId,
              method,
              txHash,
              reason: revMsg,
              timestamp: new Date().toISOString()
            });
            recovered.push({
              batchId,
              submitted: false,
              status: "REVERTED",
              method,
              txHash,
              attempts,
              error: revMsg
            });
            continue;
          }
        }
      }

      // Receipt not found yet: check mempool first
      const pendingTx = txHash ? await this.provider.getTransaction(txHash) : null;
      if (pendingTx) {
        recovered.push({
          batchId,
          submitted: false,
          status: "BROADCAST_PENDING",
          method,
          txHash,
          attempts,
          error: "Transaction still pending in mempool"
        });
        continue;
      }

      // Check if batch was already challenged on-chain (e.g., by an external account)
      const alreadyChallenged = Boolean(await this.settlerContract.batchChallenged(BigInt(batchId)));
      if (alreadyChallenged) {
        let externalChallengerAddr: string | undefined;
        let attributedToUs = false;
        try {
          const logs = await this.settlerContract.queryFilter(
            this.settlerContract.filters.BatchChallenged(BigInt(batchId))
          );
          for (const l of logs) {
            const parsed = this.settlerContract.interface.parseLog({
              topics: l.topics as string[],
              data: l.data
            });
            if (parsed?.name === "BatchChallenged") {
              externalChallengerAddr = String(parsed.args.challenger);
              if (
                expectedChallenger &&
                externalChallengerAddr.toLowerCase() === expectedChallenger.toLowerCase() &&
                l.transactionHash.toLowerCase() === (txHash ?? "").toLowerCase()
              ) {
                attributedToUs = true;
              }
            }
          }
        } catch {
          // If log query fails, do NOT falsely attribute to us
        }

        if (attributedToUs) {
          this.recordChallengeSubmission({
            batchId,
            status: "CONFIRMED",
            method,
            txHash,
            nonce: persistedNonce,
            attempts
          });
          this.pendingChallengeCandidates.delete(batchId);
          this.emitChallengeEvent({
            stage: "CHALLENGE_TX_CONFIRMED",
            batchId,
            method,
            txHash,
            reason: "BatchChallenged log verified for our txHash and challengerAddress",
            timestamp: new Date().toISOString()
          });
          recovered.push({ batchId, submitted: false, status: "CONFIRMED", method, txHash, attempts });
        } else {
          const extMsg = `Batch #${batchId} was externally challenged by ${externalChallengerAddr ?? "unknown"}; not attributed to Watchtower tx ${txHash ?? "none"}`;
          this.recordChallengeSubmission({
            batchId,
            status: "EXTERNALLY_CHALLENGED",
            method,
            txHash,
            nonce: persistedNonce,
            attempts,
            lastError: extMsg
          });
          this.pendingChallengeCandidates.delete(batchId);
          this.emitChallengeEvent({
            stage: "CHALLENGE_EXTERNALLY_CHALLENGED",
            batchId,
            method,
            txHash,
            reason: extMsg,
            timestamp: new Date().toISOString()
          });
          recovered.push({
            batchId,
            submitted: false,
            status: "EXTERNALLY_CHALLENGED",
            method,
            txHash,
            attempts,
            error: extMsg
          });
        }
        continue;
      }

      // Check both latest and pending nonces before deciding whether a pre-broadcast or timed-out tx is still ambiguous
      if (expectedChallenger && persistedNonce !== undefined) {
        const [latestNonce, pendingNonce] = await Promise.all([
          this.provider.getTransactionCount(expectedChallenger, "latest"),
          this.provider.getTransactionCount(expectedChallenger, "pending")
        ]);
        if (latestNonce > persistedNonce || pendingNonce > persistedNonce) {
          const ambigMsg = `${rowStatus} tx ${txHash ?? "unknown"} nonce=${persistedNonce} is already consumed/pending (latest=${latestNonce}, pending=${pendingNonce}); preserving outbox without creating a new nonce`;
          this.recordChallengeSubmission({
            batchId,
            status: "BROADCAST_PENDING",
            method,
            txHash,
            nonce: persistedNonce,
            attempts,
            lastError: ambigMsg
          });
          recovered.push({
            batchId,
            submitted: false,
            status: "BROADCAST_PENDING",
            method,
            txHash,
            attempts,
            error: ambigMsg
          });
          continue;
        }
      }

      // Deterministic reconstruction & re-broadcast of SIGNED_OUTBOX when nonce is still unused
      if (
        rowStatus === "SIGNED_OUTBOX" &&
        txHash &&
        persistedNonce !== undefined &&
        txTo &&
        txData &&
        txGasLimit &&
        txGasPrice &&
        this.challengerSigner
      ) {
        try {
          const reconstructedTx: ethers.TransactionRequest = {
            to: txTo,
            data: txData,
            value: 0n,
            chainId: BigInt(this.chainId),
            nonce: persistedNonce,
            gasLimit: BigInt(txGasLimit),
            gasPrice: BigInt(txGasPrice),
            type: 0
          };
          const reconstructedRaw = await this.challengerSigner.signTransaction(reconstructedTx);
          const reconstructedHash = ethers.keccak256(reconstructedRaw);
          if (reconstructedHash.toLowerCase() !== txHash.toLowerCase()) {
            const mismatchMsg = `Deterministic reconstruction hash mismatch for batch #${batchId}: expected=${txHash}, got=${reconstructedHash}`;
            this.recordChallengeSubmission({
              batchId,
              status: "FAILED",
              method,
              txHash,
              nonce: persistedNonce,
              attempts,
              lastError: mismatchMsg
            });
            recovered.push({ batchId, submitted: false, status: "FAILED", method, txHash, attempts, error: mismatchMsg });
            continue;
          }

          this.challengeTxCount++;
          const tx = await this.provider.broadcastTransaction(reconstructedRaw);
          this.recordChallengeSubmission({
            batchId,
            status: "BROADCAST_PENDING",
            method,
            txHash: tx.hash,
            nonce: persistedNonce,
            attempts
          });
          this.emitChallengeEvent({
            stage: "CHALLENGE_TX_BROADCAST_PENDING",
            batchId,
            method,
            txHash: tx.hash,
            reason: `Re-broadcasted deterministically reconstructed SIGNED_OUTBOX tx (nonce=${persistedNonce})`,
            timestamp: new Date().toISOString()
          });
          const recReceipt = await tx.wait();
          if (recReceipt) {
            const verified = this.verifyChallengeReceipt(recReceipt, batchId, expectedChallenger);
            if (verified.attributedToUs) {
              this.recordChallengeSubmission({
                batchId,
                status: "CONFIRMED",
                method,
                txHash: recReceipt.hash,
                nonce: persistedNonce,
                attempts
              });
              this.pendingChallengeCandidates.delete(batchId);
              this.emitChallengeEvent({
                stage: "CHALLENGE_TX_CONFIRMED",
                batchId,
                method,
                txHash: recReceipt.hash,
                reason: `Recovered and confirmed reconstructed SIGNED_OUTBOX tx (reasonCode=${verified.reasonCode ?? "unknown"})`,
                timestamp: new Date().toISOString()
              });
              recovered.push({
                batchId,
                submitted: true,
                status: "CONFIRMED",
                method,
                txHash: recReceipt.hash,
                attempts,
                reasonCode: verified.reasonCode,
                challengerRewardWei: verified.challengerRewardWei,
                burnedWei: verified.burnedWei
              });
              continue;
            }
          }
          recovered.push({
            batchId,
            submitted: true,
            status: "BROADCAST_PENDING",
            method,
            txHash: tx.hash,
            attempts,
            error: "Re-broadcasted SIGNED_OUTBOX tx; awaiting receipt"
          });
          continue;
        } catch (recErr: any) {
          const recErrMsg = recErr?.shortMessage || recErr?.message || String(recErr);
          this.recordChallengeSubmission({
            batchId,
            status: "SIGNED_OUTBOX",
            method,
            txHash,
            nonce: persistedNonce,
            attempts,
            lastError: recErrMsg
          });
          recovered.push({
            batchId,
            submitted: false,
            status: "SIGNED_OUTBOX",
            method,
            txHash,
            attempts,
            error: recErrMsg
          });
          continue;
        }
      }

      const unknownMsg = `${rowStatus} tx ${txHash ?? "unknown"} not found in mempool or receipts; preserving status without creating a new nonce`;
      this.recordChallengeSubmission({
        batchId,
        status: rowStatus as ChallengeStatus,
        method,
        txHash,
        nonce: persistedNonce,
        attempts,
        lastError: unknownMsg
      });
      recovered.push({
        batchId,
        submitted: false,
        status: rowStatus as ChallengeStatus,
        method,
        txHash,
        attempts,
        error: unknownMsg
      });
    }

    return recovered;
  }

  /**
   * Evaluates pending fraud candidates and submits on-chain fraud challenges when:
   * - autoChallengeEnabled === true and a separate challengerSigner is configured
   * - Evidence maps to a supported on-chain challengeBatch() or challengeStateTransition()
   * - On-chain preconditions (tip batchId, !batchChallenged, open window, dataHash, staticCall) pass
   * Retries transient RPC/nonce errors with bounded exponential backoff; never submits duplicates.
   */
  public async evaluateAndSubmitChallenges(): Promise<ChallengeAttemptResult[]> {
    const recovered = await this.recoverPendingChallengeTransactions();
    const results: ChallengeAttemptResult[] = [...recovered];

    for (const [batchId, candidate] of Array.from(this.pendingChallengeCandidates.entries())) {
      if (this.inFlightChallengeBatches.has(batchId)) {
        continue;
      }
      const existing = this.getChallengeSubmission(batchId);
      if (
        existing &&
        (existing.status === "CONFIRMED" ||
          existing.status === "EXTERNALLY_CHALLENGED" ||
          existing.status === "EXPIRED" ||
          existing.status === "SIGNED_OUTBOX" ||
          existing.status === "BROADCAST_PENDING" ||
          existing.status === "RESERVED")
      ) {
        if (
          existing.status === "CONFIRMED" ||
          existing.status === "EXTERNALLY_CHALLENGED" ||
          existing.status === "EXPIRED"
        ) {
          this.pendingChallengeCandidates.delete(batchId);
        }
        continue;
      }

      if (!this.autoChallengeEnabled || !this.challengerSigner) {
        this.emitChallengeEvent({
          stage: "AUTO_CHALLENGE_DISABLED",
          batchId,
          reason: "Automatic challenge submission disabled (set autoChallengeEnabled=true / OREVEIL_AUTO_CHALLENGE=true with separate challengerSigner); operator intervention required",
          timestamp: new Date().toISOString()
        });
        results.push({
          batchId,
          submitted: false,
          status: "FAILED",
          attempts: 0,
          error: "AUTO_CHALLENGE_DISABLED"
        });
        continue;
      }

      if (this.contractVersion !== "V2_ACTIVE") {
        this.emitChallengeEvent({
          stage: "PROOF_VALIDATION_FAILED",
          batchId,
          reason: "V1_READONLY contract does not support on-chain fraud challenges",
          timestamp: new Date().toISOString()
        });
        this.recordChallengeSubmission({
          batchId,
          status: "SKIPPED_UNPROVABLE",
          attempts: 0,
          lastError: "V1_READONLY"
        });
        this.pendingChallengeCandidates.delete(batchId);
        results.push({ batchId, submitted: false, status: "SKIPPED_UNPROVABLE", attempts: 0, error: "V1_READONLY" });
        continue;
      }

      const classified = classifyProvableChallengeMethod(candidate);
      if (!classified) {
        this.emitChallengeEvent({
          stage: "PROOF_VALIDATION_FAILED",
          batchId,
          reason: `Divergence not provable via challengeBatch/challengeStateTransition (${candidate.reason}); operator intervention required`,
          timestamp: new Date().toISOString()
        });
        this.recordChallengeSubmission({
          batchId,
          status: "SKIPPED_UNPROVABLE",
          attempts: 0,
          lastError: candidate.reason
        });
        this.pendingChallengeCandidates.delete(batchId);
        results.push({
          batchId,
          submitted: false,
          status: "SKIPPED_UNPROVABLE",
          attempts: 0,
          error: candidate.reason
        });
        continue;
      }

      if (!this.tryReserveChallengeBatch(batchId, classified.method)) {
        continue;
      }

      this.inFlightChallengeBatches.add(batchId);
      let attempts = 0;

      try {
        const { challengerAddress } = await validateChallengerAuthorization({
          provider: this.provider,
          settlerContract: this.settlerContract,
          settlerAddress: this.settlerAddress,
          chainId: this.chainId,
          expectedSettlerAddress: this.expectedSettlerAddress,
          challengerSigner: this.challengerSigner,
          minChallengerBalanceWei: this.minChallengerBalanceWei,
          allowSameSignerAsSequencer: this.allowSameSignerAsSequencer,
          maxTxCount: this.challengeMaxTxCount,
          currentTxCount: this.challengeTxCount,
          requireEvmWindowCheck: this.requireEvmWindowCheck,
          windowRestUrl: this.windowRestUrl,
          minRemainingWindowBlocks: this.minRemainingWindowBlocks,
          estimatedGasLimit: this.challengerGasLimit,
          windowFetcher: this.windowFetcher
        });

        this.emitChallengeEvent({
          stage: "PROOF_PREPARATION_STARTED",
          batchId,
          method: classified.method,
          reason: classified.details,
          timestamp: new Date().toISOString()
        });

        const connected = this.settlerContract.connect(this.challengerSigner) as ethers.Contract;
        let finalResult: ChallengeAttemptResult | null = null;

        for (let attempt = 0; attempt <= this.challengeMaxRetries; attempt++) {
          attempts = attempt + 1;
          try {
            // If a prior attempt already broadcast a tx and timed out waiting for receipt, recover it instead of duplicating
            const currentRec = this.getChallengeSubmission(batchId);
            if (
              (currentRec?.status === "SIGNED_OUTBOX" || currentRec?.status === "BROADCAST_PENDING") &&
              currentRec.txHash
            ) {
              const recResults = await this.recoverPendingChallengeTransactions();
              const recForBatch = recResults.find((r) => r.batchId === batchId);
              if (
                recForBatch &&
                (recForBatch.status === "CONFIRMED" ||
                  recForBatch.status === "REVERTED" ||
                  recForBatch.status === "BROADCAST_PENDING")
              ) {
                finalResult = recForBatch;
                break;
              }
            }

            // Check on-chain batch state, challenge flag, dataHash, and window
            const [onChainLatest, alreadyChallenged, batchTs, windowSec, onChainDataHash, latestBlock] =
              await Promise.all([
                this.settlerContract.latestBatchId() as Promise<bigint>,
                this.settlerContract.batchChallenged(BigInt(batchId)) as Promise<boolean>,
                this.settlerContract.batchTimestamps(BigInt(batchId)) as Promise<bigint>,
                this.settlerContract.challengeWindow() as Promise<bigint>,
                this.settlerContract.batchDataHashes(BigInt(batchId)) as Promise<string>,
                this.provider.getBlock("latest")
              ]);

            if (alreadyChallenged) {
              this.recordChallengeSubmission({
                batchId,
                status: "CONFIRMED",
                method: classified.method,
                attempts,
                lastError: "Already challenged on-chain"
              });
              this.pendingChallengeCandidates.delete(batchId);
              finalResult = { batchId, submitted: false, status: "CONFIRMED", method: classified.method, attempts };
              break;
            }

            if (Number(onChainLatest) !== batchId) {
              const errMsg = `Batch #${batchId} is not tip latestBatchId (#${Number(onChainLatest)})`;
              this.emitChallengeEvent({
                stage: "PROOF_VALIDATION_FAILED",
                batchId,
                method: classified.method,
                reason: errMsg,
                timestamp: new Date().toISOString()
              });
              this.recordChallengeSubmission({ batchId, status: "FAILED", method: classified.method, attempts, lastError: errMsg });
              finalResult = { batchId, submitted: false, status: "FAILED", method: classified.method, attempts, error: errMsg };
              break;
            }

            if (Number(batchTs) === 0 || !latestBlock || Number(latestBlock.timestamp) >= Number(batchTs) + Number(windowSec)) {
              const expMsg = `Challenge window expired for batch #${batchId} (batchTs=${batchTs}, window=${windowSec}, blockTs=${latestBlock?.timestamp ?? "null"})`;
              this.emitChallengeEvent({
                stage: "CHALLENGE_WINDOW_EXPIRED",
                batchId,
                method: classified.method,
                reason: expMsg,
                timestamp: new Date().toISOString()
              });
              this.recordChallengeSubmission({ batchId, status: "EXPIRED", method: classified.method, attempts, lastError: expMsg });
              this.pendingChallengeCandidates.delete(batchId);
              finalResult = { batchId, submitted: false, status: "EXPIRED", method: classified.method, attempts, error: expMsg };
              break;
            }

            const localDataHash = computeCanonicalDataHash(candidate.daPayload).toLowerCase();
            if (localDataHash !== onChainDataHash.toLowerCase()) {
              const hashMsg = `DA payload hash mismatch: local=${localDataHash}, onChain=${onChainDataHash}`;
              this.emitChallengeEvent({
                stage: "PROOF_VALIDATION_FAILED",
                batchId,
                method: classified.method,
                reason: hashMsg,
                timestamp: new Date().toISOString()
              });
              this.recordChallengeSubmission({ batchId, status: "FAILED", method: classified.method, attempts, lastError: hashMsg });
              finalResult = { batchId, submitted: false, status: "FAILED", method: classified.method, attempts, error: hashMsg };
              break;
            }

            let populatedTx: ethers.TransactionRequest;
            if (classified.method === "challengeBatch") {
              const priorId = candidate.priorBatchId ?? 0;
              const priorDa = candidate.priorDaPayload ?? "0x";
              await connected.challengeBatch.staticCall(BigInt(batchId), candidate.daPayload, BigInt(priorId), priorDa);
              this.emitChallengeEvent({
                stage: "PROOF_VALIDATION_PASSED",
                batchId,
                method: "challengeBatch",
                reason: "Static simulation passed for challengeBatch",
                timestamp: new Date().toISOString()
              });
              populatedTx = await connected.challengeBatch.populateTransaction(
                BigInt(batchId),
                candidate.daPayload,
                BigInt(priorId),
                priorDa
              );
            } else {
              const slice = await resolveOnChainDepositSlice(this.settlerContract, batchId);
              const sortedPrev = [...candidate.prevAccounts]
                .filter((a) => a.balance > 0n)
                .sort((a, b) => {
                  const ta = a.trader.toLowerCase();
                  const tb = b.trader.toLowerCase();
                  if (ta < tb) return -1;
                  if (ta > tb) return 1;
                  const aa = a.asset.toLowerCase();
                  const ab = b.asset.toLowerCase();
                  return aa < ab ? -1 : aa > ab ? 1 : 0;
                });
              const prevTuples = sortedPrev.map((a) => ({
                trader: a.trader,
                asset: a.asset,
                balance: a.balance
              }));
              await connected.challengeStateTransition.staticCall(
                BigInt(batchId),
                candidate.daPayload,
                prevTuples,
                BigInt(slice.startDepositIdx),
                BigInt(slice.endDepositIdx)
              );
              this.emitChallengeEvent({
                stage: "PROOF_VALIDATION_PASSED",
                batchId,
                method: "challengeStateTransition",
                reason: `Static simulation passed (prevAccounts=${prevTuples.length}, slice=[${slice.startDepositIdx},${slice.endDepositIdx}))`,
                timestamp: new Date().toISOString()
              });
              populatedTx = await connected.challengeStateTransition.populateTransaction(
                BigInt(batchId),
                candidate.daPayload,
                prevTuples,
                BigInt(slice.startDepositIdx),
                BigInt(slice.endDepositIdx)
              );
            }

            // Construct explicit nonce, chainId, gasLimit, and gasPrice for deterministic outbox signing
            const [pendingNonce, feeData] = await Promise.all([
              this.provider.getTransactionCount(challengerAddress, "pending"),
              this.provider.getFeeData()
            ]);
            let effectiveGasPrice =
              feeData.gasPrice && feeData.gasPrice > 0n ? feeData.gasPrice : 135_000_000_000n;
            if (this.chainId === DEFAULT_DIANA_CHAIN_ID && effectiveGasPrice < 100_000_000_000n) {
              effectiveGasPrice = 100_000_000_000n;
            }
            let gasLimit = this.challengerGasLimit;
            try {
              const est = await this.provider.estimateGas({ ...populatedTx, from: challengerAddress });
              const buffered = (est * 120n) / 100n;
              if (buffered > gasLimit) gasLimit = buffered;
            } catch {
              // Keep configured challengerGasLimit fallback
            }

            // Re-validate challenger balance & EVM authorization window using the EXACT gasLimit & gasPriceWei of txToSign
            await validateChallengerAuthorization({
              provider: this.provider,
              settlerContract: this.settlerContract,
              settlerAddress: this.settlerAddress,
              chainId: this.chainId,
              expectedSettlerAddress: this.expectedSettlerAddress,
              challengerSigner: this.challengerSigner,
              minChallengerBalanceWei: this.minChallengerBalanceWei,
              allowSameSignerAsSequencer: this.allowSameSignerAsSequencer,
              maxTxCount: this.challengeMaxTxCount,
              currentTxCount: this.challengeTxCount,
              requireEvmWindowCheck: this.requireEvmWindowCheck,
              windowRestUrl: this.windowRestUrl,
              minRemainingWindowBlocks: this.minRemainingWindowBlocks,
              estimatedGasLimit: gasLimit,
              gasPriceWei: effectiveGasPrice,
              windowFetcher: this.windowFetcher
            });

            const txToSign: ethers.TransactionRequest = {
              to: populatedTx.to ? String(populatedTx.to) : this.settlerAddress,
              data: populatedTx.data ?? "0x",
              value: 0n,
              from: challengerAddress,
              chainId: BigInt(this.chainId),
              nonce: pendingNonce,
              gasLimit,
              gasPrice: effectiveGasPrice,
              type: 0
            };

            let tx: ethers.TransactionResponse;
            let signedLocally = false;
            let signedRawTx: string | undefined;
            try {
              signedRawTx = await this.challengerSigner.signTransaction(txToSign);
              signedLocally = true;
            } catch (signErr: any) {
              const msg = String(signErr?.message ?? signErr).toLowerCase();
              const isUnsupported =
                msg.includes("not implemented") ||
                msg.includes("unsupported") ||
                msg.includes("cannot sign");
              if (!isUnsupported) {
                throw signErr;
              }
              if (!this.insecureTestOnlyAllowSendTransactionFallback || this.chainId === DEFAULT_DIANA_CHAIN_ID) {
                throw new Error(
                  "Challenger signer does not support local signTransaction(); sendTransaction() fallback is disabled in production automatic-challenge mode"
                );
              }
            }

            this.emitChallengeEvent({
              stage: "CHALLENGE_SUBMISSION_ATTEMPTED",
              batchId,
              method: classified.method,
              reason: `Attempt ${attempts} (nonce=${pendingNonce})`,
              timestamp: new Date().toISOString()
            });

            if (signedLocally && signedRawTx) {
              const precomputedHash = ethers.keccak256(signedRawTx);
              // Durable pre-broadcast outbox: persist tx_hash, nonce, and deterministic reconstruction fields BEFORE broadcastTransaction()
              this.recordChallengeSubmission({
                batchId,
                status: "SIGNED_OUTBOX",
                method: classified.method,
                txHash: precomputedHash,
                nonce: pendingNonce,
                txTo: String(txToSign.to),
                txData: String(txToSign.data),
                txGasLimit: gasLimit.toString(10),
                txGasPrice: effectiveGasPrice.toString(10),
                attempts
              });
              this.emitChallengeEvent({
                stage: "CHALLENGE_TX_SIGNED_OUTBOX",
                batchId,
                method: classified.method,
                txHash: precomputedHash,
                reason: `Signed locally and persisted SIGNED_OUTBOX (nonce=${pendingNonce}) before broadcast`,
                timestamp: new Date().toISOString()
              });
              this.challengeTxCount++;
              tx = await this.provider.broadcastTransaction(signedRawTx);
            } else {
              // Fallback for signers that do not expose signTransaction (e.g. HardhatEthersSigner)
              this.challengeTxCount++;
              tx = await this.challengerSigner.sendTransaction(txToSign);
            }

            // Persist BROADCAST_PENDING + tx.hash immediately BEFORE awaiting receipt
            this.recordChallengeSubmission({
              batchId,
              status: "BROADCAST_PENDING",
              method: classified.method,
              txHash: tx.hash,
              nonce: tx.nonce,
              attempts
            });
            this.emitChallengeEvent({
              stage: "CHALLENGE_TX_BROADCAST_PENDING",
              batchId,
              method: classified.method,
              txHash: tx.hash,
              reason: `Broadcasted challenge tx (nonce=${tx.nonce}), awaiting receipt`,
              timestamp: new Date().toISOString()
            });

            const receipt = await tx.wait();
            if (!receipt) {
              const revMsg = `Challenge tx ${tx.hash} returned null receipt`;
              this.emitChallengeEvent({
                stage: "CHALLENGE_TX_REVERTED",
                batchId,
                method: classified.method,
                txHash: tx.hash,
                reason: revMsg,
                timestamp: new Date().toISOString()
              });
              this.recordChallengeSubmission({
                batchId,
                status: "REVERTED",
                method: classified.method,
                txHash: tx.hash,
                nonce: tx.nonce,
                attempts,
                lastError: revMsg
              });
              finalResult = {
                batchId,
                submitted: true,
                status: "REVERTED",
                method: classified.method,
                txHash: tx.hash,
                attempts,
                error: revMsg
              };
              break;
            }

            const verified = this.verifyChallengeReceipt(receipt, batchId, challengerAddress);
            if (!verified.attributedToUs) {
              const status: ChallengeStatus = verified.externalChallenger ? "EXTERNALLY_CHALLENGED" : "REVERTED";
              const stage: ChallengeLifecycleStage = verified.externalChallenger
                ? "CHALLENGE_EXTERNALLY_CHALLENGED"
                : "CHALLENGE_TX_REVERTED";
              const errMsg = verified.error ?? `Challenge tx ${tx.hash} failed verification`;
              this.emitChallengeEvent({
                stage,
                batchId,
                method: classified.method,
                txHash: tx.hash,
                reason: errMsg,
                timestamp: new Date().toISOString()
              });
              this.recordChallengeSubmission({
                batchId,
                status,
                method: classified.method,
                txHash: tx.hash,
                nonce: tx.nonce,
                attempts,
                lastError: errMsg
              });
              if (status === "EXTERNALLY_CHALLENGED") {
                this.pendingChallengeCandidates.delete(batchId);
              }
              finalResult = {
                batchId,
                submitted: true,
                status,
                method: classified.method,
                txHash: tx.hash,
                attempts,
                error: errMsg
              };
              break;
            }

            this.emitChallengeEvent({
              stage: "CHALLENGE_TX_CONFIRMED",
              batchId,
              method: classified.method,
              txHash: receipt.hash,
              reason: `Fraud challenge confirmed (reasonCode=${verified.reasonCode ?? "unknown"})`,
              timestamp: new Date().toISOString()
            });
            this.recordChallengeSubmission({
              batchId,
              status: "CONFIRMED",
              method: classified.method,
              txHash: receipt.hash,
              nonce: tx.nonce,
              attempts
            });
            this.pendingChallengeCandidates.delete(batchId);
            finalResult = {
              batchId,
              submitted: true,
              status: "CONFIRMED",
              method: classified.method,
              txHash: receipt.hash,
              attempts,
              reasonCode: verified.reasonCode,
              challengerRewardWei: verified.challengerRewardWei,
              burnedWei: verified.burnedWei
            };
            break;
          } catch (err: any) {
            const errMsg = err?.shortMessage || err?.message || String(err);
            if (attempt < this.challengeMaxRetries && isTransientChallengeError(err)) {
              const delayMs = this.challengeRetryBackoffMs * Math.pow(2, attempt);
              await new Promise((r) => setTimeout(r, delayMs));
              continue;
            }
            const isExpired = errMsg.toLowerCase().includes("challengewindowexpired");
            const existingSub = this.getChallengeSubmission(batchId);
            const preserveOutbox =
              !isExpired &&
              (existingSub?.status === "SIGNED_OUTBOX" || existingSub?.status === "BROADCAST_PENDING");
            const status: ChallengeStatus = isExpired
              ? "EXPIRED"
              : preserveOutbox
                ? existingSub!.status
                : "REVERTED";
            this.emitChallengeEvent({
              stage: isExpired ? "CHALLENGE_WINDOW_EXPIRED" : "CHALLENGE_TX_REVERTED",
              batchId,
              method: classified.method,
              txHash: preserveOutbox ? existingSub?.txHash ?? undefined : undefined,
              reason: errMsg,
              timestamp: new Date().toISOString()
            });
            this.recordChallengeSubmission({
              batchId,
              status,
              method: classified.method,
              txHash: preserveOutbox ? existingSub?.txHash ?? undefined : undefined,
              attempts,
              lastError: errMsg
            });
            if (isExpired) {
              this.pendingChallengeCandidates.delete(batchId);
            }
            finalResult = {
              batchId,
              submitted: false,
              status,
              method: classified.method,
              attempts,
              error: errMsg
            };
            break;
          }
        }

        if (finalResult) {
          results.push(finalResult);
        }
      } catch (authOrPrepErr: any) {
        const errMsg = authOrPrepErr?.message || String(authOrPrepErr);
        this.emitChallengeEvent({
          stage: "PROOF_VALIDATION_FAILED",
          batchId,
          method: classified.method,
          reason: errMsg,
          timestamp: new Date().toISOString()
        });
        this.recordChallengeSubmission({
          batchId,
          status: "FAILED",
          method: classified.method,
          attempts,
          lastError: errMsg
        });
        results.push({
          batchId,
          submitted: false,
          status: "FAILED",
          method: classified.method,
          attempts,
          error: errMsg
        });
      } finally {
        this.inFlightChallengeBatches.delete(batchId);
      }
    }

    return results;
  }

  public evaluateSequencerEvmWindowEvents(
    rawEvents: CosmosEventLike[],
    opts: {
      monitoredAddress?: string;
      monitoredEvmAddress?: string;
      expectedWindowOpenHeight?: bigint;
      expectedSources?: string[];
      maxTxs?: bigint;
      maxValueUqor?: bigint;
      minRemainingTxs?: bigint;
      minRemainingValueUqor?: bigint;
    }
  ): { parsedCount: number; alerts: EvmWindowMonitorAlert[] } {
    const parsed = parsePqcEvmWindowUsedEvents(rawEvents);
    const alerts = evaluateEvmWindowUsage(parsed, opts);
    return { parsedCount: parsed.length, alerts };
  }
}

export function buildWatchtowerCliConfig(opts?: {
  deploymentsDir?: string;
  env?: NodeJS.ProcessEnv;
  provider?: ethers.Provider;
}): WatchtowerConfig {
  const env = opts?.env ?? process.env;
  const deploymentsDir = opts?.deploymentsDir ?? path.join(process.cwd(), "deployments");
  const v2Path = path.join(deploymentsDir, "diana-v2.json");

  let v2Meta: { contractAddress?: string; blockNumber?: number; chainId?: number } | null = null;
  if (fs.existsSync(v2Path)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(v2Path, "utf8"));
      if (parsed?.contractAddress && ethers.isAddress(parsed.contractAddress)) {
        v2Meta = parsed;
      }
    } catch {
      v2Meta = null;
    }
  }

  const rpcUrl = env.DIANA_RPC_URL?.trim() || DEFAULT_DIANA_RPC;
  const cometRpcUrl = env.DIANA_COMET_RPC?.trim() || "https://rpc-testnet.qore.host";
  const restUrl = env.DIANA_COSMOS_REST?.trim();
  const provider = opts?.provider ?? new ethers.JsonRpcProvider(rpcUrl);

  const explicitSettler = env.OREVEIL_SETTLER_V2_ADDRESS?.trim();
  const settlerAddress = explicitSettler || v2Meta?.contractAddress || DEFAULT_SETTLER_ADDRESS;
  const contractVersion: "V1_READONLY" | "V2_ACTIVE" =
    settlerAddress.toLowerCase() === DEFAULT_SETTLER_ADDRESS ? "V1_READONLY" : "V2_ACTIVE";

  const startBlockEnv = env.OREVEIL_START_BLOCK?.trim();
  const startBlock = startBlockEnv
    ? Number(startBlockEnv)
    : contractVersion === "V2_ACTIVE" && v2Meta?.blockNumber
      ? Number(v2Meta.blockNumber)
      : DEFAULT_START_BLOCK;

  const autoChallengeEnabled = env.OREVEIL_AUTO_CHALLENGE === "true";
  let challengerSigner: ethers.Signer | undefined;
  if (autoChallengeEnabled) {
    const challengerKey = env.OREVEIL_CHALLENGER_PRIVATE_KEY?.trim();
    if (!challengerKey) {
      throw new Error(
        "OREVEIL_AUTO_CHALLENGE=true requires OREVEIL_CHALLENGER_PRIVATE_KEY (must be a dedicated challenger key, never the sequencer key)."
      );
    }
    challengerSigner = new ethers.Wallet(challengerKey, provider);
  }

  const checkpointPath =
    env.OREVEIL_COMET_CHECKPOINT_PATH?.trim() || path.join(deploymentsDir, "comet-checkpoint.json");
  let trustedCheckpoint: TrustedCometCheckpointInput | undefined;
  if (fs.existsSync(checkpointPath)) {
    trustedCheckpoint = JSON.parse(fs.readFileSync(checkpointPath, "utf8")) as TrustedCometCheckpointInput;
  }

  return {
    provider,
    settlerAddress,
    expectedSettlerAddress: contractVersion === "V2_ACTIVE" ? ethers.getAddress(settlerAddress) : undefined,
    contractVersion,
    chainId: v2Meta?.chainId ?? DEFAULT_DIANA_CHAIN_ID,
    startBlock,
    dbPath: env.OREVEIL_WATCHTOWER_DB?.trim() || path.join(deploymentsDir, "watchtower-v2.db"),
    feeVault: env.OREVEIL_FEE_VAULT?.trim() || undefined,
    sequencerBondWei: contractVersion === "V2_ACTIVE" ? ethers.parseEther("10.0") : 0n,
    cometClient: restUrl ? new CosmosRestCometBftClient(restUrl) : new HttpCometBftClient(cometRpcUrl),
    trustedCheckpoint,
    autoChallengeEnabled,
    challengerSigner
  };
}

// Standalone execution entrypoint
if (require.main === module) {
  const cfg = buildWatchtowerCliConfig();
  const watchtower = new OreVeilWatchtower(cfg);
  const runOnce = process.argv.includes("--once");
  if (runOnce) {
    (async () => {
      await watchtower.syncAndVerifyFromChain();
      const report = await watchtower.getWatchtowerReport();
      console.log(
        `[Watchtower] Single-pass sync complete. Processed ${report.totalBatchesProcessed} batches up to block #${watchtower.syncedBlock}. Status: ${report.integrityStatus}`
      );
      watchtower.close();
    })().catch((err) => {
      try {
        watchtower.close();
      } catch {
        // ignore close errors on failure
      }
      console.error("Fatal Watchtower error:", err);
      process.exit(1);
    });
  } else {
    watchtower.startDaemon().catch((err) => {
      console.error("Fatal Watchtower error:", err);
      process.exit(1);
    });
  }
}
