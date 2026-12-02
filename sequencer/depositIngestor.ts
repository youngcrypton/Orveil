import * as crypto from "crypto";
import { ethers } from "ethers";
import {
  BatchCutoffAuditRecord,
  CommitDepositsResult,
  ContractVersionMode,
  CustodyInvariantError,
  CustodyStore,
  DepositConflictError,
  DepositRecordInput,
  FinalizedBlockRecord,
  HistoricalAuditPendingCounts,
  StoredDepositRecord,
  TrustedCheckpointRecord,
  TrustedCometValidatorSnapshot,
  normalizeAccountOrAssetAddress,
  normalizeChainId,
  normalizeHex32,
  normalizeSettlerAddress
} from "./custodyStore";

export type { TrustedCheckpointRecord, TrustedCometValidatorSnapshot };

export const MAX_DIANA_LOG_RANGE = 9000; // Strict margin under Diana RPC 10,000-block ceiling
export const DEFAULT_TRUSTING_PERIOD_MS = 14 * 24 * 60 * 60 * 1000; // 14 days
export const DEFAULT_MAX_CLOCK_DRIFT_MS = 10_000; // CometBFT default 10s local clock drift tolerance
export const DEFAULT_TRUST_LEVEL_NUMERATOR = 1;
export const DEFAULT_TRUST_LEVEL_DENOMINATOR = 3;
export const MAX_INT64 = 9223372036854775807n;

export const DEPOSITED_EVENT_ABI = [
  "event Deposited(address indexed user, address indexed asset, uint256 amount)"
];
const DEPOSITED_INTERFACE = new ethers.Interface(DEPOSITED_EVENT_ABI);
const DEPOSITED_TOPIC = DEPOSITED_INTERFACE.getEvent("Deposited")!.topicHash;

export interface EvmBlockHeader {
  number: number;
  hash: string;
  parentHash: string;
  timestamp: number;
  stateRoot?: string;
}

export interface EvmRawLog {
  address: string;
  topics: readonly string[];
  data: string;
  blockNumber: number;
  blockHash: string;
  transactionHash: string;
  index: number;
  removed?: boolean;
}

export interface EvmTxReceipt {
  transactionHash: string;
  blockNumber: number;
  blockHash: string;
  status: number;
  logs: EvmRawLog[];
}

export interface EvmRpcClient {
  getChainId(): Promise<number>;
  getBlock(blockTagOrNumber: "finalized" | "latest" | number): Promise<EvmBlockHeader | null>;
  getLogs(filter: {
    address: string;
    fromBlock: number;
    toBlock: number;
    topics: string[];
  }): Promise<EvmRawLog[]>;
  getTransactionReceipt(txHash: string): Promise<EvmTxReceipt | null>;
}

export interface CometCommitSignature {
  block_id_flag: number;
  validator_address: string;
  timestamp: string;
  signature: string | null;
}

export interface CometBftHeaderVersion {
  block: string | number;
  app?: string | number;
}

export interface CometBftBlockId {
  hash: string;
  parts: {
    total: number;
    hash: string;
  };
}

export interface CometBftHeader {
  version: CometBftHeaderVersion;
  chain_id: string;
  height: string;
  time: string;
  last_block_id: CometBftBlockId;
  last_commit_hash: string;
  data_hash: string;
  validators_hash: string;
  next_validators_hash: string;
  consensus_hash: string;
  app_hash: string;
  last_results_hash: string;
  evidence_hash: string;
  proposer_address: string;
}

export interface CometSignedCommitResponse {
  signed_header: {
    header: CometBftHeader;
    commit: {
      height: string;
      round: number;
      block_id: {
        hash: string;
        parts: {
          total: number;
          hash: string;
        };
      };
      signatures: CometCommitSignature[];
    };
  };
  canonical?: boolean;
}

export interface CometValidatorEntry {
  address: string;
  pub_key: {
    type: string;
    value: string; // base64 raw 32-byte Ed25519 key
  };
  voting_power: string;
}

export interface CometBftClient {
  getCommit(height: number): Promise<CometSignedCommitResponse | null>;
  getValidators(height: number): Promise<CometValidatorEntry[]>;
}

export interface TrustedCometCheckpointInput {
  cosmosChainId: string;
  trustedHeight: number;
  trustedBlockHash: string;
  trustedValidatorsHash: string;
  signedHeader: CometSignedCommitResponse;
  validators: CometValidatorEntry[];
  trustingPeriodMs?: number;
  trustLevelNumerator?: number;
  trustLevelDenominator?: number;
}

export interface DepositIngestorConfig {
  chainId: number;
  settlerAddress: string;
  contractVersion: ContractVersionMode;
  deploymentBlock: number;
  approvedFeeVault?: string;
  supportedAssets?: string[];
  chunkSize?: number;
  /** Number of trailing finalized blocks to re-verify on every poll */
  historyVerifyWindow?: number;
  /** Max contiguous span for per-block parentHash walk before switching to backfill mode */
  maxContiguousBlockScan?: number;
  /** Max previously ingested deposits revisited per poll */
  historicalAuditBatchSize?: number;
  /** Max historical batch cutoffs revisited per poll */
  historicalAuditCutoffBatchSize?: number;
  /** Expected Cosmos chain_id when CometBFT verification is enabled */
  cosmosChainId?: string;
  /** Require secondary EVM RPC hash agreement before trusting finality */
  requireSecondaryEvm?: boolean;
  /** Mandatory by default (true); cannot be set false without insecureTestOnlyDisableCometBft */
  requireCometBft?: boolean;
  /** Explicit test-only bypass for isolated non-CometBFT unit mocks */
  insecureTestOnlyDisableCometBft?: boolean;
  /** Diana-specific check: require same-height EVM stateRoot == CometBFT app_hash (defaults to true) */
  verifyAppHashMatch?: boolean;
  /** Independently pinned initial trusted CometBFT checkpoint (never auto-fetched from RPC) */
  trustedCheckpoint?: TrustedCometCheckpointInput;
  /** Max allowed trusting period before light-client checkpoint expires (ms) */
  trustingPeriodMs?: number;
  /** Max allowed future header timestamp drift beyond local clock (ms, defaults to 10,000ms) */
  maxClockDriftMs?: number;
  /** CometBFT skipping verification trust-level numerator (enforced >= 1/3) */
  trustLevelNumerator?: number;
  /** CometBFT skipping verification trust-level denominator */
  trustLevelDenominator?: number;
}

export interface IngestionCycleReport {
  status: "HEALTHY" | "PARTIAL_AUDIT_PENDING" | "NO_NEW_FINALIZED_BLOCKS";
  scannedFromBlock: number;
  scannedToBlock: number;
  insertedDeposits: number;
  deduplicatedDeposits: number;
  auditedHistoricalDeposits: number;
  auditedBatchCutoffs: number;
  outstandingHistoricalDeposits: number;
  outstandingHistoricalCutoffs: number;
  totalOutstandingHistoricalAudit: number;
  currentAuditSweepId: number;
  completedAuditSweeps: number;
  lastFinalizedBlock: number;
  lastFinalizedHash: string;
}

export class FinalityVerificationError extends Error {
  public readonly haltStatus: "FINALITY_UNVERIFIED_DEGRADED" | "DEPOSIT_REORG_HALTED";

  constructor(
    haltStatus: "FINALITY_UNVERIFIED_DEGRADED" | "DEPOSIT_REORG_HALTED",
    message: string
  ) {
    super(message);
    this.name = "FinalityVerificationError";
    this.haltStatus = haltStatus;
  }
}

export class IngestorHaltedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "IngestorHaltedError";
  }
}

// ============================================================================
// Canonical CometBFT Merkle Hashing, SimpleValidator, & Vote Encoding
// ============================================================================

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const EMPTY_MERKLE_HASH = crypto.createHash("sha256").digest();

function encodeVarint(n: number | bigint): Buffer {
  let v = BigInt(n);
  if (v < 0n) {
    throw new Error(`encodeVarint: negative value ${v}`);
  }
  const bytes: number[] = [];
  while (v >= 0x80n) {
    bytes.push(Number((v & 0x7fn) | 0x80n));
    v >>= 7n;
  }
  bytes.push(Number(v));
  return Buffer.from(bytes);
}

function encodeProtoVarintField(fieldNum: number, val: number | bigint): Buffer {
  const v = BigInt(val);
  if (v === 0n) return Buffer.alloc(0);
  return Buffer.concat([encodeVarint((fieldNum << 3) | 0), encodeVarint(v)]);
}

function encodeProtoBytesField(fieldNum: number, buf: Buffer): Buffer {
  if (buf.length === 0) return Buffer.alloc(0);
  return Buffer.concat([encodeVarint((fieldNum << 3) | 2), encodeVarint(buf.length), buf]);
}

export function parseCometTimestampMs(iso: string): {
  secs: bigint;
  nanos: bigint;
  epochMs: number;
} {
  const m = iso.match(/^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?Z$/);
  if (!m) {
    throw new Error(`Invalid RFC3339Nano timestamp: "${iso}"`);
  }
  const parsedSecMs = Date.parse(m[1] + "Z");
  if (!Number.isFinite(parsedSecMs)) {
    throw new Error(`Unparseable RFC3339 timestamp: "${iso}"`);
  }
  const secs = BigInt(Math.floor(parsedSecMs / 1000));
  const frac = (m[2] || "").padEnd(9, "0").slice(0, 9);
  const nanos = BigInt(parseInt(frac, 10));
  const epochMs = Number(secs) * 1000 + Math.floor(Number(nanos) / 1_000_000);
  return { secs, nanos, epochMs };
}

/**
 * CometBFT RFC-6962 HashFromByteSlices:
 * - [] -> SHA256("")
 * - [x] -> SHA256(0x00 || x)
 * - n > 1 -> split at k = largest power of 2 < n; SHA256(0x01 || hash(items[:k]) || hash(items[k:]))
 */
export function simpleHashFromByteSlices(slices: Buffer[]): Buffer {
  if (slices.length === 0) {
    return Buffer.from(EMPTY_MERKLE_HASH);
  }
  if (slices.length === 1) {
    return crypto
      .createHash("sha256")
      .update(Buffer.concat([Buffer.from([0x00]), slices[0]]))
      .digest();
  }
  let k = 1;
  while (k * 2 < slices.length) {
    k *= 2;
  }
  const left = simpleHashFromByteSlices(slices.slice(0, k));
  const right = simpleHashFromByteSlices(slices.slice(k));
  return crypto
    .createHash("sha256")
    .update(Buffer.concat([Buffer.from([0x01]), left, right]))
    .digest();
}

function parseNonEmptyFixedHexBytes(
  value: unknown,
  byteLength: number,
  label: string,
  allowEmpty = false
): Buffer {
  if (typeof value !== "string") {
    throw new Error(`Missing canonical CometBFT header field: ${label}`);
  }
  const clean = value.startsWith("0x") || value.startsWith("0X") ? value.slice(2) : value;
  if (clean.length === 0 && allowEmpty) {
    return Buffer.alloc(0);
  }
  const expectedHexLen = byteLength * 2;
  if (clean.length !== expectedHexLen || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error(
      `Invalid CometBFT header field ${label}: expected ${byteLength}-byte hex, got "${value}"`
    );
  }
  return Buffer.from(clean, "hex");
}

const UINT32_MAX = 0xffff_ffffn;

function parseNonNegativeUintField(value: unknown, label: string, defaultZero = false): bigint {
  if (value === undefined || value === null || value === "") {
    if (defaultZero) return 0n;
    throw new Error(`Missing canonical CometBFT header field: ${label}`);
  }
  const s = typeof value === "number" ? String(value) : typeof value === "string" ? value.trim() : "";
  if (!/^\d+$/.test(s)) {
    throw new Error(`Invalid integer for CometBFT header field ${label}: "${String(value)}"`);
  }
  return BigInt(s);
}

function parseUint32Field(value: unknown, label: string): bigint {
  const parsed = parseNonNegativeUintField(value, label, false);
  if (parsed > UINT32_MAX) {
    throw new Error(`Out-of-range uint32 for CometBFT field ${label}: ${parsed.toString()}`);
  }
  return parsed;
}

/**
 * Computes canonical CometBFT v0.38 Header.Hash(header) as a lowercase 0x-prefixed 32-byte hex digest.
 * Encodes all 14 header fields via CometBFT proto3 / gogoproto cdcEncode wrappers and RFC-6962 HashFromByteSlices.
 */
export function computeCometBftHeaderHash(header: CometBftHeader): string {
  if (!header || typeof header !== "object") {
    throw new Error("Malformed CometBFT header: expected object");
  }
  if (!header.version || typeof header.version !== "object") {
    throw new Error("Missing canonical CometBFT header field: version");
  }
  const versionBlock = parseNonNegativeUintField(header.version.block, "version.block", false);
  const versionApp = parseNonNegativeUintField(header.version.app, "version.app", true);
  if (typeof header.chain_id !== "string" || header.chain_id.length === 0) {
    throw new Error("Missing canonical CometBFT header field: chain_id");
  }
  const heightBn = parseNonNegativeUintField(header.height, "height", false);
  if (heightBn <= 0n) {
    throw new Error(`Invalid CometBFT header height: ${header.height}`);
  }
  const parsedTime = parseCometTimestampMs(header.time);
  if (parsedTime.secs < 0n || parsedTime.nanos < 0n || parsedTime.nanos >= 1_000_000_000n) {
    throw new Error(`Out-of-range CometBFT header timestamp: ${header.time}`);
  }

  if (!header.last_block_id || typeof header.last_block_id !== "object") {
    throw new Error("Missing canonical CometBFT header field: last_block_id");
  }
  const lastBlockHashBuf = parseNonEmptyFixedHexBytes(
    header.last_block_id.hash,
    32,
    "last_block_id.hash",
    true
  );
  if (!header.last_block_id.parts || typeof header.last_block_id.parts !== "object") {
    throw new Error("Missing canonical CometBFT header field: last_block_id.parts");
  }
  const lastPartsTotal = parseUint32Field(
    header.last_block_id.parts.total,
    "last_block_id.parts.total"
  );
  const lastPartsHashBuf = parseNonEmptyFixedHexBytes(
    header.last_block_id.parts.hash,
    32,
    "last_block_id.parts.hash",
    lastPartsTotal === 0n && lastBlockHashBuf.length === 0
  );
  if ((lastBlockHashBuf.length === 0) !== (lastPartsHashBuf.length === 0)) {
    throw new Error("Inconsistent CometBFT header last_block_id hash and parts");
  }

  const lastCommitHashBuf = parseNonEmptyFixedHexBytes(
    header.last_commit_hash,
    32,
    "last_commit_hash",
    heightBn === 1n
  );
  const dataHashBuf = parseNonEmptyFixedHexBytes(header.data_hash, 32, "data_hash", true);
  const validatorsHashBuf = parseNonEmptyFixedHexBytes(header.validators_hash, 32, "validators_hash", false);
  const nextValidatorsHashBuf = parseNonEmptyFixedHexBytes(
    header.next_validators_hash,
    32,
    "next_validators_hash",
    false
  );
  const consensusHashBuf = parseNonEmptyFixedHexBytes(header.consensus_hash, 32, "consensus_hash", false);
  const appHashBuf = parseNonEmptyFixedHexBytes(header.app_hash, 32, "app_hash", false);
  const lastResultsHashBuf = parseNonEmptyFixedHexBytes(
    header.last_results_hash,
    32,
    "last_results_hash",
    true
  );
  const evidenceHashBuf = parseNonEmptyFixedHexBytes(header.evidence_hash, 32, "evidence_hash", true);
  const proposerAddressBuf = parseNonEmptyFixedHexBytes(
    header.proposer_address,
    20,
    "proposer_address",
    false
  );

  const versionBytes = Buffer.concat([
    encodeProtoVarintField(1, versionBlock),
    encodeProtoVarintField(2, versionApp)
  ]);
  const partSetHeaderBytes = Buffer.concat([
    encodeProtoVarintField(1, lastPartsTotal),
    encodeProtoBytesField(2, lastPartsHashBuf)
  ]);
  const lastBlockIdBytes = Buffer.concat([
    encodeProtoBytesField(1, lastBlockHashBuf),
    encodeProtoBytesField(2, partSetHeaderBytes)
  ]);
  const timeBytes = Buffer.concat([
    encodeProtoVarintField(1, parsedTime.secs),
    encodeProtoVarintField(2, parsedTime.nanos)
  ]);

  const slices: Buffer[] = [
    versionBytes,
    encodeProtoBytesField(1, Buffer.from(header.chain_id, "utf8")),
    encodeProtoVarintField(1, heightBn),
    timeBytes,
    lastBlockIdBytes,
    encodeProtoBytesField(1, lastCommitHashBuf),
    encodeProtoBytesField(1, dataHashBuf),
    encodeProtoBytesField(1, validatorsHashBuf),
    encodeProtoBytesField(1, nextValidatorsHashBuf),
    encodeProtoBytesField(1, consensusHashBuf),
    encodeProtoBytesField(1, appHashBuf),
    encodeProtoBytesField(1, lastResultsHashBuf),
    encodeProtoBytesField(1, evidenceHashBuf),
    encodeProtoBytesField(1, proposerAddressBuf)
  ];

  return "0x" + simpleHashFromByteSlices(slices).toString("hex").toLowerCase();
}

/**
 * Encodes canonical CometBFT SimpleValidator protobuf message:
 * message PublicKey { oneof sum { bytes ed25519 = 1; } }
 * message SimpleValidator { PublicKey pub_key = 1; int64 voting_power = 2; }
 */
export function encodeSimpleValidator(
  rawEd25519PubKey: Buffer,
  votingPower: bigint
): Buffer {
  if (rawEd25519PubKey.length !== 32) {
    throw new Error(`Invalid Ed25519 public key length: ${rawEd25519PubKey.length}`);
  }
  if (votingPower <= 0n || votingPower > MAX_INT64) {
    throw new Error(`Invalid validator voting power: ${votingPower}`);
  }
  const pubKeyProto = encodeProtoBytesField(1, rawEd25519PubKey);
  return Buffer.concat([
    encodeProtoBytesField(1, pubKeyProto),
    encodeProtoVarintField(2, votingPower)
  ]);
}

export interface AuthenticatedValidatorSet {
  validatorsHashHexNo0x: string;
  validatorsHash0x: string;
  totalVotingPower: bigint;
  sortedValidators: TrustedCometValidatorSnapshot[];
  validatorMap: Map<string, { power: bigint; pubKeyDer: Buffer }>;
}

/**
 * Validates and hashes a complete CometBFT ValidatorSet:
 * - Rejects empty sets, duplicate addresses, unknown pub_key types, non-positive voting powers
 * - Verifies address == SHA256(Ed25519PubKey)[:20]
 * - Sorts canonically by voting_power DESC, address ASC
 * - Computes ValidatorSet.Hash() via SimpleHashFromByteSlices(SimpleValidator)
 */
export function authenticateCometValidatorSet(
  validators: CometValidatorEntry[],
  contextLabel = "ValidatorSet"
): AuthenticatedValidatorSet {
  if (!Array.isArray(validators) || validators.length === 0) {
    throw new FinalityVerificationError(
      "FINALITY_UNVERIFIED_DEGRADED",
      `${contextLabel}: empty CometBFT validator set`
    );
  }

  const validatorMap = new Map<string, { power: bigint; pubKeyDer: Buffer }>();
  const parsed: Array<{
    addressUpper: string;
    addrBytes: Buffer;
    rawPub: Buffer;
    power: bigint;
    entry: TrustedCometValidatorSnapshot;
  }> = [];
  let totalVotingPower = 0n;

  for (const val of validators) {
    const addrUpper = String(val.address || "").toUpperCase();
    if (!/^[0-9A-F]{40}$/.test(addrUpper)) {
      throw new FinalityVerificationError(
        "FINALITY_UNVERIFIED_DEGRADED",
        `${contextLabel}: malformed validator address "${val.address}"`
      );
    }
    if (val.pub_key?.type !== "tendermint/PubKeyEd25519") {
      throw new FinalityVerificationError(
        "FINALITY_UNVERIFIED_DEGRADED",
        `${contextLabel}: unsupported validator pub_key type "${val.pub_key?.type}" for ${addrUpper}`
      );
    }
    const rawPub = Buffer.from(val.pub_key.value, "base64");
    if (rawPub.length !== 32) {
      throw new FinalityVerificationError(
        "FINALITY_UNVERIFIED_DEGRADED",
        `${contextLabel}: invalid Ed25519 pubkey byte length (${rawPub.length}) for ${addrUpper}`
      );
    }
    const derivedAddr = crypto
      .createHash("sha256")
      .update(rawPub)
      .digest()
      .subarray(0, 20)
      .toString("hex")
      .toUpperCase();
    if (derivedAddr !== addrUpper) {
      throw new FinalityVerificationError(
        "FINALITY_UNVERIFIED_DEGRADED",
        `${contextLabel}: validator address ${addrUpper} does not match SHA256(pubKey)[:20] (${derivedAddr})`
      );
    }

    if (!/^(0|[1-9][0-9]*)$/.test(String(val.voting_power))) {
      throw new FinalityVerificationError(
        "FINALITY_UNVERIFIED_DEGRADED",
        `${contextLabel}: invalid voting_power "${val.voting_power}" for ${addrUpper}`
      );
    }
    const power = BigInt(val.voting_power);
    if (power <= 0n || power > MAX_INT64) {
      throw new FinalityVerificationError(
        "FINALITY_UNVERIFIED_DEGRADED",
        `${contextLabel}: validator ${addrUpper} voting_power ${power} outside int64 (0, 2^63-1]`
      );
    }

    if (validatorMap.has(addrUpper)) {
      throw new FinalityVerificationError(
        "FINALITY_UNVERIFIED_DEGRADED",
        `${contextLabel}: duplicate validator ${addrUpper} in validator set`
      );
    }

    validatorMap.set(addrUpper, {
      power,
      pubKeyDer: Buffer.concat([ED25519_SPKI_PREFIX, rawPub])
    });
    totalVotingPower += power;
    parsed.push({
      addressUpper: addrUpper,
      addrBytes: Buffer.from(addrUpper, "hex"),
      rawPub,
      power,
      entry: {
        address: addrUpper,
        pub_key: {
          type: "tendermint/PubKeyEd25519",
          value: val.pub_key.value
        },
        voting_power: power.toString(10)
      }
    });
  }

  // CometBFT canonical ordering: voting_power DESC, then address bytes ASC
  parsed.sort((a, b) => {
    if (a.power !== b.power) {
      return b.power > a.power ? 1 : -1;
    }
    return a.addrBytes.compare(b.addrBytes);
  });

  const encodedLeaves = parsed.map((p) => encodeSimpleValidator(p.rawPub, p.power));
  const rootHash = simpleHashFromByteSlices(encodedLeaves);
  const hashHexNo0x = rootHash.toString("hex").toUpperCase();

  return {
    validatorsHashHexNo0x: hashHexNo0x,
    validatorsHash0x: "0x" + hashHexNo0x.toLowerCase(),
    totalVotingPower,
    sortedValidators: parsed.map((p) => p.entry),
    validatorMap
  };
}

export function encodeCanonicalVoteSignBytes(params: {
  chainId: string;
  height: number | string | bigint;
  round: number;
  blockIdHashHex: string;
  partsTotal: number;
  partsHashHex: string;
  timestampIso: string;
}): Buffer {
  const validatedPartsTotal = parseUint32Field(params.partsTotal, "vote.block_id.parts.total");
  const partSet = Buffer.concat([
    encodeProtoVarintField(1, validatedPartsTotal),
    encodeProtoBytesField(2, Buffer.from(params.partsHashHex, "hex"))
  ]);
  const canonicalBlockId = Buffer.concat([
    encodeProtoBytesField(1, Buffer.from(params.blockIdHashHex, "hex")),
    encodeProtoBytesField(2, partSet)
  ]);

  const hBuf = Buffer.alloc(8);
  hBuf.writeBigInt64LE(BigInt(params.height));
  const rBuf = Buffer.alloc(8);
  rBuf.writeBigInt64LE(BigInt(params.round));

  const roundField =
    params.round === 0
      ? Buffer.alloc(0)
      : Buffer.concat([Buffer.from([(3 << 3) | 1]), rBuf]);

  const { secs, nanos } = parseCometTimestampMs(params.timestampIso);
  const tsBytes = Buffer.concat([
    encodeProtoVarintField(1, secs),
    encodeProtoVarintField(2, nanos)
  ]);

  const vote = Buffer.concat([
    encodeProtoVarintField(1, 2), // SignedMsgType.PRECOMMIT = 2
    Buffer.from([(2 << 3) | 1]),
    hBuf,
    roundField,
    encodeProtoBytesField(4, canonicalBlockId),
    encodeProtoBytesField(5, tsBytes),
    encodeProtoBytesField(6, Buffer.from(params.chainId, "utf8"))
  ]);

  return Buffer.concat([encodeVarint(vote.length), vote]);
}

function accumulateCommitPowerAgainstValidatorSet(
  commitResp: CometSignedCommitResponse,
  valSet: AuthenticatedValidatorSet
): { verifiedPower: bigint; verifiedSigners: number } {
  const header = commitResp.signed_header.header;
  const commit = commitResp.signed_header.commit;
  const seenSigners = new Set<string>();
  let verifiedPower = 0n;

  for (const sig of commit.signatures) {
    // BlockIDFlagCommit === 2; ignore absent (1) or nil (3) votes
    if (sig.block_id_flag !== 2 || !sig.signature) continue;
    const addrUpper = String(sig.validator_address || "").toUpperCase();
    if (seenSigners.has(addrUpper)) continue;
    const valInfo = valSet.validatorMap.get(addrUpper);
    if (!valInfo) continue;

    const sigBytes = Buffer.from(sig.signature, "base64");
    if (sigBytes.length !== 64) continue;

    let signBytes: Buffer;
    try {
      signBytes = encodeCanonicalVoteSignBytes({
        chainId: header.chain_id,
        height: commit.height,
        round: commit.round,
        blockIdHashHex: commit.block_id.hash,
        partsTotal: commit.block_id.parts.total,
        partsHashHex: commit.block_id.parts.hash,
        timestampIso: sig.timestamp
      });
    } catch {
      continue;
    }

    const keyObj = crypto.createPublicKey({
      key: valInfo.pubKeyDer,
      format: "der",
      type: "spki"
    });
    if (crypto.verify(null, signBytes, keyObj, sigBytes)) {
      seenSigners.add(addrUpper);
      verifiedPower += valInfo.power;
    }
  }

  return { verifiedPower, verifiedSigners: seenSigners.size };
}

export interface CometQuorumVerificationResult {
  height: number;
  timeIso: string;
  timeMs: number;
  blockHash0x: string;
  appHash0x: string;
  validatorsHash0x: string;
  nextValidatorsHash0x: string;
  verifiedVotingPower: bigint;
  totalVotingPower: bigint;
  verifiedSigners: number;
  authenticatedValidators: TrustedCometValidatorSnapshot[];
}

/**
 * Cryptographically verifies a CometBFT signed header + commit against the height's
 * complete validator set:
 * 1. Authenticates ValidatorSet Merkle hash == header.validators_hash
 * 2. Validates header/commit chain_id, height, next_validators_hash, and timestamps
 * 3. Validates canonical Ed25519 precommit signatures (BlockIDFlagCommit = 2)
 * 4. Requires strictly > 2/3 of total authenticated validator voting power
 * 5. When expectedEvmBlock is passed, validates block_id.hash == evm.hash and (if verifyAppHash) app_hash == evm.stateRoot
 */
export function verifyCometBftCommitQuorum(
  commitResp: CometSignedCommitResponse,
  validators: CometValidatorEntry[],
  expectedCosmosChainId: string,
  expectedEvmBlock?: EvmBlockHeader | null,
  opts?: { verifyAppHashMatch?: boolean; nowMs?: number; maxClockDriftMs?: number }
): CometQuorumVerificationResult {
  const header = commitResp?.signed_header?.header;
  const commit = commitResp?.signed_header?.commit;
  if (!header || !commit || !commit.block_id || !Array.isArray(commit.signatures)) {
    throw new FinalityVerificationError(
      "FINALITY_UNVERIFIED_DEGRADED",
      "Malformed CometBFT signed_header commit payload"
    );
  }
  if (header.chain_id !== expectedCosmosChainId) {
    throw new FinalityVerificationError(
      "FINALITY_UNVERIFIED_DEGRADED",
      `CometBFT chain_id mismatch: expected=${expectedCosmosChainId}, got=${header.chain_id}`
    );
  }

  const commitHeight = Number(commit.height);
  const headerHeight = Number(header.height);
  if (!Number.isSafeInteger(commitHeight) || commitHeight <= 0 || headerHeight !== commitHeight) {
    throw new FinalityVerificationError(
      "FINALITY_UNVERIFIED_DEGRADED",
      `CometBFT header/commit height mismatch: header=${header.height}, commit=${commit.height}`
    );
  }
  if (!commit.block_id.parts || typeof commit.block_id.parts !== "object") {
    throw new FinalityVerificationError(
      "FINALITY_UNVERIFIED_DEGRADED",
      `Malformed CometBFT commit.block_id.parts at #${commitHeight}`
    );
  }
  try {
    parseUint32Field(commit.block_id.parts.total, "commit.block_id.parts.total");
    parseNonEmptyFixedHexBytes(commit.block_id.parts.hash, 32, "commit.block_id.parts.hash", false);
  } catch (err) {
    throw new FinalityVerificationError(
      "FINALITY_UNVERIFIED_DEGRADED",
      `Malformed CometBFT commit.block_id.parts at #${commitHeight}: ${err instanceof Error ? err.message : String(err)}`
    );
  }
  for (const sig of commit.signatures) {
    if (
      typeof sig?.block_id_flag !== "number" ||
      !Number.isInteger(sig.block_id_flag) ||
      sig.block_id_flag < 0 ||
      sig.block_id_flag > 3
    ) {
      throw new FinalityVerificationError(
        "FINALITY_UNVERIFIED_DEGRADED",
        `Invalid CometBFT commit block_id_flag (${String(sig?.block_id_flag)}) at #${commitHeight}`
      );
    }
  }

  let timeMs: number;
  try {
    timeMs = parseCometTimestampMs(header.time).epochMs;
  } catch (err) {
    throw new FinalityVerificationError(
      "FINALITY_UNVERIFIED_DEGRADED",
      `Invalid CometBFT header timestamp "${header.time}": ${err instanceof Error ? err.message : String(err)}`
    );
  }

  if (opts?.nowMs !== undefined && opts?.maxClockDriftMs !== undefined) {
    const maxAllowedMs = opts.nowMs + opts.maxClockDriftMs;
    if (timeMs > maxAllowedMs) {
      throw new FinalityVerificationError(
        "FINALITY_UNVERIFIED_DEGRADED",
        `CometBFT header #${commitHeight} timestamp (${header.time}) exceeds local clock drift allowance: headerMs=${timeMs} > nowMs+drift=${maxAllowedMs}`
      );
    }
  }

  const cometBlockHash0x = normalizeHex32("0x" + commit.block_id.hash, "comet block_id.hash");
  const cometAppHash0x = normalizeHex32("0x" + header.app_hash, "comet app_hash");
  const headerValidatorsHash0x = normalizeHex32(
    "0x" + header.validators_hash,
    "comet header.validators_hash"
  );
  const nextValidatorsHash0x = normalizeHex32(
    "0x" + header.next_validators_hash,
    "comet header.next_validators_hash"
  );

  // Defect #1 Fix: authenticate complete validator set against header.validators_hash
  const authVals = authenticateCometValidatorSet(
    validators,
    `CometBFT#${commitHeight}`
  );
  if (authVals.validatorsHash0x !== headerValidatorsHash0x) {
    throw new FinalityVerificationError(
      "DEPOSIT_REORG_HALTED",
      `CometBFT validators_hash authentication failed at #${commitHeight}: header=${headerValidatorsHash0x}, computed=${authVals.validatorsHash0x}`
    );
  }

  // Bind all 14 canonical CometBFT Header fields to signed commit.block_id.hash
  let computedHeaderHash0x: string;
  try {
    computedHeaderHash0x = computeCometBftHeaderHash(header);
  } catch (err) {
    throw new FinalityVerificationError(
      "FINALITY_UNVERIFIED_DEGRADED",
      `Incomplete or malformed CometBFT header at #${commitHeight}: ${err instanceof Error ? err.message : String(err)}`
    );
  }
  if (computedHeaderHash0x !== cometBlockHash0x) {
    throw new FinalityVerificationError(
      "DEPOSIT_REORG_HALTED",
      `CometBFT Header.Hash mismatch at #${commitHeight}: computed=${computedHeaderHash0x}, commit.block_id.hash=${cometBlockHash0x}`
    );
  }

  if (expectedEvmBlock) {
    if (commitHeight !== expectedEvmBlock.number) {
      throw new FinalityVerificationError(
        "FINALITY_UNVERIFIED_DEGRADED",
        `CometBFT height mismatch vs EVM: evm=${expectedEvmBlock.number}, comet=${commitHeight}`
      );
    }
    if (cometBlockHash0x !== expectedEvmBlock.hash) {
      throw new FinalityVerificationError(
        "DEPOSIT_REORG_HALTED",
        `EVM vs CometBFT block hash mismatch at #${expectedEvmBlock.number}: evm=${expectedEvmBlock.hash}, comet=${cometBlockHash0x}`
      );
    }
    const checkAppHash = opts?.verifyAppHashMatch ?? true;
    if (checkAppHash) {
      if (!expectedEvmBlock.stateRoot) {
        throw new FinalityVerificationError(
          "FINALITY_UNVERIFIED_DEGRADED",
          `EVM block #${expectedEvmBlock.number} missing stateRoot while verifyAppHashMatch is enabled`
        );
      }
      const evmStateRoot = normalizeHex32(expectedEvmBlock.stateRoot, "evm stateRoot");
      if (cometAppHash0x !== evmStateRoot) {
        throw new FinalityVerificationError(
          "DEPOSIT_REORG_HALTED",
          `EVM stateRoot vs CometBFT app_hash mismatch at #${expectedEvmBlock.number}: evm=${evmStateRoot}, comet=${cometAppHash0x}`
        );
      }
    }
  }

  const { verifiedPower, verifiedSigners } = accumulateCommitPowerAgainstValidatorSet(
    commitResp,
    authVals
  );

  // Exact integer inequality: verifiedPower > (2 / 3) * totalVotingPower
  if (verifiedPower * 3n <= authVals.totalVotingPower * 2n) {
    throw new FinalityVerificationError(
      "FINALITY_UNVERIFIED_DEGRADED",
      `CometBFT commit quorum failed at #${commitHeight}: verifiedPower=${verifiedPower} <= 2/3 of totalPower=${authVals.totalVotingPower}`
    );
  }

  return {
    height: commitHeight,
    timeIso: header.time,
    timeMs,
    blockHash0x: cometBlockHash0x,
    appHash0x: cometAppHash0x,
    validatorsHash0x: headerValidatorsHash0x,
    nextValidatorsHash0x,
    verifiedVotingPower: verifiedPower,
    totalVotingPower: authVals.totalVotingPower,
    verifiedSigners,
    authenticatedValidators: authVals.sortedValidators
  };
}

export function normalizeTrustLevelRatio(
  numerator = DEFAULT_TRUST_LEVEL_NUMERATOR,
  denominator = DEFAULT_TRUST_LEVEL_DENOMINATOR
): { num: number; den: number } {
  if (
    !Number.isSafeInteger(numerator) ||
    !Number.isSafeInteger(denominator) ||
    numerator < 1 ||
    denominator <= numerator
  ) {
    throw new CustodyInvariantError(
      `Invalid trust level ${numerator}/${denominator}: must satisfy 0 < numerator < denominator`
    );
  }
  // CometBFT spec floor: trust level cannot be below 1/3
  if (numerator * 3 < denominator) {
    return { num: 1, den: 3 };
  }
  return { num: numerator, den: denominator };
}

// ============================================================================
// Default RPC Adapters (Read-Only)
// ============================================================================

export class EthersJsonRpcAdapter implements EvmRpcClient {
  private readonly rpcUrl: string;
  private readonly provider: ethers.JsonRpcProvider;

  constructor(rpcUrl: string) {
    this.rpcUrl = rpcUrl;
    this.provider = new ethers.JsonRpcProvider(rpcUrl);
  }

  public async getChainId(): Promise<number> {
    const net = await this.provider.getNetwork();
    return Number(net.chainId);
  }

  public async getBlock(
    blockTagOrNumber: "finalized" | "latest" | number
  ): Promise<EvmBlockHeader | null> {
    const param =
      typeof blockTagOrNumber === "number"
        ? "0x" + blockTagOrNumber.toString(16)
        : blockTagOrNumber;
    const raw = (await this.provider.send("eth_getBlockByNumber", [param, false])) as {
      number?: string;
      hash?: string;
      parentHash?: string;
      timestamp?: string;
      stateRoot?: string;
    } | null;
    if (!raw || !raw.number || !raw.hash || !raw.parentHash || !raw.timestamp) {
      return null;
    }
    return {
      number: parseInt(raw.number, 16),
      hash: normalizeHex32(raw.hash, "block.hash"),
      parentHash: normalizeHex32(raw.parentHash, "block.parentHash"),
      timestamp: parseInt(raw.timestamp, 16),
      stateRoot: raw.stateRoot ? normalizeHex32(raw.stateRoot, "block.stateRoot") : undefined
    };
  }

  public async getLogs(filter: {
    address: string;
    fromBlock: number;
    toBlock: number;
    topics: string[];
  }): Promise<EvmRawLog[]> {
    const logs = await this.provider.getLogs({
      address: filter.address,
      fromBlock: filter.fromBlock,
      toBlock: filter.toBlock,
      topics: [filter.topics]
    });
    return logs.map((l) => ({
      address: ethers.getAddress(l.address),
      topics: l.topics,
      data: l.data,
      blockNumber: l.blockNumber,
      blockHash: normalizeHex32(l.blockHash, "log.blockHash"),
      transactionHash: normalizeHex32(l.transactionHash, "log.transactionHash"),
      index: l.index,
      removed: l.removed
    }));
  }

  public async getTransactionReceipt(txHash: string): Promise<EvmTxReceipt | null> {
    const receipt = await this.provider.getTransactionReceipt(txHash);
    if (!receipt) return null;
    return {
      transactionHash: normalizeHex32(receipt.hash, "receipt.hash"),
      blockNumber: receipt.blockNumber,
      blockHash: normalizeHex32(receipt.blockHash, "receipt.blockHash"),
      status: receipt.status ?? 0,
      logs: receipt.logs.map((l) => ({
        address: ethers.getAddress(l.address),
        topics: l.topics,
        data: l.data,
        blockNumber: l.blockNumber,
        blockHash: normalizeHex32(l.blockHash, "receiptLog.blockHash"),
        transactionHash: normalizeHex32(l.transactionHash, "receiptLog.transactionHash"),
        index: l.index,
        removed: l.removed
      }))
    };
  }

  public getRpcUrl(): string {
    return this.rpcUrl;
  }
}

export class HttpCometBftClient implements CometBftClient {
  private readonly rpcUrl: string;

  constructor(rpcUrl: string) {
    this.rpcUrl = rpcUrl.replace(/\/+$/, "");
  }

  public async getCommit(height: number): Promise<CometSignedCommitResponse | null> {
    const res = await fetch(`${this.rpcUrl}/commit?height=${height}`);
    if (!res.ok) return null;
    const json = (await res.json()) as { result?: CometSignedCommitResponse; error?: unknown };
    if (json.error || !json.result) return null;
    return json.result;
  }

  public async getValidators(height: number): Promise<CometValidatorEntry[]> {
    const all: CometValidatorEntry[] = [];
    let page = 1;
    let expectedTotal: number | null = null;
    while (true) {
      const res = await fetch(
        `${this.rpcUrl}/validators?height=${height}&page=${page}&per_page=100`
      );
      if (!res.ok) {
        throw new Error(`CometBFT /validators HTTP ${res.status} at height ${height}`);
      }
      const json = (await res.json()) as {
        result?: { validators?: CometValidatorEntry[]; total?: string };
        error?: { message?: string };
      };
      if (json.error || !json.result) {
        throw new Error(
          `CometBFT /validators RPC error at height ${height}: ${json.error?.message ?? "empty"}`
        );
      }
      const batch = json.result.validators ?? [];
      const totalParsed = Number(json.result.total);
      if (!Number.isSafeInteger(totalParsed) || totalParsed <= 0) {
        throw new FinalityVerificationError(
          "FINALITY_UNVERIFIED_DEGRADED",
          `CometBFT /validators returned invalid total "${json.result.total}" at height ${height}`
        );
      }
      if (expectedTotal === null) {
        expectedTotal = totalParsed;
      } else if (expectedTotal !== totalParsed) {
        throw new FinalityVerificationError(
          "FINALITY_UNVERIFIED_DEGRADED",
          `CometBFT /validators total changed across pages at height ${height}: ${expectedTotal} -> ${totalParsed}`
        );
      }
      if (batch.length === 0) {
        throw new FinalityVerificationError(
          "FINALITY_UNVERIFIED_DEGRADED",
          `Incomplete CometBFT validator pages at height ${height}: received ${all.length} of ${expectedTotal}`
        );
      }
      all.push(...batch);
      if (all.length >= expectedTotal) break;
      page++;
    }
    if (expectedTotal === null || all.length !== expectedTotal) {
      throw new FinalityVerificationError(
        "FINALITY_UNVERIFIED_DEGRADED",
        `CometBFT validator count mismatch at height ${height}: expected ${expectedTotal}, got ${all.length}`
      );
    }
    return all;
  }
}

/**
 * Cosmos SDK REST adapter (`/cosmos/base/tendermint/v1beta1/...`) implementing CometBftClient.
 * Verified on live QoreChain Diana (`https://api-testnet.qore.host`) where block `H+1`'s
 * `sdk_block.last_commit` carries the canonical CometBFT precommit signatures for height `H`.
 */
export class CosmosRestCometBftClient implements CometBftClient {
  private readonly restUrl: string;

  constructor(restUrl = "https://api-testnet.qore.host") {
    this.restUrl = restUrl.replace(/\/+$/, "");
  }

  public async getCommit(height: number): Promise<CometSignedCommitResponse | null> {
    const [blkRes, nextRes] = await Promise.all([
      fetch(`${this.restUrl}/cosmos/base/tendermint/v1beta1/blocks/${height}`),
      fetch(`${this.restUrl}/cosmos/base/tendermint/v1beta1/blocks/${height + 1}`)
    ]);
    if (!blkRes.ok || !nextRes.ok) return null;
    const blkJson = (await blkRes.json()) as {
      block?: {
        header?: {
          version?: { block?: string | number; app?: string | number };
          chain_id: string;
          height: string;
          time: string;
          last_block_id?: {
            hash?: string;
            part_set_header?: { total?: number; hash?: string };
          };
          last_commit_hash?: string;
          data_hash?: string;
          validators_hash: string;
          next_validators_hash: string;
          consensus_hash?: string;
          app_hash: string;
          last_results_hash?: string;
          evidence_hash?: string;
          proposer_address?: string;
        };
      };
    };
    const nextJson = (await nextRes.json()) as {
      sdk_block?: {
        last_commit?: {
          height: string;
          round?: number;
          block_id?: {
            hash: string;
            part_set_header?: { total: number; hash: string };
          };
          signatures?: Array<{
            block_id_flag: string;
            validator_address?: string;
            timestamp: string;
            signature?: string | null;
          }>;
        };
      };
    };
    const hdr = blkJson.block?.header;
    const lc = nextJson.sdk_block?.last_commit;
    if (
      !hdr ||
      !hdr.version ||
      hdr.version.block === undefined ||
      hdr.version.block === null ||
      String(hdr.version.block).trim() === "" ||
      !hdr.chain_id ||
      !hdr.height ||
      !hdr.time ||
      !lc ||
      !lc.block_id?.hash ||
      !lc.block_id.part_set_header ||
      !Array.isArray(lc.signatures)
    ) {
      return null;
    }
    const b64ToUpperHex = (b64?: string) =>
      b64 ? Buffer.from(b64, "base64").toString("hex").toUpperCase() : "";
    return {
      signed_header: {
        header: {
          version: {
            block: String(hdr.version.block),
            app: hdr.version.app !== undefined && hdr.version.app !== null ? String(hdr.version.app) : "0"
          },
          chain_id: hdr.chain_id,
          height: hdr.height,
          time: hdr.time,
          last_block_id: {
            hash: b64ToUpperHex(hdr.last_block_id?.hash),
            parts: {
              total: Number(hdr.last_block_id?.part_set_header?.total ?? 0),
              hash: b64ToUpperHex(hdr.last_block_id?.part_set_header?.hash)
            }
          },
          last_commit_hash: b64ToUpperHex(hdr.last_commit_hash),
          data_hash: b64ToUpperHex(hdr.data_hash),
          validators_hash: b64ToUpperHex(hdr.validators_hash),
          next_validators_hash: b64ToUpperHex(hdr.next_validators_hash),
          consensus_hash: b64ToUpperHex(hdr.consensus_hash),
          app_hash: b64ToUpperHex(hdr.app_hash),
          last_results_hash: b64ToUpperHex(hdr.last_results_hash),
          evidence_hash: b64ToUpperHex(hdr.evidence_hash),
          proposer_address: b64ToUpperHex(hdr.proposer_address)
        },
        commit: {
          height: lc.height,
          round: Number(lc.round ?? 0),
          block_id: {
            hash: b64ToUpperHex(lc.block_id.hash),
            parts: {
              total: Number(lc.block_id.part_set_header.total),
              hash: b64ToUpperHex(lc.block_id.part_set_header.hash)
            }
          },
          signatures: lc.signatures.map((s) => ({
            block_id_flag:
              s.block_id_flag === "BLOCK_ID_FLAG_COMMIT"
                ? 2
                : s.block_id_flag === "BLOCK_ID_FLAG_NIL"
                  ? 3
                  : 1,
            validator_address: s.validator_address ? b64ToUpperHex(s.validator_address) : "",
            timestamp: s.timestamp,
            signature: s.signature ?? null
          }))
        }
      }
    };
  }

  public async getValidators(height: number): Promise<CometValidatorEntry[]> {
    const all: CometValidatorEntry[] = [];
    let nextKey: string | null = null;
    let totalExpected: number | null = null;
    while (true) {
      const qs = nextKey
        ? `?pagination.limit=100&pagination.key=${encodeURIComponent(nextKey)}`
        : `?pagination.limit=100`;
      const res = await fetch(`${this.restUrl}/cosmos/base/tendermint/v1beta1/validatorsets/${height}${qs}`);
      if (!res.ok) {
        throw new Error(`Cosmos REST validatorsets HTTP ${res.status} at height ${height}`);
      }
      const json = (await res.json()) as {
        validators?: Array<{
          pub_key?: { "@type"?: string; key?: string };
          voting_power?: string;
        }>;
        pagination?: { next_key?: string | null; total?: string };
      };
      const batch = json.validators ?? [];
      if (json.pagination?.total && totalExpected === null) {
        const t = Number(json.pagination.total);
        if (Number.isSafeInteger(t) && t > 0) totalExpected = t;
      }
      for (const v of batch) {
        if (!v.pub_key?.key) {
          throw new FinalityVerificationError(
            "FINALITY_UNVERIFIED_DEGRADED",
            `Cosmos REST validator missing pub_key.key at height ${height}`
          );
        }
        const rawPub = Buffer.from(v.pub_key.key, "base64");
        const addrHex = crypto
          .createHash("sha256")
          .update(rawPub)
          .digest()
          .subarray(0, 20)
          .toString("hex")
          .toUpperCase();
        all.push({
          address: addrHex,
          pub_key: { type: "tendermint/PubKeyEd25519", value: v.pub_key.key },
          voting_power: String(v.voting_power ?? "0")
        });
      }
      nextKey = json.pagination?.next_key || null;
      if (!nextKey || batch.length === 0) break;
    }
    if (totalExpected !== null && all.length !== totalExpected) {
      throw new FinalityVerificationError(
        "FINALITY_UNVERIFIED_DEGRADED",
        `Cosmos REST validator count mismatch at height ${height}: expected ${totalExpected}, got ${all.length}`
      );
    }
    return all;
  }
}

// ============================================================================
// Pure CometBFT Light-Client Checkpoint & Bisection Functions
// ============================================================================

export function assertCheckpointWithinTrustingPeriod(
  trusted: TrustedCheckpointRecord,
  referenceNowMs: number
): void {
  const elapsed = referenceNowMs - trusted.trustedTimeMs;
  if (elapsed >= trusted.trustingPeriodMs) {
    throw new FinalityVerificationError(
      "FINALITY_UNVERIFIED_DEGRADED",
      `CometBFT trusted checkpoint #${trusted.trustedHeight} expired: elapsed=${elapsed}ms >= trustingPeriodMs=${trusted.trustingPeriodMs}ms`
    );
  }
}

export function verifyAndBuildTrustedCheckpoint(
  cp: TrustedCometCheckpointInput,
  opts: {
    chainId: number;
    settlerAddress: string;
    cosmosChainId: string;
    trustingPeriodMs?: number;
    maxClockDriftMs?: number;
    trustLevelNumerator?: number;
    trustLevelDenominator?: number;
    nowMs?: number;
  }
): Omit<TrustedCheckpointRecord, "updatedAt"> {
  if (cp.cosmosChainId !== opts.cosmosChainId) {
    throw new CustodyInvariantError(
      `Trusted checkpoint cosmosChainId (${cp.cosmosChainId}) != configured cosmosChainId (${opts.cosmosChainId})`
    );
  }
  const trustingPeriodMs = cp.trustingPeriodMs ?? opts.trustingPeriodMs ?? DEFAULT_TRUSTING_PERIOD_MS;
  const maxClockDriftMs = opts.maxClockDriftMs ?? DEFAULT_MAX_CLOCK_DRIFT_MS;
  const tl = normalizeTrustLevelRatio(
    cp.trustLevelNumerator ?? opts.trustLevelNumerator,
    cp.trustLevelDenominator ?? opts.trustLevelDenominator
  );
  const referenceNowMs = opts.nowMs ?? Date.now();
  const verified = verifyCometBftCommitQuorum(
    cp.signedHeader,
    cp.validators,
    cp.cosmosChainId,
    null,
    { nowMs: referenceNowMs, maxClockDriftMs }
  );
  if (verified.height !== cp.trustedHeight) {
    throw new CustodyInvariantError(
      `Trusted checkpoint height mismatch: expected=${cp.trustedHeight}, signedHeader=${verified.height}`
    );
  }
  const expectedHash = normalizeHex32(cp.trustedBlockHash, "trustedBlockHash");
  if (verified.blockHash0x !== expectedHash) {
    throw new DepositConflictError(
      `Trusted checkpoint blockHash mismatch: expected=${expectedHash}, signedHeader=${verified.blockHash0x}`
    );
  }
  const expectedValsHash = normalizeHex32(cp.trustedValidatorsHash, "trustedValidatorsHash");
  if (verified.validatorsHash0x !== expectedValsHash) {
    throw new DepositConflictError(
      `Trusted checkpoint validatorsHash mismatch: expected=${expectedValsHash}, computed=${verified.validatorsHash0x}`
    );
  }
  if (referenceNowMs - verified.timeMs >= trustingPeriodMs) {
    throw new FinalityVerificationError(
      "FINALITY_UNVERIFIED_DEGRADED",
      `Pinned initial trusted checkpoint #${verified.height} is already expired relative to trustingPeriodMs=${trustingPeriodMs}`
    );
  }
  return {
    chainId: opts.chainId,
    settlerAddress: opts.settlerAddress,
    cosmosChainId: opts.cosmosChainId,
    trustedHeight: verified.height,
    trustedTimeIso: verified.timeIso,
    trustedTimeMs: verified.timeMs,
    trustedBlockHash: verified.blockHash0x,
    trustedAppHash: verified.appHash0x,
    trustedValidatorsHash: verified.validatorsHash0x,
    trustedNextValidatorsHash: verified.nextValidatorsHash0x,
    trustedSignedHeaderJson: JSON.stringify(cp.signedHeader),
    trustedValidators: verified.authenticatedValidators,
    trustingPeriodMs,
    trustLevelNumerator: tl.num,
    trustLevelDenominator: tl.den
  };
}

export async function advanceCometBftLightClient(params: {
  startingTrusted: TrustedCheckpointRecord;
  targetHeight: number;
  expectedEvmBlock: EvmBlockHeader;
  cometClient: CometBftClient;
  cosmosChainId: string;
  verifyAppHashMatch: boolean;
  maxClockDriftMs: number;
  referenceNowMs: number;
  allowVerifiedHistoricalAtOrBelowCheckpoint?: (height: number, evmBlock: EvmBlockHeader) => boolean;
}): Promise<{
  nextTrustedCheckpoint: TrustedCheckpointRecord;
  verifiedCommit: CometQuorumVerificationResult;
}> {
  const {
    startingTrusted,
    targetHeight,
    expectedEvmBlock,
    cometClient,
    cosmosChainId,
    verifyAppHashMatch,
    maxClockDriftMs,
    referenceNowMs,
    allowVerifiedHistoricalAtOrBelowCheckpoint
  } = params;

  assertCheckpointWithinTrustingPeriod(startingTrusted, referenceNowMs);

  if (targetHeight < startingTrusted.trustedHeight) {
    if (allowVerifiedHistoricalAtOrBelowCheckpoint?.(targetHeight, expectedEvmBlock)) {
      const [commitResp, vals] = await Promise.all([
        cometClient.getCommit(targetHeight),
        cometClient.getValidators(targetHeight)
      ]);
      if (!commitResp) {
        throw new FinalityVerificationError(
          "FINALITY_UNVERIFIED_DEGRADED",
          `CometBFT commit missing at verified historical height #${targetHeight}`
        );
      }
      const verifiedCommit = verifyCometBftCommitQuorum(
        commitResp,
        vals,
        cosmosChainId,
        expectedEvmBlock,
        { verifyAppHashMatch, nowMs: referenceNowMs, maxClockDriftMs }
      );
      return { nextTrustedCheckpoint: startingTrusted, verifiedCommit };
    }
    throw new FinalityVerificationError(
      "FINALITY_UNVERIFIED_DEGRADED",
      `Target height #${targetHeight} precedes trusted checkpoint #${startingTrusted.trustedHeight} without verified checkpoint anchor`
    );
  }

  if (targetHeight === startingTrusted.trustedHeight) {
    const signedHeader = JSON.parse(
      startingTrusted.trustedSignedHeaderJson
    ) as CometSignedCommitResponse;
    const verifiedCommit = verifyCometBftCommitQuorum(
      signedHeader,
      startingTrusted.trustedValidators,
      cosmosChainId,
      expectedEvmBlock,
      { verifyAppHashMatch, nowMs: referenceNowMs, maxClockDriftMs }
    );
    return { nextTrustedCheckpoint: startingTrusted, verifiedCommit };
  }

  let currentTrusted = startingTrusted;
  const pendingTargets: number[] = [targetHeight];
  let finalCommitResult: CometQuorumVerificationResult | null = null;

  while (pendingTargets.length > 0) {
    assertCheckpointWithinTrustingPeriod(currentTrusted, referenceNowMs);
    const nextTarget = pendingTargets[pendingTargets.length - 1];
    const [commitResp, vals] = await Promise.all([
      cometClient.getCommit(nextTarget),
      cometClient.getValidators(nextTarget)
    ]);
    if (!commitResp) {
      throw new FinalityVerificationError(
        "FINALITY_UNVERIFIED_DEGRADED",
        `CometBFT commit unavailable for height #${nextTarget}`
      );
    }

    const evmTarget = nextTarget === targetHeight ? expectedEvmBlock : null;
    const verified = verifyCometBftCommitQuorum(
      commitResp,
      vals,
      cosmosChainId,
      evmTarget,
      { verifyAppHashMatch, nowMs: referenceNowMs, maxClockDriftMs }
    );

    if (verified.timeMs <= currentTrusted.trustedTimeMs) {
      throw new FinalityVerificationError(
        "DEPOSIT_REORG_HALTED",
        `Non-monotonic CometBFT header timestamp from #${currentTrusted.trustedHeight} (${currentTrusted.trustedTimeIso}) to #${nextTarget} (${verified.timeIso})`
      );
    }

    const currentTrustedValSet = authenticateCometValidatorSet(
      currentTrusted.trustedValidators,
      `TrustedCheckpoint#${currentTrusted.trustedHeight}`
    );
    if (currentTrustedValSet.validatorsHash0x !== currentTrusted.trustedValidatorsHash) {
      throw new CustodyInvariantError(
        `Corrupted persisted trusted validator set hash at #${currentTrusted.trustedHeight}`
      );
    }

    if (nextTarget === currentTrusted.trustedHeight + 1) {
      if (verified.validatorsHash0x !== currentTrusted.trustedNextValidatorsHash) {
        throw new FinalityVerificationError(
          "DEPOSIT_REORG_HALTED",
          `CometBFT next_validators_hash mismatch from #${currentTrusted.trustedHeight} to #${nextTarget}: expected=${currentTrusted.trustedNextValidatorsHash}, got=${verified.validatorsHash0x}`
        );
      }
    } else {
      const { verifiedPower: overlapPower } = accumulateCommitPowerAgainstValidatorSet(
        commitResp,
        currentTrustedValSet
      );
      const effTrust = normalizeTrustLevelRatio(
        currentTrusted.trustLevelNumerator,
        currentTrusted.trustLevelDenominator
      );
      const hasOverlap =
        overlapPower * BigInt(effTrust.den) >
        currentTrustedValSet.totalVotingPower * BigInt(effTrust.num);

      if (!hasOverlap) {
        const mid = Math.floor((currentTrusted.trustedHeight + nextTarget) / 2);
        if (mid <= currentTrusted.trustedHeight || mid >= nextTarget) {
          throw new FinalityVerificationError(
            "FINALITY_UNVERIFIED_DEGRADED",
            `Insufficient trusted-validator overlap (${overlapPower}/${currentTrustedValSet.totalVotingPower}, required > ${effTrust.num}/${effTrust.den}) verifying #${currentTrusted.trustedHeight} -> #${nextTarget}`
          );
        }
        pendingTargets.push(mid);
        continue;
      }
    }

    pendingTargets.pop();
    currentTrusted = {
      chainId: currentTrusted.chainId,
      settlerAddress: currentTrusted.settlerAddress,
      cosmosChainId,
      trustedHeight: verified.height,
      trustedTimeIso: verified.timeIso,
      trustedTimeMs: verified.timeMs,
      trustedBlockHash: verified.blockHash0x,
      trustedAppHash: verified.appHash0x,
      trustedValidatorsHash: verified.validatorsHash0x,
      trustedNextValidatorsHash: verified.nextValidatorsHash0x,
      trustedSignedHeaderJson: JSON.stringify(commitResp),
      trustedValidators: verified.authenticatedValidators,
      trustingPeriodMs: currentTrusted.trustingPeriodMs,
      trustLevelNumerator: currentTrusted.trustLevelNumerator,
      trustLevelDenominator: currentTrusted.trustLevelDenominator,
      updatedAt: new Date().toISOString()
    };
    if (nextTarget === targetHeight) {
      finalCommitResult = verified;
    }
  }

  if (!finalCommitResult) {
    throw new FinalityVerificationError(
      "FINALITY_UNVERIFIED_DEGRADED",
      `Light-client verification failed to produce commit proof for #${targetHeight}`
    );
  }

  return {
    nextTrustedCheckpoint: currentTrusted,
    verifiedCommit: finalCommitResult
  };
}

// ============================================================================
// DepositIngestor (Stage 6.2A)
// ============================================================================

/**
 * DepositIngestor
 *
 * Polls finalized L1 blocks with:
 * - CometBFT validator-set Merkle hash authentication (header.validators_hash)
 * - Persistent light-client checkpoint tracking (trusted validators, trusting period,
 *   adjacent next_validators_hash & skipping max(1/3, trustLevel) overlap + bisection)
 * - Optional secondary EVM RPC corroboration
 * - Complete historical verification across ALL ingested deposits (both unassigned and
 *   already-assigned to batches) and authenticated batch cutoff records
 *
 * Persists unassigned Deposited events (applied_batch_id = NULL) atomically alongside
 * finalized block headers, trusted checkpoint, and cursor without touching active ledger balances.
 */
export class DepositIngestor {
  private readonly store: CustodyStore;
  private readonly primaryEvm: EvmRpcClient;
  private readonly secondaryEvm?: EvmRpcClient;
  private readonly cometClient?: CometBftClient;
  private readonly chainId: number;
  private readonly settlerAddress: string;
  private readonly chunkSize: number;
  private readonly historyVerifyWindow: number;
  private readonly maxContiguousBlockScan: number;
  private readonly historicalAuditBatchSize: number;
  private readonly historicalAuditCutoffBatchSize: number;
  private readonly cosmosChainId: string;
  private readonly requireSecondaryEvm: boolean;
  private readonly requireCometBft: boolean;
  private readonly verifyAppHashMatch: boolean;
  private readonly trustingPeriodMs: number;
  private readonly maxClockDriftMs: number;
  private readonly trustLevelNum: number;
  private readonly trustLevelDen: number;
  private readonly supportedAssets: Set<string> | null;
  private readonly nowMs: () => number;

  constructor(
    store: CustodyStore,
    primaryEvm: EvmRpcClient,
    config: DepositIngestorConfig,
    deps?: {
      secondaryEvm?: EvmRpcClient;
      cometClient?: CometBftClient;
      genesisBlockHash?: string;
      nowMs?: () => number;
    }
  ) {
    this.store = store;
    this.primaryEvm = primaryEvm;
    this.secondaryEvm = deps?.secondaryEvm;
    this.cometClient = deps?.cometClient;
    this.chainId = normalizeChainId(config.chainId);
    this.settlerAddress = normalizeSettlerAddress(config.settlerAddress);
    this.chunkSize = config.chunkSize ?? MAX_DIANA_LOG_RANGE;
    if (
      !Number.isSafeInteger(this.chunkSize) ||
      this.chunkSize <= 0 ||
      this.chunkSize > MAX_DIANA_LOG_RANGE
    ) {
      throw new CustodyInvariantError(
        `chunkSize must be in [1, ${MAX_DIANA_LOG_RANGE}], got ${this.chunkSize}`
      );
    }
    this.historyVerifyWindow = config.historyVerifyWindow ?? 5;
    this.maxContiguousBlockScan = config.maxContiguousBlockScan ?? 250;
    this.historicalAuditBatchSize = config.historicalAuditBatchSize ?? 50;
    if (!Number.isSafeInteger(this.historicalAuditBatchSize) || this.historicalAuditBatchSize <= 0) {
      throw new CustodyInvariantError(
        `historicalAuditBatchSize must be positive, got ${this.historicalAuditBatchSize}`
      );
    }
    this.historicalAuditCutoffBatchSize = config.historicalAuditCutoffBatchSize ?? 50;
    if (
      !Number.isSafeInteger(this.historicalAuditCutoffBatchSize) ||
      this.historicalAuditCutoffBatchSize <= 0
    ) {
      throw new CustodyInvariantError(
        `historicalAuditCutoffBatchSize must be positive, got ${this.historicalAuditCutoffBatchSize}`
      );
    }

    this.cosmosChainId = config.cosmosChainId ?? "qorechain-diana";
    this.requireSecondaryEvm = config.requireSecondaryEvm ?? Boolean(deps?.secondaryEvm);

    if (config.requireCometBft === false && config.insecureTestOnlyDisableCometBft !== true) {
      throw new CustodyInvariantError(
        "CometBFT light-client verification is mandatory by default; bypassing requires explicit insecureTestOnlyDisableCometBft: true"
      );
    }
    this.requireCometBft = config.insecureTestOnlyDisableCometBft === true ? false : true;

    this.verifyAppHashMatch = config.verifyAppHashMatch ?? true;
    this.trustingPeriodMs =
      config.trustedCheckpoint?.trustingPeriodMs ??
      config.trustingPeriodMs ??
      DEFAULT_TRUSTING_PERIOD_MS;
    if (!Number.isSafeInteger(this.trustingPeriodMs) || this.trustingPeriodMs <= 0) {
      throw new CustodyInvariantError(
        `trustingPeriodMs must be a positive safe integer, got ${this.trustingPeriodMs}`
      );
    }

    this.maxClockDriftMs = config.maxClockDriftMs ?? DEFAULT_MAX_CLOCK_DRIFT_MS;
    if (!Number.isSafeInteger(this.maxClockDriftMs) || this.maxClockDriftMs < 0) {
      throw new CustodyInvariantError(
        `maxClockDriftMs must be a non-negative safe integer, got ${this.maxClockDriftMs}`
      );
    }

    const tl = normalizeTrustLevelRatio(
      config.trustedCheckpoint?.trustLevelNumerator ?? config.trustLevelNumerator,
      config.trustedCheckpoint?.trustLevelDenominator ?? config.trustLevelDenominator
    );
    this.trustLevelNum = tl.num;
    this.trustLevelDen = tl.den;
    this.nowMs = deps?.nowMs ?? (() => Date.now());

    if (this.requireSecondaryEvm && !this.secondaryEvm) {
      throw new CustodyInvariantError(
        "requireSecondaryEvm is true but no secondaryEvm client was provided"
      );
    }
    if (this.requireCometBft && !this.cometClient) {
      throw new CustodyInvariantError(
        "CometBFT client is required (fail-closed default); provide cometClient or explicit insecureTestOnlyDisableCometBft for isolated unit tests"
      );
    }

    if (config.supportedAssets) {
      this.supportedAssets = new Set(
        config.supportedAssets.map((a) => normalizeAccountOrAssetAddress(a, "supportedAsset"))
      );
    } else {
      this.supportedAssets = null;
    }

    this.store.initializeScope({
      chainId: this.chainId,
      settlerAddress: this.settlerAddress,
      contractVersion: config.contractVersion,
      deploymentBlock: config.deploymentBlock,
      deploymentBlockHash: deps?.genesisBlockHash ?? ethers.ZeroHash,
      approvedFeeVault: config.approvedFeeVault
    });

    if (config.trustedCheckpoint) {
      this.pinInitialTrustedCheckpoint(config.trustedCheckpoint);
    }
  }

  private pinInitialTrustedCheckpoint(cp: TrustedCometCheckpointInput): void {
    if (cp.cosmosChainId !== this.cosmosChainId) {
      throw new CustodyInvariantError(
        `Trusted checkpoint cosmosChainId (${cp.cosmosChainId}) != ingestor cosmosChainId (${this.cosmosChainId})`
      );
    }
    const referenceNowMs = this.nowMs();
    const verified = verifyCometBftCommitQuorum(
      cp.signedHeader,
      cp.validators,
      cp.cosmosChainId,
      null,
      { nowMs: referenceNowMs, maxClockDriftMs: this.maxClockDriftMs }
    );
    if (verified.height !== cp.trustedHeight) {
      throw new CustodyInvariantError(
        `Trusted checkpoint height mismatch: expected=${cp.trustedHeight}, signedHeader=${verified.height}`
      );
    }
    const expectedHash = normalizeHex32(cp.trustedBlockHash, "trustedBlockHash");
    if (verified.blockHash0x !== expectedHash) {
      throw new DepositConflictError(
        `Trusted checkpoint blockHash mismatch: expected=${expectedHash}, signedHeader=${verified.blockHash0x}`
      );
    }
    const expectedValsHash = normalizeHex32(cp.trustedValidatorsHash, "trustedValidatorsHash");
    if (verified.validatorsHash0x !== expectedValsHash) {
      throw new DepositConflictError(
        `Trusted checkpoint validatorsHash mismatch: expected=${expectedValsHash}, computed=${verified.validatorsHash0x}`
      );
    }

    if (referenceNowMs - verified.timeMs >= this.trustingPeriodMs) {
      throw new FinalityVerificationError(
        "FINALITY_UNVERIFIED_DEGRADED",
        `Pinned initial trusted checkpoint #${verified.height} is already expired relative to trustingPeriodMs=${this.trustingPeriodMs}`
      );
    }

    this.store.initializeTrustedCheckpoint({
      chainId: this.chainId,
      settlerAddress: this.settlerAddress,
      cosmosChainId: this.cosmosChainId,
      trustedHeight: verified.height,
      trustedTimeIso: verified.timeIso,
      trustedTimeMs: verified.timeMs,
      trustedBlockHash: verified.blockHash0x,
      trustedAppHash: verified.appHash0x,
      trustedValidatorsHash: verified.validatorsHash0x,
      trustedNextValidatorsHash: verified.nextValidatorsHash0x,
      trustedSignedHeaderJson: JSON.stringify(cp.signedHeader),
      trustedValidators: verified.authenticatedValidators,
      trustingPeriodMs: this.trustingPeriodMs,
      trustLevelNumerator: this.trustLevelNum,
      trustLevelDenominator: this.trustLevelDen
    });
  }

  public async pollOnce(opts?: {
    beforeCursorAdvanceHook?: () => void;
  }): Promise<IngestionCycleReport> {
    const cursor = this.store.getSyncCursor(this.chainId, this.settlerAddress);
    if (!cursor) {
      throw new CustodyInvariantError("sync_cursor missing for initialized scope");
    }
    if (cursor.status !== "HEALTHY") {
      throw new IngestorHaltedError(
        `DepositIngestor is HALTED (${cursor.status}): ${cursor.haltReason ?? "no reason"}`
      );
    }

    const referenceNowMs = this.nowMs();

    try {
      // 1. Verify chain ID on primary (and secondary if configured)
      const primaryChainId = await this.primaryEvm.getChainId();
      if (primaryChainId !== this.chainId) {
        throw new FinalityVerificationError(
          "FINALITY_UNVERIFIED_DEGRADED",
          `Primary RPC chainId mismatch: expected ${this.chainId}, got ${primaryChainId}`
        );
      }
      if (this.requireSecondaryEvm && this.secondaryEvm) {
        const secChainId = await this.secondaryEvm.getChainId();
        if (secChainId !== this.chainId) {
          throw new FinalityVerificationError(
            "FINALITY_UNVERIFIED_DEGRADED",
            `Secondary RPC chainId mismatch: expected ${this.chainId}, got ${secChainId}`
          );
        }
      }

      // 2. Require a pinned/persisted trusted checkpoint whenever CometBFT light-client is enabled
      let workingTrusted: TrustedCheckpointRecord | null = null;
      if (this.requireCometBft) {
        workingTrusted = this.store.getTrustedCheckpoint(this.chainId, this.settlerAddress);
        if (!workingTrusted) {
          throw new FinalityVerificationError(
            "FINALITY_UNVERIFIED_DEGRADED",
            "CometBFT light client has no pinned trusted checkpoint; refusing automatic RPC checkpoint initialization"
          );
        }
        this.assertWithinTrustingPeriod(workingTrusted, referenceNowMs);
      }

      // 3. Query finalized tips on primary and secondary RPCs
      const primaryFinalized = await this.primaryEvm.getBlock("finalized");
      if (!primaryFinalized) {
        throw new FinalityVerificationError(
          "FINALITY_UNVERIFIED_DEGRADED",
          "Primary RPC returned null for eth_getBlockByNumber('finalized')"
        );
      }

      let targetFinalized = primaryFinalized;
      if (this.requireSecondaryEvm && this.secondaryEvm) {
        const secFinalized = await this.secondaryEvm.getBlock("finalized");
        if (!secFinalized) {
          throw new FinalityVerificationError(
            "FINALITY_UNVERIFIED_DEGRADED",
            "Secondary RPC returned null for eth_getBlockByNumber('finalized')"
          );
        }
        if (secFinalized.number < targetFinalized.number) {
          targetFinalized = secFinalized;
        }
      }

      if (targetFinalized.number < cursor.lastFinalizedBlock) {
        throw new FinalityVerificationError(
          "DEPOSIT_REORG_HALTED",
          `Finalized height regressed: cursor=${cursor.lastFinalizedBlock}, rpc=${targetFinalized.number}`
        );
      }

      // 4. Re-verify trailing finalized_blocks + bounded historical deposits & batch cutoffs
      await this.verifyHistoricalWindow(cursor.lastFinalizedBlock);
      const { auditedDeposits, auditedCutoffs, pendingCounts: afterAuditCounts } =
        await this.verifyHistoricalDepositsAndCutoffs({ fullSweep: false });

      if (targetFinalized.number === cursor.lastFinalizedBlock) {
        if (
          cursor.lastFinalizedBlock >= cursor.deploymentBlock &&
          targetFinalized.hash !== cursor.lastFinalizedHash
        ) {
          throw new FinalityVerificationError(
            "DEPOSIT_REORG_HALTED",
            `Finalized hash changed at tip #${cursor.lastFinalizedBlock}: stored=${cursor.lastFinalizedHash}, rpc=${targetFinalized.hash}`
          );
        }
        const status: IngestionCycleReport["status"] =
          afterAuditCounts.totalOutstanding > 0
            ? "PARTIAL_AUDIT_PENDING"
            : auditedDeposits > 0 || auditedCutoffs > 0
              ? "HEALTHY"
              : "NO_NEW_FINALIZED_BLOCKS";

        return {
          status,
          scannedFromBlock: cursor.lastFinalizedBlock,
          scannedToBlock: cursor.lastFinalizedBlock,
          insertedDeposits: 0,
          deduplicatedDeposits: 0,
          auditedHistoricalDeposits: auditedDeposits,
          auditedBatchCutoffs: auditedCutoffs,
          outstandingHistoricalDeposits: afterAuditCounts.outstandingDeposits,
          outstandingHistoricalCutoffs: afterAuditCounts.outstandingCutoffs,
          totalOutstandingHistoricalAudit: afterAuditCounts.totalOutstanding,
          currentAuditSweepId: afterAuditCounts.currentSweepId,
          completedAuditSweeps: afterAuditCounts.completedSweeps,
          lastFinalizedBlock: cursor.lastFinalizedBlock,
          lastFinalizedHash: cursor.lastFinalizedHash
        };
      }

      // 5. Scan Deposited logs strictly in chunks <= MAX_DIANA_LOG_RANGE (9,000 blocks)
      const scanFrom = cursor.lastFinalizedBlock + 1;
      const scanTo = targetFinalized.number;
      const rawDepositedLogs: EvmRawLog[] = [];

      for (let from = scanFrom; from <= scanTo; from += this.chunkSize) {
        const to = Math.min(from + this.chunkSize - 1, scanTo);
        const chunkLogs = await this.primaryEvm.getLogs({
          address: this.settlerAddress,
          fromBlock: from,
          toBlock: to,
          topics: [DEPOSITED_TOPIC]
        });
        for (const l of chunkLogs) {
          if (l.removed) {
            throw new FinalityVerificationError(
              "DEPOSIT_REORG_HALTED",
              `Removed log encountered at block #${l.blockNumber} (${l.transactionHash}:${l.index})`
            );
          }
          if (ethers.getAddress(l.address) !== this.settlerAddress) {
            throw new FinalityVerificationError(
              "FINALITY_UNVERIFIED_DEGRADED",
              `Unexpected log emitter ${l.address}; expected ${this.settlerAddress}`
            );
          }
          if (l.blockNumber < from || l.blockNumber > to) {
            throw new FinalityVerificationError(
              "FINALITY_UNVERIFIED_DEGRADED",
              `RPC returned out-of-range log block #${l.blockNumber} for query [${from}, ${to}]`
            );
          }
          rawDepositedLogs.push(l);
        }
      }

      // 6. Select blocks requiring full finality & consensus verification
      const blocksToVerifySet = new Set<number>();
      if (scanTo - scanFrom + 1 <= this.maxContiguousBlockScan) {
        for (let bn = scanFrom; bn <= scanTo; bn++) {
          blocksToVerifySet.add(bn);
        }
      } else {
        for (const l of rawDepositedLogs) {
          blocksToVerifySet.add(l.blockNumber);
        }
        const tailStart = Math.max(scanFrom, scanTo - Math.max(this.historyVerifyWindow, 1) + 1);
        for (let bn = tailStart; bn <= scanTo; bn++) {
          blocksToVerifySet.add(bn);
        }
      }

      const blocksToVerify = Array.from(blocksToVerifySet).sort((a, b) => a - b);
      const verifiedBlocksMap = new Map<number, EvmBlockHeader>();
      const finalizedRows: Omit<
        FinalizedBlockRecord,
        "chainId" | "settlerAddress" | "verifiedAt"
      >[] = [];

      for (const bn of blocksToVerify) {
        const blk =
          bn === primaryFinalized.number
            ? primaryFinalized
            : await this.primaryEvm.getBlock(bn);
        if (!blk || blk.number !== bn) {
          throw new FinalityVerificationError(
            "DEPOSIT_REORG_HALTED",
            `Missing historical finalized block #${bn} from primary RPC`
          );
        }

        const prevVerified =
          verifiedBlocksMap.get(bn - 1) ??
          (bn - 1 === cursor.lastFinalizedBlock && cursor.lastFinalizedBlock >= cursor.deploymentBlock
            ? { number: cursor.lastFinalizedBlock, hash: cursor.lastFinalizedHash }
            : null);
        if (prevVerified && blk.parentHash !== prevVerified.hash) {
          throw new FinalityVerificationError(
            "DEPOSIT_REORG_HALTED",
            `Parent hash mismatch at block #${bn}: parentHash=${blk.parentHash}, expectedPrev=${prevVerified.hash}`
          );
        }

        if (this.requireSecondaryEvm && this.secondaryEvm) {
          const secBlk = await this.secondaryEvm.getBlock(bn);
          if (!secBlk || secBlk.number !== bn) {
            throw new FinalityVerificationError(
              "FINALITY_UNVERIFIED_DEGRADED",
              `Secondary RPC missing block #${bn}`
            );
          }
          if (secBlk.hash !== blk.hash || secBlk.parentHash !== blk.parentHash) {
            throw new FinalityVerificationError(
              "DEPOSIT_REORG_HALTED",
              `Cross-RPC finalized disagreement at #${bn}: primary=${blk.hash}, secondary=${secBlk.hash}`
            );
          }
        }

        let cometInfo: CometQuorumVerificationResult | null = null;
        if (this.requireCometBft && workingTrusted) {
          const advanced = await this.advanceCometLightClientToHeight(
            workingTrusted,
            bn,
            blk,
            referenceNowMs
          );
          workingTrusted = advanced.nextTrustedCheckpoint;
          cometInfo = advanced.verifiedCommit;
        }

        verifiedBlocksMap.set(bn, blk);
        finalizedRows.push({
          blockNumber: blk.number,
          blockHash: blk.hash,
          parentHash: blk.parentHash,
          blockTimestamp: blk.timestamp,
          cometHeight: cometInfo ? cometInfo.height : null,
          cometBlockHash: cometInfo ? cometInfo.blockHash0x : null,
          cometAppHash: cometInfo ? cometInfo.appHash0x : null,
          verifiedVotingPower: cometInfo ? cometInfo.verifiedVotingPower.toString(10) : null,
          totalVotingPower: cometInfo ? cometInfo.totalVotingPower.toString(10) : null
        });
      }

      // 7. Parse and bind every Deposited log strictly to its verified finalized block header
      const parsedDeposits: DepositRecordInput[] = [];
      for (const rawLog of rawDepositedLogs) {
        const verifiedBlk = verifiedBlocksMap.get(rawLog.blockNumber);
        if (!verifiedBlk || verifiedBlk.hash !== rawLog.blockHash) {
          throw new FinalityVerificationError(
            "DEPOSIT_REORG_HALTED",
            `Log blockHash mismatch at #${rawLog.blockNumber}: log=${rawLog.blockHash}, verified=${verifiedBlk?.hash ?? "missing"}`
          );
        }

        const decoded = DEPOSITED_INTERFACE.parseLog({
          topics: [...rawLog.topics],
          data: rawLog.data
        });
        if (!decoded || decoded.name !== "Deposited") {
          throw new FinalityVerificationError(
            "FINALITY_UNVERIFIED_DEGRADED",
            `Failed to decode Deposited log (${rawLog.transactionHash}:${rawLog.index})`
          );
        }

        const userAddress = normalizeAccountOrAssetAddress(
          String(decoded.args.user),
          "deposit.user"
        );
        const assetAddress = normalizeAccountOrAssetAddress(
          String(decoded.args.asset),
          "deposit.asset"
        );
        const amountBig = BigInt(decoded.args.amount);
        if (amountBig <= 0n) {
          throw new FinalityVerificationError(
            "FINALITY_UNVERIFIED_DEGRADED",
            `Zero or negative Deposited amount (${amountBig}) at (${rawLog.transactionHash}:${rawLog.index})`
          );
        }
        if (this.supportedAssets && !this.supportedAssets.has(assetAddress)) {
          throw new FinalityVerificationError(
            "FINALITY_UNVERIFIED_DEGRADED",
            `Unsupported asset ${assetAddress} in Deposited event (${rawLog.transactionHash}:${rawLog.index})`
          );
        }

        parsedDeposits.push({
          chainId: this.chainId,
          settlerAddress: this.settlerAddress,
          txHash: rawLog.transactionHash,
          logIndex: rawLog.index,
          blockNumber: rawLog.blockNumber,
          blockHash: rawLog.blockHash,
          userAddress,
          assetAddress,
          amountWei: amountBig.toString(10)
        });
      }

      // 8. Atomically commit verified block headers, unassigned deposits, trusted checkpoint, and cursor
      const targetHdr = verifiedBlocksMap.get(scanTo)!;
      const nextCheckpointToPersist = workingTrusted
        ? {
            chainId: workingTrusted.chainId,
            settlerAddress: workingTrusted.settlerAddress,
            cosmosChainId: workingTrusted.cosmosChainId,
            trustedHeight: workingTrusted.trustedHeight,
            trustedTimeIso: workingTrusted.trustedTimeIso,
            trustedTimeMs: workingTrusted.trustedTimeMs,
            trustedBlockHash: workingTrusted.trustedBlockHash,
            trustedAppHash: workingTrusted.trustedAppHash,
            trustedValidatorsHash: workingTrusted.trustedValidatorsHash,
            trustedNextValidatorsHash: workingTrusted.trustedNextValidatorsHash,
            trustedSignedHeaderJson: workingTrusted.trustedSignedHeaderJson,
            trustedValidators: workingTrusted.trustedValidators,
            trustingPeriodMs: workingTrusted.trustingPeriodMs,
            trustLevelNumerator: workingTrusted.trustLevelNumerator,
            trustLevelDenominator: workingTrusted.trustLevelDenominator
          }
        : undefined;

      const commitRes: CommitDepositsResult = this.store.commitFinalizedSyncBatch({
        chainId: this.chainId,
        settlerAddress: this.settlerAddress,
        blocks: finalizedRows,
        deposits: parsedDeposits,
        targetLastFinalizedBlock: targetHdr.number,
        targetLastFinalizedHash: targetHdr.hash,
        nextTrustedCheckpoint: nextCheckpointToPersist,
        beforeCursorAdvanceHook: opts?.beforeCursorAdvanceHook
      });

      const finalCounts = this.store.getHistoricalAuditPendingCounts(
        this.chainId,
        this.settlerAddress
      );
      const finalStatus: IngestionCycleReport["status"] =
        finalCounts.totalOutstanding > 0 ? "PARTIAL_AUDIT_PENDING" : "HEALTHY";

      return {
        status: finalStatus,
        scannedFromBlock: scanFrom,
        scannedToBlock: scanTo,
        insertedDeposits: commitRes.insertedCount,
        deduplicatedDeposits: commitRes.deduplicatedCount,
        auditedHistoricalDeposits: auditedDeposits,
        auditedBatchCutoffs: auditedCutoffs,
        outstandingHistoricalDeposits: finalCounts.outstandingDeposits,
        outstandingHistoricalCutoffs: finalCounts.outstandingCutoffs,
        totalOutstandingHistoricalAudit: finalCounts.totalOutstanding,
        currentAuditSweepId: finalCounts.currentSweepId,
        completedAuditSweeps: finalCounts.completedSweeps,
        lastFinalizedBlock: commitRes.lastFinalizedBlock,
        lastFinalizedHash: commitRes.lastFinalizedHash
      };
    } catch (err) {
      if (err instanceof FinalityVerificationError) {
        this.store.recordHalt({
          chainId: this.chainId,
          settlerAddress: this.settlerAddress,
          status: err.haltStatus,
          reason: err.message
        });
        throw err;
      }
      if (err instanceof DepositConflictError) {
        this.store.recordHalt({
          chainId: this.chainId,
          settlerAddress: this.settlerAddress,
          status: "DEPOSIT_REORG_HALTED",
          reason: err.message
        });
        throw err;
      }
      if (err instanceof CustodyInvariantError || err instanceof IngestorHaltedError) {
        throw err;
      }
      const msg = err instanceof Error ? err.message : String(err);
      this.store.recordHalt({
        chainId: this.chainId,
        settlerAddress: this.settlerAddress,
        status: "FINALITY_UNVERIFIED_DEGRADED",
        reason: `RPC/CometBFT transport or verification failure: ${msg}`
      });
      throw new FinalityVerificationError(
        "FINALITY_UNVERIFIED_DEGRADED",
        `RPC/CometBFT transport or verification failure: ${msg}`
      );
    }
  }

  /**
   * Forces a complete sweep of ALL unaudited historical deposits (both unassigned and
   * already batch-assigned) and all eligible batch cutoff records.
   */
  public async auditAllHistoricalDeposits(): Promise<{
    auditedDeposits: number;
    auditedCutoffs: number;
    pendingCounts: HistoricalAuditPendingCounts;
  }> {
    const cursor = this.store.getSyncCursor(this.chainId, this.settlerAddress);
    if (!cursor) {
      throw new CustodyInvariantError("sync_cursor missing for initialized scope");
    }
    if (cursor.status !== "HEALTHY") {
      throw new IngestorHaltedError(
        `DepositIngestor is HALTED (${cursor.status}): ${cursor.haltReason ?? "no reason"}`
      );
    }
    try {
      const before = this.store.getHistoricalAuditPendingCounts(this.chainId, this.settlerAddress);
      if (before.isComplete && before.totalDeposits + before.totalCutoffs > 0) {
        this.store.startNextHistoricalAuditSweep(this.chainId, this.settlerAddress);
      }
      return await this.verifyHistoricalDepositsAndCutoffs({ fullSweep: true });
    } catch (err) {
      if (err instanceof FinalityVerificationError) {
        this.store.recordHalt({
          chainId: this.chainId,
          settlerAddress: this.settlerAddress,
          status: err.haltStatus,
          reason: err.message
        });
        throw err;
      }
      throw err;
    }
  }

  public getHistoricalAuditPendingCounts(): HistoricalAuditPendingCounts {
    return this.store.getHistoricalAuditPendingCounts(this.chainId, this.settlerAddress);
  }

  public startNextHistoricalAuditSweep(): HistoricalAuditPendingCounts {
    return this.store.startNextHistoricalAuditSweep(this.chainId, this.settlerAddress);
  }

  private assertWithinTrustingPeriod(
    trusted: TrustedCheckpointRecord,
    referenceNowMs: number
  ): void {
    const elapsed = referenceNowMs - trusted.trustedTimeMs;
    if (elapsed >= trusted.trustingPeriodMs) {
      throw new FinalityVerificationError(
        "FINALITY_UNVERIFIED_DEGRADED",
        `CometBFT trusted checkpoint #${trusted.trustedHeight} expired: elapsed=${elapsed}ms >= trustingPeriodMs=${trusted.trustingPeriodMs}ms`
      );
    }
  }

  /**
   * Advances the CometBFT light-client state from `trusted` to `targetHeight`:
   * - Enforces maxClockDriftMs on every untrusted header (adjacent, skipped, bisected)
   * - Adjacent height: requires header(target).validators_hash == trusted.nextValidatorsHash
   * - Skipped height: checks trusted-validator overlap > max(1/3, trustLevel) on commit(target);
   *   falls back to light-client bisection if > 2/3 validator rotation occurred in the interval
   */
  private async advanceCometLightClientToHeight(
    startingTrusted: TrustedCheckpointRecord,
    targetHeight: number,
    expectedEvmBlock: EvmBlockHeader,
    referenceNowMs: number
  ): Promise<{
    nextTrustedCheckpoint: TrustedCheckpointRecord;
    verifiedCommit: CometQuorumVerificationResult;
  }> {
    this.assertWithinTrustingPeriod(startingTrusted, referenceNowMs);

    if (targetHeight < startingTrusted.trustedHeight) {
      const stored = this.store.getFinalizedBlock(this.chainId, this.settlerAddress, targetHeight);
      if (
        stored &&
        stored.blockHash === expectedEvmBlock.hash &&
        stored.cometBlockHash === expectedEvmBlock.hash
      ) {
        const [commitResp, vals] = await Promise.all([
          this.cometClient!.getCommit(targetHeight),
          this.cometClient!.getValidators(targetHeight)
        ]);
        if (!commitResp) {
          throw new FinalityVerificationError(
            "FINALITY_UNVERIFIED_DEGRADED",
            `CometBFT commit missing at verified historical height #${targetHeight}`
          );
        }
        const verifiedCommit = verifyCometBftCommitQuorum(
          commitResp,
          vals,
          this.cosmosChainId,
          expectedEvmBlock,
          {
            verifyAppHashMatch: this.verifyAppHashMatch,
            nowMs: referenceNowMs,
            maxClockDriftMs: this.maxClockDriftMs
          }
        );
        return { nextTrustedCheckpoint: startingTrusted, verifiedCommit };
      }
      throw new FinalityVerificationError(
        "FINALITY_UNVERIFIED_DEGRADED",
        `Target height #${targetHeight} precedes trusted checkpoint #${startingTrusted.trustedHeight} without verified checkpoint anchor`
      );
    }

    if (targetHeight === startingTrusted.trustedHeight) {
      const signedHeader = JSON.parse(
        startingTrusted.trustedSignedHeaderJson
      ) as CometSignedCommitResponse;
      const verifiedCommit = verifyCometBftCommitQuorum(
        signedHeader,
        startingTrusted.trustedValidators,
        this.cosmosChainId,
        expectedEvmBlock,
        {
          verifyAppHashMatch: this.verifyAppHashMatch,
          nowMs: referenceNowMs,
          maxClockDriftMs: this.maxClockDriftMs
        }
      );
      return { nextTrustedCheckpoint: startingTrusted, verifiedCommit };
    }

    let currentTrusted = startingTrusted;
    // Stack holds target heights still to be bridged sequentially/via bisection
    const pendingTargets: number[] = [targetHeight];
    let finalCommitResult: CometQuorumVerificationResult | null = null;

    while (pendingTargets.length > 0) {
      this.assertWithinTrustingPeriod(currentTrusted, referenceNowMs);
      const nextTarget = pendingTargets[pendingTargets.length - 1];
      const [commitResp, vals] = await Promise.all([
        this.cometClient!.getCommit(nextTarget),
        this.cometClient!.getValidators(nextTarget)
      ]);
      if (!commitResp) {
        throw new FinalityVerificationError(
          "FINALITY_UNVERIFIED_DEGRADED",
          `CometBFT commit unavailable for height #${nextTarget}`
        );
      }

      const evmTarget = nextTarget === targetHeight ? expectedEvmBlock : null;
      const verified = verifyCometBftCommitQuorum(
        commitResp,
        vals,
        this.cosmosChainId,
        evmTarget,
        {
          verifyAppHashMatch: this.verifyAppHashMatch,
          nowMs: referenceNowMs,
          maxClockDriftMs: this.maxClockDriftMs
        }
      );

      if (verified.timeMs <= currentTrusted.trustedTimeMs) {
        throw new FinalityVerificationError(
          "DEPOSIT_REORG_HALTED",
          `Non-monotonic CometBFT header timestamp from #${currentTrusted.trustedHeight} (${currentTrusted.trustedTimeIso}) to #${nextTarget} (${verified.timeIso})`
        );
      }

      const currentTrustedValSet = authenticateCometValidatorSet(
        currentTrusted.trustedValidators,
        `TrustedCheckpoint#${currentTrusted.trustedHeight}`
      );
      if (currentTrustedValSet.validatorsHash0x !== currentTrusted.trustedValidatorsHash) {
        throw new CustodyInvariantError(
          `Corrupted persisted trusted validator set hash at #${currentTrusted.trustedHeight}`
        );
      }

      if (nextTarget === currentTrusted.trustedHeight + 1) {
        // Adjacent height: strict next_validators_hash equality
        if (verified.validatorsHash0x !== currentTrusted.trustedNextValidatorsHash) {
          throw new FinalityVerificationError(
            "DEPOSIT_REORG_HALTED",
            `CometBFT next_validators_hash mismatch from #${currentTrusted.trustedHeight} to #${nextTarget}: expected=${currentTrusted.trustedNextValidatorsHash}, got=${verified.validatorsHash0x}`
          );
        }
      } else {
        // Skipping verification: check trusted overlap > max(1/3, trustLevel)
        const { verifiedPower: overlapPower } = accumulateCommitPowerAgainstValidatorSet(
          commitResp,
          currentTrustedValSet
        );
        const effTrust = normalizeTrustLevelRatio(
          currentTrusted.trustLevelNumerator,
          currentTrusted.trustLevelDenominator
        );
        const hasOverlap =
          overlapPower * BigInt(effTrust.den) >
          currentTrustedValSet.totalVotingPower * BigInt(effTrust.num);

        if (!hasOverlap) {
          const mid = Math.floor((currentTrusted.trustedHeight + nextTarget) / 2);
          if (mid <= currentTrusted.trustedHeight || mid >= nextTarget) {
            throw new FinalityVerificationError(
              "FINALITY_UNVERIFIED_DEGRADED",
              `Insufficient trusted-validator overlap (${overlapPower}/${currentTrustedValSet.totalVotingPower}, required > ${effTrust.num}/${effTrust.den}) verifying #${currentTrusted.trustedHeight} -> #${nextTarget}`
            );
          }
          // Bisect: bridge currentTrusted -> mid first, keeping nextTarget on stack
          pendingTargets.push(mid);
          continue;
        }
      }

      pendingTargets.pop();
      currentTrusted = {
        chainId: this.chainId,
        settlerAddress: this.settlerAddress,
        cosmosChainId: this.cosmosChainId,
        trustedHeight: verified.height,
        trustedTimeIso: verified.timeIso,
        trustedTimeMs: verified.timeMs,
        trustedBlockHash: verified.blockHash0x,
        trustedAppHash: verified.appHash0x,
        trustedValidatorsHash: verified.validatorsHash0x,
        trustedNextValidatorsHash: verified.nextValidatorsHash0x,
        trustedSignedHeaderJson: JSON.stringify(commitResp),
        trustedValidators: verified.authenticatedValidators,
        trustingPeriodMs: currentTrusted.trustingPeriodMs,
        trustLevelNumerator: currentTrusted.trustLevelNumerator,
        trustLevelDenominator: currentTrusted.trustLevelDenominator,
        updatedAt: new Date().toISOString()
      };
      if (nextTarget === targetHeight) {
        finalCommitResult = verified;
      }
    }

    if (!finalCommitResult) {
      throw new FinalityVerificationError(
        "FINALITY_UNVERIFIED_DEGRADED",
        `Light-client verification failed to produce commit proof for #${targetHeight}`
      );
    }

    return {
      nextTrustedCheckpoint: currentTrusted,
      verifiedCommit: finalCommitResult
    };
  }

  private async verifyHistoricalWindow(lastFinalizedBlock: number): Promise<void> {
    if (this.historyVerifyWindow <= 0 || lastFinalizedBlock <= 0) return;
    const startCheck = Math.max(0, lastFinalizedBlock - this.historyVerifyWindow + 1);
    for (let bn = startCheck; bn <= lastFinalizedBlock; bn++) {
      const stored = this.store.getFinalizedBlock(this.chainId, this.settlerAddress, bn);
      if (!stored) continue;
      const observed = await this.primaryEvm.getBlock(bn);
      if (!observed) {
        throw new FinalityVerificationError(
          "DEPOSIT_REORG_HALTED",
          `Previously finalized block #${bn} is now missing from primary RPC`
        );
      }
      if (observed.hash !== stored.blockHash || observed.parentHash !== stored.parentHash) {
        throw new FinalityVerificationError(
          "DEPOSIT_REORG_HALTED",
          `Historical finalized block #${bn} reorg detected: stored=(${stored.blockHash}, parent=${stored.parentHash}), observed=(${observed.hash}, parent=${observed.parentHash})`
        );
      }
      if (this.requireSecondaryEvm && this.secondaryEvm) {
        const secObs = await this.secondaryEvm.getBlock(bn);
        if (!secObs || secObs.hash !== stored.blockHash) {
          throw new FinalityVerificationError(
            "DEPOSIT_REORG_HALTED",
            `Historical finalized block #${bn} secondary RPC divergence: stored=${stored.blockHash}, secondary=${secObs?.hash ?? "missing"}`
          );
        }
      }
    }
  }

  /**
   * Defect #3 Fix: Continuously verifies previously ingested deposits across BOTH
   * unassigned (applied_batch_id IS NULL) and batch-assigned (applied_batch_id IS NOT NULL)
   * states, along with all authenticated batch cutoff records.
   *
   * Distinguishes:
   * - Confirmed hash/receipt/event contradictions -> DEPOSIT_REORG_HALTED
   * - Incomplete/missing single-RPC log responses or unreachable providers -> FINALITY_UNVERIFIED_DEGRADED
   */
  private async verifyHistoricalDepositsAndCutoffs(opts: {
    fullSweep: boolean;
  }): Promise<{
    auditedDeposits: number;
    auditedCutoffs: number;
    pendingCounts: HistoricalAuditPendingCounts;
  }> {
    const depLimit = opts.fullSweep ? Number.MAX_SAFE_INTEGER : this.historicalAuditBatchSize;
    const cutLimit = opts.fullSweep
      ? Number.MAX_SAFE_INTEGER
      : this.historicalAuditCutoffBatchSize;
    const slice = this.store.getNextUnauditedHistoricalSlice(
      this.chainId,
      this.settlerAddress,
      depLimit,
      cutLimit
    );
    const cursor = this.store.getSyncCursor(this.chainId, this.settlerAddress)!;
    const allCutoffs = this.store.getBatchCutoffRecords(this.chainId, this.settlerAddress);

    const verifiedCutoffIds: number[] = [];
    for (const c of slice.cutoffs) {
      if (
        c.depositCutoffBlock >= cursor.deploymentBlock ||
        c.depositCutoffHash !== ethers.ZeroHash
      ) {
        const blk = await this.primaryEvm.getBlock(c.depositCutoffBlock);
        if (!blk) {
          if (this.requireSecondaryEvm && this.secondaryEvm) {
            const secBlk = await this.secondaryEvm.getBlock(c.depositCutoffBlock);
            if (secBlk && secBlk.hash !== c.depositCutoffHash) {
              throw new FinalityVerificationError(
                "DEPOSIT_REORG_HALTED",
                `Batch cutoff batch#${c.batchId} block #${c.depositCutoffBlock} hash contradiction on secondary RPC: stored=${c.depositCutoffHash}, observed=${secBlk.hash}`
              );
            }
          }
          throw new FinalityVerificationError(
            "FINALITY_UNVERIFIED_DEGRADED",
            `Unable to retrieve batch cutoff batch#${c.batchId} block #${c.depositCutoffBlock}`
          );
        }
        if (blk.hash !== c.depositCutoffHash) {
          throw new FinalityVerificationError(
            "DEPOSIT_REORG_HALTED",
            `Batch cutoff batch#${c.batchId} block #${c.depositCutoffBlock} hash contradiction: stored=${c.depositCutoffHash}, observed=${blk.hash}`
          );
        }
        if (this.requireSecondaryEvm && this.secondaryEvm) {
          const secBlk = await this.secondaryEvm.getBlock(c.depositCutoffBlock);
          if (!secBlk) {
            throw new FinalityVerificationError(
              "FINALITY_UNVERIFIED_DEGRADED",
              `Secondary RPC unable to retrieve batch cutoff batch#${c.batchId} block #${c.depositCutoffBlock}`
            );
          }
          if (secBlk.hash !== c.depositCutoffHash) {
            throw new FinalityVerificationError(
              "DEPOSIT_REORG_HALTED",
              `Batch cutoff batch#${c.batchId} secondary RPC hash contradiction at #${c.depositCutoffBlock}: stored=${c.depositCutoffHash}, secondary=${secBlk.hash}`
            );
          }
        }
      }
      verifiedCutoffIds.push(c.batchId);
    }

    const blockCache = new Map<number, EvmBlockHeader | null>();
    const logsCache = new Map<number, EvmRawLog[]>();
    const verifiedDeposits: Array<{ blockNumber: number; txHash: string; logIndex: number }> = [];

    for (const dep of slice.deposits) {
      if (dep.appliedBatchId !== null) {
        const batchCutoff = allCutoffs.find((c: BatchCutoffAuditRecord) => c.batchId === dep.appliedBatchId);
        if (batchCutoff && dep.blockNumber > batchCutoff.depositCutoffBlock) {
          throw new FinalityVerificationError(
            "DEPOSIT_REORG_HALTED",
            `Deposit (${dep.txHash}:${dep.logIndex}) at #${dep.blockNumber} exceeds assigned batch #${dep.appliedBatchId} cutoff #${batchCutoff.depositCutoffBlock}`
          );
        }
      }

      if (!blockCache.has(dep.blockNumber)) {
        blockCache.set(dep.blockNumber, await this.primaryEvm.getBlock(dep.blockNumber));
      }
      const blk = blockCache.get(dep.blockNumber) ?? null;

      if (this.requireSecondaryEvm && this.secondaryEvm) {
        const secBlk = await this.secondaryEvm.getBlock(dep.blockNumber);
        if (secBlk && secBlk.hash !== dep.blockHash) {
          throw new FinalityVerificationError(
            "DEPOSIT_REORG_HALTED",
            `Historical deposit block #${dep.blockNumber} secondary hash contradiction: stored=${dep.blockHash}, observed=${secBlk.hash}`
          );
        }
        if (!secBlk) {
          throw new FinalityVerificationError(
            "FINALITY_UNVERIFIED_DEGRADED",
            `Secondary RPC unable to verify historical deposit block #${dep.blockNumber}`
          );
        }
      }

      if (!blk) {
        throw new FinalityVerificationError(
          "FINALITY_UNVERIFIED_DEGRADED",
          `Primary RPC missing historical deposit block #${dep.blockNumber} for (${dep.txHash}:${dep.logIndex})`
        );
      }
      if (blk.hash !== dep.blockHash) {
        throw new FinalityVerificationError(
          "DEPOSIT_REORG_HALTED",
          `Historical deposit block #${dep.blockNumber} hash contradiction: stored=${dep.blockHash}, observed=${blk.hash}`
        );
      }

      const receipt = await this.primaryEvm.getTransactionReceipt(dep.txHash);
      if (!receipt) {
        if (this.requireSecondaryEvm && this.secondaryEvm) {
          const secReceipt = await this.secondaryEvm.getTransactionReceipt(dep.txHash);
          if (secReceipt && secReceipt.blockHash === dep.blockHash && secReceipt.status === 1) {
            throw new FinalityVerificationError(
              "FINALITY_UNVERIFIED_DEGRADED",
              `Primary RPC missing receipt for ${dep.txHash} while secondary RPC confirms it`
            );
          }
          if (!secReceipt) {
            throw new FinalityVerificationError(
              "DEPOSIT_REORG_HALTED",
              `Historical deposit receipt ${dep.txHash} disappeared across corroborated providers at block #${dep.blockNumber}`
            );
          }
        }
        throw new FinalityVerificationError(
          "FINALITY_UNVERIFIED_DEGRADED",
          `Primary RPC returned null receipt for historical deposit ${dep.txHash} at #${dep.blockNumber}`
        );
      }

      if (receipt.blockNumber !== dep.blockNumber || receipt.blockHash !== dep.blockHash) {
        throw new FinalityVerificationError(
          "DEPOSIT_REORG_HALTED",
          `Historical deposit receipt ${dep.txHash} block mismatch: stored=(#${dep.blockNumber}, ${dep.blockHash}), receipt=(#${receipt.blockNumber}, ${receipt.blockHash})`
        );
      }
      if (receipt.status !== 1) {
        throw new FinalityVerificationError(
          "DEPOSIT_REORG_HALTED",
          `Historical deposit receipt ${dep.txHash} reverted (status=${receipt.status})`
        );
      }

      const receiptLog = receipt.logs.find(
        (l) =>
          l.index === dep.logIndex &&
          ethers.getAddress(l.address) === this.settlerAddress &&
          l.topics[0] === DEPOSITED_TOPIC &&
          !l.removed
      );
      if (!receiptLog) {
        throw new FinalityVerificationError(
          "DEPOSIT_REORG_HALTED",
          `Historical Deposited log (${dep.txHash}:${dep.logIndex}) missing inside succeeded receipt at #${dep.blockNumber}`
        );
      }
      const decodedReceiptLog = DEPOSITED_INTERFACE.parseLog({
        topics: [...receiptLog.topics],
        data: receiptLog.data
      });
      if (
        !decodedReceiptLog ||
        normalizeAccountOrAssetAddress(String(decodedReceiptLog.args.user), "receipt.user") !==
          dep.userAddress ||
        normalizeAccountOrAssetAddress(String(decodedReceiptLog.args.asset), "receipt.asset") !==
          dep.assetAddress ||
        BigInt(decodedReceiptLog.args.amount).toString(10) !== dep.amountWei
      ) {
        throw new FinalityVerificationError(
          "DEPOSIT_REORG_HALTED",
          `Historical Deposited log (${dep.txHash}:${dep.logIndex}) payload mismatch in receipt`
        );
      }

      if (!logsCache.has(dep.blockNumber)) {
        logsCache.set(
          dep.blockNumber,
          await this.primaryEvm.getLogs({
            address: this.settlerAddress,
            fromBlock: dep.blockNumber,
            toBlock: dep.blockNumber,
            topics: [DEPOSITED_TOPIC]
          })
        );
      }
      const blockLogs = logsCache.get(dep.blockNumber) ?? [];
      const matchingBlockLog = blockLogs.find(
        (l) => l.transactionHash === dep.txHash && l.index === dep.logIndex
      );
      if (!matchingBlockLog) {
        throw new FinalityVerificationError(
          "FINALITY_UNVERIFIED_DEGRADED",
          `Primary RPC getLogs omitted historical deposit (${dep.txHash}:${dep.logIndex}) at #${dep.blockNumber} despite valid receipt`
        );
      }
      if (matchingBlockLog.removed || matchingBlockLog.blockHash !== dep.blockHash) {
        throw new FinalityVerificationError(
          "DEPOSIT_REORG_HALTED",
          `Historical getLogs reorg/removal detected for (${dep.txHash}:${dep.logIndex}) at #${dep.blockNumber}`
        );
      }

      verifiedDeposits.push({
        blockNumber: dep.blockNumber,
        txHash: dep.txHash,
        logIndex: dep.logIndex
      });
    }

    const pendingCounts =
      verifiedDeposits.length > 0 || verifiedCutoffIds.length > 0
        ? this.store.markHistoricalAuditSliceCompleted({
            chainId: this.chainId,
            settlerAddress: this.settlerAddress,
            sweepId: slice.sweepId,
            verifiedDeposits,
            verifiedCutoffBatchIds: verifiedCutoffIds
          })
        : slice.pendingBefore;

    return {
      auditedDeposits: verifiedDeposits.length,
      auditedCutoffs: verifiedCutoffIds.length,
      pendingCounts
    };
  }
}
