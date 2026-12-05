import * as crypto from "crypto";
import { ethers } from "ethers";
import { ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import {
  validateKemPublicKey,
  KEM_ALGORITHM_ML_KEM_1024
} from "@qorechain/sdk";
import {
  pqSign,
  pqVerify,
  ML_DSA_87_PUBLIC_KEY_LENGTH,
  ML_DSA_87_SECRET_KEY_LENGTH,
  ML_DSA_87_SIGNATURE_LENGTH
} from "@qorechain/qoresign";

export type OrderSide = "BUY" | "SELL";
export type SignatureType = "ECDSA" | "MLDSA" | "MLDSA44";
export const QLEDGER_V1_DOMAIN = "qledger-v1" as const;
export const ML_DSA_44_PUBLIC_KEY_LENGTH = 1312;
export const ML_DSA_44_SECRET_KEY_LENGTH = 2560;
export const ML_DSA_44_SIGNATURE_LENGTH = 2420;

export interface L2MlDsa44Account {
  address: string;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  publicKeyHash: string;
}

export const PROTOCOL_VERSION = "OREVEIL_FBA_V1" as const;
export const DEFAULT_CHAIN_ID = 9800;
/** Archived deployment. Pass explicitly only when validating historical V1 artefacts. */
export const ARCHIVED_V1_SETTLER_ADDRESS = "0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44";
/** Active Diana V2 deployment used by new order domains and envelopes. */
export const DEFAULT_SETTLER_ADDRESS = "0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0";
export const PQC_STATUS_PRECOMPILE_ADDRESS = "0x0000000000000000000000000000000000000a02";

// QoreChain Native PQC & KEM Protocols
export const QORECHAIN_KEM_REST_ENDPOINT = "/qorechain/pqc/v1/kem" as const;
export const MSG_REGISTER_KEM_KEY_TYPE = "/qorechain.pqc.v1.MsgRegisterKEMKey" as const;
export const MSG_OPEN_EVM_WINDOW_TYPE = "/qorechain.pqc.v1.MsgOpenEVMWindow" as const;
export const MSG_ROTATE_PQC_KEY_TYPE = "/qorechain.pqc.v1.MsgRotatePQCKey" as const;

// Cryptographic Dimensions
export const ML_KEM_1024_PUBLIC_KEY_SIZE = 1568;
export const ML_KEM_1024_CIPHERTEXT_SIZE = 1568;
export const ML_KEM_1024_SHARED_SECRET_SIZE = 32;
export const ML_KEM_1024_SECRET_KEY_SIZE = 3168;
export const CANONICAL_ORDER_BINARY_LENGTH = 118; // Exactly 118 bytes packed

/**
 * Canonical Order representation in OreVeil FBA Rollup.
 */
export interface OrderParams {
  trader: string;          // 20 bytes: L1 trader account address
  baseToken: string;       // 20 bytes: Base asset contract address
  quoteToken: string;      // 20 bytes: Quote asset contract address
  side: OrderSide;         // 1 byte:  "BUY" (0) or "SELL" (1)
  amount: bigint;          // 16 bytes: Base token quantity (18 decimals fixed point)
  limitPrice: bigint;      // 16 bytes: Quote price per base unit (18 decimals fixed point)
  orderNonce?: number | bigint; // 8 bytes:  Monotonic per-account order cancellation counter
  nonce?: number | bigint;      // Backward-compatibility alias for orderNonce
  expiryBlock?: number | bigint;    // 8 bytes:  Diana L1 block height after which order is invalid
  epochId?: number;        // 8 bytes:  Target auction epoch identifier
  sigType?: SignatureType; // 1 byte:  "ECDSA" (0) or "MLDSA" (1)
  signature?: string;      // Hex encoded signature string
}

/**
 * An authenticated order with mandatory signature and signature type.
 */
export interface AuthenticatedOrder extends OrderParams {
  sigType: SignatureType;
  signature: string;
}

/**
 * Canonical Envelope Format for Sealed Orders.
 */
export interface SealedOrderEnvelope {
  protocolVersion: typeof PROTOCOL_VERSION;
  chainId: number;
  settlerAddress: string;
  epochId: number;
  kemCiphertext: string;     // 1,568 bytes hex string
  kemKeyFingerprint: string; // 32 bytes keccak256 hex of sequencer KEM pubKey
  iv: string;                // 12 bytes hex string
  authTag: string;           // 16 bytes hex string
  encryptedPayload: string;  // AES-256-GCM ciphertext hex string
}

export interface KemKeypair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

export interface QoreChainKemKeyResponse {
  found: boolean;
  key?: {
    address: string;
    algorithm_id: number;
    algorithm_name: string;
    public_key: string;
    registered_height?: string;
  };
}

/**
 * Validates the raw JSON response from QoreChain REST endpoint:
 * /qorechain/pqc/v1/kem/{address}
 */
export function validateQoreChainKemRecord(
  response: QoreChainKemKeyResponse,
  expectedSequencerAddress: string
): Uint8Array {
  if (!response || !response.found || !response.key) {
    throw new Error(`KEM key not found for address ${expectedSequencerAddress}`);
  }
  const key = response.key;
  if (key.address.toLowerCase() !== expectedSequencerAddress.toLowerCase()) {
    throw new Error(`KEM key address mismatch: expected ${expectedSequencerAddress}, got ${key.address}`);
  }
  if (key.algorithm_id !== 2) {
    throw new Error(`Invalid KEM algorithm ID: expected 2 (ML-KEM-1024), got ${key.algorithm_id}`);
  }
  const normalizedAlgoName = String(key.algorithm_name ?? "")
    .trim()
    .toLowerCase()
    .replace(/[\s_-]+/g, "");
  if (normalizedAlgoName !== "mlkem1024") {
    throw new Error(`Invalid KEM algorithm name: expected ML-KEM-1024, got ${key.algorithm_name}`);
  }

  let rawPubkey: Uint8Array;
  if (key.public_key.startsWith("0x")) {
    rawPubkey = ethers.getBytes(key.public_key);
  } else if (/^[0-9a-fA-F]+$/.test(key.public_key)) {
    rawPubkey = ethers.getBytes("0x" + key.public_key);
  } else {
    rawPubkey = Buffer.from(key.public_key, "base64");
  }

  if (rawPubkey.length !== ML_KEM_1024_PUBLIC_KEY_SIZE) {
    throw new Error(
      `Invalid KEM public key length: expected ${ML_KEM_1024_PUBLIC_KEY_SIZE}, got ${rawPubkey.length}`
    );
  }
  return rawPubkey;
}

/**
 * Asserts that the computed fingerprint of an ML-KEM-1024 public key matches
 * the authorized on-chain commitment in OreVeilSettler (sequencerKemKeyHash).
 */
export function verifyKemFingerprintAgainstSettler(
  kemPubKey: Uint8Array,
  contractKemKeyHash: string
): boolean {
  const computedHash = ethers.keccak256(kemPubKey);
  if (computedHash.toLowerCase() !== contractKemKeyHash.toLowerCase()) {
    throw new Error(
      `KEM key fingerprint mismatch: contract committed ${contractKemKeyHash}, computed ${computedHash}`
    );
  }
  return true;
}

const VERIFIED_KEM_CONTEXT_REGISTRY = new WeakSet<object>();
const INTERNAL_FACTORY_TOKEN = Symbol("INTERNAL_FACTORY_TOKEN");

export const DEFAULT_MAX_CONTEXT_AGE_MS = 60_000; // 60 seconds default max context age

/**
 * Verified KEM Context required for production order sealing.
 * Cryptographically binds the QoreChain off-chain KEM registry record
 * to the on-chain OreVeilSettler sequencerKemKeyHash commitment.
 *
 * RUNTIME PROVENANCE ENFORCEMENT:
 * Plain objects, unverified dictionaries, and raw public keys are strictly rejected.
 * Instances can ONLY be created through `createVerifiedKemContext()` or `resolveVerifiedKemContext()`.
 *
 * RUNTIME IMMUTABILITY:
 * All sensitive properties are backed by private instance fields (`#`).
 * The public key getter returns a defensive copy to prevent byte mutation.
 * The instance is frozen via `Object.freeze()`.
 *
 * FRESHNESS POLICY:
 * Contexts have a bounded lifetime (`maxAgeMs`, default 60s) or single-use policy.
 * Attempting to seal with an expired, stale, or consumed context strictly throws.
 */
export class VerifiedKemContext {
  readonly #sequencerAddress: string;
  readonly #sequencerKemPubKey: Uint8Array;
  readonly #contractKemKeyHash: string;
  #isRotationPaused: boolean;
  #verifiedAtTimestamp: number;
  readonly #maxAgeMs: number;
  readonly #singleUse: boolean;
  #consumed: boolean;
  #stale: boolean;

  /**
   * @internal Direct instantiation prohibited. Use factory functions.
   */
  constructor(
    token: symbol,
    params: {
      sequencerAddress: string;
      sequencerKemPubKey: Uint8Array;
      contractKemKeyHash: string;
      isRotationPaused: boolean;
      maxAgeMs?: number;
      singleUse?: boolean;
    }
  ) {
    if (token !== INTERNAL_FACTORY_TOKEN) {
      throw new Error(
        "VerifiedKemContext: direct manual instantiation prohibited. Use createVerifiedKemContext() or resolveVerifiedKemContext()."
      );
    }
    this.#sequencerAddress = params.sequencerAddress;
    // Defensive copy on entry: ensure caller cannot mutate internal key
    this.#sequencerKemPubKey = new Uint8Array(params.sequencerKemPubKey);
    this.#contractKemKeyHash = params.contractKemKeyHash.toLowerCase();
    this.#isRotationPaused = params.isRotationPaused;
    this.#verifiedAtTimestamp = Date.now();
    this.#maxAgeMs = params.maxAgeMs ?? DEFAULT_MAX_CONTEXT_AGE_MS;
    this.#singleUse = params.singleUse ?? false;
    this.#consumed = false;
    this.#stale = false;

    VERIFIED_KEM_CONTEXT_REGISTRY.add(this);
    Object.freeze(this);
  }

  get sequencerAddress(): string {
    return this.#sequencerAddress;
  }

  /**
   * Returns a defensive clone of the KEM public key so callers cannot mutate internal state.
   */
  get sequencerKemPubKey(): Uint8Array {
    return new Uint8Array(this.#sequencerKemPubKey);
  }

  get contractKemKeyHash(): string {
    return this.#contractKemKeyHash;
  }

  get isRotationPaused(): boolean {
    return this.#isRotationPaused;
  }

  get verifiedAtTimestamp(): number {
    return this.#verifiedAtTimestamp;
  }

  get maxAgeMs(): number {
    return this.#maxAgeMs;
  }

  get isConsumed(): boolean {
    return this.#consumed;
  }

  get isStale(): boolean {
    return this.#stale;
  }

  /**
   * @internal Internal accessor for sealOrder using verified internal key
   */
  public _getInternalPublicKey(token: symbol): Uint8Array {
    if (token !== INTERNAL_FACTORY_TOKEN) {
      throw new Error("Unauthorized internal public key access");
    }
    return this.#sequencerKemPubKey;
  }

  /**
   * Mandatory Freshness Assertion Gate.
   * Enforces the context's freshness policy (age limit, stale state, single-use consumption).
   */
  public assertFresh(): void {
    if (this.#stale) {
      throw new Error(
        "KEM_CONTEXT_STALE: VerifiedKemContext has been marked stale due to protocol state changes. Fresh verification required."
      );
    }
    if (this.#consumed) {
      throw new Error(
        "KEM_CONTEXT_STALE: VerifiedKemContext has already been consumed (single-use policy). Fresh verification required."
      );
    }
    const age = Date.now() - this.#verifiedAtTimestamp;
    if (age > this.#maxAgeMs) {
      throw new Error(
        `KEM_CONTEXT_STALE: VerifiedKemContext has expired (age: ${age}ms, maxAge: ${this.#maxAgeMs}ms). Fresh verification required.`
      );
    }
  }

  /**
   * @internal Consumes the context if single-use policy is active
   */
  public _consume(token: symbol): void {
    if (token !== INTERNAL_FACTORY_TOKEN) return;
    if (this.#singleUse) {
      this.#consumed = true;
    }
  }

  /**
   * Asserts that this verified context remains fresh against authoritative live state.
   * Throws if registry key changed, contract commitment changed, or rotation is pending.
   */
  public assertFreshness(state: {
    latestRegistryRecord?: QoreChainKemKeyResponse;
    latestContractKemKeyHash?: string;
    rotationPendingOnChain?: boolean;
  }): void {
    if (state.latestRegistryRecord) {
      if (!state.latestRegistryRecord.found || !state.latestRegistryRecord.key) {
        this.#stale = true;
        throw new Error("KEM_CONTEXT_STALE: QoreChain KEM registry key was removed or not found");
      }
      const latestPubkey = validateQoreChainKemRecord(state.latestRegistryRecord, this.#sequencerAddress);
      const latestFingerprint = ethers.keccak256(latestPubkey).toLowerCase();
      const currentFingerprint = ethers.keccak256(this.#sequencerKemPubKey).toLowerCase();
      if (latestFingerprint !== currentFingerprint) {
        this.#stale = true;
        throw new Error(
          `KEM_CONTEXT_STALE: QoreChain KEM registry key has changed since context verification (was ${currentFingerprint}, now ${latestFingerprint})`
        );
      }
    }

    if (state.latestContractKemKeyHash) {
      if (state.latestContractKemKeyHash.toLowerCase() !== this.#contractKemKeyHash) {
        this.#stale = true;
        throw new Error(
          `KEM_CONTEXT_STALE: OreVeilSettler KEM commitment has changed since context verification (was ${this.#contractKemKeyHash}, now ${state.latestContractKemKeyHash})`
        );
      }
    }

    if (state.rotationPendingOnChain) {
      this.#isRotationPaused = true;
      this.#stale = true;
      throw new Error(
        "KEM_ROTATION_PAUSE: On-chain key rotation is scheduled and pending on OreVeilSettler. Order intake paused."
      );
    }
  }

  /**
   * Refreshes this context against an authoritative KemVerificationProvider.
   * Resets verifiedAtTimestamp, clears stale/consumed flags if state is valid.
   */
  public async refresh(provider: KemVerificationProvider): Promise<void> {
    const registryRecord = await provider.fetchKemRecord(this.#sequencerAddress);
    if (!registryRecord || !registryRecord.found || !registryRecord.key) {
      this.#stale = true;
      throw new Error(`refresh: KEM key not found for sequencer ${this.#sequencerAddress}`);
    }

    const latestPubkey = validateQoreChainKemRecord(registryRecord, this.#sequencerAddress);
    const contractHash = await provider.fetchContractKemKeyHash(DEFAULT_SETTLER_ADDRESS);
    const computedHash = ethers.keccak256(latestPubkey).toLowerCase();

    if (computedHash !== contractHash.toLowerCase()) {
      this.#stale = true;
      this.#isRotationPaused = true;
      throw new Error("KEM_ROTATION_PAUSE: Registry key does not match contract commitment during refresh.");
    }

    if (!provider || typeof provider.isRotationPending !== "function") {
      throw new Error("refresh: provider must implement mandatory isRotationPending() method");
    }
    const isPending = await provider.isRotationPending(DEFAULT_SETTLER_ADDRESS);
    if (typeof isPending !== "boolean") {
      throw new Error("refresh: isRotationPending must return a boolean");
    }

    if (isPending) {
      this.#stale = true;
      this.#isRotationPaused = true;
      throw new Error("KEM_ROTATION_PAUSE: Key rotation is pending on-chain during refresh.");
    }

    this.#verifiedAtTimestamp = Date.now();
    this.#stale = false;
    this.#consumed = false;
    this.#isRotationPaused = false;
  }
}

/**
 * Runtime provenance assertion.
 * Verifies both prototype inheritance and private WeakSet membership.
 */
export function isVerifiedKemContext(obj: any): obj is VerifiedKemContext {
  return (
    obj instanceof VerifiedKemContext &&
    VERIFIED_KEM_CONTEXT_REGISTRY.has(obj)
  );
}

/**
 * Creates a VerifiedKemContext enforcing dual-source consistency:
 * 1. Checks QoreChain KEM registry record (address, algorithm 2, 1,568 bytes).
 * 2. Validates contractKemKeyHash format (non-empty 32-byte hex, non-zero).
 * 3. Enforces that keccak256(registryPubKey) matches contractKemKeyHash.
 * 4. Fails closed if rotation pause is signaled or mismatch is detected.
 * 5. Rotation status is authoritatively derived from state comparisons.
 */
export function createVerifiedKemContext(params: {
  registryResponse: QoreChainKemKeyResponse;
  expectedSequencerAddress: string;
  contractKemKeyHash: string;
  isRotationPaused?: boolean;
  rotationPendingOnChain?: boolean;
  freshnessPolicy?: {
    maxAgeMs?: number;
    singleUse?: boolean;
  };
}): VerifiedKemContext {
  if (params.contractKemKeyHash === undefined || params.contractKemKeyHash === null || typeof params.contractKemKeyHash !== "string" || params.contractKemKeyHash.trim() === "") {
    throw new Error("createVerifiedKemContext: contractKemKeyHash is required and cannot be omitted or empty");
  }
  if (!ethers.isHexString(params.contractKemKeyHash, 32)) {
    throw new Error(
      `createVerifiedKemContext: contractKemKeyHash must be a valid 32-byte hex string, got ${params.contractKemKeyHash}`
    );
  }
  if (params.contractKemKeyHash.toLowerCase() === ethers.ZeroHash.toLowerCase()) {
    throw new Error("createVerifiedKemContext: contractKemKeyHash cannot be ZeroHash");
  }

  // Validates response.found, address, algorithm_id === 2, algorithm_name === "ML-KEM-1024", 1568-byte pubkey
  const rawPubkey = validateQoreChainKemRecord(params.registryResponse, params.expectedSequencerAddress);

  // Authoritative derivation of rotation status:
  // 1. Mismatch between registry key and contract commitment indicates active rotation or divergence
  const computedHash = ethers.keccak256(rawPubkey);
  if (computedHash.toLowerCase() !== params.contractKemKeyHash.toLowerCase()) {
    throw new Error(
      `KEM_ROTATION_PAUSE: KEM registry key (${computedHash}) does not match contract commitment (${params.contractKemKeyHash}). Order intake paused.`
    );
  }

  // 2. Authoritative on-chain rotation status check
  if (params.rotationPendingOnChain === true || params.isRotationPaused === true) {
    throw new Error(
      "KEM_ROTATION_PAUSE: On-chain key rotation is scheduled and pending on OreVeilSettler. Order intake paused."
    );
  }

  return new VerifiedKemContext(INTERNAL_FACTORY_TOKEN, {
    sequencerAddress: ethers.getAddress(params.expectedSequencerAddress),
    sequencerKemPubKey: rawPubkey,
    contractKemKeyHash: params.contractKemKeyHash.toLowerCase(),
    isRotationPaused: false,
    maxAgeMs: params.freshnessPolicy?.maxAgeMs,
    singleUse: params.freshnessPolicy?.singleUse
  });
}

export interface KemVerificationProvider {
  fetchKemRecord(sequencerAddress: string): Promise<QoreChainKemKeyResponse>;
  fetchContractKemKeyHash(settlerAddress: string): Promise<string>;
  isRotationPending(settlerAddress: string): Promise<boolean>;
}

export async function resolveVerifiedKemContext(
  provider: KemVerificationProvider,
  sequencerAddress: string,
  settlerAddress: string,
  freshnessPolicy?: { maxAgeMs?: number; singleUse?: boolean }
): Promise<VerifiedKemContext> {
  let registryRecord: QoreChainKemKeyResponse;
  let contractHash: string;
  let isPending = false;

  if (!provider || typeof provider.isRotationPending !== "function") {
    throw new Error("resolveVerifiedKemContext: provider must implement mandatory isRotationPending() method");
  }

  try {
    registryRecord = await provider.fetchKemRecord(sequencerAddress);
    if (!registryRecord || !registryRecord.found || !registryRecord.key) {
      throw new Error(`KEM key not found for sequencer ${sequencerAddress}`);
    }
  } catch (err: any) {
    throw new Error(`resolveVerifiedKemContext: QoreChain KEM registry unavailable: ${err.message}`);
  }

  try {
    contractHash = await provider.fetchContractKemKeyHash(settlerAddress);
    if (!contractHash || contractHash === ethers.ZeroHash || !ethers.isHexString(contractHash, 32)) {
      throw new Error(`invalid commitment hash: ${contractHash}`);
    }
  } catch (err: any) {
    throw new Error(`resolveVerifiedKemContext: OreVeilSettler KEM commitment cannot be retrieved: ${err.message}`);
  }

  try {
    isPending = await provider.isRotationPending(settlerAddress);
    if (typeof isPending !== "boolean") {
      throw new Error("rotation status returned non-boolean value");
    }
  } catch (err: any) {
    throw new Error(`resolveVerifiedKemContext: rotation status cannot be retrieved: ${err.message}`);
  }

  if (isPending === true) {
    throw new Error(
      "KEM_ROTATION_PAUSE: On-chain key rotation is scheduled and pending on OreVeilSettler. Order intake paused."
    );
  }

  return createVerifiedKemContext({
    registryResponse: registryRecord,
    expectedSequencerAddress: sequencerAddress,
    contractKemKeyHash: contractHash,
    rotationPendingOnChain: false,
    freshnessPolicy
  });
}

export interface KemRotationTransitionState {
  status: "SYNCHRONIZED" | "ROTATION_PAUSED" | "TRANSITION_READY" | "MISMATCH";
  canSealOrders: boolean;
  activeFingerprint: string;
  reason: string;
}

/**
 * Assesses the state of KEM key rotation across Cosmos KEM Registry and EVM OreVeilSettler:
 * - SYNCHRONIZED: Registry matches Settler commitment. Normal order intake active.
 * - ROTATION_PAUSED: Registry has updated to new key, but Settler is still within 48h timelock.
 *   New order intake must be paused. Historical KEM secret key must be retained for draining.
 * - TRANSITION_READY: 48h delay passed, ready for activateKeyRotation() on L1.
 * - MISMATCH: Unrecognized key state. Intake blocked.
 */
export function checkKemRotationTransition(params: {
  registryKey: Uint8Array;
  onChainContractHash: string;
  pendingRotationHash?: string;
  timelockPassed?: boolean;
}): KemRotationTransitionState {
  const registryFingerprint = ethers.keccak256(params.registryKey).toLowerCase();
  const contractFingerprint = params.onChainContractHash.toLowerCase();

  if (registryFingerprint === contractFingerprint) {
    return {
      status: "SYNCHRONIZED",
      canSealOrders: true,
      activeFingerprint: contractFingerprint,
      reason: "KEM registry and on-chain commitment are synchronized. Order sealing active."
    };
  }

  if (params.pendingRotationHash) {
    const pending = params.pendingRotationHash.toLowerCase();
    if (registryFingerprint === pending) {
      if (params.timelockPassed) {
        return {
          status: "TRANSITION_READY",
          canSealOrders: false,
          activeFingerprint: contractFingerprint,
          reason: "Rotation timelock expired. Call activateKeyRotation() to resume order intake."
        };
      }
      return {
        status: "ROTATION_PAUSED",
        canSealOrders: false,
        activeFingerprint: contractFingerprint,
        reason: "KEM registry updated ahead of L1 activation. Order intake paused; retain old secret key to drain pending batches."
      };
    }
  }

  return {
    status: "MISMATCH",
    canSealOrders: false,
    activeFingerprint: contractFingerprint,
    reason: `Unrecognized KEM mismatch: registry (${registryFingerprint}) vs contract (${contractFingerprint}).`
  };
}

/**
 * Sequencer KEM Key Ring that retains historical secret keys for orderly draining
 * of sealed orders during key rotation transitions.
 */
export class SequencerKemKeyRing {
  private activeFingerprint: string;
  private secretKeys: Map<string, Uint8Array> = new Map();

  constructor(initialKey: { publicKey: Uint8Array; secretKey: Uint8Array }) {
    if (initialKey.secretKey.length !== ML_KEM_1024_SECRET_KEY_SIZE) {
      throw new Error(`Invalid secret key length: ${initialKey.secretKey.length}`);
    }
    const fp = ethers.keccak256(initialKey.publicKey).toLowerCase();
    this.activeFingerprint = fp;
    this.secretKeys.set(fp, initialKey.secretKey);
  }

  public getActiveFingerprint(): string {
    return this.activeFingerprint;
  }

  public registerRotatedKey(newKey: { publicKey: Uint8Array; secretKey: Uint8Array }): void {
    if (newKey.secretKey.length !== ML_KEM_1024_SECRET_KEY_SIZE) {
      throw new Error(`Invalid secret key length: ${newKey.secretKey.length}`);
    }
    const fp = ethers.keccak256(newKey.publicKey).toLowerCase();
    this.secretKeys.set(fp, newKey.secretKey);
    this.activeFingerprint = fp;
  }

  public getSecretKeyForEnvelope(envelope: SealedOrderEnvelope): Uint8Array {
    const fp = (envelope.kemKeyFingerprint || "").toLowerCase();
    const key = this.secretKeys.get(fp);
    if (!key) {
      throw new Error(
        `SequencerKemKeyRing: no secret key found for KEM fingerprint ${fp}. Key may have been purged or unknown.`
      );
    }
    return key;
  }

  public purgeHistoricalKey(fingerprint: string): boolean {
    if (fingerprint.toLowerCase() === this.activeFingerprint) {
      throw new Error("Cannot purge currently active KEM secret key");
    }
    return this.secretKeys.delete(fingerprint.toLowerCase());
  }
}

// EIP-712 Type Definitions
export const EIP712_ORDER_TYPES = {
  Order: [
    { name: "trader", type: "address" },
    { name: "baseToken", type: "address" },
    { name: "quoteToken", type: "address" },
    { name: "side", type: "uint8" },
    { name: "amount", type: "uint128" },
    { name: "limitPrice", type: "uint128" },
    { name: "orderNonce", type: "uint64" },
    { name: "expiryBlock", type: "uint64" },
    { name: "epochId", type: "uint64" },
    { name: "sigType", type: "uint8" }
  ]
};

export function toChecksumAddress(addr: string): string {
  if (!addr) return ethers.ZeroAddress;
  const clean = addr.trim().toLowerCase();
  return ethers.getAddress(clean.startsWith("0x") ? clean : `0x${clean}`);
}

export function getOrderEip712Domain(chainId = DEFAULT_CHAIN_ID, verifyingContract = DEFAULT_SETTLER_ADDRESS) {
  return {
    name: "OreVeil Rollup",
    version: "1",
    chainId: BigInt(chainId),
    verifyingContract: toChecksumAddress(verifyingContract)
  };
}

/**
 * Generate a NIST FIPS 203 (ML-KEM-1024) Keypair.
 */
export function generateKemKeypair(seed?: Uint8Array): KemKeypair {
  if (seed) {
    if (seed.length !== 64) {
      throw new Error(`generateKemKeypair: seed must be 64 bytes, got ${seed.length}`);
    }
    return ml_kem1024.keygen(seed);
  }
  const randomSeed = crypto.randomBytes(64);
  return ml_kem1024.keygen(new Uint8Array(randomSeed));
}

/**
 * Serializes canonical Order parameters into exactly 118 packed binary bytes:
 * - trader: 20 bytes
 * - baseToken: 20 bytes
 * - quoteToken: 20 bytes
 * - side: 1 byte (0 = BUY, 1 = SELL)
 * - amount: 16 bytes (uint128 big-endian)
 * - limitPrice: 16 bytes (uint128 big-endian)
 * - orderNonce: 8 bytes (uint64 big-endian)
 * - expiryBlock: 8 bytes (uint64 big-endian)
 * - epochId: 8 bytes (uint64 big-endian)
 * - sigType: 1 byte (0 = ECDSA, 1 = MLDSA)
 * Total: 118 bytes.
 */
export function encodeOrderBinary(order: OrderParams): Buffer {
  const buf = Buffer.alloc(CANONICAL_ORDER_BINARY_LENGTH);
  let offset = 0;

  // 1. trader (20 bytes)
  const traderBuf = Buffer.from(toChecksumAddress(order.trader).slice(2), "hex");
  traderBuf.copy(buf, offset);
  offset += 20;

  // 2. baseToken (20 bytes)
  const baseBuf = Buffer.from(toChecksumAddress(order.baseToken).slice(2), "hex");
  baseBuf.copy(buf, offset);
  offset += 20;

  // 3. quoteToken (20 bytes)
  const quoteBuf = Buffer.from(toChecksumAddress(order.quoteToken).slice(2), "hex");
  quoteBuf.copy(buf, offset);
  offset += 20;

  // 4. side (1 byte)
  buf.writeUInt8(order.side === "BUY" ? 0 : 1, offset);
  offset += 1;

  // 5. amount (16 bytes uint128)
  const amountHex = order.amount.toString(16).padStart(32, "0");
  Buffer.from(amountHex, "hex").copy(buf, offset);
  offset += 16;

  // 6. limitPrice (16 bytes uint128)
  const priceHex = order.limitPrice.toString(16).padStart(32, "0");
  Buffer.from(priceHex, "hex").copy(buf, offset);
  offset += 16;

  // 7. orderNonce (8 bytes uint64)
  if (order.orderNonce === undefined && order.nonce === undefined) {
    throw new Error("encodeOrderBinary: orderNonce is required and cannot be omitted");
  }
  const nonceVal = BigInt(order.orderNonce ?? order.nonce!);
  if (nonceVal < 0n) {
    throw new Error(`encodeOrderBinary: orderNonce cannot be negative, got ${nonceVal}`);
  }
  buf.writeBigUInt64BE(nonceVal, offset);
  offset += 8;

  // 8. expiryBlock (8 bytes uint64)
  if (
    order.expiryBlock === undefined ||
    order.expiryBlock === null ||
    (typeof order.expiryBlock === "number" && (!Number.isSafeInteger(order.expiryBlock) || order.expiryBlock <= 0)) ||
    (typeof order.expiryBlock === "bigint" && (order.expiryBlock <= 0n || order.expiryBlock > 0xffffffffffffffffn))
  ) {
    throw new Error(`encodeOrderBinary: expiryBlock must be a positive integer block number, got ${order.expiryBlock}`);
  }
  const expiryVal = BigInt(order.expiryBlock);
  if (expiryVal <= 0n || expiryVal > 0xffffffffffffffffn) {
    throw new Error(`encodeOrderBinary: expiryBlock must be a positive uint64 block number, got ${order.expiryBlock}`);
  }
  buf.writeBigUInt64BE(expiryVal, offset);
  offset += 8;

  // 9. epochId (8 bytes uint64)
  if (order.epochId === undefined || order.epochId < 0) {
    throw new Error(`encodeOrderBinary: epochId is required and cannot be negative, got ${order.epochId}`);
  }
  buf.writeBigUInt64BE(BigInt(order.epochId), offset);
  offset += 8;

  // 10. sigType (1 byte: 0 = ECDSA, 1 = MLDSA, 2 = MLDSA44)
  const sigTypeVal = order.sigType === "MLDSA44" ? 2 : order.sigType === "MLDSA" ? 1 : 0;
  buf.writeUInt8(sigTypeVal, offset);
  offset += 1;

  if (offset !== CANONICAL_ORDER_BINARY_LENGTH) {
    throw new Error(`encodeOrderBinary: expected ${CANONICAL_ORDER_BINARY_LENGTH} bytes, encoded ${offset}`);
  }

  return buf;
}

/**
 * Deserializes canonical Order parameters from exactly 118 packed binary bytes.
 */
export function decodeOrderBinary(buf: Buffer): OrderParams {
  if (buf.length !== CANONICAL_ORDER_BINARY_LENGTH) {
    throw new Error(`decodeOrderBinary: expected ${CANONICAL_ORDER_BINARY_LENGTH} bytes, got ${buf.length}`);
  }

  let offset = 0;
  const trader = ethers.getAddress("0x" + buf.subarray(offset, offset + 20).toString("hex"));
  offset += 20;

  const baseToken = ethers.getAddress("0x" + buf.subarray(offset, offset + 20).toString("hex"));
  offset += 20;

  const quoteToken = ethers.getAddress("0x" + buf.subarray(offset, offset + 20).toString("hex"));
  offset += 20;

  const side = buf.readUInt8(offset) === 0 ? "BUY" : "SELL";
  offset += 1;

  const amount = BigInt("0x" + buf.subarray(offset, offset + 16).toString("hex"));
  offset += 16;

  const limitPrice = BigInt("0x" + buf.subarray(offset, offset + 16).toString("hex"));
  offset += 16;

  const orderNonce = buf.readBigUInt64BE(offset);
  offset += 8;

  const expiryBlock = Number(buf.readBigUInt64BE(offset));
  offset += 8;

  const epochId = Number(buf.readBigUInt64BE(offset));
  offset += 8;

  const rawSigType = buf.readUInt8(offset);
  const sigType: SignatureType = rawSigType === 2 ? "MLDSA44" : rawSigType === 1 ? "MLDSA" : "ECDSA";
  offset += 1;

  return {
    trader,
    baseToken,
    quoteToken,
    side,
    amount,
    limitPrice,
    orderNonce,
    nonce: orderNonce,
    expiryBlock,
    epochId,
    sigType
  };
}

/**
 * Computes the domain-separated EIP-712 digest for an Order.
 */
export function computeOrderDigest(
  order: OrderParams,
  chainId = DEFAULT_CHAIN_ID,
  verifyingContract = DEFAULT_SETTLER_ADDRESS
): string {
  if (order.orderNonce === undefined && order.nonce === undefined) {
    throw new Error("computeOrderDigest: orderNonce is required and cannot be omitted");
  }
  const nonceVal = BigInt(order.orderNonce ?? order.nonce!);
  if (nonceVal < 0n) {
    throw new Error(`computeOrderDigest: orderNonce cannot be negative, got ${nonceVal}`);
  }
  if (
    order.expiryBlock === undefined ||
    order.expiryBlock === null ||
    (typeof order.expiryBlock === "number" && (!Number.isSafeInteger(order.expiryBlock) || order.expiryBlock <= 0)) ||
    (typeof order.expiryBlock === "bigint" && (order.expiryBlock <= 0n || order.expiryBlock > 0xffffffffffffffffn))
  ) {
    throw new Error(`computeOrderDigest: expiryBlock must be a positive integer block number, got ${order.expiryBlock}`);
  }
  const expiryBig = BigInt(order.expiryBlock);
  if (expiryBig <= 0n || expiryBig > 0xffffffffffffffffn) {
    throw new Error(`computeOrderDigest: expiryBlock out of uint64 bounds, got ${order.expiryBlock}`);
  }
  const effectiveEpoch = BigInt(order.epochId ?? 0);
  if (effectiveEpoch < 0n) {
    throw new Error(`computeOrderDigest: epochId cannot be negative, got ${effectiveEpoch}`);
  }

  const domain = getOrderEip712Domain(chainId, verifyingContract);
  const values = {
    trader: toChecksumAddress(order.trader),
    baseToken: toChecksumAddress(order.baseToken),
    quoteToken: toChecksumAddress(order.quoteToken),
    side: order.side === "BUY" ? 0 : 1,
    amount: order.amount,
    limitPrice: order.limitPrice,
    orderNonce: nonceVal,
    expiryBlock: BigInt(order.expiryBlock),
    epochId: effectiveEpoch,
    sigType: order.sigType === "MLDSA44" ? 2 : order.sigType === "MLDSA" ? 1 : 0
  };

  return ethers.TypedDataEncoder.hash(domain, EIP712_ORDER_TYPES, values);
}

/**
 * Computes the canonical ML-DSA message digest for post-quantum signing:
 * \x19OreVeil Order:\n32 + EIP712Digest
 */
export function computePqOrderDigest(eip712DigestHex: string): Uint8Array {
  const cleanDigest = eip712DigestHex.replace("0x", "");
  const prefix = Buffer.from("\x19OreVeil Order:\n32", "utf8");
  const digestBytes = Buffer.from(cleanDigest, "hex");
  const combined = Buffer.concat([prefix, digestBytes]);
  const hash = crypto.createHash("sha256").update(combined).digest();
  return new Uint8Array(hash);
}

/**
 * Signs an order using classical ECDSA (EIP-712 secp256k1).
 * Returns a 65-byte hex signature.
 */
export async function signOrderEIP712(
  order: OrderParams,
  signer: ethers.Signer,
  chainId = DEFAULT_CHAIN_ID,
  verifyingContract = DEFAULT_SETTLER_ADDRESS
): Promise<AuthenticatedOrder> {
  if (order.orderNonce === undefined && order.nonce === undefined) {
    throw new Error("signOrderEIP712: orderNonce is required and cannot be omitted");
  }
  const nonceVal = BigInt(order.orderNonce ?? order.nonce!);
  if (nonceVal < 0n) {
    throw new Error(`signOrderEIP712: orderNonce cannot be negative, got ${nonceVal}`);
  }
  if (
    order.expiryBlock === undefined ||
    order.expiryBlock === null ||
    (typeof order.expiryBlock === "number" && (!Number.isSafeInteger(order.expiryBlock) || order.expiryBlock <= 0)) ||
    (typeof order.expiryBlock === "bigint" && (order.expiryBlock <= 0n || order.expiryBlock > 0xffffffffffffffffn))
  ) {
    throw new Error(`signOrderEIP712: expiryBlock must be a positive integer block number, got ${order.expiryBlock}`);
  }
  const expiryBig = BigInt(order.expiryBlock);
  if (expiryBig <= 0n || expiryBig > 0xffffffffffffffffn) {
    throw new Error(`signOrderEIP712: expiryBlock out of uint64 bounds, got ${order.expiryBlock}`);
  }
  const effectiveEpoch = BigInt(order.epochId ?? 0);
  if (effectiveEpoch < 0n) {
    throw new Error(`signOrderEIP712: epochId cannot be negative, got ${effectiveEpoch}`);
  }

  const domain = getOrderEip712Domain(chainId, verifyingContract);
  const values = {
    trader: toChecksumAddress(order.trader),
    baseToken: toChecksumAddress(order.baseToken),
    quoteToken: toChecksumAddress(order.quoteToken),
    side: order.side === "BUY" ? 0 : 1,
    amount: order.amount,
    limitPrice: order.limitPrice,
    orderNonce: nonceVal,
    expiryBlock: BigInt(order.expiryBlock),
    epochId: effectiveEpoch,
    sigType: 0
  };

  const signature = await signer.signTypedData(domain, EIP712_ORDER_TYPES, values);

  return {
    ...order,
    sigType: "ECDSA",
    signature
  };
}

/**
 * Signs an order using NIST FIPS 204 (ML-DSA-87 / Dilithium-5).
 * Returns a 4,627-byte hex signature.
 */
export function signOrderMLDSA(
  order: OrderParams,
  mldsaSecretKey: Uint8Array,
  chainId = DEFAULT_CHAIN_ID,
  verifyingContract = DEFAULT_SETTLER_ADDRESS
): AuthenticatedOrder {
  if (mldsaSecretKey.length !== ML_DSA_87_SECRET_KEY_LENGTH) {
    throw new Error(
      `signOrderMLDSA: invalid ML-DSA secret key length: expected ${ML_DSA_87_SECRET_KEY_LENGTH}, got ${mldsaSecretKey.length}`
    );
  }

  const orderWithSigType: OrderParams = { ...order, sigType: "MLDSA" };
  const eip712Digest = computeOrderDigest(orderWithSigType, chainId, verifyingContract);
  const pqDigest = computePqOrderDigest(eip712Digest);
  const signatureBytes = pqSign(mldsaSecretKey, pqDigest);

  return {
    ...orderWithSigType,
    sigType: "MLDSA",
    signature: "0x" + Buffer.from(signatureBytes).toString("hex")
  };
}

/**
 * Derives the canonical 20-byte `qledger-v1` L2 account address from a 1,312-byte ML-DSA-44 public key.
 */
export function deriveL2AddressFromMLDSA44(publicKey: Uint8Array): string {
  if (publicKey.length !== ML_DSA_44_PUBLIC_KEY_LENGTH) {
    throw new Error(
      `deriveL2AddressFromMLDSA44: invalid ML-DSA-44 public key length: expected ${ML_DSA_44_PUBLIC_KEY_LENGTH}, got ${publicKey.length}`
    );
  }
  const addrDigest = ethers.keccak256(
    ethers.concat([ethers.toUtf8Bytes(`${QLEDGER_V1_DOMAIN}:ml-dsa-44:`), publicKey])
  );
  return ethers.getAddress("0x" + addrDigest.slice(-40));
}

/**
 * Generates an L2 account bound to a NIST FIPS 204 ML-DSA-44 keypair (qledger-v1 profile).
 * Derives a deterministic 20-byte EVM-compatible account address from keccak256("qledger-v1:ml-dsa-44:" || publicKey).
 */
export function generateL2AccountMLDSA44(seed?: Uint8Array): L2MlDsa44Account {
  const kp = seed ? ml_dsa44.keygen(seed) : ml_dsa44.keygen();
  const publicKeyHash = ethers.keccak256(kp.publicKey);
  const address = deriveL2AddressFromMLDSA44(kp.publicKey);
  return {
    address,
    publicKey: kp.publicKey,
    secretKey: kp.secretKey,
    publicKeyHash
  };
}

/**
 * Computes domain-separated L2 order signing bytes for ML-DSA-44 (`qledger-v1`).
 */
export function computeQledgerV1OrderDigest(
  eip712Digest: string,
  domain: string = QLEDGER_V1_DOMAIN
): Uint8Array {
  return ethers.getBytes(
    ethers.solidityPackedKeccak256(
      ["string", "bytes32"],
      [`${domain}:OREVEIL_L2_ORDER_MLDSA44:`, eip712Digest]
    )
  );
}

/**
 * Signs an L2 order using NIST FIPS 204 ML-DSA-44 (`qledger-v1` domain separation).
 * Preserves ML-DSA-87 strictly for L1 operator batch anchoring and ML-KEM-1024 for order sealing.
 */
export function signOrderMLDSA44(
  order: OrderParams,
  mldsa44SecretKey: Uint8Array,
  chainId = DEFAULT_CHAIN_ID,
  verifyingContract = DEFAULT_SETTLER_ADDRESS,
  domain: string = QLEDGER_V1_DOMAIN
): AuthenticatedOrder {
  if (mldsa44SecretKey.length !== ML_DSA_44_SECRET_KEY_LENGTH) {
    throw new Error(
      `signOrderMLDSA44: invalid ML-DSA-44 secret key length: expected ${ML_DSA_44_SECRET_KEY_LENGTH}, got ${mldsa44SecretKey.length}`
    );
  }

  const orderWithSigType: OrderParams = { ...order, sigType: "MLDSA44" };
  const eip712Digest = computeOrderDigest(orderWithSigType, chainId, verifyingContract);
  const pqDigest = computeQledgerV1OrderDigest(eip712Digest, domain);
  const signatureBytes = ml_dsa44.sign(pqDigest, mldsa44SecretKey);

  return {
    ...orderWithSigType,
    sigType: "MLDSA44",
    signature: "0x" + Buffer.from(signatureBytes).toString("hex")
  };
}

/**
 * Verifies that the order's signature matches order.trader.
 */
export function verifyOrderSignature(
  order: AuthenticatedOrder,
  chainId = DEFAULT_CHAIN_ID,
  verifyingContract = DEFAULT_SETTLER_ADDRESS,
  traderMldsaPubKey?: Uint8Array
): boolean {
  if (!order.signature) return false;

  const orderWithSigType: OrderParams = {
    ...order,
    orderNonce: order.orderNonce ?? order.nonce ?? 0
  };

  if (order.sigType === "ECDSA") {
    const domain = getOrderEip712Domain(chainId, verifyingContract);
    const values = {
      trader: toChecksumAddress(order.trader),
      baseToken: toChecksumAddress(order.baseToken),
      quoteToken: toChecksumAddress(order.quoteToken),
      side: order.side === "BUY" ? 0 : 1,
      amount: order.amount,
      limitPrice: order.limitPrice,
      orderNonce: BigInt(orderWithSigType.orderNonce ?? order.nonce ?? 0),
      expiryBlock: BigInt(order.expiryBlock ?? 0),
      epochId: BigInt(order.epochId ?? 0),
      sigType: 0
    };

    try {
      const recovered = ethers.verifyTypedData(domain, EIP712_ORDER_TYPES, values, order.signature);
      return recovered.toLowerCase() === order.trader.toLowerCase();
    } catch {
      return false;
    }
  } else if (order.sigType === "MLDSA") {
    if (!traderMldsaPubKey) {
      throw new Error("verifyOrderSignature: traderMldsaPubKey required to verify ML-DSA-87 signature");
    }
    if (traderMldsaPubKey.length !== ML_DSA_87_PUBLIC_KEY_LENGTH) {
      return false;
    }

    try {
      const eip712Digest = computeOrderDigest({ ...orderWithSigType, sigType: "MLDSA" }, chainId, verifyingContract);
      const pqDigest = computePqOrderDigest(eip712Digest);
      const sigBytes = Buffer.from(order.signature.replace("0x", ""), "hex");
      if (sigBytes.length !== ML_DSA_87_SIGNATURE_LENGTH) return false;

      return pqVerify(traderMldsaPubKey, pqDigest, new Uint8Array(sigBytes));
    } catch {
      return false;
    }
  } else if (order.sigType === "MLDSA44") {
    if (!traderMldsaPubKey) {
      throw new Error("verifyOrderSignature: traderMldsaPubKey required to verify ML-DSA-44 signature");
    }
    if (traderMldsaPubKey.length !== ML_DSA_44_PUBLIC_KEY_LENGTH) {
      return false;
    }

    try {
      const derivedTrader = deriveL2AddressFromMLDSA44(traderMldsaPubKey);
      if (derivedTrader.toLowerCase() !== toChecksumAddress(order.trader).toLowerCase()) {
        return false;
      }
      const eip712Digest = computeOrderDigest({ ...orderWithSigType, sigType: "MLDSA44" }, chainId, verifyingContract);
      const pqDigest = computeQledgerV1OrderDigest(eip712Digest);
      const sigBytes = Buffer.from(order.signature.replace("0x", ""), "hex");
      if (sigBytes.length !== ML_DSA_44_SIGNATURE_LENGTH) return false;

      return ml_dsa44.verify(new Uint8Array(sigBytes), pqDigest, traderMldsaPubKey);
    } catch {
      return false;
    }
  }

  return false;
}

/**
 * Computes domain-separated Additional Authenticated Data (AAD) for AES-256-GCM.
 */
export function computeEnvelopeAad(
  protocolVersion: string,
  chainId: number,
  epochId: number,
  settlerAddress: string,
  kemKeyFingerprint: string
): Buffer {
  return Buffer.from(
    `${protocolVersion}:${chainId}:${epochId}:${settlerAddress.toLowerCase()}:${kemKeyFingerprint.toLowerCase()}`,
    "utf8"
  );
}

function sealRawPayloadInternal(
  payload: Buffer,
  sequencerKemPubKey: Uint8Array,
  epochId: number,
  chainId = DEFAULT_CHAIN_ID,
  settlerAddress = DEFAULT_SETTLER_ADDRESS
): SealedOrderEnvelope {
  validateKemPublicKey(sequencerKemPubKey, KEM_ALGORITHM_ML_KEM_1024);

  const { cipherText: kemCiphertext, sharedSecret } = ml_kem1024.encapsulate(sequencerKemPubKey);
  const kemKeyFingerprint = ethers.keccak256(sequencerKemPubKey);

  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", Buffer.from(sharedSecret), iv);
  const aad = computeEnvelopeAad(PROTOCOL_VERSION, chainId, epochId, settlerAddress, kemKeyFingerprint);
  cipher.setAAD(aad);

  const encrypted = Buffer.concat([cipher.update(payload), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return {
    protocolVersion: PROTOCOL_VERSION,
    chainId,
    settlerAddress: ethers.getAddress(settlerAddress),
    epochId,
    kemCiphertext: "0x" + Buffer.from(kemCiphertext).toString("hex"),
    kemKeyFingerprint,
    iv: "0x" + iv.toString("hex"),
    authTag: "0x" + authTag.toString("hex"),
    encryptedPayload: "0x" + encrypted.toString("hex")
  };
}


/**
 * Client-Side Order Sealing (Production Path).
 * Enforces MANDATORY KEM verification provenance, context freshness, and trader authentication.
 *
 * CRITICAL SECURITY INVARIANT:
 * Raw public keys and caller-controlled hashes are STRICTLY PROHIBITED in production sealing.
 * Callers MUST provide an authentic, fresh VerifiedKemContext created via createVerifiedKemContext()
 * or resolveVerifiedKemContext(). Context freshness is mandatory and enforced on every sealing call.
 */
export function sealOrder(
  order: OrderParams,
  kemContext: VerifiedKemContext,
  epochId: number,
  chainId = DEFAULT_CHAIN_ID,
  settlerAddress = DEFAULT_SETTLER_ADDRESS
): SealedOrderEnvelope {
  // 1. Mandatory Runtime Provenance Verification Gate
  if (!isVerifiedKemContext(kemContext)) {
    throw new Error(
      "sealOrder: invalid VerifiedKemContext: orders can only be sealed using an authentic context created via createVerifiedKemContext() or resolveVerifiedKemContext(). Raw public keys, unverified objects, and caller-supplied hashes are strictly rejected."
    );
  }

  // 2. Mandatory Rotation Pause Check
  if (kemContext.isRotationPaused) {
    throw new Error("sealOrder: order intake is paused during active KEM key rotation");
  }

  // 3. Mandatory Freshness Verification Gate (Short-lived, explicitly defined freshness policy)
  kemContext.assertFresh();

  // 4. Re-verify cryptographic binding against committed contract hash using immutable internal key
  const internalPubKey = kemContext._getInternalPublicKey(INTERNAL_FACTORY_TOKEN);
  validateKemPublicKey(internalPubKey, KEM_ALGORITHM_ML_KEM_1024);
  verifyKemFingerprintAgainstSettler(internalPubKey, kemContext.contractKemKeyHash);

  // 5. Mandatory Input Validation
  if (!order.trader) throw new Error("sealOrder: trader address is required");
  if (!order.baseToken) throw new Error("sealOrder: baseToken is required");
  if (!order.quoteToken) throw new Error("sealOrder: quoteToken is required");
  if (order.side !== "BUY" && order.side !== "SELL") {
    throw new Error(`sealOrder: invalid side ${order.side}, expected BUY or SELL`);
  }
  if (order.amount <= 0n) throw new Error("sealOrder: amount must be greater than zero");
  if (order.limitPrice <= 0n) throw new Error("sealOrder: limitPrice must be greater than zero");

  if (order.orderNonce === undefined && order.nonce === undefined) {
    throw new Error("sealOrder: orderNonce is required and cannot be omitted");
  }
  const nonceVal = BigInt(order.orderNonce ?? order.nonce!);
  if (nonceVal < 0n || nonceVal > 0xffffffffffffffffn) {
    throw new Error(`sealOrder: orderNonce must be a non-negative integer within 64-bit bounds [0, 2^64-1], got ${nonceVal}`);
  }
  if (
    order.expiryBlock === undefined ||
    order.expiryBlock === null ||
    (typeof order.expiryBlock !== "number" && typeof order.expiryBlock !== "bigint") ||
    (typeof order.expiryBlock === "number" && (!Number.isSafeInteger(order.expiryBlock) || order.expiryBlock <= 0)) ||
    (typeof order.expiryBlock === "bigint" && (order.expiryBlock <= 0n || order.expiryBlock > 0xffffffffffffffffn))
  ) {
    throw new Error(`sealOrder: expiryBlock must be a positive integer block number, got ${order.expiryBlock}`);
  }
  if (epochId === undefined || epochId < 0 || !Number.isSafeInteger(Number(epochId))) {
    throw new Error(`sealOrder: epochId must be a non-negative integer, got ${epochId}`);
  }

  // 6. MANDATORY AUTHENTICATION ENFORCEMENT
  if (!order.signature || !order.sigType) {
    throw new Error("sealOrder: order must be authenticated with signature and sigType before sealing");
  }

  // 7. Consume context if single-use policy is active
  kemContext._consume(INTERNAL_FACTORY_TOKEN);

  // 8. Serialize authenticated order
  const payloadObj = {
    trader: toChecksumAddress(order.trader),
    baseToken: toChecksumAddress(order.baseToken),
    quoteToken: toChecksumAddress(order.quoteToken),
    side: order.side,
    amount: order.amount.toString(),
    limitPrice: order.limitPrice.toString(),
    orderNonce: nonceVal.toString(),
    expiryBlock: typeof order.expiryBlock === "bigint" ? order.expiryBlock.toString() : Number(order.expiryBlock),
    epochId: Number(epochId),
    sigType: order.sigType,
    signature: order.signature
  };

  const serialized = Buffer.from(JSON.stringify(payloadObj), "utf8");

  // 9. Seal via KEM-1024 + AES-256-GCM using internal primitive
  return sealRawPayloadInternal(serialized, internalPubKey, epochId, chainId, settlerAddress);
}

/**
 * Sequencer-Side Multi-Step Ingestion & Decapsulation (Production Path):
 * - Gate 0: Enforce domain binding (protocolVersion, expectedChainId, expectedSettlerAddress, expectedEpochId) prior to decryption.
 * - Gate 1: Decapsulate ML-KEM-1024 shared secret and decrypt AES-256-GCM.
 * - Gate 2: Parse order into structured typed fields and validate inner/outer epoch consistency.
 * - Gate 3: Verify trader signature (Mandatory in production).
 * Note: Persistent nonce uniqueness & replay prevention live in stateful CanonicalOrderInbox.
 */
export function unsealOrder(
  envelope: SealedOrderEnvelope,
  sequencerKemSecretKeyOrRing: Uint8Array | SequencerKemKeyRing,
  options?: {
    skipSignatureVerification?: boolean;
    traderMldsaPubKey?: Uint8Array;
    expectedProtocolVersion?: string;
    expectedChainId?: number;
    expectedSettlerAddress?: string;
    expectedEpochId?: number;
    requirePqOrderAuth?: boolean;
  }
): AuthenticatedOrder {
  const expectedProtocolVersion = options?.expectedProtocolVersion ?? PROTOCOL_VERSION;
  if (
    typeof envelope.protocolVersion !== "string" ||
    envelope.protocolVersion !== expectedProtocolVersion
  ) {
    throw new Error(
      `unsealOrder: protocolVersion mismatch (expected ${expectedProtocolVersion}, got ${String(envelope.protocolVersion)})`
    );
  }

  if (options?.expectedChainId !== undefined) {
    if (!Number.isInteger(options.expectedChainId) || options.expectedChainId <= 0) {
      throw new Error(`unsealOrder: invalid expectedChainId ${options.expectedChainId}`);
    }
    if (envelope.chainId !== options.expectedChainId) {
      throw new Error(
        `unsealOrder: chainId mismatch (expected ${options.expectedChainId}, got ${envelope.chainId})`
      );
    }
  }

  if (options?.expectedEpochId !== undefined) {
    if (!Number.isSafeInteger(options.expectedEpochId) || options.expectedEpochId < 0) {
      throw new Error(`unsealOrder: invalid expectedEpochId ${options.expectedEpochId}`);
    }
    if (!Number.isSafeInteger(Number(envelope.epochId)) || Number(envelope.epochId) !== options.expectedEpochId) {
      throw new Error(
        `unsealOrder: epochId mismatch (expected ${options.expectedEpochId}, got ${envelope.epochId})`
      );
    }
  }

  let effectiveSettler = envelope.settlerAddress ?? DEFAULT_SETTLER_ADDRESS;
  if (options?.expectedSettlerAddress !== undefined) {
    if (
      !options.expectedSettlerAddress ||
      !ethers.isAddress(options.expectedSettlerAddress) ||
      ethers.getAddress(options.expectedSettlerAddress) === ethers.ZeroAddress
    ) {
      throw new Error(
        `unsealOrder: invalid expectedSettlerAddress "${options.expectedSettlerAddress}"`
      );
    }
    const expectedNorm = ethers.getAddress(options.expectedSettlerAddress);
    if (!envelope.settlerAddress || !ethers.isAddress(envelope.settlerAddress)) {
      throw new Error(
        `unsealOrder: envelope missing valid settlerAddress required by expectedSettlerAddress (${expectedNorm})`
      );
    }
    const actualNorm = ethers.getAddress(envelope.settlerAddress);
    if (actualNorm !== expectedNorm) {
      throw new Error(
        `unsealOrder: settlerAddress mismatch (expected ${expectedNorm}, got ${actualNorm})`
      );
    }
    effectiveSettler = expectedNorm;
  } else if (envelope.settlerAddress && ethers.isAddress(envelope.settlerAddress)) {
    effectiveSettler = ethers.getAddress(envelope.settlerAddress);
  }

  let sequencerKemSecretKey: Uint8Array;
  if (sequencerKemSecretKeyOrRing instanceof SequencerKemKeyRing) {
    sequencerKemSecretKey = sequencerKemSecretKeyOrRing.getSecretKeyForEnvelope(envelope);
  } else {
    sequencerKemSecretKey = sequencerKemSecretKeyOrRing;
  }
  if (sequencerKemSecretKey.length !== ML_KEM_1024_SECRET_KEY_SIZE) {
    throw new Error(
      `unsealOrder: invalid secret key size: expected ${ML_KEM_1024_SECRET_KEY_SIZE}, got ${sequencerKemSecretKey.length}`
    );
  }

  // Gate 1: Parse and Decapsulate
  const kemCipherBytes = Buffer.from(envelope.kemCiphertext.replace("0x", ""), "hex");
  if (kemCipherBytes.length !== ML_KEM_1024_CIPHERTEXT_SIZE) {
    throw new Error(
      `unsealOrder: invalid KEM ciphertext length: expected ${ML_KEM_1024_CIPHERTEXT_SIZE}, got ${kemCipherBytes.length}`
    );
  }

  const iv = Buffer.from(envelope.iv.replace("0x", ""), "hex");
  if (iv.length !== 12) {
    throw new Error(`unsealOrder: invalid IV length: expected 12 bytes, got ${iv.length}`);
  }

  const authTag = Buffer.from(envelope.authTag.replace("0x", ""), "hex");
  if (authTag.length !== 16) {
    throw new Error(`unsealOrder: invalid authTag length: expected 16 bytes, got ${authTag.length}`);
  }

  const encryptedBytes = Buffer.from(envelope.encryptedPayload.replace("0x", ""), "hex");

  // Decapsulate shared secret
  const sharedSecret = ml_kem1024.decapsulate(new Uint8Array(kemCipherBytes), sequencerKemSecretKey);

  // Decrypt AES-256-GCM with AAD validation
  const decipher = crypto.createDecipheriv("aes-256-gcm", Buffer.from(sharedSecret), iv);
  const aad = computeEnvelopeAad(
    expectedProtocolVersion,
    envelope.chainId,
    envelope.epochId,
    effectiveSettler,
    envelope.kemKeyFingerprint ?? ethers.ZeroHash
  );
  decipher.setAAD(aad);
  decipher.setAuthTag(authTag);

  let decryptedStr: string;
  try {
    decryptedStr = Buffer.concat([decipher.update(encryptedBytes), decipher.final()]).toString("utf8");
  } catch (err: any) {
    throw new Error(`unsealOrder: authentication decryption failed (tampered ciphertext or invalid key): ${err.message}`);
  }

  // Gate 2: Parse typed order
  const parsed = JSON.parse(decryptedStr);
  const order: AuthenticatedOrder = {
    trader: toChecksumAddress(parsed.trader),
    baseToken: toChecksumAddress(parsed.baseToken),
    quoteToken: toChecksumAddress(parsed.quoteToken),
    side: parsed.side as OrderSide,
    amount: BigInt(parsed.amount),
    limitPrice: BigInt(parsed.limitPrice),
    orderNonce: BigInt(parsed.orderNonce ?? parsed.nonce ?? 0),
    nonce: BigInt(parsed.orderNonce ?? parsed.nonce ?? 0),
    expiryBlock: BigInt(parsed.expiryBlock) <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(parsed.expiryBlock) : BigInt(parsed.expiryBlock),
    epochId: Number(parsed.epochId),
    sigType: parsed.sigType as SignatureType,
    signature: parsed.signature
  };

  if (envelope.epochId !== undefined && order.epochId !== Number(envelope.epochId)) {
    throw new Error(
      `unsealOrder: epochId mismatch between envelope (${envelope.epochId}) and decrypted order (${order.epochId})`
    );
  }
  if (options?.expectedEpochId !== undefined && order.epochId !== options.expectedEpochId) {
    throw new Error(
      `unsealOrder: decrypted order epochId mismatch (expected ${options.expectedEpochId}, got ${order.epochId})`
    );
  }

  // Gate 3: Signature Authentication Check
  if (!options?.skipSignatureVerification) {
    if (!order.signature || !order.sigType) {
      throw new Error("unsealOrder: rejected unauthenticated order (missing signature)");
    }
    if (options?.requirePqOrderAuth && order.sigType === "ECDSA") {
      throw new Error("unsealOrder: rejected classical ECDSA order under requirePqOrderAuth policy");
    }

    const isValid = verifyOrderSignature(
      order,
      envelope.chainId,
      effectiveSettler,
      options?.traderMldsaPubKey
    );

    if (!isValid) {
      throw new Error(`unsealOrder: order signature verification failed for trader ${order.trader}`);
    }
  }

  return order;
}

/**
 * Backward compatibility alias for legacy callers.
 */
export const decapsulateAndDecryptOrder = unsealOrder;
