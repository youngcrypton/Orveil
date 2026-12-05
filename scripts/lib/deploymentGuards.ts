import { ethers } from "ethers";
import * as fs from "fs";
import * as path from "path";

export const V1_DEPLOYMENT_FILENAME = "diana.json";
export const V2_DEPLOYMENT_FILENAME = "diana-v2.json";
export const REQUIRED_BOND_WEI = 10_000_000_000_000_000_000n; // 10.0 QOR
export const EXPECTED_V2_CHALLENGE_WINDOW = 600n; // 600 seconds (explicitly set pre-registration)
export const EXPECTED_V2_LIVENESS_TIMEOUT = 3600n; // 3600 seconds
export const PQC_STATUS_PRECOMPILE = "0x0000000000000000000000000000000000000a02";
export const LOCAL_HARDHAT_CHAIN_ID = 31337n;

/**
 * Enforces that local-only Hardhat deployment scripts never run against non-31337 chains.
 */
export function assertLocalHardhatChainId(chainId: bigint | number): void {
  const actual = BigInt(chainId);
  if (actual !== LOCAL_HARDHAT_CHAIN_ID) {
    throw new Error(
      `deploy-local.ts is strictly restricted to local Hardhat EVM (chainId 31337); refusing chainId ${actual.toString()}.`
    );
  }
}
export const APPROVED_DEPLOYER_ADDRESS = "0x7DE7d6CC73002f44A76334392555C9A4dDc0B561";

/**
 * Enforces that the active deployment signer strictly matches the approved deployer address (case-insensitive).
 * Fails closed on missing/invalid/zero addresses.
 */
export function assertApprovedDeployer(
  signerAddress: string | undefined | null,
  approvedAddress: string | undefined | null = APPROVED_DEPLOYER_ADDRESS
): string {
  if (!approvedAddress || typeof approvedAddress !== "string" || approvedAddress.trim() === "") {
    throw new Error("Approved deployer address configuration is missing or empty.");
  }
  const trimmedApproved = approvedAddress.trim();
  if (!ethers.isAddress(trimmedApproved) || ethers.getAddress(trimmedApproved) === ethers.ZeroAddress) {
    throw new Error(`Invalid approved deployer address: ${trimmedApproved}`);
  }
  if (!signerAddress || typeof signerAddress !== "string" || signerAddress.trim() === "") {
    throw new Error("Active deployer signer address is missing.");
  }
  const trimmedSigner = signerAddress.trim();
  if (!ethers.isAddress(trimmedSigner) || ethers.getAddress(trimmedSigner) === ethers.ZeroAddress) {
    throw new Error(`Invalid active deployer signer address: ${trimmedSigner}`);
  }
  if (trimmedSigner.toLowerCase() !== trimmedApproved.toLowerCase()) {
    throw new Error(
      `Unauthorized deployer signer ${ethers.getAddress(trimmedSigner)}: expected approved deployer ${ethers.getAddress(trimmedApproved)}`
    );
  }
  return ethers.getAddress(trimmedSigner);
}

/**
 * Resolves expected post-deployment addresses with explicit EXPECTED_* precedence and fallback to OREVEIL_*.
 * Rejects invalid or zero addresses; reports skipped flags when neither variable is set.
 */
export function resolveExpectedVerifyAddresses(env: Record<string, string | undefined>): {
  expectedFeeVault?: string;
  expectedRefundAddress?: string;
  feeVaultSource: "OREVEIL_EXPECTED_FEE_VAULT" | "OREVEIL_FEE_VAULT" | "NONE";
  refundAddressSource: "OREVEIL_EXPECTED_REFUND_ADDRESS" | "OREVEIL_REFUND_ADDRESS" | "NONE";
  skippedWarnings: string[];
} {
  const skippedWarnings: string[] = [];

  const rawExpectedFv = env.OREVEIL_EXPECTED_FEE_VAULT?.trim();
  const rawFallbackFv = env.OREVEIL_FEE_VAULT?.trim();
  let expectedFeeVault: string | undefined;
  let feeVaultSource: "OREVEIL_EXPECTED_FEE_VAULT" | "OREVEIL_FEE_VAULT" | "NONE" = "NONE";
  if (rawExpectedFv) {
    if (!ethers.isAddress(rawExpectedFv) || ethers.getAddress(rawExpectedFv) === ethers.ZeroAddress) {
      throw new Error(`Invalid OREVEIL_EXPECTED_FEE_VAULT address: ${rawExpectedFv}`);
    }
    expectedFeeVault = ethers.getAddress(rawExpectedFv);
    feeVaultSource = "OREVEIL_EXPECTED_FEE_VAULT";
  } else if (rawFallbackFv) {
    if (!ethers.isAddress(rawFallbackFv) || ethers.getAddress(rawFallbackFv) === ethers.ZeroAddress) {
      throw new Error(`Invalid OREVEIL_FEE_VAULT fallback address: ${rawFallbackFv}`);
    }
    expectedFeeVault = ethers.getAddress(rawFallbackFv);
    feeVaultSource = "OREVEIL_FEE_VAULT";
  } else {
    skippedWarnings.push(
      "Expected feeVault comparison skipped: neither OREVEIL_EXPECTED_FEE_VAULT nor OREVEIL_FEE_VAULT is set"
    );
  }

  const rawExpectedRf = env.OREVEIL_EXPECTED_REFUND_ADDRESS?.trim();
  const rawFallbackRf = env.OREVEIL_REFUND_ADDRESS?.trim();
  let expectedRefundAddress: string | undefined;
  let refundAddressSource: "OREVEIL_EXPECTED_REFUND_ADDRESS" | "OREVEIL_REFUND_ADDRESS" | "NONE" = "NONE";
  if (rawExpectedRf) {
    if (!ethers.isAddress(rawExpectedRf) || ethers.getAddress(rawExpectedRf) === ethers.ZeroAddress) {
      throw new Error(`Invalid OREVEIL_EXPECTED_REFUND_ADDRESS address: ${rawExpectedRf}`);
    }
    expectedRefundAddress = ethers.getAddress(rawExpectedRf);
    refundAddressSource = "OREVEIL_EXPECTED_REFUND_ADDRESS";
  } else if (rawFallbackRf) {
    if (!ethers.isAddress(rawFallbackRf) || ethers.getAddress(rawFallbackRf) === ethers.ZeroAddress) {
      throw new Error(`Invalid OREVEIL_REFUND_ADDRESS fallback address: ${rawFallbackRf}`);
    }
    expectedRefundAddress = ethers.getAddress(rawFallbackRf);
    refundAddressSource = "OREVEIL_REFUND_ADDRESS";
  } else {
    skippedWarnings.push(
      "Expected refundAddress comparison skipped: neither OREVEIL_EXPECTED_REFUND_ADDRESS nor OREVEIL_REFUND_ADDRESS is set"
    );
  }

  return {
    expectedFeeVault,
    expectedRefundAddress,
    feeVaultSource,
    refundAddressSource,
    skippedWarnings
  };
}

export interface V2DeploymentArtifact {
  protocolVersion: "V2";
  network: string;
  chainId: number;
  contractAddress: string;
  deploymentTxHash: string;
  deployerAddress: string;
  blockNumber: number | null;
  gasUsed: string | null;
  timestamp: string;
  explorerUrl: string;
}

export interface VerificationCheck {
  name: string;
  passed: boolean;
  details: string;
}

export interface BytecodeOffsetRange {
  start: number;
  length: number;
}

export type ArtifactImmutableReferences = Record<string, BytecodeOffsetRange[]>;
export type ArtifactLinkReferences = Record<string, Record<string, BytecodeOffsetRange[]>>;
export type ImmutableExpectedValue = Uint8Array | string | bigint | boolean;

export interface SolidityMetadataParseResult {
  valid: boolean;
  executableBytecode?: Uint8Array;
  metadataBytes?: Uint8Array;
  metadataRawHex?: string;
  keys?: string[];
  solcVersion?: string;
  error?: string;
}

export interface BytecodeCompareResult {
  passed: boolean;
  executableMatched: boolean;
  metadataMatched: boolean;
  actualTotalBytes: number;
  expectedTotalBytes: number;
  actualExecutableBytes?: number;
  expectedExecutableBytes?: number;
  verifiedImmutableSlots: number;
  verifiedLibrarySlots: number;
  actualSolcVersion?: string;
  expectedSolcVersion?: string;
  details: string;
}

export interface PostDeploymentVerifyOptions {
  provider: ethers.Provider;
  contractAddress: string;
  expectedChainId?: number;
  expectedDeployedBytecode?: string;
  expectedImmutableReferences?: ArtifactImmutableReferences;
  expectedImmutableValues?: Record<string, ImmutableExpectedValue>;
  expectedLinkReferences?: ArtifactLinkReferences;
  expectedLibraryAddresses?: Record<string, string>;
  strictMetadata?: boolean;
  expectedOwner?: string;
  expectedFeeVault?: string;
  expectedChallengeWindow?: bigint;
  expectedLivenessTimeout?: bigint;
  expectedSequencerAddress?: string;
  expectedRefundAddress?: string;
  expectedDsaKeyHash?: string;
  expectedKemKeyHash?: string;
  expectedBondWei?: bigint;
  requireActiveSequencer?: boolean;
  checkPqcPrecompile?: boolean;
}

export interface PostDeploymentVerifyReport {
  status: "PASSED" | "FAILED";
  chainId: number;
  contractAddress: string;
  checks: VerificationCheck[];
}

const SETTLER_READ_ABI = [
  "function owner() external view returns (address)",
  "function trustedFeeVault() external view returns (address)",
  "function challengeWindow() external view returns (uint256)",
  "function livenessTimeout() external view returns (uint256)",
  "function sequencerStatus() external view returns (uint8)",
  "function sequencerAddress() external view returns (address)",
  "function sequencerRefundAddress() external view returns (address)",
  "function sequencerPublicKey() external view returns (bytes)",
  "function sequencerKemKeyHash() external view returns (bytes32)",
  "function sequencerBond() external view returns (uint256)",
  "function rotationPending() external view returns (bool)"
];

const PQC_STATUS_ABI = [
  "function pqcKeyStatus(address addr) external view returns (bool registered, uint8 algorithmId, bytes pubkey, bool possessionProven)"
];

/**
 * Guards against duplicate V2 deployments and accidental overwrites of deployments/diana-v2.json.
 * Never touches historical V1 deployments/diana.json.
 */
export function assertNoExistingV2Deployment(deploymentsDir: string): string {
  const artifactPath = path.join(deploymentsDir, V2_DEPLOYMENT_FILENAME);
  if (fs.existsSync(artifactPath)) {
    let summary = "";
    try {
      const existing = JSON.parse(fs.readFileSync(artifactPath, "utf8"));
      if (existing?.contractAddress || existing?.deploymentTxHash) {
        summary = ` (existing contractAddress=${existing.contractAddress ?? "unknown"}, tx=${existing.deploymentTxHash ?? "unknown"})`;
      }
    } catch {
      summary = " (existing file is non-JSON or unreadable)";
    }
    throw new Error(
      `Duplicate deployment blocked: V2 deployment record already exists at ${artifactPath}${summary}. ` +
      `Refusing to deploy a second V2 contract or overwrite existing metadata (historical ${V1_DEPLOYMENT_FILENAME} is untouched). ` +
      `Operator action: run read-only verification against the existing contract (npx ts-node scripts/verify-settler-v2.ts), ` +
      `or manually archive/move ${V2_DEPLOYMENT_FILENAME} to a backup path if intentionally deploying a new V2 instance.`
    );
  }
  return artifactPath;
}

/**
 * Persists deployments/diana-v2.json atomically (flag: "wx") only after confirming receiptStatus === 1.
 */
export function writeV2DeploymentArtifact(
  deploymentsDir: string,
  artifact: V2DeploymentArtifact,
  receiptStatus: number | null | undefined
): string {
  if (receiptStatus !== 1) {
    throw new Error(
      `Deployment metadata write aborted: transaction receipt status is ${String(receiptStatus)} (expected 1).`
    );
  }
  const artifactPath = assertNoExistingV2Deployment(deploymentsDir);
  if (!fs.existsSync(deploymentsDir)) {
    fs.mkdirSync(deploymentsDir, { recursive: true });
  }
  fs.writeFileSync(artifactPath, JSON.stringify(artifact, null, 2), {
    encoding: "utf8",
    flag: "wx"
  });
  return artifactPath;
}

function readCborHeader(buf: Uint8Array, offset: number): { majorType: number; value: number; nextOffset: number } | null {
  if (offset >= buf.length) return null;
  const initial = buf[offset];
  const majorType = initial >> 5;
  const additional = initial & 0x1f;
  if (additional < 24) {
    return { majorType, value: additional, nextOffset: offset + 1 };
  }
  if (additional === 24) {
    if (offset + 1 >= buf.length) return null;
    return { majorType, value: buf[offset + 1], nextOffset: offset + 2 };
  }
  if (additional === 25) {
    if (offset + 2 >= buf.length) return null;
    return { majorType, value: (buf[offset + 1] << 8) | buf[offset + 2], nextOffset: offset + 3 };
  }
  return null;
}

/**
 * Bounded parser for Solidity runtime CBOR metadata trailers.
 * Supports compiler variations (e.g. non-canonical map key ordering) while failing closed on
 * truncated/oversized trailers, duplicate keys, trailing garbage bytes, or invalid metadata structures.
 */
export function parseSolidityCborMetadata(bytecodeBytes: Uint8Array): SolidityMetadataParseResult {
  const n = bytecodeBytes.length;
  if (n < 4) {
    return { valid: false, error: `Bytecode too short (${n} bytes) for Solidity CBOR metadata trailer` };
  }

  const cborLen = (bytecodeBytes[n - 2] << 8) | bytecodeBytes[n - 1];
  if (cborLen === 0 || cborLen + 2 > n) {
    return {
      valid: false,
      error: `Invalid CBOR trailer length (${cborLen} bytes for ${n}-byte bytecode)`
    };
  }

  const execEnd = n - 2 - cborLen;
  const meta = bytecodeBytes.subarray(execEnd, n - 2);
  const mapHeader = readCborHeader(meta, 0);
  if (!mapHeader || mapHeader.majorType !== 5 || mapHeader.value < 1 || mapHeader.value > 32) {
    return { valid: false, error: "CBOR metadata root is not a bounded definite-length map" };
  }

  let cursor = mapHeader.nextOffset;
  const seenKeys = new Set<string>();
  const keys: string[] = [];
  let solcVersion: string | undefined;

  for (let i = 0; i < mapHeader.value; i++) {
    const keyHeader = readCborHeader(meta, cursor);
    if (!keyHeader || keyHeader.majorType !== 3 || keyHeader.value === 0 || keyHeader.value > 64) {
      return { valid: false, error: `Invalid CBOR metadata map key at offset ${cursor}` };
    }
    const keyStart = keyHeader.nextOffset;
    const keyEnd = keyStart + keyHeader.value;
    if (keyEnd > meta.length) {
      return { valid: false, error: `Truncated CBOR metadata key at offset ${cursor}` };
    }
    const key = Buffer.from(meta.subarray(keyStart, keyEnd)).toString("utf8");
    if (seenKeys.has(key)) {
      return { valid: false, error: `Duplicate CBOR metadata key "${key}"` };
    }
    seenKeys.add(key);
    keys.push(key);
    cursor = keyEnd;

    if (cursor >= meta.length) {
      return { valid: false, error: `Missing CBOR value for key "${key}"` };
    }

    if (key === "experimental") {
      const simpleByte = meta[cursor];
      if (simpleByte !== 0xf4 && simpleByte !== 0xf5) {
        return { valid: false, error: `Invalid CBOR "experimental" boolean byte 0x${simpleByte.toString(16)}` };
      }
      cursor += 1;
      continue;
    }

    const valHeader = readCborHeader(meta, cursor);
    if (!valHeader) {
      return { valid: false, error: `Unsupported or truncated CBOR value for key "${key}" at offset ${cursor}` };
    }

    if (key === "ipfs") {
      if (valHeader.majorType !== 2 || valHeader.value < 32 || valHeader.value > 128) {
        return { valid: false, error: `Invalid CBOR "ipfs" byte string (type=${valHeader.majorType}, len=${valHeader.value})` };
      }
      const end = valHeader.nextOffset + valHeader.value;
      if (end > meta.length) return { valid: false, error: `Truncated CBOR "ipfs" value` };
      cursor = end;
    } else if (key === "bzzr0" || key === "bzzr1") {
      if (valHeader.majorType !== 2 || valHeader.value < 16 || valHeader.value > 128) {
        return { valid: false, error: `Invalid CBOR "${key}" byte string (type=${valHeader.majorType}, len=${valHeader.value})` };
      }
      const end = valHeader.nextOffset + valHeader.value;
      if (end > meta.length) return { valid: false, error: `Truncated CBOR "${key}" value` };
      cursor = end;
    } else if (key === "solc") {
      if ((valHeader.majorType !== 2 && valHeader.majorType !== 3) || valHeader.value < 1 || valHeader.value > 32) {
        return { valid: false, error: `Invalid CBOR "solc" value (type=${valHeader.majorType}, len=${valHeader.value})` };
      }
      const end = valHeader.nextOffset + valHeader.value;
      if (end > meta.length) return { valid: false, error: `Truncated CBOR "solc" value` };
      const solcSlice = meta.subarray(valHeader.nextOffset, end);
      if (valHeader.majorType === 2 && solcSlice.length === 3) {
        solcVersion = `${solcSlice[0]}.${solcSlice[1]}.${solcSlice[2]}`;
      } else if (valHeader.majorType === 3) {
        solcVersion = Buffer.from(solcSlice).toString("utf8");
      } else {
        solcVersion = "0x" + Buffer.from(solcSlice).toString("hex");
      }
      cursor = end;
    } else {
      if (valHeader.majorType === 0 || valHeader.majorType === 1) {
        cursor = valHeader.nextOffset;
      } else if (valHeader.majorType === 2 || valHeader.majorType === 3) {
        if (valHeader.value > 256 || valHeader.nextOffset + valHeader.value > meta.length) {
          return { valid: false, error: `Truncated or oversized CBOR scalar value for "${key}"` };
        }
        cursor = valHeader.nextOffset + valHeader.value;
      } else if (valHeader.majorType === 7 && (meta[cursor] === 0xf4 || meta[cursor] === 0xf5 || meta[cursor] === 0xf6)) {
        cursor += 1;
      } else {
        return { valid: false, error: `Unsupported CBOR value type ${valHeader.majorType} for metadata key "${key}"` };
      }
    }
  }

  if (cursor !== meta.length) {
    return {
      valid: false,
      error: `Unexpected trailing bytes (${meta.length - cursor} bytes unconsumed) inside CBOR metadata`
    };
  }

  const hasCompilerAnchor =
    seenKeys.has("solc") || seenKeys.has("ipfs") || seenKeys.has("bzzr0") || seenKeys.has("bzzr1");
  if (!hasCompilerAnchor) {
    return {
      valid: false,
      error: `CBOR metadata lacks required compiler metadata keys (solc/ipfs/bzzr0/bzzr1)`
    };
  }

  return {
    valid: true,
    executableBytecode: bytecodeBytes.subarray(0, execEnd),
    metadataBytes: bytecodeBytes.subarray(execEnd),
    metadataRawHex: Buffer.from(bytecodeBytes.subarray(execEnd)).toString("hex"),
    keys,
    solcVersion
  };
}

function parseStrictHexBytes(hex: string, label: string): Uint8Array {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (clean.length === 0 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error(`Invalid ${label} bytecode hex (empty, odd-length, or non-hex)`);
  }
  return Uint8Array.from(Buffer.from(clean, "hex"));
}

function resolveImmutableExpectedBytes(val: ImmutableExpectedValue, expectedLength: number, astId: string): Uint8Array {
  if (val instanceof Uint8Array) {
    if (val.length !== expectedLength) {
      throw new Error(`Immutable ${astId} byte length ${val.length} != slot length ${expectedLength}`);
    }
    return val;
  }
  if (typeof val === "bigint") {
    if (expectedLength !== 32) {
      throw new Error(`BigInt immutable ${astId} requires 32-byte slot, got ${expectedLength}`);
    }
    return ethers.getBytes(ethers.zeroPadValue(ethers.toBeHex(val), 32));
  }
  if (typeof val === "boolean") {
    if (expectedLength !== 32) {
      throw new Error(`Boolean immutable ${astId} requires 32-byte slot, got ${expectedLength}`);
    }
    return ethers.getBytes(ethers.zeroPadValue(val ? "0x01" : "0x00", 32));
  }
  const strVal = String(val).trim();
  if (ethers.isAddress(strVal) && expectedLength === 32) {
    return ethers.getBytes(ethers.zeroPadValue(ethers.getAddress(strVal), 32));
  }
  const cleanHex = strVal.startsWith("0x") ? strVal.slice(2) : strVal;
  if (!/^[0-9a-fA-F]+$/.test(cleanHex) || cleanHex.length % 2 !== 0) {
    throw new Error(`Invalid immutable value hex for ${astId}`);
  }
  const rawBytes = Uint8Array.from(Buffer.from(cleanHex, "hex"));
  if (rawBytes.length === expectedLength) return rawBytes;
  if (rawBytes.length < expectedLength && expectedLength === 32) {
    return ethers.getBytes(ethers.zeroPadValue("0x" + cleanHex, 32));
  }
  throw new Error(`Immutable ${astId} value length ${rawBytes.length} != slot length ${expectedLength}`);
}

/**
 * Compares deployed runtime bytecode against a compiled Solidity artifact using bounded CBOR
 * metadata validation plus value-verified immutable & linked-library slot verification.
 */
export function compareDeployedBytecode(options: {
  actualBytecodeHex: string;
  expectedBytecodeHex: string;
  immutableReferences?: ArtifactImmutableReferences;
  expectedImmutableValues?: Record<string, ImmutableExpectedValue>;
  linkReferences?: ArtifactLinkReferences;
  expectedLibraryAddresses?: Record<string, string>;
  strictMetadata?: boolean;
}): BytecodeCompareResult {
  let actualBytes: Uint8Array;
  let expectedBytes: Uint8Array;
  let unmaskedExpectedHex = options.expectedBytecodeHex;

  const linkRefs = options.linkReferences ?? {};
  const librarySlotOffsets: Array<{ label: string; expectedAddrBytes: Uint8Array; start: number; length: number }> = [];
  for (const [sourceFile, libs] of Object.entries(linkRefs)) {
    for (const [libName, ranges] of Object.entries(libs)) {
      if (!ranges || ranges.length === 0) continue;
      const qualified = `${sourceFile}:${libName}`;
      const expectedAddr =
        options.expectedLibraryAddresses?.[qualified] ?? options.expectedLibraryAddresses?.[libName];
      if (!expectedAddr || !ethers.isAddress(expectedAddr) || ethers.getAddress(expectedAddr) === ethers.ZeroAddress) {
        return {
          passed: false,
          executableMatched: false,
          metadataMatched: false,
          actualTotalBytes: 0,
          expectedTotalBytes: 0,
          verifiedImmutableSlots: 0,
          verifiedLibrarySlots: 0,
          details: `Missing or invalid expectedLibraryAddresses entry for linked library "${qualified}"`
        };
      }
      const expectedAddrBytes = ethers.getBytes(ethers.getAddress(expectedAddr));
      const cleanPrefixLen = unmaskedExpectedHex.startsWith("0x") ? 2 : 0;
      for (const range of ranges) {
        if (range.length !== 20 || range.start < 0) {
          return {
            passed: false,
            executableMatched: false,
            metadataMatched: false,
            actualTotalBytes: 0,
            expectedTotalBytes: 0,
            verifiedImmutableSlots: 0,
            verifiedLibrarySlots: 0,
            details: `Invalid linkReference range (${range.start}, ${range.length}) for library "${qualified}"`
          };
        }
        const hexStart = cleanPrefixLen + range.start * 2;
        const hexEnd = hexStart + 40;
        if (hexEnd > unmaskedExpectedHex.length) {
          return {
            passed: false,
            executableMatched: false,
            metadataMatched: false,
            actualTotalBytes: 0,
            expectedTotalBytes: 0,
            verifiedImmutableSlots: 0,
            verifiedLibrarySlots: 0,
            details: `linkReference offset out of bounds for library "${qualified}"`
          };
        }
        const sliceHex = unmaskedExpectedHex.slice(hexStart, hexEnd);
        if (/^__\$[0-9a-fA-F]{34}\$__$/.test(sliceHex)) {
          unmaskedExpectedHex =
            unmaskedExpectedHex.slice(0, hexStart) +
            ethers.getAddress(expectedAddr).slice(2) +
            unmaskedExpectedHex.slice(hexEnd);
        }
        librarySlotOffsets.push({
          label: qualified,
          expectedAddrBytes,
          start: range.start,
          length: range.length
        });
      }
    }
  }

  try {
    actualBytes = parseStrictHexBytes(options.actualBytecodeHex, "actual");
    expectedBytes = parseStrictHexBytes(unmaskedExpectedHex, "expected");
  } catch (err: any) {
    return {
      passed: false,
      executableMatched: false,
      metadataMatched: false,
      actualTotalBytes: 0,
      expectedTotalBytes: 0,
      verifiedImmutableSlots: 0,
      verifiedLibrarySlots: 0,
      details: err?.message ?? String(err)
    };
  }

  const actualParsed = parseSolidityCborMetadata(actualBytes);
  const expectedParsed = parseSolidityCborMetadata(expectedBytes);
  if (!actualParsed.valid || !expectedParsed.valid || !actualParsed.executableBytecode || !expectedParsed.executableBytecode) {
    return {
      passed: false,
      executableMatched: false,
      metadataMatched: false,
      actualTotalBytes: actualBytes.length,
      expectedTotalBytes: expectedBytes.length,
      verifiedImmutableSlots: 0,
      verifiedLibrarySlots: 0,
      details: `CBOR metadata validation failed (metadata NOT stripped): ${
        !actualParsed.valid ? `actual=[${actualParsed.error}]` : ""
      }${!actualParsed.valid && !expectedParsed.valid ? "; " : ""}${
        !expectedParsed.valid ? `expected=[${expectedParsed.error}]` : ""
      }`
    };
  }

  const actualExec = actualParsed.executableBytecode;
  const expectedExec = expectedParsed.executableBytecode;
  if (actualExec.length !== expectedExec.length) {
    return {
      passed: false,
      executableMatched: false,
      metadataMatched: actualParsed.metadataRawHex === expectedParsed.metadataRawHex,
      actualTotalBytes: actualBytes.length,
      expectedTotalBytes: expectedBytes.length,
      actualExecutableBytes: actualExec.length,
      expectedExecutableBytes: expectedExec.length,
      verifiedImmutableSlots: 0,
      verifiedLibrarySlots: 0,
      actualSolcVersion: actualParsed.solcVersion,
      expectedSolcVersion: expectedParsed.solcVersion,
      details: `Executable runtime bytecode length mismatch (actual ${actualExec.length}B vs expected ${expectedExec.length}B)`
    };
  }

  const coveredSlots = new Uint8Array(actualExec.length);
  let verifiedLibrarySlots = 0;
  for (const libSlot of librarySlotOffsets) {
    if (libSlot.start + libSlot.length > actualExec.length) {
      return {
        passed: false,
        executableMatched: false,
        metadataMatched: false,
        actualTotalBytes: actualBytes.length,
        expectedTotalBytes: expectedBytes.length,
        actualExecutableBytes: actualExec.length,
        expectedExecutableBytes: expectedExec.length,
        verifiedImmutableSlots: 0,
        verifiedLibrarySlots,
        details: `Library slot out of executable bytecode bounds for ${libSlot.label}`
      };
    }
    const deployedAddrSlice = actualExec.subarray(libSlot.start, libSlot.start + 20);
    for (let k = 0; k < 20; k++) {
      if (deployedAddrSlice[k] !== libSlot.expectedAddrBytes[k]) {
        return {
          passed: false,
          executableMatched: false,
          metadataMatched: actualParsed.metadataRawHex === expectedParsed.metadataRawHex,
          actualTotalBytes: actualBytes.length,
          expectedTotalBytes: expectedBytes.length,
          actualExecutableBytes: actualExec.length,
          expectedExecutableBytes: expectedExec.length,
          verifiedImmutableSlots: 0,
          verifiedLibrarySlots,
          details: `Linked library address mismatch for "${libSlot.label}" at offset ${libSlot.start} (deployed=0x${Buffer.from(deployedAddrSlice).toString("hex")}, expected=0x${Buffer.from(libSlot.expectedAddrBytes).toString("hex")})`
        };
      }
      coveredSlots[libSlot.start + k] = 1;
    }
    verifiedLibrarySlots++;
  }

  const immRefs = options.immutableReferences ?? {};
  let verifiedImmutableSlots = 0;
  for (const [astId, ranges] of Object.entries(immRefs)) {
    if (!ranges || ranges.length === 0) continue;
    const expectedVal = options.expectedImmutableValues?.[astId];
    if (expectedVal === undefined) {
      return {
        passed: false,
        executableMatched: false,
        metadataMatched: false,
        actualTotalBytes: actualBytes.length,
        expectedTotalBytes: expectedBytes.length,
        actualExecutableBytes: actualExec.length,
        expectedExecutableBytes: expectedExec.length,
        verifiedImmutableSlots,
        verifiedLibrarySlots,
        details: `Missing derived expectedImmutableValues entry for immutable AST ID "${astId}"`
      };
    }
    for (const range of ranges) {
      if (range.length <= 0 || range.start < 0 || range.start + range.length > actualExec.length) {
        return {
          passed: false,
          executableMatched: false,
          metadataMatched: false,
          actualTotalBytes: actualBytes.length,
          expectedTotalBytes: expectedBytes.length,
          actualExecutableBytes: actualExec.length,
          expectedExecutableBytes: expectedExec.length,
          verifiedImmutableSlots,
          verifiedLibrarySlots,
          details: `Invalid immutable offset (${range.start}, ${range.length}) for AST ID "${astId}"`
        };
      }
      let expectedSlice: Uint8Array;
      try {
        expectedSlice = resolveImmutableExpectedBytes(expectedVal, range.length, astId);
      } catch (err: any) {
        return {
          passed: false,
          executableMatched: false,
          metadataMatched: false,
          actualTotalBytes: actualBytes.length,
          expectedTotalBytes: expectedBytes.length,
          actualExecutableBytes: actualExec.length,
          expectedExecutableBytes: expectedExec.length,
          verifiedImmutableSlots,
          verifiedLibrarySlots,
          details: err?.message ?? String(err)
        };
      }
      const actualSlice = actualExec.subarray(range.start, range.start + range.length);
      for (let k = 0; k < range.length; k++) {
        if (actualSlice[k] !== expectedSlice[k]) {
          return {
            passed: false,
            executableMatched: false,
            metadataMatched: actualParsed.metadataRawHex === expectedParsed.metadataRawHex,
            actualTotalBytes: actualBytes.length,
            expectedTotalBytes: expectedBytes.length,
            actualExecutableBytes: actualExec.length,
            expectedExecutableBytes: expectedExec.length,
            verifiedImmutableSlots,
            verifiedLibrarySlots,
            details: `Immutable value mismatch for AST ID "${astId}" at offset ${range.start} (deployed=0x${Buffer.from(actualSlice).toString("hex")}, expected=0x${Buffer.from(expectedSlice).toString("hex")})`
          };
        }
        coveredSlots[range.start + k] = 1;
      }
      verifiedImmutableSlots++;
    }
  }

  for (let i = 0; i < actualExec.length; i++) {
    if (coveredSlots[i] === 0 && actualExec[i] !== expectedExec[i]) {
      return {
        passed: false,
        executableMatched: false,
        metadataMatched: actualParsed.metadataRawHex === expectedParsed.metadataRawHex,
        actualTotalBytes: actualBytes.length,
        expectedTotalBytes: expectedBytes.length,
        actualExecutableBytes: actualExec.length,
        expectedExecutableBytes: expectedExec.length,
        verifiedImmutableSlots,
        verifiedLibrarySlots,
        actualSolcVersion: actualParsed.solcVersion,
        expectedSolcVersion: expectedParsed.solcVersion,
        details: `Executable opcode mismatch at byte offset ${i} (actual=0x${actualExec[i].toString(16).padStart(2, "0")}, expected=0x${expectedExec[i].toString(16).padStart(2, "0")})`
      };
    }
  }

  const metadataMatched = actualParsed.metadataRawHex === expectedParsed.metadataRawHex;
  const passed = options.strictMetadata ? metadataMatched : true;
  const solcInfo = actualParsed.solcVersion ? `, solc=${actualParsed.solcVersion}` : "";
  const slotInfo =
    verifiedImmutableSlots > 0 || verifiedLibrarySlots > 0
      ? `, immutablesVerified=${verifiedImmutableSlots}, libsVerified=${verifiedLibrarySlots}`
      : "";
  const metaStatus = metadataMatched
    ? `CBOR metadata matched (${actualParsed.metadataBytes!.length}B${solcInfo})`
    : `CBOR metadata hash differs (actual ${actualParsed.metadataBytes!.length}B${solcInfo} vs expected ${expectedParsed.metadataBytes!.length}B)`;

  return {
    passed,
    executableMatched: true,
    metadataMatched,
    actualTotalBytes: actualBytes.length,
    expectedTotalBytes: expectedBytes.length,
    actualExecutableBytes: actualExec.length,
    expectedExecutableBytes: expectedExec.length,
    verifiedImmutableSlots,
    verifiedLibrarySlots,
    actualSolcVersion: actualParsed.solcVersion,
    expectedSolcVersion: expectedParsed.solcVersion,
    details: passed
      ? `Executable runtime bytecode verified (${actualExec.length}B${slotInfo}); ${metaStatus}`
      : `Strict metadata mismatch (${metaStatus})`
  };
}

export async function withTransientReadRetry<T>(fn: () => Promise<T>, maxAttempts = 3): Promise<T> {
  let lastErr: unknown;
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      return await fn();
    } catch (err: any) {
      lastErr = err;
      const msg = String(err?.message ?? err).toLowerCase();
      const code = String(err?.code ?? "").toLowerCase();
      const isTransient =
        code === "eai_again" ||
        code === "enotfound" ||
        code === "etimedout" ||
        msg.includes("enotfound") ||
        msg.includes("eai_again") ||
        msg.includes("timeout");
      if (!isTransient || attempt === maxAttempts) {
        throw err;
      }
      await new Promise((resolve) => setTimeout(resolve, 350 * attempt));
    }
  }
  throw lastErr;
}

/**
 * Executes a strict read-only post-deployment verification suite against a deployed OreVeilSettler V2 contract.
 */
export async function verifyV2Deployment(
  options: PostDeploymentVerifyOptions
): Promise<PostDeploymentVerifyReport> {
  const expectedChainId = options.expectedChainId ?? 9800;
  const expectedBondWei = options.expectedBondWei ?? REQUIRED_BOND_WEI;
  const requireActiveSequencer = options.requireActiveSequencer ?? true;
  const checkPqcPrecompile = options.checkPqcPrecompile ?? true;

  const checks: VerificationCheck[] = [];
  let actualChainId = 0;

  // 1. Network & Chain ID
  try {
    const net = await withTransientReadRetry(() => options.provider.getNetwork());
    actualChainId = Number(net.chainId);
    const passed = actualChainId === expectedChainId;
    checks.push({
      name: "Network & Chain ID",
      passed,
      details: passed
        ? `Chain ID ${actualChainId} matches expected ${expectedChainId}`
        : `Chain ID mismatch: got ${actualChainId}, expected ${expectedChainId}`
    });
  } catch (err: any) {
    checks.push({
      name: "Network & Chain ID",
      passed: false,
      details: `Failed to query network: ${err?.message || String(err)}`
    });
  }

  // 2. Contract Bytecode
  let hasCode = false;
  try {
    const code = await options.provider.getCode(options.contractAddress);
    hasCode = Boolean(code && code !== "0x");
    if (!hasCode) {
      checks.push({
        name: "Contract Bytecode",
        passed: false,
        details: `No bytecode deployed at ${options.contractAddress}`
      });
    } else if (options.expectedDeployedBytecode) {
      const cmp = compareDeployedBytecode({
        actualBytecodeHex: code,
        expectedBytecodeHex: options.expectedDeployedBytecode,
        immutableReferences: options.expectedImmutableReferences,
        expectedImmutableValues: options.expectedImmutableValues,
        linkReferences: options.expectedLinkReferences,
        expectedLibraryAddresses: options.expectedLibraryAddresses,
        strictMetadata: options.strictMetadata
      });
      checks.push({
        name: "Contract Bytecode",
        passed: cmp.passed,
        details: cmp.details
      });
    } else {
      checks.push({
        name: "Contract Bytecode",
        passed: true,
        details: `Non-empty bytecode present at ${options.contractAddress} (${(code.length - 2) / 2} bytes)`
      });
    }
  } catch (err: any) {
    checks.push({
      name: "Contract Bytecode",
      passed: false,
      details: `Failed to query bytecode: ${err?.message || String(err)}`
    });
  }

  const settler = new ethers.Contract(options.contractAddress, SETTLER_READ_ABI, options.provider);

  // 3. Owner
  try {
    const owner: string = await settler.owner();
    const nonZero = owner !== ethers.ZeroAddress;
    const matchesExpected = options.expectedOwner
      ? owner.toLowerCase() === options.expectedOwner.toLowerCase()
      : true;
    const passed = nonZero && matchesExpected;
    checks.push({
      name: "Owner",
      passed,
      details: passed
        ? `Owner verified: ${owner}`
        : `Owner mismatch or zero: actual=${owner}, expected=${options.expectedOwner ?? "non-zero"}`
    });
  } catch (err: any) {
    checks.push({ name: "Owner", passed: false, details: `Failed to read owner(): ${err?.message || String(err)}` });
  }

  // 4. Fee Vault
  try {
    const feeVault: string = await settler.trustedFeeVault();
    const nonZero = feeVault !== ethers.ZeroAddress;
    const matchesExpected = options.expectedFeeVault
      ? feeVault.toLowerCase() === options.expectedFeeVault.toLowerCase()
      : true;
    const passed = nonZero && matchesExpected;
    checks.push({
      name: "Fee Vault",
      passed,
      details: passed
        ? `trustedFeeVault verified: ${feeVault}`
        : `trustedFeeVault invalid: actual=${feeVault}, expected=${options.expectedFeeVault ?? "non-zero"}`
    });
  } catch (err: any) {
    checks.push({ name: "Fee Vault", passed: false, details: `Failed to read trustedFeeVault(): ${err?.message || String(err)}` });
  }

  // 5. Timing Configuration
  try {
    const cw: bigint = await settler.challengeWindow();
    const lt: bigint = await settler.livenessTimeout();
    const cwOk = options.expectedChallengeWindow !== undefined ? cw === options.expectedChallengeWindow : cw >= 0n;
    const ltOk = options.expectedLivenessTimeout !== undefined ? lt === options.expectedLivenessTimeout : lt >= 10n;
    const passed = cwOk && ltOk;
    checks.push({
      name: "Timing Configuration",
      passed,
      details: passed
        ? `challengeWindow=${cw}s, livenessTimeout=${lt}s`
        : `Timing mismatch: challengeWindow=${cw}s (expected=${options.expectedChallengeWindow ?? ">=0"}), livenessTimeout=${lt}s (expected=${options.expectedLivenessTimeout ?? ">=10"})`
    });
  } catch (err: any) {
    checks.push({ name: "Timing Configuration", passed: false, details: `Failed to read timing params: ${err?.message || String(err)}` });
  }

  // 6. Sequencer Status & Identity
  let onChainSeqAddr = ethers.ZeroAddress;
  try {
    const status = Number(await settler.sequencerStatus());
    onChainSeqAddr = await settler.sequencerAddress();
    const refundAddr: string = await settler.sequencerRefundAddress();
    const statusOk = requireActiveSequencer ? status === 1 : status === 0 || status === 1;
    const seqAddrOk = options.expectedSequencerAddress
      ? onChainSeqAddr.toLowerCase() === options.expectedSequencerAddress.toLowerCase()
      : requireActiveSequencer
        ? onChainSeqAddr !== ethers.ZeroAddress
        : true;
    const refundOk = options.expectedRefundAddress
      ? refundAddr.toLowerCase() === options.expectedRefundAddress.toLowerCase()
      : requireActiveSequencer
        ? refundAddr !== ethers.ZeroAddress
        : true;
    const passed = statusOk && seqAddrOk && refundOk;
    checks.push({
      name: "Sequencer Status & Identity",
      passed,
      details: passed
        ? `status=${status} (1=ACTIVE), sequencer=${onChainSeqAddr}, refund=${refundAddr}`
        : `Sequencer check failed: status=${status}, sequencer=${onChainSeqAddr}, refund=${refundAddr}`
    });
  } catch (err: any) {
    checks.push({ name: "Sequencer Status & Identity", passed: false, details: `Failed to read sequencer state: ${err?.message || String(err)}` });
  }

  // 7. ML-DSA Public-Key Hash
  try {
    const pubKeyHex: string = await settler.sequencerPublicKey();
    const pubBytes = ethers.getBytes(pubKeyHex);
    const actualDsaHash = pubBytes.length > 0 ? ethers.keccak256(pubBytes).toLowerCase() : ethers.ZeroHash;
    const lenOk = requireActiveSequencer ? pubBytes.length === 2592 : true;
    const expectedOk = options.expectedDsaKeyHash
      ? actualDsaHash === options.expectedDsaKeyHash.toLowerCase()
      : true;

    let precompileOk = true;
    let precompileDetail = "";
    if (checkPqcPrecompile && onChainSeqAddr !== ethers.ZeroAddress) {
      const pqcIface = new ethers.Interface(PQC_STATUS_ABI);
      const raw = await options.provider.call({
        to: PQC_STATUS_PRECOMPILE,
        data: pqcIface.encodeFunctionData("pqcKeyStatus", [onChainSeqAddr])
      });
      if (!raw || raw === "0x") {
        precompileOk = false;
        precompileDetail = ", 0x...0a02 returned empty";
      } else {
        const [reg, algo, regPub, pop] = pqcIface.decodeFunctionResult("pqcKeyStatus", raw);
        const regHash = ethers.keccak256(ethers.getBytes(regPub)).toLowerCase();
        precompileOk = Boolean(reg) && Number(algo) === 1 && Boolean(pop) && regHash === actualDsaHash;
        precompileDetail = precompileOk
          ? `, 0x...0a02 match`
          : `, 0x...0a02 mismatch (reg=${reg}, algo=${algo}, pop=${pop}, hash=${regHash})`;
      }
    }

    const passed = lenOk && expectedOk && precompileOk;
    let rotationPendingFlag = false;
    try {
      rotationPendingFlag = Boolean(await settler.rotationPending());
    } catch {
      rotationPendingFlag = false;
    }
    const finalDsaPassed = passed && !rotationPendingFlag;
    const rotationNote = rotationPendingFlag ? ", rotationPending=true (unexpected pending key rotation)" : "";
    checks.push({
      name: "ML-DSA-87 Public-Key Hash",
      passed: finalDsaPassed,
      details: finalDsaPassed
        ? `len=${pubBytes.length}B, keccak256=${actualDsaHash}${precompileDetail}`
        : `ML-DSA check failed: len=${pubBytes.length}B, actualHash=${actualDsaHash}, expected=${options.expectedDsaKeyHash ?? "any"}${precompileDetail}${rotationNote}`
    });
  } catch (err: any) {
    checks.push({ name: "ML-DSA-87 Public-Key Hash", passed: false, details: `Failed to verify ML-DSA key: ${err?.message || String(err)}` });
  }

  // 8. ML-KEM Key Hash
  try {
    const kemHash: string = await settler.sequencerKemKeyHash();
    const nonZero = requireActiveSequencer ? kemHash !== ethers.ZeroHash : true;
    const matchesExpected = options.expectedKemKeyHash
      ? kemHash.toLowerCase() === options.expectedKemKeyHash.toLowerCase()
      : true;
    const passed = nonZero && matchesExpected;
    checks.push({
      name: "ML-KEM-1024 Key Hash",
      passed,
      details: passed
        ? `sequencerKemKeyHash=${kemHash}`
        : `KEM hash mismatch: actual=${kemHash}, expected=${options.expectedKemKeyHash ?? "non-zero"}`
    });
  } catch (err: any) {
    checks.push({ name: "ML-KEM-1024 Key Hash", passed: false, details: `Failed to read sequencerKemKeyHash(): ${err?.message || String(err)}` });
  }

  // 9. Bond Amount
  try {
    const bond: bigint = await settler.sequencerBond();
    const passed = requireActiveSequencer ? bond === expectedBondWei : true;
    checks.push({
      name: "Sequencer Bond Amount",
      passed,
      details: passed
        ? `sequencerBond=${ethers.formatEther(bond)} QOR (${bond} wei)`
        : `Bond mismatch: actual=${bond} wei, expected=${expectedBondWei} wei`
    });
  } catch (err: any) {
    checks.push({ name: "Sequencer Bond Amount", passed: false, details: `Failed to read sequencerBond(): ${err?.message || String(err)}` });
  }

  const allPassed = checks.every((c) => c.passed);
  return {
    status: allPassed ? "PASSED" : "FAILED",
    chainId: actualChainId,
    contractAddress: options.contractAddress,
    checks
  };
}

export function formatPostDeploymentReport(report: PostDeploymentVerifyReport): string {
  const lines = [
    "================================================================================",
    "  OreVeil V2 Post-Deployment Read-Only Verification Report",
    "================================================================================",
    `Status:           [${report.status}]`,
    `Chain ID:         ${report.chainId}`,
    `Contract Address: ${report.contractAddress}`,
    "--------------------------------------------------------------------------------",
    ...report.checks.map((c) => `  [${c.passed ? "PASS" : "FAIL"}] ${c.name}: ${c.details}`),
    "================================================================================"
  ];
  return lines.join("\n");
}
