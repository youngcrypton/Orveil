import { ethers } from "ethers";
import * as fs from "fs";
import * as path from "path";

export const V1_DEPLOYMENT_FILENAME = "diana.json";
export const V2_DEPLOYMENT_FILENAME = "diana-v2.json";
export const REQUIRED_BOND_WEI = 10_000_000_000_000_000_000n; // 10.0 QOR
export const EXPECTED_V2_CHALLENGE_WINDOW = 600n; // 600 seconds (explicitly set pre-registration)
export const EXPECTED_V2_LIVENESS_TIMEOUT = 3600n; // 3600 seconds
export const PQC_STATUS_PRECOMPILE = "0x0000000000000000000000000000000000000a02";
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

export interface PostDeploymentVerifyOptions {
  provider: ethers.Provider;
  contractAddress: string;
  expectedChainId?: number;
  expectedDeployedBytecode?: string;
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
    const net = await options.provider.getNetwork();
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
      const normActual = code.toLowerCase();
      const normExpected = options.expectedDeployedBytecode.toLowerCase();
      const passed = normActual === normExpected;
      checks.push({
        name: "Contract Bytecode",
        passed,
        details: passed
          ? `Deployed bytecode (${(normActual.length - 2) / 2} bytes) matches artifact`
          : `Deployed bytecode mismatch at ${options.contractAddress} (actual ${(normActual.length - 2) / 2}B vs expected ${(normExpected.length - 2) / 2}B)`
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
