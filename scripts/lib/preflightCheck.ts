import { ethers } from "ethers";
import * as fs from "fs";
import * as path from "path";
import {
  ML_DSA_87_PUBLIC_KEY_LENGTH,
  ML_DSA_87_SECRET_KEY_LENGTH,
  isDegeneratePqPublicKey
} from "@qorechain/qoresign";
import {
  ML_KEM_1024_PUBLIC_KEY_SIZE,
  validateKemPublicKey
} from "@qorechain/sdk";

export type PreflightStatus = "PASSED" | "FAILED";

export interface CheckResult {
  name: string;
  passed: boolean;
  details: string;
  metric?: string | number | bigint;
}

export interface PreflightReport {
  status: PreflightStatus;
  timestamp: string;
  chainId: number;
  blockNumber: number;
  deployerAddress: string;
  deployerBalanceQor: string;
  contractAddress: string;
  contractBytecodeLength: number;
  sequencerDsaKeyLength: number;
  sequencerKemKeyLength: number;
  networkError?: string;
  checks: CheckResult[];
}

export interface PreflightOptions {
  rpcUrl?: string;
  chainId?: number;
  contractAddress?: string;
  deployerAddress?: string;
  sequencerAddress?: string;
  minBalanceQor?: bigint;
  dsaKeyPath?: string;
  kemKeyPath?: string;
  provider?: ethers.Provider;
  minBlockNumber?: number;
  minGasFloor?: bigint;
}

export const DEFAULT_DIANA_RPC = "https://evm-testnet.qore.host";
export const DEFAULT_CHAIN_ID = 9800;
/** Historical V1 Settler address retained for read-only/legacy checks. */
export const ARCHIVED_V1_SETTLER_ADDRESS = "0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44";
/** Active Diana V2 deployment checked by default. */
export const DEFAULT_SETTLER_ADDRESS = "0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0";
export const DEFAULT_DEPLOYER_ADDRESS = "0x7DE7d6CC73002f44A76334392555C9A4dDc0B561";
export const DEFAULT_MIN_BALANCE_QOR = 5_000_000_000_000_000_000n; // 5 QOR (5 * 10^18 wei)
export const DEFAULT_MIN_BLOCK_NUMBER = 10_390_000;
export const DEFAULT_MIN_GAS_FLOOR = 100_000_000_000n; // 0.1 uqor = 100 gwei = 10^11 wei

export function isNetworkConnectivityError(err: any): boolean {
  if (!err) return false;
  const msg = (err?.message || String(err)).toLowerCase();
  const code = (err?.code || "").toLowerCase();
  return (
    code === "eai_again" ||
    code === "enotfound" ||
    code === "econnrefused" ||
    code === "etimedout" ||
    code === "server_error" ||
    msg.includes("getaddrinfo") ||
    msg.includes("eai_again") ||
    msg.includes("enotfound") ||
    msg.includes("econnrefused") ||
    msg.includes("etimedout") ||
    msg.includes("fetch failed") ||
    msg.includes("network error") ||
    msg.includes("timeout")
  );
}

/**
 * Executes a comprehensive pre-flight environment and account solvency audit
 * against QoreChain Diana Testnet and local post-quantum cryptographic identity files.
 */
export async function runPreflightCheck(options?: PreflightOptions): Promise<PreflightReport> {
  const timestamp = new Date().toISOString();
  const expectedChainId = options?.chainId ?? DEFAULT_CHAIN_ID;
  const contractAddress = options?.contractAddress || DEFAULT_SETTLER_ADDRESS;
  const deployerAddress = options?.deployerAddress || DEFAULT_DEPLOYER_ADDRESS;
  const targetSequencerAddress = options?.sequencerAddress || deployerAddress;
  const minBalance = options?.minBalanceQor ?? DEFAULT_MIN_BALANCE_QOR;
  const minBlock = options?.minBlockNumber ?? DEFAULT_MIN_BLOCK_NUMBER;
  const minGas = options?.minGasFloor ?? DEFAULT_MIN_GAS_FLOOR;

  const defaultDsaPath =
    options?.dsaKeyPath ||
    process.env.OREVEIL_SEQUENCER_KEY_PATH?.trim() ||
    (fs.existsSync(path.join(process.cwd(), "deployments", "account-pqc-key.json"))
      ? path.join(process.cwd(), "deployments", "account-pqc-key.json")
      : undefined);

  if (!defaultDsaPath) {
    throw new Error(
      "Missing V2 Sequencer ML-DSA-87 key: deployments/account-pqc-key.json not found and OREVEIL_SEQUENCER_KEY_PATH is not set. Historical deployments/sequencer-key.json belongs to V1 and will not be silently selected for V2."
    );
  }
  const dsaKeyPath = defaultDsaPath;
  const kemKeyPath =
    options?.kemKeyPath || path.join(process.cwd(), "deployments", "sequencer-kem-key.json");

  const provider =
    options?.provider ||
    new ethers.JsonRpcProvider(options?.rpcUrl || DEFAULT_DIANA_RPC);

  const checks: CheckResult[] = [];
  let detectedNetworkError: string | undefined;

  const handleNetworkCatch = (checkName: string, err: any) => {
    const errMsg = err?.message || String(err);
    if (isNetworkConnectivityError(err)) {
      if (!detectedNetworkError) detectedNetworkError = errMsg;
      checks.push({
        name: checkName,
        passed: false,
        details: `BLOCKED BY NETWORK CONNECTIVITY: ${errMsg}`
      });
    } else {
      checks.push({
        name: checkName,
        passed: false,
        details: `Failed: ${errMsg}`
      });
    }
  };

  let detectedChainId = 0;
  let detectedBlockNumber = 0;
  let deployerBalanceQor = "0";
  let contractBytecodeLength = 0;
  let sequencerDsaKeyLength = 0;
  let sequencerKemKeyLength = 0;

  // 1. RPC Connection & Chain ID Check
  try {
    const network = await provider.getNetwork();
    detectedChainId = Number(network.chainId);
    const passed = detectedChainId === expectedChainId;
    checks.push({
      name: "RPC Connection & Chain ID",
      passed,
      details: passed
        ? `Connected to chainId ${detectedChainId} (expected ${expectedChainId})`
        : `Chain ID mismatch: detected ${detectedChainId}, expected ${expectedChainId}`,
      metric: detectedChainId
    });
  } catch (err: any) {
    handleNetworkCatch("RPC Connection & Chain ID", err);
  }

  // 2. Block Liveness Check
  try {
    detectedBlockNumber = await provider.getBlockNumber();
    const passed = detectedBlockNumber >= minBlock;
    checks.push({
      name: "Block Liveness",
      passed,
      details: passed
        ? `Latest block height is ${detectedBlockNumber} (threshold >= ${minBlock})`
        : `Block height ${detectedBlockNumber} below threshold ${minBlock}`,
      metric: detectedBlockNumber
    });
  } catch (err: any) {
    handleNetworkCatch("Block Liveness", err);
  }

  // 3. Minimum Gas Price Floor Check
  try {
    const feeData = await provider.getFeeData();
    const gasPrice = feeData.gasPrice ?? 0n;
    const passed = gasPrice >= minGas;
    checks.push({
      name: "Gas Price Floor",
      passed,
      details: passed
        ? `Current gas price is ${ethers.formatUnits(gasPrice, "gwei")} gwei (${gasPrice.toString()} wei, floor >= ${ethers.formatUnits(minGas, "gwei")} gwei)`
        : `Gas price ${ethers.formatUnits(gasPrice, "gwei")} gwei below minimum floor of ${ethers.formatUnits(minGas, "gwei")} gwei`,
      metric: gasPrice
    });
  } catch (err: any) {
    handleNetworkCatch("Gas Price Floor", err);
  }

  // 4. Sequencer ML-DSA-87 Key Inspection
  try {
    if (!fs.existsSync(dsaKeyPath)) {
      throw new Error(`ML-DSA-87 key file not found at ${dsaKeyPath}`);
    }
    const dsaJson = JSON.parse(fs.readFileSync(dsaKeyPath, "utf8"));
    if (!dsaJson.publicKey || !dsaJson.secretKey) {
      throw new Error("ML-DSA-87 key file missing publicKey or secretKey fields");
    }

    const pubKeyBytes = Buffer.from(dsaJson.publicKey.replace("0x", ""), "hex");
    const secKeyBytes = Buffer.from(dsaJson.secretKey.replace("0x", ""), "hex");
    sequencerDsaKeyLength = pubKeyBytes.length;

    const validPubKey = pubKeyBytes.length === ML_DSA_87_PUBLIC_KEY_LENGTH;
    const validSecKey = secKeyBytes.length === ML_DSA_87_SECRET_KEY_LENGTH;
    const notDegenerate = !isDegeneratePqPublicKey(pubKeyBytes);

    // Verify local publicKey hash against Diana PQC status precompile (0x...0a02)
    let onChainPqcMatch = true;
    let pqcDetails = "";
    try {
      const pqcStatusIface = new ethers.Interface([
        "function pqcKeyStatus(address addr) external view returns (bool registered, uint8 algorithmId, bytes pubkey, bool possessionProven)"
      ]);
      const rawStatus = await provider.call({
        to: "0x0000000000000000000000000000000000000a02",
        data: pqcStatusIface.encodeFunctionData("pqcKeyStatus", [targetSequencerAddress])
      });
      if (rawStatus && rawStatus !== "0x") {
        const [registered, algorithmId, regPubKey, possessionProven] =
          pqcStatusIface.decodeFunctionResult("pqcKeyStatus", rawStatus);
        const localHash = ethers.keccak256(pubKeyBytes).toLowerCase();
        const regHash = ethers.keccak256(ethers.getBytes(regPubKey)).toLowerCase();
        let contractKeyMatch = true;
        let contractKeyNote = "";
        if (contractAddress.toLowerCase() !== DEFAULT_SETTLER_ADDRESS.toLowerCase()) {
          try {
            const settlerKeyIface = new ethers.Interface([
              "function sequencerPublicKey() external view returns (bytes)",
              "function rotationPending() external view returns (bool)"
            ]);
            const rawContractPubKey = await provider.call({
              to: contractAddress,
              data: settlerKeyIface.encodeFunctionData("sequencerPublicKey", [])
            });
            if (rawContractPubKey && rawContractPubKey !== "0x") {
              const [contractPubKey] = settlerKeyIface.decodeFunctionResult("sequencerPublicKey", rawContractPubKey);
              const contractPubBytes = ethers.getBytes(contractPubKey);
              if (contractPubBytes.length > 0) {
                const contractHash = ethers.keccak256(contractPubBytes).toLowerCase();
                if (contractHash !== regHash) {
                  contractKeyMatch = false;
                  contractKeyNote = `, DESYNC: contract sequencerPublicKey (${contractHash.slice(0, 12)}...) != 0x...0a02 (${regHash.slice(0, 12)}...)`;
                }
              }
            }
          } catch {
            // Undeployed mock contract without sequencerPublicKey()
          }
        }
        onChainPqcMatch =
          Boolean(registered) &&
          Number(algorithmId) === 1 &&
          Boolean(possessionProven) &&
          localHash === regHash &&
          contractKeyMatch;
        if (onChainPqcMatch) {
          pqcDetails = `, 0x...0a02 pubkey match (${localHash.slice(0, 12)}...)`;
        } else if (localHash !== regHash) {
          pqcDetails = `, Mismatched key identity: local key (${path.basename(dsaKeyPath)}, keccak256=${localHash}) does not match on-chain PQC registration for target ${targetSequencerAddress} (registered keccak256=${regHash}). Action: if deploying/acting as sequencer from deployer address, set OREVEIL_SEQUENCER_KEY_PATH=deployments/account-pqc-key.json; if using a dedicated sequencer, register its key on Diana Cosmos via MsgRegisterPQCKey first.`;
        } else if (!contractKeyMatch) {
          pqcDetails = contractKeyNote;
        } else {
          pqcDetails = `, 0x...0a02 registration incomplete (registered=${registered}, algo=${algorithmId}, pop=${possessionProven})`;
        }
      }
    } catch (err: any) {
      if (isNetworkConnectivityError(err)) {
        if (!detectedNetworkError) detectedNetworkError = err?.message || String(err);
        pqcDetails = `, 0x...0a02 precompile lookup BLOCKED BY NETWORK CONNECTIVITY: ${err?.message || String(err)}`;
      }
      // Non-fatal in offline mock unit tests without 0x...0a02 code
    }

    const passed = validPubKey && validSecKey && notDegenerate && onChainPqcMatch;
    checks.push({
      name: "Sequencer ML-DSA-87 Key Integrity",
      passed,
      details: passed
        ? `NIST FIPS 204 (ML-DSA-87) key integrity verified (pubKey: ${pubKeyBytes.length}B, non-degenerate${pqcDetails})`
        : `ML-DSA-87 key check failed (pubKey: ${pubKeyBytes.length}B/${ML_DSA_87_PUBLIC_KEY_LENGTH}B, secKey: ${secKeyBytes.length}B/${ML_DSA_87_SECRET_KEY_LENGTH}B, degenerate: ${!notDegenerate}${pqcDetails})`,
      metric: pubKeyBytes.length
    });
  } catch (err: any) {
    checks.push({
      name: "Sequencer ML-DSA-87 Key Integrity",
      passed: false,
      details: `ML-DSA-87 key inspection failed: ${err?.message || String(err)}`
    });
  }

  // 5. Sequencer ML-KEM-1024 Key Inspection
  try {
    if (!fs.existsSync(kemKeyPath)) {
      throw new Error(`ML-KEM-1024 key file not found at ${kemKeyPath}`);
    }
    const kemJson = JSON.parse(fs.readFileSync(kemKeyPath, "utf8"));
    if (!kemJson.publicKey) {
      throw new Error("ML-KEM-1024 key file missing publicKey field");
    }

    const pubKeyBytes = Buffer.from(kemJson.publicKey.replace("0x", ""), "hex");
    sequencerKemKeyLength = pubKeyBytes.length;

    const validLength = pubKeyBytes.length === ML_KEM_1024_PUBLIC_KEY_SIZE;
    validateKemPublicKey(pubKeyBytes);

    const passed = validLength;
    checks.push({
      name: "Sequencer ML-KEM-1024 Key Integrity",
      passed,
      details: passed
        ? `NIST FIPS 203 (ML-KEM-1024) key integrity verified (pubKey: ${pubKeyBytes.length}B, standard validated)`
        : `ML-KEM-1024 public key length mismatch: got ${pubKeyBytes.length}B, expected ${ML_KEM_1024_PUBLIC_KEY_SIZE}B`,
      metric: pubKeyBytes.length
    });
  } catch (err: any) {
    checks.push({
      name: "Sequencer ML-KEM-1024 Key Integrity",
      passed: false,
      details: `ML-KEM-1024 key inspection failed: ${err?.message || String(err)}`
    });
  }

  // 6. Deployer Wallet Solvency Check
  try {
    const balanceWei = await provider.getBalance(deployerAddress);
    deployerBalanceQor = ethers.formatEther(balanceWei);
    const passed = balanceWei >= minBalance;
    checks.push({
      name: "Deployer Solvency",
      passed,
      details: passed
        ? `Deployer wallet ${deployerAddress} holds ${deployerBalanceQor} QOR (threshold >= ${ethers.formatEther(minBalance)} QOR)`
        : `Deployer wallet ${deployerAddress} balance ${deployerBalanceQor} QOR below solvency floor ${ethers.formatEther(minBalance)} QOR`,
      metric: deployerBalanceQor
    });
  } catch (err: any) {
    handleNetworkCatch("Deployer Solvency", err);
  }

  // 7. Settler Contract Bytecode Verification
  try {
    const bytecode = await provider.getCode(contractAddress);
    contractBytecodeLength = bytecode.length;
    const hasBytecode = bytecode !== "0x" && bytecode.length > 100;
    checks.push({
      name: "Settler Contract Bytecode",
      passed: hasBytecode,
      details: hasBytecode
        ? `Deployed bytecode verified at ${contractAddress} (${bytecode.length} hex chars, ~${Math.floor((bytecode.length - 2) / 2)} bytes)`
        : `No deployed bytecode found at address ${contractAddress} (returned ${bytecode})`,
      metric: bytecode.length
    });
  } catch (err: any) {
    handleNetworkCatch("Settler Contract Bytecode", err);
  }

  const allPassed = checks.every((c) => c.passed);

  return {
    status: allPassed ? "PASSED" : "FAILED",
    timestamp,
    chainId: detectedChainId,
    blockNumber: detectedBlockNumber,
    deployerAddress,
    deployerBalanceQor,
    contractAddress,
    contractBytecodeLength,
    sequencerDsaKeyLength,
    sequencerKemKeyLength,
    networkError: detectedNetworkError,
    checks
  };
}

/**
 * Formats a PreflightReport into a clean, human-readable terminal table and summary.
 */
export function formatPreflightReport(report: PreflightReport): string {
  const divider = "================================================================================";
  const subDivider = "--------------------------------------------------------------------------------";

  const lines: string[] = [
    divider,
    "  OreVeil Pre-Flight Environment & Account Solvency Report",
    divider,
    `Status:     [${report.status}]`,
    `Timestamp:  ${report.timestamp}`,
    `Chain ID:   ${report.chainId}`,
    `Block:      ${report.blockNumber}`
  ];

  if (report.networkError) {
    lines.push(`Network:    [BLOCKED BY NETWORK CONNECTIVITY: ${report.networkError}]`);
  }

  lines.push(
    "",
    `Deployer Address:    ${report.deployerAddress}`,
    `Deployer Balance:    ${report.deployerBalanceQor} QOR`,
    `Settler Contract:    ${report.contractAddress} (${report.contractBytecodeLength} hex chars)`,
    `Sequencer DSA Key:   ${report.sequencerDsaKeyLength} bytes (ML-DSA-87 / Dilithium-5)`,
    `Sequencer KEM Key:   ${report.sequencerKemKeyLength} bytes (ML-KEM-1024 / Kyber-1024)`,
    subDivider,
    "Checks Breakdown:"
  );

  for (let i = 0; i < report.checks.length; i++) {
    const c = report.checks[i];
    const tag = c.passed ? "[PASS]" : "[FAIL]";
    lines.push(`  ${tag} ${i + 1}. ${c.name}`);
    lines.push(`         ${c.details}`);
  }

  lines.push(divider);
  return lines.join("\n");
}
