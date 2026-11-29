import { ethers } from "ethers";
import * as fs from "fs";
import * as path from "path";
import {
  DIANA_CHAIN_ID,
  estimateCompliantGasPrice,
  queryEvmWindowStatus
} from "./safetyGuards";
import {
  PQC_STATUS_PRECOMPILE,
  REQUIRED_BOND_WEI,
  V2_DEPLOYMENT_FILENAME
} from "./deploymentGuards";

const SETTLER_ADMIN_ABI = [
  "function owner() external view returns (address)",
  "function trustedFeeVault() external view returns (address)",
  "function challengeWindow() external view returns (uint256)",
  "function livenessTimeout() external view returns (uint256)",
  "function sequencerStatus() external view returns (uint8)",
  "function sequencerAddress() external view returns (address)",
  "function setTrustedFeeVault(address newFeeVault) external",
  "function setTimingParameters(uint256 newChallengeWindow, uint256 newLivenessTimeout) external",
  "function registerSequencer(bytes mlDsaPubKey, bytes32 kemKeyHash, address refundAddr) external payable"
];

const PQC_STATUS_ABI = [
  "function pqcKeyStatus(address addr) external view returns (bool registered, uint8 algorithmId, bytes pubkey, bool possessionProven)"
];

export interface ConfigureFeeVaultParams {
  provider: ethers.Provider;
  contractAddress: string;
  callerAddress: string;
  feeVaultAddress: string;
  expectedChainId?: number;
  challengeWindow?: bigint;
  livenessTimeout?: bigint;
  broadcast?: boolean;
  windowRestUrl?: string;
}

export interface PreparedAdminPlan {
  mode: "DRY_RUN" | "BROADCAST_READY";
  chainId: number;
  contractAddress: string;
  callerAddress: string;
  gasPriceWei: bigint;
  checks: string[];
}

export interface RegisterSequencerParams {
  provider: ethers.Provider;
  contractAddress: string;
  sequencerAddress: string;
  refundAddress: string;
  mlDsaPubKeyHex: string;
  kemKeyHash: string;
  expectedChainId?: number;
  bondWei?: bigint;
  broadcast?: boolean;
  windowRestUrl?: string;
  checkEvmWindow?: boolean;
}

export function loadV2DeploymentAddress(deploymentsDir: string): string {
  const artifactPath = path.join(deploymentsDir, V2_DEPLOYMENT_FILENAME);
  if (!fs.existsSync(artifactPath)) {
    throw new Error(
      `Missing V2 deployment record at ${artifactPath}. Deploy OreVeilSettler V2 first.`
    );
  }
  const parsed = JSON.parse(fs.readFileSync(artifactPath, "utf8"));
  if (!parsed?.contractAddress || !ethers.isAddress(parsed.contractAddress)) {
    throw new Error(`Invalid contractAddress in ${artifactPath}`);
  }
  if (Number(parsed.chainId) !== DIANA_CHAIN_ID) {
    throw new Error(
      `Unexpected chainId ${parsed.chainId} in ${artifactPath} (expected ${DIANA_CHAIN_ID})`
    );
  }
  return ethers.getAddress(parsed.contractAddress);
}

/**
 * Validates all preconditions for setTrustedFeeVault (and optional setTimingParameters).
 * Refuses unexpected contract state, non-owner caller, invalid addresses, or expired window on broadcast.
 */
export async function prepareConfigureSettlerV2(
  params: ConfigureFeeVaultParams
): Promise<PreparedAdminPlan> {
  const expectedChainId = params.expectedChainId ?? DIANA_CHAIN_ID;
  const net = await params.provider.getNetwork();
  const actualChainId = Number(net.chainId);
  if (actualChainId !== expectedChainId) {
    throw new Error(`Chain ID mismatch: got ${actualChainId}, expected ${expectedChainId}`);
  }

  if (!ethers.isAddress(params.contractAddress) || params.contractAddress === ethers.ZeroAddress) {
    throw new Error(`Invalid contractAddress: ${params.contractAddress}`);
  }
  if (!ethers.isAddress(params.feeVaultAddress) || params.feeVaultAddress === ethers.ZeroAddress) {
    throw new Error(`Invalid feeVaultAddress: ${params.feeVaultAddress}`);
  }

  const code = await params.provider.getCode(params.contractAddress);
  if (!code || code === "0x") {
    throw new Error(`No contract bytecode deployed at ${params.contractAddress}`);
  }

  const settler = new ethers.Contract(params.contractAddress, SETTLER_ADMIN_ABI, params.provider);
  const [owner, seqStatus, currentFeeVault] = await Promise.all([
    settler.owner() as Promise<string>,
    settler.sequencerStatus() as Promise<bigint>,
    settler.trustedFeeVault() as Promise<string>
  ]);

  if (owner.toLowerCase() !== params.callerAddress.toLowerCase()) {
    throw new Error(
      `Unauthorized caller ${params.callerAddress}: contract owner is ${owner}`
    );
  }
  if (Number(seqStatus) !== 0) {
    throw new Error(
      `ConfigurationLocked: sequencerStatus is ${Number(seqStatus)} (must be 0 = UNREGISTERED)`
    );
  }
  if (currentFeeVault !== ethers.ZeroAddress) {
    throw new Error(
      `Unexpected existing state: trustedFeeVault is already set to ${currentFeeVault}`
    );
  }

  if (params.livenessTimeout !== undefined && params.livenessTimeout < 10n) {
    throw new Error(
      `Invalid livenessTimeout ${params.livenessTimeout}: must be >= 10 seconds`
    );
  }

  const gasConfig = await estimateCompliantGasPrice(params.provider);
  const checks = [
    `Chain ID verified: ${actualChainId}`,
    `Contract bytecode present at ${params.contractAddress}`,
    `Caller ${params.callerAddress} matches owner()`,
    `sequencerStatus == 0 (UNREGISTERED), trustedFeeVault == ZeroAddress`,
    `Target feeVault validated: ${ethers.getAddress(params.feeVaultAddress)}`,
    ...(params.challengeWindow !== undefined && params.livenessTimeout !== undefined
      ? [`Timing parameters queued pre-registration: challengeWindow=${params.challengeWindow}s, livenessTimeout=${params.livenessTimeout}s`]
      : []),
    `Compliant gas price: ${gasConfig.gasPriceGwei} gwei`
  ];

  if (params.broadcast) {
    const win = await queryEvmWindowStatus({ restUrl: params.windowRestUrl });
    if (!win.live) {
      throw new Error(
        `Broadcast blocked: EVM authorization window is ${win.statusText}`
      );
    }
    checks.push(`EVM authorization window live (${win.remainingBlocks} blocks remaining)`);
  }

  return {
    mode: params.broadcast ? "BROADCAST_READY" : "DRY_RUN",
    chainId: actualChainId,
    contractAddress: ethers.getAddress(params.contractAddress),
    callerAddress: ethers.getAddress(params.callerAddress),
    gasPriceWei: gasConfig.effectiveGasPriceWei,
    checks
  };
}

/**
 * Validates all preconditions for registerSequencer(mlDsaPubKey, kemKeyHash, refundAddr).
 * Refuses missing fee vault, non-UNREGISTERED status, 0x...0a02 PQC mismatch, or insufficient bond.
 */
export async function prepareRegisterSequencerV2(
  params: RegisterSequencerParams
): Promise<PreparedAdminPlan> {
  const expectedChainId = params.expectedChainId ?? DIANA_CHAIN_ID;
  const bondWei = params.bondWei ?? REQUIRED_BOND_WEI;
  const net = await params.provider.getNetwork();
  const actualChainId = Number(net.chainId);
  if (actualChainId !== expectedChainId) {
    throw new Error(`Chain ID mismatch: got ${actualChainId}, expected ${expectedChainId}`);
  }

  if (!ethers.isAddress(params.contractAddress) || params.contractAddress === ethers.ZeroAddress) {
    throw new Error(`Invalid contractAddress: ${params.contractAddress}`);
  }
  if (!ethers.isAddress(params.sequencerAddress) || params.sequencerAddress === ethers.ZeroAddress) {
    throw new Error(`Invalid sequencerAddress: ${params.sequencerAddress}`);
  }
  if (!ethers.isAddress(params.refundAddress) || params.refundAddress === ethers.ZeroAddress) {
    throw new Error(`Invalid refundAddress: ${params.refundAddress}`);
  }

  const dsaBytes = ethers.getBytes(
    params.mlDsaPubKeyHex.startsWith("0x") ? params.mlDsaPubKeyHex : `0x${params.mlDsaPubKeyHex}`
  );
  if (dsaBytes.length !== 2592) {
    throw new Error(`Invalid ML-DSA-87 public key length: ${dsaBytes.length} (expected 2592)`);
  }
  if (!/^0x[0-9a-fA-F]{64}$/.test(params.kemKeyHash) || params.kemKeyHash === ethers.ZeroHash) {
    throw new Error(`Invalid kemKeyHash: ${params.kemKeyHash}`);
  }

  const code = await params.provider.getCode(params.contractAddress);
  if (!code || code === "0x") {
    throw new Error(`No contract bytecode deployed at ${params.contractAddress}`);
  }

  const settler = new ethers.Contract(params.contractAddress, SETTLER_ADMIN_ABI, params.provider);
  const [seqStatus, feeVault, balanceWei] = await Promise.all([
    settler.sequencerStatus() as Promise<bigint>,
    settler.trustedFeeVault() as Promise<string>,
    params.provider.getBalance(params.sequencerAddress)
  ]);

  if (Number(seqStatus) !== 0) {
    throw new Error(
      `AlreadyRegistered/Unexpected status: sequencerStatus is ${Number(seqStatus)} (expected 0 = UNREGISTERED)`
    );
  }
  if (feeVault === ethers.ZeroAddress) {
    throw new Error(
      `FeeVaultNotConfigured: trustedFeeVault is address(0). Run configure-settler-v2.ts first.`
    );
  }
  if (balanceWei < bondWei) {
    throw new Error(
      `Insufficient balance: ${params.sequencerAddress} holds ${ethers.formatEther(balanceWei)} QOR, requires >= ${ethers.formatEther(bondWei)} QOR bond`
    );
  }

  // Verify 0x...0a02 PQC registration & PoP
  const pqcIface = new ethers.Interface(PQC_STATUS_ABI);
  const rawStatus = await params.provider.call({
    to: PQC_STATUS_PRECOMPILE,
    data: pqcIface.encodeFunctionData("pqcKeyStatus", [params.sequencerAddress])
  });
  if (!rawStatus || rawStatus === "0x") {
    throw new Error(`0x...0a02 pqcKeyStatus returned empty for ${params.sequencerAddress}`);
  }
  const [registered, algorithmId, regPubKey, possessionProven] =
    pqcIface.decodeFunctionResult("pqcKeyStatus", rawStatus);
  const localHash = ethers.keccak256(dsaBytes).toLowerCase();
  const regHash = ethers.keccak256(ethers.getBytes(regPubKey)).toLowerCase();
  if (!registered || Number(algorithmId) !== 1 || !possessionProven || localHash !== regHash) {
    throw new Error(
      `PQC identity mismatch at 0x...0a02 for ${params.sequencerAddress}: registered=${registered}, algo=${algorithmId}, pop=${possessionProven}, localHash=${localHash}, regHash=${regHash}`
    );
  }

  const gasConfig = await estimateCompliantGasPrice(params.provider);
  const checks = [
    `Chain ID verified: ${actualChainId}`,
    `Contract bytecode present at ${params.contractAddress}`,
    `sequencerStatus == 0 (UNREGISTERED), trustedFeeVault == ${feeVault}`,
    `Sequencer ${params.sequencerAddress} PQC key verified on 0x...0a02 (${localHash})`,
    `Refund address validated: ${ethers.getAddress(params.refundAddress)}`,
    `Bond ${ethers.formatEther(bondWei)} QOR covered by balance ${ethers.formatEther(balanceWei)} QOR`,
    `Compliant gas price: ${gasConfig.gasPriceGwei} gwei`
  ];

  if (params.broadcast && (params.checkEvmWindow ?? true)) {
    const win = await queryEvmWindowStatus({ restUrl: params.windowRestUrl });
    if (!win.live) {
      throw new Error(
        `Broadcast blocked: EVM authorization window is ${win.statusText}`
      );
    }
    checks.push(`EVM authorization window live (${win.remainingBlocks} blocks remaining)`);
  }

  return {
    mode: params.broadcast ? "BROADCAST_READY" : "DRY_RUN",
    chainId: actualChainId,
    contractAddress: ethers.getAddress(params.contractAddress),
    callerAddress: ethers.getAddress(params.sequencerAddress),
    gasPriceWei: gasConfig.effectiveGasPriceWei,
    checks
  };
}
