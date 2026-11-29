import { ethers } from "ethers";
import {
  fetchMinGasPriceUqor,
  recommendedGasPriceUqor,
  fetchEvmWindow,
  MAX_EVM_WINDOW_BLOCKS,
  MAX_EVM_WINDOW_TXS,
  openEvmWindowMsg
} from "@qorechain/sdk";

export const DIANA_CHAIN_ID = 9800;
export const DEFAULT_DIANA_REST = "https://api-testnet.qore.host";
export const DEFAULT_DIANA_RPC = "https://evm-testnet.qore.host";

// 1 QOR = 10^6 uqor; 1 uqor = 10^12 wei; 1 QOR = 10^18 wei
export const UQOR_PER_QOR = 1_000_000n;
export const WEI_PER_UQOR = 1_000_000_000_000n;

// 0.1 uqor = 10^11 wei = 100 gwei
export const DIANA_MIN_GAS_FLOOR_WEI = 100_000_000_000n;
export const DEFAULT_HEADROOM_PERCENT = 12.5; // 112.5 gwei when floor is 100 gwei
export const DEFAULT_SETTLE_BATCH_GAS_LIMIT = 3_500_000n;

// EVM Authorization Window constants (MsgOpenEVMWindow.maxValue is denominated in uqor)
export const DEFAULT_EVM_WINDOW_BLOCKS = MAX_EVM_WINDOW_BLOCKS; // 17,280 blocks
export const DEFAULT_EVM_WINDOW_MAX_TXS = MAX_EVM_WINDOW_TXS;   // 1,000 txs
export const DEFAULT_EVM_WINDOW_MAX_VALUE_QOR = 100n;
export const DEFAULT_EVM_WINDOW_MAX_VALUE_UQOR =
  DEFAULT_EVM_WINDOW_MAX_VALUE_QOR * UQOR_PER_QOR; // 100,000,000 uqor = 100 QOR
export const DEFAULT_EVM_WINDOW_COSMOS_FEE_UQOR = 200_000n; // 0.2 QOR Cosmos native tx fee
export const DEFAULT_EVM_WINDOW_COSMOS_GAS = 1_000_000n;

export const DEFAULT_DEPLOYER_EVM = "0x7DE7d6CC73002f44A76334392555C9A4dDc0B561";
export const DEFAULT_DEPLOYER_COSMOS = "qor10hnadnrnqqh5ffmrxsuj24wf5nwupdtp0zw8kt";

export interface GasConfig {
  minGasFloorWei: bigint;
  recommendedGasPriceWei: bigint;
  effectiveGasPriceWei: bigint;
  headroomPercent: number;
  gasPriceGwei: string;
}

export interface EvmWindowReport {
  found: boolean;
  live: boolean;
  address: string;
  openedHeight: bigint;
  expiryHeight: bigint;
  remainingBlocks: bigint;
  remainingTxs: bigint;
  remainingValue: bigint;
  nativeOnly?: boolean;
  allowedTargets?: string[];
  statusText: string;
}

export interface GasOptions {
  headroomPercent?: number;
  restUrl?: string;
  customFloorWei?: bigint;
}

export interface WindowOptions {
  restUrl?: string;
  address?: string;
}

export interface DecorateOptions {
  gasLimit?: bigint;
  headroomPercent?: number;
  restUrl?: string;
  chainId?: number;
}

/**
 * Estimates consensus-compliant gas pricing for QoreChain Diana Testnet:
 * 1. Queries live EVM fee data and Cosmos REST feemarket parameters.
 * 2. Enforces the strict >= 0.1 uqor (100 gwei) floor.
 * 3. Applies calibrated headroom (default +12.5%) for 4.8KB post-quantum calldata payloads.
 */
export async function estimateCompliantGasPrice(
  provider: ethers.Provider,
  options?: GasOptions
): Promise<GasConfig> {
  const minFloor = options?.customFloorWei ?? DIANA_MIN_GAS_FLOOR_WEI;
  const headroom = options?.headroomPercent ?? DEFAULT_HEADROOM_PERCENT;
  const restUrl = options?.restUrl || DEFAULT_DIANA_REST;

  let networkPriceWei = minFloor;

  // 1. Query EVM JSON-RPC Fee Data
  try {
    const feeData = await provider.getFeeData();
    if (feeData.gasPrice && feeData.gasPrice > 0n) {
      networkPriceWei = feeData.gasPrice;
    }
  } catch {
    // Fall back to minFloor if EVM provider query fails
  }

  // 2. Query Cosmos REST Feemarket (if accessible)
  try {
    const minUqorStr = await fetchMinGasPriceUqor({ rest: restUrl });
    // 1 uqor = 10^12 wei, so 0.1 uqor = 10^11 wei = 100 gwei
    const minFromRestWei = ethers.parseUnits(minUqorStr, 12);
    if (minFromRestWei > minFloor) {
      networkPriceWei = minFromRestWei > networkPriceWei ? minFromRestWei : networkPriceWei;
    }
  } catch {
    // Non-fatal, minFloor remains enforced
  }

  // Enforce floor
  const baselineWei = networkPriceWei > minFloor ? networkPriceWei : minFloor;

  // Apply calibrated headroom: effective = baseline * (1 + headroom / 100)
  // Scaled integer arithmetic: (baseline * (1000 + headroom * 10)) / 1000
  const scaledMultiplier = BigInt(Math.round(1000 + headroom * 10));
  let effectiveGasPriceWei = (baselineWei * scaledMultiplier) / 1000n;

  if (effectiveGasPriceWei < minFloor) {
    effectiveGasPriceWei = minFloor;
  }

  // Recommended pricing
  const recommendedWei = (minFloor * 115n) / 100n; // 115 gwei

  return {
    minGasFloorWei: minFloor,
    recommendedGasPriceWei: recommendedWei,
    effectiveGasPriceWei,
    headroomPercent: headroom,
    gasPriceGwei: ethers.formatUnits(effectiveGasPriceWei, "gwei")
  };
}

/**
 * Audits the account's active EVM authorization window on Diana Testnet.
 */
export async function queryEvmWindowStatus(options?: WindowOptions): Promise<EvmWindowReport> {
  const restUrl = options?.restUrl || DEFAULT_DIANA_REST;
  const address = options?.address || DEFAULT_DEPLOYER_COSMOS;

  try {
    const raw = await fetchEvmWindow({ rest: restUrl, address });
    let statusText: string;

    if (raw.live) {
      statusText = `ACTIVE (Expires at block ${raw.expiryHeight}, ${raw.remainingBlocks} blocks remaining)`;
    } else if (raw.found) {
      statusText = `EXPIRED (Opened at block ${raw.openedHeight}, expired at block ${raw.expiryHeight})`;
    } else {
      statusText = "NO_RECORD_FOUND";
    }

    const rawAny = raw as any;
    const nativeOnly = typeof rawAny.nativeOnly === "boolean" ? rawAny.nativeOnly : undefined;
    const allowedTargets = Array.isArray(rawAny.allowedTargets)
      ? rawAny.allowedTargets.map((t: string) => ethers.getAddress(t))
      : undefined;

    return {
      found: raw.found,
      live: raw.live,
      address,
      openedHeight: raw.openedHeight,
      expiryHeight: raw.expiryHeight,
      remainingBlocks: raw.remainingBlocks,
      remainingTxs: raw.remainingTxs,
      remainingValue: raw.remainingValue,
      nativeOnly,
      allowedTargets,
      statusText
    };
  } catch (err: any) {
    const isNotFound =
      err?.message &&
      (err.message.includes("404") ||
        err.message.includes("400") ||
        err.message.includes("not found") ||
        err.message.includes("does not exist"));

    return {
      found: false,
      live: false,
      address,
      openedHeight: 0n,
      expiryHeight: 0n,
      remainingBlocks: 0n,
      remainingTxs: 0n,
      remainingValue: 0n,
      statusText: isNotFound ? "NO_RECORD_FOUND" : `QUERY_ERROR: ${err?.message || String(err)}`
    };
  }
}

/**
 * Verifies that an EVM authorization window is live, NOT QOR-only (nativeOnly === false),
 * and permits calls to expectedTargetAddress (QoreX 1.2.5 compatibility guard).
 */
export function assertScopedEvmWindow(
  report: EvmWindowReport,
  expectedTargetAddress: string,
  minRemainingBlocks: bigint = 1n
): void {
  if (!report.found || !report.live) {
    throw new Error(
      `EVM authorization window is not live (${report.statusText}). Open a scoped V2 window before broadcasting.`
    );
  }
  if (report.remainingBlocks < minRemainingBlocks) {
    throw new Error(
      `EVM authorization window has insufficient remaining blocks (${report.remainingBlocks} < ${minRemainingBlocks}).`
    );
  }
  if (report.remainingTxs <= 0n) {
    throw new Error("EVM authorization window has 0 remaining transactions.");
  }
  if (report.nativeOnly === true) {
    throw new Error(
      "EVM authorization window is QOR-only (nativeOnly=true, QoreX 1.2.5 default). Contract calls like depositNative/settleBatch/executeWithdrawal will fail; open a scoped window with nativeOnly=false."
    );
  }
  const normalizedTarget = ethers.getAddress(expectedTargetAddress).toLowerCase();
  if (
    report.allowedTargets &&
    report.allowedTargets.length > 0 &&
    !report.allowedTargets.some((t) => t.toLowerCase() === normalizedTarget)
  ) {
    throw new Error(
      `EVM authorization window allowedTargets [${report.allowedTargets.join(", ")}] does not authorize ${expectedTargetAddress}.`
    );
  }
}

/**
 * Decorates an Ethers transaction request with consensus-compliant Diana parameters:
 * 1. Sets gasPrice >= 0.1 uqor (with calibrated headroom).
 * 2. Sets chainId strictly to 9800.
 * 3. Sets or estimates gasLimit.
 */
export async function decorateTransaction(
  tx: ethers.TransactionRequest,
  provider: ethers.Provider,
  options?: DecorateOptions
): Promise<ethers.TransactionRequest> {
  const decorated: ethers.TransactionRequest = { ...tx };
  const targetChainId = options?.chainId ?? DIANA_CHAIN_ID;

  // 1. Gas pricing decoration
  const gasConfig = await estimateCompliantGasPrice(provider, {
    headroomPercent: options?.headroomPercent,
    restUrl: options?.restUrl
  });

  decorated.gasPrice = gasConfig.effectiveGasPriceWei;
  decorated.chainId = targetChainId;

  // 2. Gas limit decoration
  if (options?.gasLimit) {
    decorated.gasLimit = options.gasLimit;
  } else if (!decorated.gasLimit) {
    try {
      const estimated = await provider.estimateGas(decorated);
      // Add 20% buffer on top of simulation
      decorated.gasLimit = (estimated * 120n) / 100n;
    } catch {
      decorated.gasLimit = DEFAULT_SETTLE_BATCH_GAS_LIMIT;
    }
  }

  return decorated;
}

/**
 * Formats a clean human-readable diagnostic report for gas and EVM authorization window status.
 */
export function formatSafetyReport(gas: GasConfig, win: EvmWindowReport): string {
  const divider = "================================================================================";
  const subDivider = "--------------------------------------------------------------------------------";

  return [
    divider,
    "  OreVeil Diana Gas & EVM Window Safety Guard Report",
    divider,
    `Chain ID:                  ${DIANA_CHAIN_ID}`,
    `Minimum Gas Floor:         ${ethers.formatUnits(gas.minGasFloorWei, "gwei")} gwei (${gas.minGasFloorWei} wei)`,
    `Effective Gas Price:       ${gas.gasPriceGwei} gwei (${gas.effectiveGasPriceWei} wei)`,
    `Applied Safety Headroom:   +${gas.headroomPercent}%`,
    subDivider,
    `EVM Authorization Target:  ${win.address}`,
    `EVM Window Status:         ${win.statusText}`,
    `Window Live on Diana:      ${win.live ? "[YES - HEALTHY]" : "[NO - EXPIRED/INACTIVE]"}`,
    `Remaining Blocks:          ${win.remainingBlocks}`,
    `Remaining Transactions:    ${win.remainingTxs}`,
    divider
  ].join("\n");
}

/**
 * Converts whole QOR into uqor (1 QOR = 1,000,000 uqor).
 */
export function qorToUqor(qor: bigint): bigint {
  if (qor <= 0n) {
    throw new Error(`qorToUqor: amount must be positive, got ${qor}`);
  }
  return qor * UQOR_PER_QOR;
}

/**
 * Converts wei to uqor rounding up (1 uqor = 10^12 wei), matching QoreChain's window charging rule.
 */
export function weiToUqorCeil(wei: bigint): bigint {
  if (wei < 0n) {
    throw new Error(`weiToUqorCeil: wei must not be negative, got ${wei}`);
  }
  return (wei + WEI_PER_UQOR - 1n) / WEI_PER_UQOR;
}

/**
 * Computes maximum window consumption in uqor for one EVM transaction:
 * ceil((valueWei + gasLimit * gasPriceWei) / 10^12).
 */
export function computeEvmTxWindowCostUqor(tx: {
  valueWei?: bigint;
  gasLimit: bigint;
  gasPriceWei: bigint;
}): bigint {
  const value = tx.valueWei ?? 0n;
  if (value < 0n || tx.gasLimit <= 0n || tx.gasPriceWei <= 0n) {
    throw new Error("computeEvmTxWindowCostUqor: invalid transaction value or gas bounds");
  }
  return weiToUqorCeil(value + tx.gasLimit * tx.gasPriceWei);
}

/**
 * Builds and validates MsgOpenEVMWindow parameters against @qorechain/sdk bounds.
 * Ensures maxValue is explicitly in uqor (not wei) and within expected bounds.
 */
export function buildEvmWindowOpenParams(params: {
  sender: string;
  blocks?: bigint;
  maxTxs?: bigint;
  maxValueUqor?: bigint;
  allowedTargets?: string[];
  nativeOnly?: boolean;
}) {
  const blocks = params.blocks ?? DEFAULT_EVM_WINDOW_BLOCKS;
  const maxTxs = params.maxTxs ?? DEFAULT_EVM_WINDOW_MAX_TXS;
  const maxValue = params.maxValueUqor ?? DEFAULT_EVM_WINDOW_MAX_VALUE_UQOR;
  const allowedTargets = params.allowedTargets?.map((t) => ethers.getAddress(t));
  const nativeOnly = params.nativeOnly ?? false;

  if (blocks <= 0n || blocks > MAX_EVM_WINDOW_BLOCKS) {
    throw new Error(
      `EVM window blocks (${blocks}) outside chain range [1, ${MAX_EVM_WINDOW_BLOCKS}]`
    );
  }
  if (maxTxs <= 0n || maxTxs > MAX_EVM_WINDOW_TXS) {
    throw new Error(
      `EVM window maxTxs (${maxTxs}) outside chain range [1, ${MAX_EVM_WINDOW_TXS}]`
    );
  }
  if (maxValue <= 0n) {
    throw new Error(`EVM window maxValue (${maxValue} uqor) must be > 0`);
  }
  if (allowedTargets && allowedTargets.length > 0 && nativeOnly) {
    throw new Error("EVM window cannot combine allowedTargets with nativeOnly=true");
  }

  // Validate against actual SDK openEvmWindowMsg encoder & bounds checker
  return openEvmWindowMsg({
    sender: params.sender,
    blocks,
    maxTxs,
    maxValue,
    ...(allowedTargets !== undefined ? { allowedTargets } : {}),
    ...(params.nativeOnly !== undefined ? { nativeOnly } : {})
  });
}
