import { ethers } from "ethers";
import { evmToQor, fetchEvmWindow, type EvmWindow } from "@qorechain/sdk";

export type ChallengeMethod = "challengeBatch" | "challengeStateTransition";

export const DEFAULT_MIN_CHALLENGER_BALANCE_WEI = 1_000_000_000_000_000_000n; // 1.0 QOR (covers 4.27M+ gas worst-case challengeStateTransition + margin)

export type ChallengeStatus =
  | "RESERVED"
  | "SIGNED_OUTBOX"
  | "BROADCAST_PENDING"
  | "CONFIRMED"
  | "EXTERNALLY_CHALLENGED"
  | "REVERTED"
  | "EXPIRED"
  | "FAILED"
  | "SKIPPED_UNPROVABLE";

export type ChallengeLifecycleStage =
  | "FRAUD_DETECTED"
  | "AUTO_CHALLENGE_DISABLED"
  | "PROOF_PREPARATION_STARTED"
  | "PROOF_VALIDATION_PASSED"
  | "PROOF_VALIDATION_FAILED"
  | "CHALLENGE_WINDOW_EXPIRED"
  | "CHALLENGE_TX_SIGNED_OUTBOX"
  | "CHALLENGE_SUBMISSION_ATTEMPTED"
  | "CHALLENGE_TX_BROADCAST_PENDING"
  | "CHALLENGE_RECOVERY_RESUMED"
  | "CHALLENGE_TX_CONFIRMED"
  | "CHALLENGE_EXTERNALLY_CHALLENGED"
  | "CHALLENGE_TX_REVERTED";

export interface ChallengeLifecycleEvent {
  stage: ChallengeLifecycleStage;
  batchId: number;
  method?: ChallengeMethod;
  txHash?: string;
  reason: string;
  timestamp: string;
}

export interface ChallengeCandidate {
  batchId: number;
  blockNumber: number;
  transactionHash: string;
  reason: string;
  daPayload: Uint8Array;
  prevAccounts: Array<{ trader: string; asset: string; balance: bigint }>;
  priorBatchId?: number;
  priorDaPayload?: Uint8Array;
}

export interface ChallengeAttemptResult {
  batchId: number;
  submitted: boolean;
  status: ChallengeStatus;
  method?: ChallengeMethod;
  txHash?: string;
  attempts: number;
  reasonCode?: number;
  challengerRewardWei?: bigint;
  burnedWei?: bigint;
  error?: string;
}

export interface AutoChallengeValidationConfig {
  provider: ethers.Provider;
  settlerContract: ethers.Contract;
  settlerAddress: string;
  chainId: number;
  expectedSettlerAddress?: string;
  challengerSigner: ethers.Signer;
  minChallengerBalanceWei: bigint;
  allowSameSignerAsSequencer: boolean;
  maxTxCount: number;
  currentTxCount: number;
  requireEvmWindowCheck?: boolean;
  windowRestUrl?: string;
  minRemainingWindowBlocks?: bigint;
  estimatedGasLimit?: bigint;
  gasPriceWei?: bigint;
  maxFeePerGasWei?: bigint;
  balanceSafetyMarginBps?: bigint;
  windowFetcher?: (restUrl: string, cosmosAddress: string) => Promise<EvmWindow>;
}

const TRANSIENT_ERROR_PATTERNS = [
  "network_error",
  "timeout",
  "econnreset",
  "econnrefused",
  "etimedout",
  "eai_again",
  "socket hang up",
  "nonce_expired",
  "nonce too low",
  "replacement_underpriced",
  "replacement fee too low",
  "already known",
  "header not found",
  "429",
  "502",
  "503",
  "504"
];

export function isTransientChallengeError(err: unknown): boolean {
  const msg = (
    err instanceof Error ? `${(err as any).code ?? ""} ${err.message}` : String(err)
  ).toLowerCase();
  return TRANSIENT_ERROR_PATTERNS.some((p) => msg.includes(p));
}

/**
 * Classifies whether a Watchtower divergence finding maps to a supported on-chain
 * OreVeilSettler V2 fraud-challenge method. Returns null when unprovable on-chain.
 */
export function classifyProvableChallengeMethod(
  candidate: ChallengeCandidate
): { method: ChallengeMethod; details: string } | null {
  const r = candidate.reason;

  // Unprovable / local-only / missing DA conditions must NEVER submit a challenge
  if (
    r.includes("MISSING_DA_PAYLOAD") ||
    r.includes("MISSING_DA_ON_REORG") ||
    r.includes("CUTOFF_HISTORY_UNAVAILABLE") ||
    r.includes("DataHashMismatch") ||
    r.includes("FINALITY_UNVERIFIED") ||
    r.includes("MPT_VERIFICATION_FAILED")
  ) {
    return null;
  }

  if (!candidate.daPayload || candidate.daPayload.length < 85) {
    // Only challengeBatch reason 1 accepts < 85 bytes if hash matches batchDataHashes
    if (r.includes("MALFORMED_DA_PAYLOAD") && candidate.daPayload && candidate.daPayload.length > 0) {
      return { method: "challengeBatch", details: "Reason 1: Malformed DA payload" };
    }
    return null;
  }

  // Cross-batch fill nonce replay (Reason 5) requires priorBatchId + priorDaPayload
  if (r.includes("REPLAYED_FILL_NONCE")) {
    if (
      candidate.priorBatchId &&
      candidate.priorBatchId > 0 &&
      candidate.priorDaPayload &&
      candidate.priorDaPayload.length >= 85
    ) {
      return { method: "challengeBatch", details: "Reason 5: Cross-batch fill nonce replay" };
    }
    // Intra-batch duplicate or missing prior DA fallback
    return { method: "challengeBatch", details: "Reason 3/5: Fill nonce duplication" };
  }

  // DA-only fraud (Reasons 1-4)
  if (
    r.includes("MALFORMED_DA_PAYLOAD") ||
    r.includes("BatchIdMismatch") ||
    r.includes("FEE_VAULT_MISMATCH") ||
    r.includes("INVALID_CUTOFF_BLOCK") ||
    r.includes("MARKET_CONSERVATION_VIOLATION") ||
    r.includes("WITHDRAWAL_ROOT_MISMATCH")
  ) {
    return { method: "challengeBatch", details: `DA structural/root fraud: ${r}` };
  }

  // State-transition & withdrawal-backing fraud (Reasons 6-7)
  if (
    r.includes("StateTransitionMismatch") ||
    r.includes("ACCOUNT_COUNT_MISMATCH") ||
    r.includes("insufficient balance") ||
    r.includes("cutoff interval")
  ) {
    return { method: "challengeStateTransition", details: `State transition/backing fraud: ${r}` };
  }

  return null;
}

/**
 * Validates challenger signer identity, chain ID, target contract, balance, and tx budget.
 */
export async function validateChallengerAuthorization(
  cfg: AutoChallengeValidationConfig
): Promise<{
  challengerAddress: string;
  gasLimit: bigint;
  gasPriceWei: bigint;
  txMaxCostWei: bigint;
  requiredBalanceWei: bigint;
  requiredUqor: bigint;
}> {
  const net = await cfg.provider.getNetwork();
  if (Number(net.chainId) !== cfg.chainId) {
    throw new Error(
      `Challenger chainId mismatch: provider=${Number(net.chainId)}, expected=${cfg.chainId}`
    );
  }

  if (
    cfg.expectedSettlerAddress &&
    cfg.settlerAddress.toLowerCase() !== cfg.expectedSettlerAddress.toLowerCase()
  ) {
    throw new Error(
      `Challenger settler mismatch: active=${cfg.settlerAddress}, expected=${cfg.expectedSettlerAddress}`
    );
  }

  if (cfg.currentTxCount >= cfg.maxTxCount) {
    throw new Error(
      `Challenger transaction budget exhausted: ${cfg.currentTxCount} >= max ${cfg.maxTxCount}`
    );
  }

  const challengerAddress = await cfg.challengerSigner.getAddress();
  if (!ethers.isAddress(challengerAddress) || challengerAddress === ethers.ZeroAddress) {
    throw new Error(`Invalid challenger signer address: ${challengerAddress}`);
  }

  if (!cfg.allowSameSignerAsSequencer) {
    try {
      const seqAddr: string = await cfg.settlerContract.sequencerAddress();
      if (seqAddr && seqAddr !== ethers.ZeroAddress && seqAddr.toLowerCase() === challengerAddress.toLowerCase()) {
        throw new Error(
          `Challenger signer ${challengerAddress} matches on-chain sequencerAddress; separate challenger role required`
        );
      }
    } catch (err: any) {
      if (err?.message?.includes("separate challenger role required")) {
        throw err;
      }
      // Ignore if mock/contract ABI lacks sequencerAddress()
    }
  }

  const gasLimit = cfg.estimatedGasLimit ?? 5_500_000n;
  const gasPriceWei = cfg.gasPriceWei ?? cfg.maxFeePerGasWei ?? 135_000_000_000n;
  const txMaxCostWei = gasLimit * gasPriceWei;
  const marginBps = cfg.balanceSafetyMarginBps ?? 2000n; // +20% explicit safety margin
  const dynamicMinBalanceWei = txMaxCostWei + (txMaxCostWei * marginBps) / 10_000n;
  const requiredBalanceWei =
    cfg.minChallengerBalanceWei > dynamicMinBalanceWei
      ? cfg.minChallengerBalanceWei
      : dynamicMinBalanceWei;
  const requiredUqor = (txMaxCostWei + 999_999_999_999n) / 1_000_000_000_000n;

  const balance = await cfg.provider.getBalance(challengerAddress);
  if (balance < requiredBalanceWei) {
    throw new Error(
      `Challenger ${challengerAddress} balance ${ethers.formatEther(balance)} QOR below required ${ethers.formatEther(requiredBalanceWei)} QOR (txMaxCost=${ethers.formatEther(txMaxCostWei)} QOR + ${Number(marginBps) / 100}% safety margin)`
    );
  }

  const shouldCheckWindow = cfg.requireEvmWindowCheck ?? (cfg.chainId === 9800);
  if (shouldCheckWindow) {
    // 1. Verify challenger's own ML-DSA-87 key registration on 0x...0a02
    const pqcIface = new ethers.Interface([
      "function pqcKeyStatus(address addr) external view returns (bool registered, uint8 algorithmId, bytes pubkey, bool possessionProven)"
    ]);
    const rawPqc = await cfg.provider.call({
      to: "0x0000000000000000000000000000000000000a02",
      data: pqcIface.encodeFunctionData("pqcKeyStatus", [challengerAddress])
    });
    if (!rawPqc || rawPqc === "0x") {
      throw new Error(`Challenger ${challengerAddress} has no PQC key registered at 0x...0a02`);
    }
    const [pqcReg, algoId, , popProven] = pqcIface.decodeFunctionResult("pqcKeyStatus", rawPqc);
    if (!pqcReg || Number(algoId) !== 1 || !popProven) {
      throw new Error(
        `Challenger ${challengerAddress} PQC registration invalid (registered=${pqcReg}, algorithmId=${algoId}, possessionProven=${popProven})`
      );
    }

    // 2. Verify challenger's live EVM authorization window & spending capacity
    const restUrl = cfg.windowRestUrl || "https://api-testnet.qore.host";
    const cosmosAddr = evmToQor(challengerAddress);
    const win = cfg.windowFetcher
      ? await cfg.windowFetcher(restUrl, cosmosAddr)
      : await fetchEvmWindow({ rest: restUrl, address: cosmosAddr });

    if (!win.found || !win.live) {
      throw new Error(
        `Challenger ${challengerAddress} (${cosmosAddr}) EVM authorization window is not live (found=${win.found}, live=${win.live})`
      );
    }
    const minBlocks = cfg.minRemainingWindowBlocks ?? 5n;
    if (win.remainingBlocks < minBlocks) {
      throw new Error(
        `Challenger EVM window remainingBlocks=${win.remainingBlocks} below minimum ${minBlocks}`
      );
    }
    if (win.remainingTxs < 1n) {
      throw new Error(`Challenger EVM window remainingTxs=${win.remainingTxs} < 1`);
    }
    if (win.nativeOnly) {
      throw new Error(
        `Challenger EVM window has nativeOnly=true, which blocks contract calls to ${cfg.settlerAddress}`
      );
    }
    if (
      win.allowedTargets.length > 0 &&
      !win.allowedTargets.some((t: string) => t.toLowerCase() === cfg.settlerAddress.toLowerCase())
    ) {
      throw new Error(
        `Challenger EVM window allowedTargets does not permit OreVeilSettler ${cfg.settlerAddress}`
      );
    }

    if (win.remainingValue < requiredUqor) {
      throw new Error(
        `Challenger EVM window remainingValue=${win.remainingValue} uqor below required ${requiredUqor} uqor (${gasLimit} gas @ ${ethers.formatUnits(gasPriceWei, "gwei")} gwei)`
      );
    }
  }

  return {
    challengerAddress,
    gasLimit,
    gasPriceWei,
    txMaxCostWei,
    requiredBalanceWei,
    requiredUqor
  };
}

/**
 * Computes exact [startDepositIdx, endDepositIdx) slice from on-chain depositLog.
 */
export async function resolveOnChainDepositSlice(
  settlerContract: ethers.Contract,
  batchId: number
): Promise<{ startDepositIdx: number; endDepositIdx: number }> {
  const prevCutoff =
    batchId > 1 ? Number(await settlerContract.batchDepositCutoffBlocks(BigInt(batchId - 1))) : 0;
  const cutoff = Number(await settlerContract.batchDepositCutoffBlocks(BigInt(batchId)));
  const totalDeposits = Number(await settlerContract.getDepositLogLength());
  let startIdx = totalDeposits;
  let endIdx = totalDeposits;
  for (let i = 0; i < totalDeposits; i++) {
    const rec = await settlerContract.depositLog(BigInt(i));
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
  return { startDepositIdx: startIdx, endDepositIdx: endIdx };
}

/**
 * Computes the exact V2 withdrawal Merkle root matching OreVeilSettler._computeWithdrawalRootFromDA.
 */
export function computeWithdrawalRootFromDA(params: {
  chainId: number;
  settlerAddress: string;
  batchId: number;
  withdrawals: Array<{ index: number; recipient: string; asset: string; amount: bigint }>;
}): string {
  if (params.withdrawals.length === 0) return ethers.ZeroHash;
  const abi = ethers.AbiCoder.defaultAbiCoder();
  let layer = params.withdrawals.map((w) =>
    ethers.keccak256(
      abi.encode(
        ["uint256", "address", "uint256", "uint256", "address", "address", "uint256"],
        [
          BigInt(params.chainId),
          params.settlerAddress,
          BigInt(params.batchId),
          BigInt(w.index),
          w.recipient,
          w.asset,
          w.amount
        ]
      )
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
