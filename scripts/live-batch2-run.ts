import { ethers } from "ethers";
import * as path from "path";
import * as dotenv from "dotenv";
import { DIANA_CHAIN_ID, BatchSequencer } from "../sequencer/batchSequencer";
import { decodeBatchDA } from "../sequencer/batchEncoding";
import {
  DEFAULT_DIANA_RPC,
  DEFAULT_DEPLOYER_EVM,
  queryEvmWindowStatus,
  assertScopedEvmWindow,
  EvmWindowReport
} from "./lib/safetyGuards";
import {
  BATCH_1_VERIFIED_STATE,
  hydratePostBatch1Ledger,
  resolveAndVerifyV2SigningKey
} from "./lib/batch2Simulation";
import { OffchainRollupPipeline } from "./lib/offchainPipeline";
import {
  PortableSettlementReceipt,
  verifySettlementReceiptOffline
} from "./lib/settlementReceipt";
import { WithdrawalTree, resolveVerifiedDepositCutoffSnapshot } from "./lib/withdrawalTreePipeline";
import { OreVeilSettler__factory } from "../typechain-types/factories/contracts/OreVeilSettler__factory";

dotenv.config();

export interface LiveBatch2DryRunOptions {
  provider?: ethers.Provider;
  settlerAddress?: string;
  chainId?: number;
  dsaKeyPath?: string;
  kemKeyPath?: string;
  /** Optional expected ML-DSA-87 public key hash override (isolated tests only; defaults to verified Diana V2 key hash). */
  expectedDsaPublicKeyHash?: string;
  windowReport?: EvmWindowReport;
  skipWindowQuery?: boolean;
  expectedLatestBatchId?: number;
  expectedPrevStateRoot?: string;
  signerAddress?: string;
  /** Optional explicit post-Batch-1 eligible deposits (used in isolated tests) */
  overrideEligibleDeposits?: Array<{ trader: string; asset: string; amount: bigint }>;
  /** Optional explicit withdrawal claim backed by verified Batch 1 balance */
  withdrawalWei?: bigint;
  /** Optional invalid DA payload override for negative tests */
  overrideDaPayloadHex?: string;
  /** Optional invalid signature override for negative tests */
  overrideSignatureHex?: string;
  silent?: boolean;
}

export interface LiveBatch2DryRunReport {
  status:
    | "DRY_RUN_PASSED"
    | "BLOCKED_NO_GENUINE_ACTIVITY"
    | "BLOCKED_CONTRACT_NOT_READY"
    | "BLOCKED_EVM_WINDOW"
    | "FAILED";
  reason?: string;
  chainId: number;
  settlerAddress: string;
  latestBatchIdOnChain?: number;
  targetBatchId: number;
  prevStateRoot: string;
  depositLogLengthOnChain?: number;
  eligiblePostBatch1Deposits: number;
  sequencerStatus?: number;
  evmWindowRemainingBlocks?: string;
  evmWindowRemainingTxs?: string;
  currentBlockNumber?: number;
  cutoffBlockNumber?: number;
  cutoffBlockHash?: string;
  newStateRoot?: string;
  withdrawalRoot?: string;
  dataHash?: string;
  signatureVerifiedLocally?: boolean;
  offlineReceiptValid?: boolean;
  staticCallPassed?: boolean;
  staticCallError?: string;
}

/**
 * Strictly dry-run-only Batch 2 preparation runner.
 * Never signs or broadcasts transactions; fails closed if genuine post-Batch-1
 * activity, scoped EVM window, contract readiness, key verification, or staticCall fails.
 */
export async function runLiveBatch2DryRun(
  options: LiveBatch2DryRunOptions = {}
): Promise<LiveBatch2DryRunReport> {
  const chainId = options.chainId ?? DIANA_CHAIN_ID;
  const settlerAddress = ethers.getAddress(
    options.settlerAddress ?? BATCH_1_VERIFIED_STATE.settlerAddress
  );
  const log = (msg: string) => {
    if (!options.silent) console.log(msg);
  };

  // 1. Hydrate verified Batch 1 post-state ledger & confirm prevStateRoot
  const ledger = hydratePostBatch1Ledger({
    expectedBatch1StateRoot: options.expectedPrevStateRoot ?? BATCH_1_VERIFIED_STATE.stateRoot
  });
  const hydratedRoot = ledger.computeStateRoot("V2_ACTIVE").toLowerCase();

  const provider =
    options.provider ??
    new ethers.JsonRpcProvider(DEFAULT_DIANA_RPC, undefined, {
      staticNetwork: ethers.Network.from(chainId)
    });

  const settler = OreVeilSettler__factory.connect(settlerAddress, provider);

  // 2. Read current Diana V2 contract state
  const [
    latestBatchIdBig,
    latestStateRootRaw,
    lastDepositCutoffBig,
    sequencerStatusBig,
    sequencerAddressRaw,
    trustedFeeVaultRaw,
    depositLogLenBig,
    challengeWindowBig,
    batch1TsBig,
    batch1Challenged
  ] = await Promise.all([
    settler.latestBatchId(),
    settler.latestStateRoot(),
    settler.lastDepositCutoffBlock(),
    settler.sequencerStatus(),
    settler.sequencerAddress(),
    settler.trustedFeeVault(),
    settler.getDepositLogLength(),
    settler.challengeWindow(),
    settler.batchTimestamps(1n),
    settler.batchChallenged(1n)
  ]);

  const latestBatchIdOnChain = Number(latestBatchIdBig);
  const targetBatchId = options.expectedLatestBatchId !== undefined
    ? options.expectedLatestBatchId + 1
    : latestBatchIdOnChain + 1;
  const latestStateRoot = String(latestStateRootRaw).toLowerCase();
  const sequencerStatus = Number(sequencerStatusBig);
  const depositLogLengthOnChain = Number(depositLogLenBig);

  if (sequencerStatus !== 1) {
    return {
      status: "BLOCKED_CONTRACT_NOT_READY",
      reason: `Sequencer is not ACTIVE (sequencerStatus=${sequencerStatus}, expected 1)`,
      chainId,
      settlerAddress,
      latestBatchIdOnChain,
      targetBatchId,
      prevStateRoot: hydratedRoot,
      depositLogLengthOnChain,
      eligiblePostBatch1Deposits: 0,
      sequencerStatus
    };
  }

  if (latestBatchIdOnChain !== 1 || targetBatchId !== 2) {
    return {
      status: "BLOCKED_CONTRACT_NOT_READY",
      reason: `Unexpected batch sequence: latestBatchIdOnChain=${latestBatchIdOnChain}, targetBatchId=${targetBatchId} (expected 1 -> 2)`,
      chainId,
      settlerAddress,
      latestBatchIdOnChain,
      targetBatchId,
      prevStateRoot: hydratedRoot,
      depositLogLengthOnChain,
      eligiblePostBatch1Deposits: 0,
      sequencerStatus
    };
  }

  if (latestStateRoot !== hydratedRoot) {
    return {
      status: "BLOCKED_CONTRACT_NOT_READY",
      reason: `On-chain latestStateRoot (${latestStateRoot}) != hydrated Batch 1 stateRoot (${hydratedRoot})`,
      chainId,
      settlerAddress,
      latestBatchIdOnChain,
      targetBatchId,
      prevStateRoot: hydratedRoot,
      depositLogLengthOnChain,
      eligiblePostBatch1Deposits: 0,
      sequencerStatus
    };
  }

  if (batch1Challenged) {
    return {
      status: "BLOCKED_CONTRACT_NOT_READY",
      reason: "Batch 1 is flagged as challenged on-chain",
      chainId,
      settlerAddress,
      latestBatchIdOnChain,
      targetBatchId,
      prevStateRoot: hydratedRoot,
      depositLogLengthOnChain,
      eligiblePostBatch1Deposits: 0,
      sequencerStatus
    };
  }

  // 3. Retrieve current block, challenge-window status, and verified lag-safe cutoff snapshot
  const currentBlockNumber = await provider.getBlockNumber();
  const currentBlock = await provider.getBlock(currentBlockNumber);
  if (!currentBlock?.hash) {
    return {
      status: "FAILED",
      reason: `Unable to fetch block header #${currentBlockNumber}`,
      chainId,
      settlerAddress,
      latestBatchIdOnChain,
      targetBatchId,
      prevStateRoot: hydratedRoot,
      depositLogLengthOnChain,
      eligiblePostBatch1Deposits: 0,
      sequencerStatus
    };
  }

  if (Number(currentBlock.timestamp) < Number(batch1TsBig) + Number(challengeWindowBig)) {
    return {
      status: "BLOCKED_CONTRACT_NOT_READY",
      reason: "Batch 1 challenge window has not yet elapsed",
      chainId,
      settlerAddress,
      latestBatchIdOnChain,
      targetBatchId,
      prevStateRoot: hydratedRoot,
      depositLogLengthOnChain,
      eligiblePostBatch1Deposits: 0,
      sequencerStatus,
      currentBlockNumber
    };
  }

  let cutoffBlockNumber = Number(lastDepositCutoffBig);
  let cutoffBlockHash = ethers.ZeroHash;
  let scopedEligibleDeposits: Array<{ trader: string; asset: string; amount: bigint; blockNumber: number }> = [];
  try {
    const snap = await resolveVerifiedDepositCutoffSnapshot({
      provider,
      settlerAddress,
      onChainLastCutoffBlock: Number(lastDepositCutoffBig),
      waitForSettlementBlock: false,
      fetchCandidateDeposits: !options.overrideEligibleDeposits
        ? async () => {
            const out: Array<{ trader: string; asset: string; amount: bigint; blockNumber: number }> = [];
            for (let i = 1; i < depositLogLengthOnChain; i++) {
              const rec = await settler.depositLog(BigInt(i));
              out.push({
                trader: ethers.getAddress(rec.user),
                asset: ethers.getAddress(rec.asset),
                amount: BigInt(rec.amount),
                blockNumber: Number(rec.blockNumber)
              });
            }
            return out;
          }
        : undefined
    });
    cutoffBlockNumber = snap.cutoffBlockNumber;
    cutoffBlockHash = snap.cutoffBlockHash;
    scopedEligibleDeposits = snap.includedDeposits;
  } catch (cutoffErr: any) {
    return {
      status: "FAILED",
      reason: cutoffErr?.message ?? String(cutoffErr),
      chainId,
      settlerAddress,
      latestBatchIdOnChain,
      targetBatchId,
      prevStateRoot: hydratedRoot,
      depositLogLengthOnChain,
      eligiblePostBatch1Deposits: 0,
      sequencerStatus,
      currentBlockNumber
    };
  }
  const cutoffBlockObj = { hash: cutoffBlockHash };

  // 4. Check scoped EVM window
  let winReport: EvmWindowReport | undefined = options.windowReport;
  if (!winReport && !options.skipWindowQuery && chainId === DIANA_CHAIN_ID) {
    const { evmToQor } = await import("@qorechain/sdk");
    const actor = options.signerAddress ?? String(sequencerAddressRaw ?? DEFAULT_DEPLOYER_EVM);
    winReport = await queryEvmWindowStatus({ address: evmToQor(actor) });
  }
  if (winReport) {
    try {
      assertScopedEvmWindow(winReport, settlerAddress, 1n);
    } catch (winErr: any) {
      return {
        status: "BLOCKED_EVM_WINDOW",
        reason: winErr?.message ?? String(winErr),
        chainId,
        settlerAddress,
        latestBatchIdOnChain,
        targetBatchId,
        prevStateRoot: hydratedRoot,
        depositLogLengthOnChain,
        eligiblePostBatch1Deposits: 0,
        sequencerStatus,
        evmWindowRemainingBlocks: winReport.remainingBlocks.toString(),
        evmWindowRemainingTxs: winReport.remainingTxs.toString(),
        currentBlockNumber,
        cutoffBlockNumber,
        cutoffBlockHash: cutoffBlockObj.hash
      };
    }
  }

  // 5. Check actual eligible post-Batch-1 deposits (strictly inside (prevCutoff, cutoffBlockNumber])
  const eligibleDeposits: Array<{ trader: string; asset: string; amount: bigint }> =
    options.overrideEligibleDeposits
      ? [...options.overrideEligibleDeposits]
      : scopedEligibleDeposits.map((d) => ({
          trader: d.trader,
          asset: d.asset,
          amount: d.amount
        }));

  const hasWithdrawal = options.withdrawalWei !== undefined && options.withdrawalWei > 0n;
  if (eligibleDeposits.length === 0 && !hasWithdrawal) {
    log("[Dry-Run] BLOCKED_NO_GENUINE_ACTIVITY: zero post-Batch-1 deposits or authorized withdrawals.");
    return {
      status: "BLOCKED_NO_GENUINE_ACTIVITY",
      reason:
        "BLOCKED_NO_GENUINE_ACTIVITY: depositLogLength=1 (dep0 already applied in Batch 1) and no eligible post-Batch-1 deposits or withdrawal claims exist.",
      chainId,
      settlerAddress,
      latestBatchIdOnChain,
      targetBatchId,
      prevStateRoot: hydratedRoot,
      depositLogLengthOnChain,
      eligiblePostBatch1Deposits: 0,
      sequencerStatus,
      evmWindowRemainingBlocks: winReport?.remainingBlocks.toString(),
      evmWindowRemainingTxs: winReport?.remainingTxs.toString(),
      currentBlockNumber,
      cutoffBlockNumber,
      cutoffBlockHash: cutoffBlockObj.hash
    };
  }

  // 6. Verify V2 ML-DSA-87 signing key & construct Batch 2 payload
  const keyInfo = resolveAndVerifyV2SigningKey({
    dsaKeyPath: options.dsaKeyPath,
    expectedPublicKeyHash: options.expectedDsaPublicKeyHash
  });
  const pipeline = new OffchainRollupPipeline({
    chainId,
    settlerAddress,
    dsaKeypair: { publicKey: keyInfo.publicKey, secretKey: keyInfo.secretKey },
    sequencerKemKeyPath: options.kemKeyPath,
    initialLedger: ledger
  });

  const withdrawals = hasWithdrawal
    ? [
        {
          index: 0,
          recipient: ethers.getAddress(String(sequencerAddressRaw)),
          asset: ethers.ZeroAddress,
          amount: options.withdrawalWei!
        }
      ]
    : [];

  const batchResult = await pipeline.processBatch({
    batchId: targetBatchId,
    epochId: 2,
    chainId,
    settlerAddress,
    currentL1BlockNumber: currentBlockNumber,
    feeVault: ethers.getAddress(String(trustedFeeVaultRaw)),
    depositCutoff: {
      blockNumber: cutoffBlockNumber,
      blockHash: cutoffBlockObj.hash
    },
    deposits: eligibleDeposits,
    baseToken: ethers.ZeroAddress,
    quoteToken: "0x0000000000000000000000000000000000000001",
    orders: [],
    withdrawals
  });

  const exec = batchResult.executionResult;
  const commit = batchResult.commitmentPayload;
  const effectiveDaHex = options.overrideDaPayloadHex ?? commit.daPayload!;
  const effectiveSigHex = options.overrideSignatureHex ?? commit.signature;

  const sigValidLocal = pipeline.sequencer.verifySignatureLocally(
    commit.commitmentHash,
    effectiveSigHex,
    keyInfo.publicKey
  );
  if (!sigValidLocal) {
    return {
      status: "FAILED",
      reason: "ML-DSA-87 signature failed local verification against registered V2 public key",
      chainId,
      settlerAddress,
      latestBatchIdOnChain,
      targetBatchId,
      prevStateRoot: exec.prevStateRoot,
      depositLogLengthOnChain,
      eligiblePostBatch1Deposits: eligibleDeposits.length,
      sequencerStatus,
      currentBlockNumber,
      cutoffBlockNumber,
      cutoffBlockHash: cutoffBlockObj.hash,
      newStateRoot: exec.newStateRoot,
      withdrawalRoot: exec.withdrawalRoot,
      dataHash: exec.dataHash,
      signatureVerifiedLocally: false
    };
  }

  const decodedDa = decodeBatchDA(ethers.getBytes(effectiveDaHex));
  let withdrawalProof: PortableSettlementReceipt["withdrawalProof"] | undefined;
  if (decodedDa.withdrawals.length > 0) {
    const wdTree = new WithdrawalTree(
      decodedDa.withdrawals.map((w, idx) => ({
        withdrawalIndex: idx,
        recipient: w.recipient,
        asset: w.asset,
        amount: w.amount
      })),
      chainId,
      settlerAddress,
      targetBatchId
    );
    const e0 = wdTree.entries[0];
    withdrawalProof = {
      withdrawalIndex: 0,
      recipient: e0.recipient,
      asset: e0.asset,
      amountWei: e0.amount.toString(),
      leafHash: e0.leafHash!,
      merkleProof: wdTree.getProof(0)
    };
  }

  const receipt: PortableSettlementReceipt = {
    schemaVersion: "oreveil-settlement-receipt-v1",
    network: "qorechain-diana-dry-run",
    chainId,
    settlerAddress,
    batchId: targetBatchId,
    settleTxHash: ethers.ZeroHash,
    l1BlockNumber: currentBlockNumber,
    l1BlockHash: currentBlock.hash,
    prevStateRoot: exec.prevStateRoot,
    newStateRoot: exec.newStateRoot,
    withdrawalRoot: exec.withdrawalRoot,
    dataHash: ethers.keccak256(effectiveDaHex),
    daPayload: effectiveDaHex,
    mlDsaSignature: effectiveSigHex,
    sequencerAddress: ethers.getAddress(String(sequencerAddressRaw)),
    sequencerPublicKey: ethers.hexlify(keyInfo.publicKey),
    sequencerPublicKeyHash: keyInfo.publicKeyHash,
    feeVault: ethers.getAddress(String(trustedFeeVaultRaw)),
    depositCutoffBlockNumber: cutoffBlockNumber,
    depositCutoffBlockHash: cutoffBlockObj.hash,
    postAccountCount: decodedDa.postAccountCount ?? 0,
    challengeWindowSeconds: Number(challengeWindowBig),
    withdrawalProof,
    generatedAt: new Date().toISOString()
  };

  const receiptCheck = verifySettlementReceiptOffline(receipt);
  if (!receiptCheck.valid) {
    return {
      status: "FAILED",
      reason: `Offline receipt verification failed: ${JSON.stringify(receiptCheck.checks)}`,
      chainId,
      settlerAddress,
      latestBatchIdOnChain,
      targetBatchId,
      prevStateRoot: exec.prevStateRoot,
      depositLogLengthOnChain,
      eligiblePostBatch1Deposits: eligibleDeposits.length,
      sequencerStatus,
      currentBlockNumber,
      cutoffBlockNumber,
      cutoffBlockHash: cutoffBlockObj.hash,
      newStateRoot: exec.newStateRoot,
      withdrawalRoot: exec.withdrawalRoot,
      dataHash: receipt.dataHash,
      signatureVerifiedLocally: true,
      offlineReceiptValid: false
    };
  }

  // 7. Read-only settleBatch.staticCall against contract (no tx signed or broadcast)
  let staticCallPassed = false;
  let staticCallError: string | undefined;
  try {
    await settler.settleBatch.staticCall(
      BigInt(targetBatchId),
      exec.prevStateRoot,
      exec.newStateRoot,
      exec.withdrawalRoot,
      effectiveDaHex,
      effectiveSigHex,
      { from: ethers.getAddress(String(sequencerAddressRaw)) }
    );
    staticCallPassed = true;
  } catch (err: any) {
    staticCallError = err?.shortMessage ?? err?.message ?? String(err);
  }

  return {
    status: staticCallPassed ? "DRY_RUN_PASSED" : "FAILED",
    reason: staticCallPassed ? undefined : `settleBatch.staticCall rejected: ${staticCallError}`,
    chainId,
    settlerAddress,
    latestBatchIdOnChain,
    targetBatchId,
    prevStateRoot: exec.prevStateRoot,
    depositLogLengthOnChain,
    eligiblePostBatch1Deposits: eligibleDeposits.length,
    sequencerStatus,
    evmWindowRemainingBlocks: winReport?.remainingBlocks.toString(),
    evmWindowRemainingTxs: winReport?.remainingTxs.toString(),
    currentBlockNumber,
    cutoffBlockNumber,
    cutoffBlockHash: cutoffBlockObj.hash,
    newStateRoot: exec.newStateRoot,
    withdrawalRoot: exec.withdrawalRoot,
    dataHash: receipt.dataHash,
    signatureVerifiedLocally: true,
    offlineReceiptValid: true,
    staticCallPassed,
    staticCallError
  };
}

if (require.main === module) {
  if (process.argv.includes("--broadcast")) {
    console.error(
      "ABORT: --broadcast is disabled in Stage 7. Live Batch 2 execution is not authorized."
    );
    process.exit(1);
  }
  runLiveBatch2DryRun()
    .then((report) => {
      console.log(JSON.stringify(report, null, 2));
      if (report.status !== "DRY_RUN_PASSED") {
        process.exitCode = 2;
      }
    })
    .catch((err) => {
      console.error("Dry-run runner error:", err);
      process.exit(1);
    });
}
