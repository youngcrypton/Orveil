import * as fs from "fs";
import * as path from "path";
import { ethers } from "ethers";
import { DatabaseSync } from "node:sqlite";
import { deriveEvmAccount, evmToQor, EthNativeSigner } from "@qorechain/sdk";
import { pqKeyFromSeed } from "@qorechain/qoresign";
import {
  DIANA_CHAIN_ID,
  DEFAULT_DIANA_RPC,
  DEFAULT_DIANA_REST,
  DEFAULT_DEPLOYER_EVM,
  DEFAULT_DEPLOYER_COSMOS,
  DEFAULT_EVM_WINDOW_BLOCKS,
  DEFAULT_EVM_WINDOW_COSMOS_FEE_UQOR,
  DEFAULT_EVM_WINDOW_COSMOS_GAS,
  DEFAULT_SETTLE_BATCH_GAS_LIMIT,
  WEI_PER_UQOR,
  EvmWindowReport,
  queryEvmWindowStatus,
  assertScopedEvmWindow,
  buildEvmWindowOpenParams,
  estimateCompliantGasPrice,
  computeEvmTxWindowCostUqor,
  DIANA_MIN_GAS_FLOOR_WEI
} from "./safetyGuards";
import {
  BATCH_1_VERIFIED_STATE,
  hydratePostBatch1Ledger,
  resolveAndVerifyV2SigningKey
} from "./batch2Simulation";
import { OffchainRollupPipeline } from "./offchainPipeline";
import { AccountLedger } from "../../sequencer/matchingEngine";
import { decodeBatchDA } from "../../sequencer/batchEncoding";
import {
  PortableSettlementReceipt,
  verifySettlementReceiptOffline
} from "./settlementReceipt";
import { parseDepositEvent, DEFAULT_DEPOSIT_GAS_LIMIT } from "./vaultIngress";
import { resolveVerifiedDepositCutoffSnapshot } from "./withdrawalTreePipeline";
import { OreVeilWatchtower } from "../../watchtower/watcher";
import { OreVeilSettler__factory } from "../../typechain-types/factories/contracts/OreVeilSettler__factory";

export const DEFAULT_BATCH2_DEPOSIT_WEI = ethers.parseEther("0.01");
export const DEFAULT_SUBSEQUENT_BATCH_DEPOSIT_WEI = ethers.parseEther("0.001");
export const DEFAULT_ORCHESTRATOR_BATCH_IDS = [2, 3, 4, 5, 6] as const;
export const DEFAULT_MAX_WATCHTOWER_LAG_BLOCKS = 50;
// 1 QOR = 10^6 uqor; 1 uqor = 10^12 wei.
// 5,000,000 uqor (5.0 QOR) covers Batches 2-6 (deposits + settlements + headroom at live compliant gas pricing).
export const DEFAULT_ORCHESTRATOR_WINDOW_MAX_TXS = 25n;
export const DEFAULT_ORCHESTRATOR_WINDOW_MAX_VALUE_UQOR = 5_000_000n; // 5.0 QOR
export const DEFAULT_ORCHESTRATOR_MIN_TXS = 3n;
export const DEFAULT_ORCHESTRATOR_MIN_VALUE_UQOR = 500_000n; // 0.5 QOR per single-batch minimum
export const DEFAULT_MAX_GAS_PRICE_WEI = 500_000_000_000n; // 500 gwei hard safety ceiling
export const DEFAULT_MAX_TOTAL_SPEND_WEI = ethers.parseEther("5.5"); // 5.0 QOR window + 0.2 QOR Cosmos fee + margin

export function estimateMultiBatchWindowRequirements(params: {
  remainingBatches: number;
  perBatchDepositWei?: bigint;
  gasPriceWei: bigint;
}): { minTxs: bigint; minValueUqor: bigint } {
  const count = BigInt(Math.max(1, params.remainingBatches));
  const gasPriceWei = params.gasPriceWei;
  if (gasPriceWei < DIANA_MIN_GAS_FLOOR_WEI) {
    throw new Error(
      `GAS_PRICE_BELOW_FLOOR: ${gasPriceWei} < ${DIANA_MIN_GAS_FLOOR_WEI}`
    );
  }
  const depositWei = params.perBatchDepositWei ?? DEFAULT_BATCH2_DEPOSIT_WEI;
  const depositCostUqor = computeEvmTxWindowCostUqor({
    valueWei: depositWei,
    gasLimit: DEFAULT_DEPOSIT_GAS_LIMIT,
    gasPriceWei
  });
  const settleCostUqor = computeEvmTxWindowCostUqor({
    valueWei: 0n,
    gasLimit: DEFAULT_SETTLE_BATCH_GAS_LIMIT,
    gasPriceWei
  });
  return {
    minTxs: count * 2n + 1n,
    minValueUqor: count * (depositCostUqor + settleCostUqor)
  };
}

export type WatchtowerReadinessStatus =
  | "WATCHTOWER_HEALTHY"
  | "WATCHTOWER_CATCHING_UP"
  | "VERIFIED_PROTOCOL_ACTIVITY_CATCHING_UP"
  | "WATCHTOWER_READY"
  | "WATCHTOWER_DEGRADED"
  | "WATCHTOWER_DIVERGENT";

export type StageDisplayStatus =
  | "VERIFIED"
  | "VERIFIED_PROTOCOL_ACTIVITY_CATCHING_UP"
  | "PREPARED"
  | "APPROVAL REQUIRED"
  | "WAITING"
  | "SKIPPED"
  | "PASSED"
  | "BLOCKED"
  | "FAILED";

export type ApprovalGateKind =
  | "OPEN_EVM_WINDOW"
  | "SUBMIT_NATIVE_DEPOSIT"
  | "SETTLE_BATCH_2"
  | "SETTLE_BATCH_3"
  | "SETTLE_BATCH_4"
  | "SETTLE_BATCH_5"
  | "SETTLE_BATCH_6";

export function settlementGateForBatch(batchId: number): ApprovalGateKind {
  if (batchId === 2) return "SETTLE_BATCH_2";
  if (batchId === 3) return "SETTLE_BATCH_3";
  if (batchId === 4) return "SETTLE_BATCH_4";
  if (batchId === 5) return "SETTLE_BATCH_5";
  if (batchId === 6) return "SETTLE_BATCH_6";
  throw new Error(`UNSUPPORTED_BATCH_ID: expected batchId in [2..6], got ${batchId}`);
}

export interface PersistedBatchState {
  batchId: number;
  depositStatus: "NONE" | "BROADCASTING" | "CONFIRMED" | "UNCERTAIN_BROADCAST";
  depositTxHash?: string;
  depositBlockNumber?: number;
  depositAmountWei?: string;
  settleStatus: "NONE" | "BROADCASTING" | "CONFIRMED" | "UNCERTAIN_BROADCAST";
  settleTxHash?: string;
  settleBlockNumber?: number;
  prevStateRoot?: string;
  newStateRoot?: string;
  withdrawalRoot?: string;
  dataHash?: string;
  daPayloadHex?: string;
  prevCutoffBlock?: number;
  cutoffBlock?: number;
  cutoffBlockHash?: string;
  depositTrader?: string;
  depositAsset?: string;
  verificationStatus: "NONE" | "VERIFIED" | "FAILED";
}

export interface ApprovalDecision {
  approved: boolean;
  approvedDigest?: string;
  reason?: string;
}

export type ApprovalGateCallback = (
  gate: ApprovalGateKind,
  preview: Record<string, any>,
  digest: string
) => Promise<ApprovalDecision>;

export interface PersistedOrchestratorState {
  chainId: number;
  settlerAddress: string;
  accountAddress: string;
  depositStatus: "NONE" | "BROADCASTING" | "CONFIRMED" | "UNCERTAIN_BROADCAST";
  depositTxHash?: string;
  depositBlockNumber?: number;
  settleStatus: "NONE" | "BROADCASTING" | "CONFIRMED" | "UNCERTAIN_BROADCAST";
  settleTxHash?: string;
  settleBlockNumber?: number;
  batches?: Record<number, PersistedBatchState>;
  updatedAt: string;
}

export interface WatchtowerInspectionResult {
  status: WatchtowerReadinessStatus;
  workerPid: number | null;
  workerAlive: boolean;
  dbIntegrity: string;
  integrityStatus: string;
  syncedBlock: number;
  forwardSyncedThrough: number;
  trustedCheckpointHeight: number;
  checkpointExpired: boolean;
  dianaTip: number;
  remainingLag: number;
  totalBlocks: number;
  gaps: number;
  parentBreaks: number;
  nonV2Blocks: number;
  fraudAlerts: number;
  latestVerifiedProtocolActivityBlock?: number;
  onchainLatestBatchId?: number;
  watchtowerIndexedBatchId?: number;
  finalityAssumption?: string;
  reason?: string;
}

export interface BatchRunSummary {
  batchId: number;
  depositTxHash?: string;
  depositAmountWei?: string;
  prevStateRoot: string;
  newStateRoot: string;
  withdrawalRoot: string;
  dataHash: string;
  settleTxHash: string;
  settleBlockNumber: number;
  verified: boolean;
}

export interface OrchestratorOptions {
  mode?: "full" | "check-only" | "prepare" | "resume";
  targetBatchIds?: number[];
  perBatchDepositWei?: Record<number, bigint>;
  provider?: ethers.Provider;
  restUrl?: string;
  chainId?: number;
  settlerAddress?: string;
  accountAddress?: string;
  cosmosAddress?: string;
  depositAmountWei?: bigint;
  watchtowerDbPath?: string;
  watchtowerLockPath?: string;
  stateFilePath?: string;
  dsaKeyPath?: string;
  kemKeyPath?: string;
  /** Optional expected ML-DSA-87 public key hash override (isolated tests only; defaults to verified Diana V2 key hash). */
  expectedDsaPublicKeyHash?: string;
  maxAllowedLagBlocks?: number;
  requireZeroLag?: boolean;
  minVerifiedBlock?: number;
  maxGasPriceWei?: bigint;
  maxTotalSpendWei?: bigint;
  estimateGasPriceFn?: (provider: ethers.Provider, restUrl: string) => Promise<bigint>;
  waitForChallengeWindow?: boolean;
  waitForChallengeWindowFn?: (remainingSeconds: number, prevBatchId: number) => Promise<void>;
  overrideWatchtowerInspection?: WatchtowerInspectionResult;
  overrideWindowReport?: EvmWindowReport;
  approvalGate?: ApprovalGateCallback;
  openWindowFn?: (params: {
    chainId: number;
    cosmosAddress: string;
    targetSettler: string;
    blocks: bigint;
    maxTxs: bigint;
    maxValueUqor: bigint;
  }) => Promise<{ txHash: string; window: EvmWindowReport }>;
  submitDepositFn?: (params: {
    account: string;
    settlerAddress: string;
    amountWei: bigint;
  }) => Promise<{ txHash: string }>;
  submitSettlementFn?: (params: {
    batchId: number;
    prevStateRoot: string;
    newStateRoot: string;
    withdrawalRoot: string;
    daPayloadHex: string;
    signatureHex: string;
    gasPriceWei: bigint;
  }) => Promise<{ txHash: string }>;
  isPidAliveFn?: (pid: number) => boolean;
  silent?: boolean;
}

export interface OrchestratorReport {
  overallStatus:
  | "COMPLETED"
  | "CHECK_ONLY_COMPLETE"
  | "PREPARE_COMPLETE"
  | "APPROVAL_REQUIRED"
  | "BLOCKED"
  | "FAILED";
  blockerCode?: string;
  blockerMessage?: string;
  stages: {
    watchtower: StageDisplayStatus;
    activity: StageDisplayStatus;
    evmWindow: StageDisplayStatus;
    deposit: StageDisplayStatus;
    dryRun: StageDisplayStatus;
    settlement: StageDisplayStatus;
    verification: StageDisplayStatus;
  };
  watchtower?: WatchtowerInspectionResult;
  activityPreview?: {
    chainId: number;
    settlerAddress: string;
    accountAddress: string;
    accountBalanceWei: string;
    proposedDepositWei: string;
    existingBatch1LiabilityWei: string;
    contractBalanceWei: string;
    depositLogLength: number;
    lastDepositCutoffBlock: number;
    existingPostBatch1DepositFound: boolean;
  };
  windowPreview?: {
    chainId: number;
    accountAddress: string;
    cosmosAddress: string;
    targetSettler: string;
    requestedBlocks: string;
    maxTxs: string;
    maxValueUqor: string;
    expectedCosmosFeeUqor: string;
    currentLive: boolean;
    remainingBlocks: string;
    remainingTxs: string;
    remainingValueUqor: string;
  };
  dryRunReport?: {
    batchId: number;
    prevStateRoot: string;
    newStateRoot: string;
    withdrawalRoot: string;
    dataHash: string;
    daPayloadLengthBytes: number;
    signatureVerifiedLocally: boolean;
    offlineReceiptValid: boolean;
    staticCallPassed: boolean;
    watchtowerReplayVerified: boolean;
  };
  postSettlement?: {
    txHash: string;
    blockNumber: number;
    latestBatchIdAfter: number;
    latestStateRootAfter: string;
    contractBalanceWei: string;
    totalUserLiabilitiesNativeWei: string;
    sequencerStatus: number;
    receiptVerifiedOffline: boolean;
  };
  batchResults?: BatchRunSummary[];
  targetBatchIds?: number[];
  nextRequiredAction: string;
}

export function computeApprovalDigest(
  gate: ApprovalGateKind,
  preview: Record<string, any>
): string {
  const canonical = JSON.stringify(preview, (_k, v) =>
    typeof v === "bigint" ? v.toString() : v
  );
  return ethers.keccak256(ethers.toUtf8Bytes(`OREVEIL_GATE:${gate}:${canonical}`));
}

export function renderOrchestratorChecklist(
  stages: OrchestratorReport["stages"],
  targetBatchIds?: number[]
): string {
  const isMulti = targetBatchIds && targetBatchIds.length > 1;
  const header = isMulti
    ? `OREVEIL MULTI-BATCH ORCHESTRATOR (Batches ${targetBatchIds[0]}-${targetBatchIds[targetBatchIds.length - 1]})`
    : "OREVEIL BATCH 2 ORCHESTRATOR";
  const labelPrefix = isMulti ? "Batch" : "Batch 2";
  const lines = [
    header,
    "",
    `[1/7] Watchtower readiness ........ ${stages.watchtower}`,
    `[2/7] ${labelPrefix} activity ............ ${stages.activity}`,
    `[3/7] EVM authorization ........... ${stages.evmWindow}`,
    `[4/7] Native deposit .............. ${stages.deposit}`,
    `[5/7] ${labelPrefix} dry-run .............. ${stages.dryRun}`,
    `[6/7] ${labelPrefix} settlement ........... ${stages.settlement}`,
    `[7/7] Independent verification .... ${stages.verification}`
  ];
  return lines.join("\n");
}

function defaultIsPidAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

function loadOrchestratorState(
  stateFilePath: string,
  defaults: { chainId: number; settlerAddress: string; accountAddress: string }
): PersistedOrchestratorState {
  if (fs.existsSync(stateFilePath)) {
    const parsed = JSON.parse(fs.readFileSync(stateFilePath, "utf8")) as PersistedOrchestratorState;
    return parsed;
  }
  return {
    chainId: defaults.chainId,
    settlerAddress: defaults.settlerAddress,
    accountAddress: defaults.accountAddress,
    depositStatus: "NONE",
    settleStatus: "NONE",
    updatedAt: new Date().toISOString()
  };
}

function saveOrchestratorState(stateFilePath: string, state: PersistedOrchestratorState): void {
  const dir = path.dirname(stateFilePath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
  state.updatedAt = new Date().toISOString();
  fs.writeFileSync(stateFilePath, JSON.stringify(state, null, 2), "utf8");
}

/**
 * Fix 1: Opens a scoped EVM authorization window on Diana Testnet using @qorechain/sdk
 * (hybrid ECDSA + ML-DSA-87 Cosmos tx) and verifies the resulting window state.
 */
export async function openScopedEvmWindowLive(
  params: {
    chainId: number;
    cosmosAddress: string;
    targetSettler: string;
    blocks: bigint;
    maxTxs: bigint;
    maxValueUqor: bigint;
    provider: ethers.Provider;
    restUrl?: string;
    dsaKeyPath?: string;
  },
  deps?: {
    fetchAccountFn?: (restUrl: string, cosmosAddr: string) => Promise<{ accountNumber: bigint; sequence: bigint }>;
    broadcastCosmosTxFn?: (restUrl: string, txRawBytes: Uint8Array) => Promise<string>;
    waitForCosmosTxFn?: (restUrl: string, txHash: string) => Promise<{ height: string; code: number }>;
    queryWindowFn?: (opts: { restUrl: string; address: string }) => Promise<EvmWindowReport>;
    deployerPhrase?: string;
  }
): Promise<{ txHash: string; window: EvmWindowReport }> {
  if (params.chainId !== DIANA_CHAIN_ID) {
    throw new Error(`OPEN_WINDOW_INVALID_CHAIN: expected ${DIANA_CHAIN_ID}, got ${params.chainId}`);
  }
  const normalizedSettler = ethers.getAddress(params.targetSettler);
  if (normalizedSettler.toLowerCase() !== BATCH_1_VERIFIED_STATE.settlerAddress.toLowerCase()) {
    throw new Error(
      `OPEN_WINDOW_INVALID_SETTLER: expected ${BATCH_1_VERIFIED_STATE.settlerAddress}, got ${normalizedSettler}`
    );
  }
  if (params.blocks !== DEFAULT_EVM_WINDOW_BLOCKS) {
    throw new Error(
      `OPEN_WINDOW_INVALID_BLOCKS: expected ${DEFAULT_EVM_WINDOW_BLOCKS}, got ${params.blocks}`
    );
  }
  if (params.maxTxs <= 0n || params.maxTxs > DEFAULT_ORCHESTRATOR_WINDOW_MAX_TXS) {
    throw new Error(
      `OPEN_WINDOW_TX_LIMIT_EXCEEDED: maxTxs=${params.maxTxs} outside [1..${DEFAULT_ORCHESTRATOR_WINDOW_MAX_TXS}]`
    );
  }
  if (params.maxValueUqor <= 0n || params.maxValueUqor > DEFAULT_ORCHESTRATOR_WINDOW_MAX_VALUE_UQOR) {
    throw new Error(
      `OPEN_WINDOW_VALUE_LIMIT_EXCEEDED: maxValueUqor=${params.maxValueUqor} outside [1..${DEFAULT_ORCHESTRATOR_WINDOW_MAX_VALUE_UQOR}]`
    );
  }

  const net = await params.provider.getNetwork();
  if (Number(net.chainId) !== DIANA_CHAIN_ID) {
    throw new Error(`OPEN_WINDOW_PROVIDER_MISMATCH: expected chainId ${DIANA_CHAIN_ID}, got ${net.chainId}`);
  }

  const restUrl = params.restUrl ?? DEFAULT_DIANA_REST;
  const windowMsg = buildEvmWindowOpenParams({
    sender: params.cosmosAddress,
    blocks: params.blocks,
    maxTxs: params.maxTxs,
    maxValueUqor: params.maxValueUqor,
    allowedTargets: [normalizedSettler],
    nativeOnly: false
  });

  let txHash: string;
  if (deps?.broadcastCosmosTxFn && deps?.waitForCosmosTxFn) {
    const dummyBytes = new Uint8Array([1]);
    txHash = await deps.broadcastCosmosTxFn(restUrl, dummyBytes);
    const txRes = await deps.waitForCosmosTxFn(restUrl, txHash);
    if (txRes.code !== 0) {
      throw new Error(`OPEN_WINDOW_TX_FAILED: Cosmos tx ${txHash} failed with code ${txRes.code}`);
    }
  } else {
    const phrase = deps?.deployerPhrase ?? process.env.DEPLOYER_PRIVATE_KEY?.trim();
    if (!phrase) {
      throw new Error("OPEN_WINDOW_SIGNER_MISSING: DEPLOYER_PRIVATE_KEY is required");
    }
    const ethAcc = await deriveEvmAccount(phrase);
    const derivedCosmos = evmToQor(ethAcc.address);
    if (derivedCosmos !== params.cosmosAddress) {
      throw new Error(
        `OPEN_WINDOW_SIGNER_MISMATCH: derived ${derivedCosmos} != expected ${params.cosmosAddress}`
      );
    }

    const keyPath =
      params.dsaKeyPath ??
      process.env.OREVEIL_SEQUENCER_KEY_PATH?.trim() ??
      path.join(process.cwd(), "deployments", "account-pqc-key.json");
    if (!fs.existsSync(keyPath)) {
      throw new Error(`OPEN_WINDOW_PQC_KEY_MISSING: not found at ${keyPath}`);
    }
    const saved = JSON.parse(fs.readFileSync(keyPath, "utf8")) as { seed?: string };
    if (!saved.seed) {
      throw new Error("OPEN_WINDOW_PQC_KEY_MALFORMED: missing seed in account-pqc-key.json");
    }
    const pqKeypair = pqKeyFromSeed(Buffer.from(saved.seed.replace(/^0x/, ""), "hex"));

    const fetchAcc =
      deps?.fetchAccountFn ??
      (async (r: string, addr: string) => {
        const res = await fetch(`${r}/cosmos/auth/v1beta1/accounts/${addr}`);
        if (!res.ok) throw new Error(`Cosmos account query failed: HTTP ${res.status}`);
        const data = (await res.json()) as any;
        const acc = data.account?.base_account || data.account;
        return { accountNumber: BigInt(acc.account_number), sequence: BigInt(acc.sequence) };
      });
    const { accountNumber, sequence } = await fetchAcc(restUrl, params.cosmosAddress);

    const hybridSigner = new EthNativeSigner(
      {
        cosmos: params.cosmosAddress,
        privateKey: "0x" + Buffer.from(ethAcc.privateKey).toString("hex"),
        publicKey: "0x" + Buffer.from(ethAcc.publicKey).toString("hex"),
        pqc: pqKeypair
      } as any,
      { signMode: "hybrid", rest: restUrl, signBytesVersion: "v2" }
    );
    const signedWindow = hybridSigner.sign({
      chainId: "qorechain-diana",
      accountNumber,
      sequence,
      fee: {
        amount: [{ denom: "uqor", amount: DEFAULT_EVM_WINDOW_COSMOS_FEE_UQOR.toString() }],
        gas: DEFAULT_EVM_WINDOW_COSMOS_GAS.toString()
      },
      messages: [windowMsg],
      signBytesVersion: "v2" as any
    });

    const bRes = await fetch(`${restUrl}/cosmos/tx/v1beta1/txs`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        tx_bytes: Buffer.from(signedWindow.txRawBytes).toString("base64"),
        mode: "BROADCAST_MODE_SYNC"
      })
    });
    const bData = (await bRes.json()) as any;
    if (!bRes.ok || bData.tx_response?.code !== 0) {
      throw new Error(`OPEN_WINDOW_BROADCAST_FAILED: ${JSON.stringify(bData)}`);
    }
    txHash = String(bData.tx_response.txhash);

    let confirmed = false;
    for (let i = 0; i < 30; i++) {
      await new Promise((r) => setTimeout(r, 2000));
      const qRes = await fetch(`${restUrl}/cosmos/tx/v1beta1/txs/${txHash}`);
      if (qRes.ok) {
        const qData = (await qRes.json()) as any;
        if (qData.tx_response && qData.tx_response.height !== "0") {
          if (qData.tx_response.code !== 0) {
            throw new Error(
              `OPEN_WINDOW_TX_FAILED: code=${qData.tx_response.code}, log=${qData.tx_response.raw_log}`
            );
          }
          confirmed = true;
          break;
        }
      }
    }
    if (!confirmed) {
      throw new Error(`OPEN_WINDOW_CONFIRMATION_TIMEOUT: tx=${txHash}`);
    }
  }

  const queryWin =
    deps?.queryWindowFn ?? ((opts: { restUrl: string; address: string }) => queryEvmWindowStatus(opts));
  const winReport = await queryWin({ restUrl, address: params.cosmosAddress });
  assertScopedEvmWindow(winReport, normalizedSettler, 10n);
  return { txHash, window: winReport };
}

/**
 * Fix 2: Waits until Diana's actual on-chain latest block timestamp is >= batchTimestamps(prevBatchId) + challengeWindow.
 * Never relies on local elapsed wall-clock time alone.
 */
export async function waitForChallengeWindowOnDiana(params: {
  provider: ethers.Provider;
  settlerAddress: string;
  prevBatchId: number;
  pollIntervalMs?: number;
  maxPollAttempts?: number;
  sleepFn?: (ms: number) => Promise<void>;
}): Promise<{
  prevBatchTimestamp: number;
  challengeWindowSec: number;
  observedBlockTimestamp: number;
}> {
  const settler = OreVeilSettler__factory.connect(params.settlerAddress, params.provider);
  const [cwBig, tsBig] = await Promise.all([
    settler.challengeWindow(),
    settler.batchTimestamps(BigInt(params.prevBatchId))
  ]);
  const challengeWindowSec = Number(cwBig);
  const prevBatchTimestamp = Number(tsBig);
  if (prevBatchTimestamp <= 0) {
    throw new Error(`CHALLENGE_WAIT_INVALID_TIMESTAMP: batch ${params.prevBatchId} timestamp is 0`);
  }
  const unlockAt = prevBatchTimestamp + challengeWindowSec;
  const pollMs = params.pollIntervalMs ?? 5000;
  const maxAttempts = params.maxPollAttempts ?? 180; // up to 15 min @ 5s
  const sleep = params.sleepFn ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));

  for (let attempt = 0; attempt <= maxAttempts; attempt++) {
    const blk = await params.provider.getBlock("latest");
    if (!blk) {
      throw new Error("CHALLENGE_WAIT_BLOCK_UNAVAILABLE: Diana latest block header missing");
    }
    if (blk.timestamp >= unlockAt) {
      return {
        prevBatchTimestamp,
        challengeWindowSec,
        observedBlockTimestamp: blk.timestamp
      };
    }
    if (attempt === maxAttempts) {
      throw new Error(
        `CHALLENGE_WAIT_TIMEOUT: Diana block timestamp ${blk.timestamp} still < unlockAt ${unlockAt}`
      );
    }
    const remainingMs = Math.max(1000, Math.min(pollMs, (unlockAt - blk.timestamp + 2) * 1000));
    await sleep(remainingMs);
  }
  throw new Error("CHALLENGE_WAIT_TIMEOUT: unreachable");
}

/**
 * Fix 4: Independently verifies persisted intermediate batches (wtLatestBatchId+1 .. onchainLatestBatchId)
 * against live Diana receipts, events, contract roots, DA payload hashes, and isolated Watchtower replay.
 */
export async function verifyPersistedBatchChainAgainstDiana(params: {
  provider: ethers.Provider;
  settlerAddress: string;
  chainId: number;
  wtLatestBatchId: number;
  onchainLatestBatchId: number;
  persistedBatches?: Record<number, PersistedBatchState>;
  feeVault: string;
}): Promise<{ highestVerifiedBlock: number; highestVerifiedBatchId: number }> {
  if (params.chainId !== DIANA_CHAIN_ID) {
    throw new Error(`RESUME_VERIFY_INVALID_CHAIN: expected ${DIANA_CHAIN_ID}, got ${params.chainId}`);
  }
  if (
    ethers.getAddress(params.settlerAddress).toLowerCase() !==
    BATCH_1_VERIFIED_STATE.settlerAddress.toLowerCase()
  ) {
    throw new Error(`RESUME_VERIFY_INVALID_SETTLER: ${params.settlerAddress}`);
  }

  const settler = OreVeilSettler__factory.connect(params.settlerAddress, params.provider);
  const iface = OreVeilSettler__factory.createInterface();
  const b1ReceiptPath = path.join(process.cwd(), "deployments", "receipt-v2-batch1.json");
  const b1Receipt = JSON.parse(fs.readFileSync(b1ReceiptPath, "utf8")) as PortableSettlementReceipt;

  const simWt = new OreVeilWatchtower({
    provider: new ethers.JsonRpcProvider("http://127.0.0.1:1"),
    settlerAddress: params.settlerAddress,
    contractVersion: "V2_ACTIVE",
    chainId: params.chainId,
    startBlock: 10845301,
    dbPath: ":memory:",
    feeVault: ethers.getAddress(params.feeVault),
    insecureTestOnlyDisableCometBft: true,
    insecureTestOnlyDisableMpt: true
  });

  let highestVerifiedBlock: number = BATCH_1_VERIFIED_STATE.depositCutoffBlockNumber;
  try {
    const insBlk = (simWt as any).wtDb.prepare(
      `INSERT OR IGNORE INTO wt_verified_blocks (chain_id, settler_address, block_number, block_hash, parent_hash, state_root, verified_algo_version)
       VALUES (?, ?, ?, ?, ?, ?, 2)`
    );
    insBlk.run(
      params.chainId,
      params.settlerAddress.toLowerCase(),
      BATCH_1_VERIFIED_STATE.depositCutoffBlockNumber,
      BATCH_1_VERIFIED_STATE.depositCutoffBlockHash.toLowerCase(),
      ethers.ZeroHash,
      ethers.ZeroHash
    );
    simWt.ingestFinalizedDeposits([
      {
        txHash: "0x9e07a7b75ac81386ff1a28fc960f8c71ae981462395765afe5c22846cdada7d9",
        logIndex: 0,
        blockNumber: 10862493,
        blockHash: "0xe0e83f42b07a6bfa2b82c5bb01232cc6b9c1476270913ee0bc1cb4f75c16ca0b",
        userAddress: BATCH_1_VERIFIED_STATE.ownerAddress,
        assetAddress: ethers.ZeroAddress,
        amountWei: ethers.parseEther("0.02")
      }
    ]);
    const r1 = simWt.processBatchWithDeposits({
      batchEvent: {
        batchId: 1,
        prevStateRoot: ethers.ZeroHash,
        newStateRoot: BATCH_1_VERIFIED_STATE.stateRoot,
        withdrawalRoot: BATCH_1_VERIFIED_STATE.withdrawalRoot,
        dataHash: BATCH_1_VERIFIED_STATE.dataHash,
        blockNumber: 10862739,
        transactionHash: b1Receipt.settleTxHash,
        logIndex: 0
      },
      daPayload: ethers.getBytes(b1Receipt.daPayload),
      prevCutoffBlock: 10845300,
      depositCutoffBlock: BATCH_1_VERIFIED_STATE.depositCutoffBlockNumber,
      feeVault: ethers.getAddress(params.feeVault)
    });
    if (!r1.success) {
      throw new Error("RESUME_VERIFY_FAILED: Batch 1 baseline Watchtower replay failed");
    }

    let prevCutoff: number = BATCH_1_VERIFIED_STATE.depositCutoffBlockNumber;
    for (let b = 2; b <= params.onchainLatestBatchId; b++) {
      const bs = params.persistedBatches?.[b];
      if (
        !bs ||
        bs.settleStatus !== "CONFIRMED" ||
        !bs.settleTxHash ||
        !bs.newStateRoot ||
        !bs.withdrawalRoot ||
        !bs.dataHash ||
        !bs.daPayloadHex ||
        !bs.cutoffBlock ||
        !bs.cutoffBlockHash
      ) {
        throw new Error(
          `WATCHTOWER_UNVERIFIED_RECENT_ACTIVITY: missing persisted settlement evidence for Batch ${b}`
        );
      }

      const [rcpt, onStateRoot, onWRoot, onDataHash] = await Promise.all([
        params.provider.getTransactionReceipt(bs.settleTxHash),
        settler.batchStateRoots(BigInt(b)),
        settler.batchWithdrawalRoots(BigInt(b)),
        settler.batchDataHashes(BigInt(b))
      ]);
      if (!rcpt || rcpt.status !== 1) {
        throw new Error(
          `WATCHTOWER_UNVERIFIED_RECENT_ACTIVITY: Batch ${b} settlement receipt missing or failed (${bs.settleTxHash})`
        );
      }
      const computedDataHash = ethers.keccak256(bs.daPayloadHex).toLowerCase();
      if (
        computedDataHash !== bs.dataHash.toLowerCase() ||
        String(onDataHash).toLowerCase() !== bs.dataHash.toLowerCase() ||
        String(onStateRoot).toLowerCase() !== bs.newStateRoot.toLowerCase() ||
        String(onWRoot).toLowerCase() !== bs.withdrawalRoot.toLowerCase()
      ) {
        throw new Error(
          `WATCHTOWER_UNVERIFIED_RECENT_ACTIVITY: Batch ${b} on-chain roots or DA hash mismatch`
        );
      }

      let matchedEvent = false;
      for (const l of rcpt.logs) {
        if (l.address.toLowerCase() !== params.settlerAddress.toLowerCase()) continue;
        try {
          const parsed = iface.parseLog({ topics: [...l.topics], data: l.data });
          if (
            parsed &&
            parsed.name === "BatchSettled" &&
            Number(parsed.args.batchId) === b &&
            String(parsed.args.newStateRoot).toLowerCase() === bs.newStateRoot.toLowerCase() &&
            String(parsed.args.withdrawalRoot).toLowerCase() === bs.withdrawalRoot.toLowerCase() &&
            String(parsed.args.dataHash).toLowerCase() === bs.dataHash.toLowerCase()
          ) {
            matchedEvent = true;
            break;
          }
        } catch {
          // ignore unrelated logs
        }
      }
      if (!matchedEvent) {
        throw new Error(
          `WATCHTOWER_UNVERIFIED_RECENT_ACTIVITY: BatchSettled(${b}) event mismatch in ${bs.settleTxHash}`
        );
      }

      insBlk.run(
        params.chainId,
        params.settlerAddress.toLowerCase(),
        bs.cutoffBlock,
        bs.cutoffBlockHash.toLowerCase(),
        ethers.ZeroHash,
        ethers.ZeroHash
      );
      if (bs.depositAmountWei && BigInt(bs.depositAmountWei) > 0n) {
        simWt.ingestFinalizedDeposits([
          {
            txHash: bs.depositTxHash ?? ethers.keccak256(ethers.toUtf8Bytes(`RES_DEP_${b}`)),
            logIndex: 0,
            blockNumber: bs.depositBlockNumber ?? bs.cutoffBlock,
            blockHash: bs.cutoffBlockHash,
            userAddress: bs.depositTrader ?? BATCH_1_VERIFIED_STATE.ownerAddress,
            assetAddress: bs.depositAsset ?? ethers.ZeroAddress,
            amountWei: BigInt(bs.depositAmountWei)
          }
        ]);
      }
      const rB = simWt.processBatchWithDeposits({
        batchEvent: {
          batchId: b,
          prevStateRoot: bs.prevStateRoot ?? ethers.ZeroHash,
          newStateRoot: bs.newStateRoot,
          withdrawalRoot: bs.withdrawalRoot,
          dataHash: bs.dataHash,
          blockNumber: rcpt.blockNumber,
          transactionHash: bs.settleTxHash,
          logIndex: 0
        },
        daPayload: ethers.getBytes(bs.daPayloadHex),
        prevCutoffBlock: prevCutoff,
        depositCutoffBlock: bs.cutoffBlock,
        feeVault: ethers.getAddress(params.feeVault)
      });
      if (!rB.success || simWt.integrityStatus !== "HEALTHY_AND_VERIFIED") {
        throw new Error(
          `WATCHTOWER_UNVERIFIED_RECENT_ACTIVITY: isolated Watchtower replay failed for Batch ${b}`
        );
      }
      prevCutoff = bs.cutoffBlock;
      if (rcpt.blockNumber > highestVerifiedBlock) {
        highestVerifiedBlock = rcpt.blockNumber;
      }
    }
    return {
      highestVerifiedBlock,
      highestVerifiedBatchId: params.onchainLatestBatchId
    };
  } finally {
    simWt.close();
  }
}

/**
 * Stage A: Read-only Watchtower inspection without touching the worker, DB, or lock.
 */
export async function inspectWatchtowerReadiness(options: {
  provider: ethers.Provider;
  watchtowerDbPath: string;
  watchtowerLockPath: string;
  settlerAddress?: string;
  chainId?: number;
  feeVault?: string;
  persistedBatches?: Record<number, PersistedBatchState>;
  maxAllowedLagBlocks?: number;
  requireZeroLag?: boolean;
  minVerifiedBlock?: number;
  isPidAliveFn?: (pid: number) => boolean;
}): Promise<WatchtowerInspectionResult> {
  if (!fs.existsSync(options.watchtowerDbPath)) {
    return {
      status: "WATCHTOWER_DEGRADED",
      workerPid: null,
      workerAlive: false,
      dbIntegrity: "MISSING",
      integrityStatus: "UNAVAILABLE",
      syncedBlock: 0,
      forwardSyncedThrough: 0,
      trustedCheckpointHeight: 0,
      checkpointExpired: true,
      dianaTip: 0,
      remainingLag: 0,
      totalBlocks: 0,
      gaps: 0,
      parentBreaks: 0,
      nonV2Blocks: 0,
      fraudAlerts: 0,
      reason: `WATCHTOWER_UNAVAILABLE: database not found at ${options.watchtowerDbPath}`
    };
  }

  let workerPid: number | null = null;
  let workerAlive = false;
  const checkPid = options.isPidAliveFn ?? defaultIsPidAlive;
  if (fs.existsSync(options.watchtowerLockPath)) {
    try {
      const lock = JSON.parse(fs.readFileSync(options.watchtowerLockPath, "utf8")) as {
        pid?: number;
      };
      if (typeof lock.pid === "number") {
        workerPid = lock.pid;
        workerAlive = checkPid(lock.pid);
      }
    } catch {
      workerAlive = false;
    }
  }

  const db = new DatabaseSync(options.watchtowerDbPath, { readOnly: true });
  let dbIntegrity = "unknown";
  let ss: any;
  let cp: any;
  let fraudAlerts = 0;
  let gaps = 0;
  let parentBreaks = 0;
  let nonV2Blocks = 0;
  let totalBlocks = 0;
  let wtLatestBatch: {
    batch_id: number;
    new_state_root: string;
    withdrawal_root: string;
    block_number: number;
  } | null = null;
  try {
    const integRow = db.prepare("PRAGMA integrity_check").get() as
      | { integrity_check?: unknown }
      | undefined;
    dbIntegrity = String(integRow?.integrity_check ?? "unknown");
    ss = db.prepare("SELECT * FROM wt_sync_state").get();
    cp = db
      .prepare(
        "SELECT trusted_height, trusted_time_ms, trusting_period_ms, verified_algo_version FROM wt_trusted_checkpoint"
      )
      .get();
    fraudAlerts = Number((db.prepare("SELECT COUNT(*) as c FROM wt_fraud_alerts").get() as any).c);
    const targetSettlerLower = ethers
      .getAddress(options.settlerAddress ?? BATCH_1_VERIFIED_STATE.settlerAddress)
      .toLowerCase();
    try {
      const bRow = db
        .prepare(
          "SELECT batch_id, new_state_root, withdrawal_root, block_number FROM wt_batches WHERE LOWER(settler_address) = ? ORDER BY batch_id DESC LIMIT 1"
        )
        .get(targetSettlerLower) as any;
      if (bRow) {
        wtLatestBatch = {
          batch_id: Number(bRow.batch_id),
          new_state_root: String(bRow.new_state_root).toLowerCase(),
          withdrawal_root: String(bRow.withdrawal_root).toLowerCase(),
          block_number: Number(bRow.block_number)
        };
      }
    } catch {
      wtLatestBatch = null;
    }
    const rows = db
      .prepare(
        "SELECT block_number, block_hash, parent_hash, verified_algo_version FROM wt_verified_blocks ORDER BY block_number ASC"
      )
      .all() as Array<{
        block_number: number;
        block_hash: string;
        parent_hash: string;
        verified_algo_version: number;
      }>;
    totalBlocks = rows.length;
    for (let i = 0; i < rows.length; i++) {
      if (rows[i].verified_algo_version !== 2) nonV2Blocks++;
      if (i > 0) {
        if (rows[i].block_number !== rows[i - 1].block_number + 1) gaps++;
        if (rows[i].parent_hash.toLowerCase() !== rows[i - 1].block_hash.toLowerCase()) {
          parentBreaks++;
        }
      }
    }
  } finally {
    db.close();
  }

  const dianaTip = await options.provider.getBlockNumber();
  const syncedBlock = Number(ss?.synced_block ?? 0);
  const forwardSyncedThrough = Number(ss?.forward_synced_through ?? 0);
  const integrityStatus = String(ss?.integrity_status ?? "UNKNOWN");
  const trustedCheckpointHeight = Number(cp?.trusted_height ?? 0);
  const checkpointExpired = cp
    ? Date.now() >= Number(cp.trusted_time_ms) + Number(cp.trusting_period_ms)
    : true;
  const remainingLag = Math.max(0, dianaTip - syncedBlock);

  if (integrityStatus === "DIVERGENT" || fraudAlerts > 0) {
    return {
      status: "WATCHTOWER_DIVERGENT",
      workerPid,
      workerAlive,
      dbIntegrity,
      integrityStatus,
      syncedBlock,
      forwardSyncedThrough,
      trustedCheckpointHeight,
      checkpointExpired,
      dianaTip,
      remainingLag,
      totalBlocks,
      gaps,
      parentBreaks,
      nonV2Blocks,
      fraudAlerts,
      reason: `WATCHTOWER_DIVERGENT: integrityStatus=${integrityStatus}, fraudAlerts=${fraudAlerts}`
    };
  }

  if (
    dbIntegrity !== "ok" ||
    gaps > 0 ||
    parentBreaks > 0 ||
    nonV2Blocks > 0 ||
    checkpointExpired ||
    integrityStatus !== "HEALTHY_AND_VERIFIED"
  ) {
    return {
      status: "WATCHTOWER_DEGRADED",
      workerPid,
      workerAlive,
      dbIntegrity,
      integrityStatus,
      syncedBlock,
      forwardSyncedThrough,
      trustedCheckpointHeight,
      checkpointExpired,
      dianaTip,
      remainingLag,
      totalBlocks,
      gaps,
      parentBreaks,
      nonV2Blocks,
      fraudAlerts,
      reason: `WATCHTOWER_DEGRADED: integ=${dbIntegrity}, gaps=${gaps}, parentBreaks=${parentBreaks}, nonV2=${nonV2Blocks}, cpExpired=${checkpointExpired}`
    };
  }

  if (!workerAlive) {
    return {
      status: "WATCHTOWER_DEGRADED",
      workerPid,
      workerAlive,
      dbIntegrity,
      integrityStatus,
      syncedBlock,
      forwardSyncedThrough,
      trustedCheckpointHeight,
      checkpointExpired,
      dianaTip,
      remainingLag,
      totalBlocks,
      gaps,
      parentBreaks,
      nonV2Blocks,
      fraudAlerts,
      watchtowerIndexedBatchId: wtLatestBatch?.batch_id ?? 0,
      reason: `WATCHTOWER_WORKER_DEAD: no active Watchtower worker (remainingLag=${remainingLag})`
    };
  }

  if (options.minVerifiedBlock !== undefined && syncedBlock < options.minVerifiedBlock) {
    return {
      status: "WATCHTOWER_DEGRADED",
      workerPid,
      workerAlive,
      dbIntegrity,
      integrityStatus,
      syncedBlock,
      forwardSyncedThrough,
      trustedCheckpointHeight,
      checkpointExpired,
      dianaTip,
      remainingLag,
      totalBlocks,
      gaps,
      parentBreaks,
      nonV2Blocks,
      fraudAlerts,
      watchtowerIndexedBatchId: wtLatestBatch?.batch_id ?? 0,
      reason: `WATCHTOWER_BEHIND_REQUIRED_BLOCK: syncedBlock=${syncedBlock} < minVerifiedBlock=${options.minVerifiedBlock}`
    };
  }

  if (options.requireZeroLag && remainingLag > 0) {
    return {
      status: "WATCHTOWER_DEGRADED",
      workerPid,
      workerAlive,
      dbIntegrity,
      integrityStatus,
      syncedBlock,
      forwardSyncedThrough,
      trustedCheckpointHeight,
      checkpointExpired,
      dianaTip,
      remainingLag,
      totalBlocks,
      gaps,
      parentBreaks,
      nonV2Blocks,
      fraudAlerts,
      watchtowerIndexedBatchId: wtLatestBatch?.batch_id ?? 0,
      reason: `WATCHTOWER_LAG_EXCEEDED: remainingLag=${remainingLag} > 0 (requireZeroLag=true)`
    };
  }

  if (options.maxAllowedLagBlocks !== undefined && remainingLag > options.maxAllowedLagBlocks) {
    return {
      status: "WATCHTOWER_DEGRADED",
      workerPid,
      workerAlive,
      dbIntegrity,
      integrityStatus,
      syncedBlock,
      forwardSyncedThrough,
      trustedCheckpointHeight,
      checkpointExpired,
      dianaTip,
      remainingLag,
      totalBlocks,
      gaps,
      parentBreaks,
      nonV2Blocks,
      fraudAlerts,
      watchtowerIndexedBatchId: wtLatestBatch?.batch_id ?? 0,
      reason: `WATCHTOWER_LAG_EXCEEDED: remainingLag=${remainingLag} > maxAllowedLagBlocks=${options.maxAllowedLagBlocks}`
    };
  }

  // Independent protocol-activity coverage check against live chain state
  const targetSettler = ethers.getAddress(
    options.settlerAddress ?? BATCH_1_VERIFIED_STATE.settlerAddress
  );
  const settler = OreVeilSettler__factory.connect(targetSettler, options.provider);
  let onchainLatestBatchId = 0;
  let latestVerifiedProtocolActivityBlock = wtLatestBatch?.block_number ?? 0;
  let effectiveIndexedBatchId = wtLatestBatch?.batch_id ?? 0;
  try {
    const [batchIdBig, latestRootRaw, lastCutoffBig, depositLogLenBig] = await Promise.all([
      settler.latestBatchId(),
      settler.latestStateRoot(),
      settler.lastDepositCutoffBlock(),
      settler.getDepositLogLength()
    ]);
    onchainLatestBatchId = Number(batchIdBig);
    const onchainLatestRoot = String(latestRootRaw).toLowerCase();
    const lastDepositCutoffBlock = Number(lastCutoffBig);
    const depositLogLength = Number(depositLogLenBig);

    let maxDepositBlock = 0;
    for (let i = 0; i < depositLogLength; i++) {
      const rec = await settler.depositLog(BigInt(i));
      const bn = Number(rec.blockNumber);
      if (bn > maxDepositBlock) {
        maxDepositBlock = bn;
      }
    }

    let effectiveFrontierBlock = syncedBlock;

    if (onchainLatestBatchId > 0) {
      const [onchainBatchStateRootRaw, onchainBatchWRootRaw] = await Promise.all([
        settler.batchStateRoots(BigInt(onchainLatestBatchId)),
        settler.batchWithdrawalRoots(BigInt(onchainLatestBatchId))
      ]);
      const onchainBatchStateRoot = String(onchainBatchStateRootRaw).toLowerCase();
      const onchainBatchWRoot = String(onchainBatchWRootRaw).toLowerCase();

      if (!wtLatestBatch || wtLatestBatch.batch_id !== onchainLatestBatchId) {
        if (
          wtLatestBatch &&
          onchainLatestBatchId > wtLatestBatch.batch_id &&
          options.persistedBatches &&
          Object.keys(options.persistedBatches).length > 0
        ) {
          const verifiedResume = await verifyPersistedBatchChainAgainstDiana({
            provider: options.provider,
            settlerAddress: targetSettler,
            chainId: options.chainId ?? DIANA_CHAIN_ID,
            wtLatestBatchId: wtLatestBatch.batch_id,
            onchainLatestBatchId,
            persistedBatches: options.persistedBatches,
            feeVault: options.feeVault ?? BATCH_1_VERIFIED_STATE.ownerAddress
          });
          effectiveFrontierBlock = Math.max(effectiveFrontierBlock, verifiedResume.highestVerifiedBlock);
          effectiveIndexedBatchId = verifiedResume.highestVerifiedBatchId;
        } else {
          return {
            status: "WATCHTOWER_DEGRADED",
            workerPid,
            workerAlive,
            dbIntegrity,
            integrityStatus,
            syncedBlock,
            forwardSyncedThrough,
            trustedCheckpointHeight,
            checkpointExpired,
            dianaTip,
            remainingLag,
            totalBlocks,
            gaps,
            parentBreaks,
            nonV2Blocks,
            fraudAlerts,
            latestVerifiedProtocolActivityBlock,
            onchainLatestBatchId,
            watchtowerIndexedBatchId: wtLatestBatch?.batch_id ?? 0,
            reason: `WATCHTOWER_UNVERIFIED_RECENT_ACTIVITY: Watchtower indexed batchId=${wtLatestBatch?.batch_id ?? 0} != on-chain latestBatchId=${onchainLatestBatchId}`
          };
        }
      } else {
        if (
          wtLatestBatch.new_state_root !== onchainLatestRoot ||
          wtLatestBatch.new_state_root !== onchainBatchStateRoot
        ) {
          return {
            status: "WATCHTOWER_DEGRADED",
            workerPid,
            workerAlive,
            dbIntegrity,
            integrityStatus,
            syncedBlock,
            forwardSyncedThrough,
            trustedCheckpointHeight,
            checkpointExpired,
            dianaTip,
            remainingLag,
            totalBlocks,
            gaps,
            parentBreaks,
            nonV2Blocks,
            fraudAlerts,
            latestVerifiedProtocolActivityBlock,
            onchainLatestBatchId,
            watchtowerIndexedBatchId: wtLatestBatch.batch_id,
            reason: `WATCHTOWER_UNVERIFIED_RECENT_ACTIVITY: state root mismatch (Watchtower=${wtLatestBatch.new_state_root}, onChain=${onchainLatestRoot})`
          };
        }

        if (wtLatestBatch.withdrawal_root !== onchainBatchWRoot) {
          return {
            status: "WATCHTOWER_DEGRADED",
            workerPid,
            workerAlive,
            dbIntegrity,
            integrityStatus,
            syncedBlock,
            forwardSyncedThrough,
            trustedCheckpointHeight,
            checkpointExpired,
            dianaTip,
            remainingLag,
            totalBlocks,
            gaps,
            parentBreaks,
            nonV2Blocks,
            fraudAlerts,
            latestVerifiedProtocolActivityBlock,
            onchainLatestBatchId,
            watchtowerIndexedBatchId: wtLatestBatch.batch_id,
            reason: `WATCHTOWER_UNVERIFIED_RECENT_ACTIVITY: withdrawal root mismatch (Watchtower=${wtLatestBatch.withdrawal_root}, onChain=${onchainBatchWRoot})`
          };
        }
      }
    }

    latestVerifiedProtocolActivityBlock = Math.max(
      wtLatestBatch?.block_number ?? 0,
      maxDepositBlock,
      lastDepositCutoffBlock
    );

    if (effectiveFrontierBlock < latestVerifiedProtocolActivityBlock) {
      return {
        status: "WATCHTOWER_DEGRADED",
        workerPid,
        workerAlive,
        dbIntegrity,
        integrityStatus,
        syncedBlock,
        forwardSyncedThrough,
        trustedCheckpointHeight,
        checkpointExpired,
        dianaTip,
        remainingLag,
        totalBlocks,
        gaps,
        parentBreaks,
        nonV2Blocks,
        fraudAlerts,
        latestVerifiedProtocolActivityBlock,
        onchainLatestBatchId,
        watchtowerIndexedBatchId: effectiveIndexedBatchId,
        reason: `WATCHTOWER_UNVERIFIED_RECENT_ACTIVITY: frontier #${effectiveFrontierBlock} < latest protocol activity #${latestVerifiedProtocolActivityBlock}`
      };
    }

    // Scan BatchSettled & WithdrawalExecuted logs in (effectiveFrontierBlock + 1 .. dianaTip] in <=9000-block chunks
    if (dianaTip > effectiveFrontierBlock) {
      const iface = OreVeilSettler__factory.createInterface();
      const batchSettledTopic = iface.getEvent("BatchSettled")!.topicHash;
      const withdrawalExecutedTopic = iface.getEvent("WithdrawalExecuted")!.topicHash;
      const LOG_CHUNK = 9000;
      for (let from = effectiveFrontierBlock + 1; from <= dianaTip; from += LOG_CHUNK) {
        const to = Math.min(dianaTip, from + LOG_CHUNK - 1);
        const logs = await options.provider.getLogs({
          address: targetSettler,
          topics: [[batchSettledTopic, withdrawalExecutedTopic]],
          fromBlock: from,
          toBlock: to
        });
        if (logs.length > 0) {
          const maxEventBlk = Math.max(...logs.map((l) => Number(l.blockNumber)));
          return {
            status: "WATCHTOWER_DEGRADED",
            workerPid,
            workerAlive,
            dbIntegrity,
            integrityStatus,
            syncedBlock,
            forwardSyncedThrough,
            trustedCheckpointHeight,
            checkpointExpired,
            dianaTip,
            remainingLag,
            totalBlocks,
            gaps,
            parentBreaks,
            nonV2Blocks,
            fraudAlerts,
            latestVerifiedProtocolActivityBlock: maxEventBlk,
            onchainLatestBatchId,
            watchtowerIndexedBatchId: effectiveIndexedBatchId,
            reason: `WATCHTOWER_UNVERIFIED_RECENT_ACTIVITY: detected ${logs.length} BatchSettled/WithdrawalExecuted event(s) after frontier #${effectiveFrontierBlock} (up to #${maxEventBlk})`
          };
        }
      }
    }
  } catch (actErr: any) {
    return {
      status: "WATCHTOWER_DEGRADED",
      workerPid,
      workerAlive,
      dbIntegrity,
      integrityStatus,
      syncedBlock,
      forwardSyncedThrough,
      trustedCheckpointHeight,
      checkpointExpired,
      dianaTip,
      remainingLag,
      totalBlocks,
      gaps,
      parentBreaks,
      nonV2Blocks,
      fraudAlerts,
      watchtowerIndexedBatchId: wtLatestBatch?.batch_id ?? 0,
      reason: `WATCHTOWER_ACTIVITY_QUERY_FAILED: ${actErr?.message ?? String(actErr)}`
    };
  }

  const status: WatchtowerReadinessStatus =
    remainingLag === 0 ? "WATCHTOWER_READY" : "VERIFIED_PROTOCOL_ACTIVITY_CATCHING_UP";

  return {
    status,
    workerPid,
    workerAlive,
    dbIntegrity,
    integrityStatus,
    syncedBlock,
    forwardSyncedThrough,
    trustedCheckpointHeight,
    checkpointExpired,
    dianaTip,
    remainingLag,
    totalBlocks,
    gaps,
    parentBreaks,
    nonV2Blocks,
    fraudAlerts,
    latestVerifiedProtocolActivityBlock,
    onchainLatestBatchId,
    watchtowerIndexedBatchId: effectiveIndexedBatchId,
    finalityAssumption: "COMETBFT_INSTANT_FINALITY_DIANA_9800"
  };
}

function cloneAccountLedger(src: AccountLedger): AccountLedger {
  const cloned = new AccountLedger();
  cloned.restoreBalances(src.getBalancesSnapshot());
  cloned.restoreConsumedNonces(src.getConsumedNoncesSnapshot());
  return cloned;
}

function getOrInitBatchState(
  orchState: PersistedOrchestratorState,
  batchId: number
): PersistedBatchState {
  if (!orchState.batches) {
    orchState.batches = {};
    if (orchState.depositStatus !== "NONE" || orchState.settleStatus !== "NONE") {
      orchState.batches[2] = {
        batchId: 2,
        depositStatus: orchState.depositStatus,
        depositTxHash: orchState.depositTxHash,
        depositBlockNumber: orchState.depositBlockNumber,
        settleStatus: orchState.settleStatus,
        settleTxHash: orchState.settleTxHash,
        settleBlockNumber: orchState.settleBlockNumber,
        verificationStatus: orchState.settleStatus === "CONFIRMED" ? "VERIFIED" : "NONE"
      };
    }
  }
  if (!orchState.batches[batchId]) {
    orchState.batches[batchId] = {
      batchId,
      depositStatus: "NONE",
      settleStatus: "NONE",
      verificationStatus: "NONE"
    };
  }
  return orchState.batches[batchId];
}

/**
 * Coordinates Stages A through G sequentially for OreVeil Batches 2..5
 * with strict fail-closed gates, preceding-batch verification, challenge-window
 * enforcement, and parameter-bound human approval checks.
 */
export async function orchestrateMultiBatch(
  options: OrchestratorOptions = {}
): Promise<OrchestratorReport> {
  const mode = options.mode ?? "full";
  const targetBatchIds = options.targetBatchIds ?? [...DEFAULT_ORCHESTRATOR_BATCH_IDS];
  const chainId = options.chainId ?? DIANA_CHAIN_ID;
  const settlerAddress = ethers.getAddress(
    options.settlerAddress ?? BATCH_1_VERIFIED_STATE.settlerAddress
  );
  const accountAddress = ethers.getAddress(
    options.accountAddress ?? BATCH_1_VERIFIED_STATE.ownerAddress
  );
  const cosmosAddress = options.cosmosAddress ?? DEFAULT_DEPLOYER_COSMOS;
  const depositAmountWei = options.depositAmountWei ?? DEFAULT_BATCH2_DEPOSIT_WEI;
  const watchtowerDbPath =
    options.watchtowerDbPath ?? path.join(process.cwd(), "deployments", "watchtower-v2.db");
  const watchtowerLockPath =
    options.watchtowerLockPath ?? path.join(process.cwd(), "deployments", "watchtower-v2.db.lock");
  const stateFilePath =
    options.stateFilePath ??
    path.join(process.cwd(), "deployments", "multi-batch-orchestrator-state.json");
  const restUrl = options.restUrl ?? DEFAULT_DIANA_REST;

  const stages: OrchestratorReport["stages"] = {
    watchtower: "WAITING",
    activity: "WAITING",
    evmWindow: "WAITING",
    deposit: "WAITING",
    dryRun: "WAITING",
    settlement: "WAITING",
    verification: "WAITING"
  };

  if (
    targetBatchIds.length === 0 ||
    targetBatchIds[0] !== 2 ||
    targetBatchIds.some((id, idx) => id < 2 || id > 6 || (idx > 0 && id !== targetBatchIds[idx - 1] + 1))
  ) {
    stages.activity = "FAILED";
    return {
      overallStatus: "FAILED",
      blockerCode: "INVALID_BATCH_SEQUENCE",
      blockerMessage: `Expected contiguous batch sequence starting at 2 within [2..6], got [${targetBatchIds.join(", ")}]`,
      stages,
      targetBatchIds,
      nextRequiredAction: "Configure targetBatchIds as a contiguous sequence starting at 2 (e.g. [2, 3, 4, 5, 6])."
    };
  }

  // Validate chain ID, settler address, and account before any network/state operations
  if (chainId !== DIANA_CHAIN_ID) {
    stages.watchtower = "FAILED";
    return {
      overallStatus: "FAILED",
      blockerCode: "INVALID_CHAIN_ID",
      blockerMessage: `Expected Diana chainId ${DIANA_CHAIN_ID}, got ${chainId}`,
      stages,
      targetBatchIds,
      nextRequiredAction: `Configure Diana chainId ${DIANA_CHAIN_ID} before retrying.`
    };
  }
  if (settlerAddress.toLowerCase() !== BATCH_1_VERIFIED_STATE.settlerAddress.toLowerCase()) {
    stages.activity = "FAILED";
    return {
      overallStatus: "FAILED",
      blockerCode: "INVALID_SETTLER_ADDRESS",
      blockerMessage: `Expected V2 settler ${BATCH_1_VERIFIED_STATE.settlerAddress}, got ${settlerAddress}`,
      stages,
      targetBatchIds,
      nextRequiredAction: `Use canonical V2 settler ${BATCH_1_VERIFIED_STATE.settlerAddress}.`
    };
  }
  if (accountAddress.toLowerCase() !== BATCH_1_VERIFIED_STATE.ownerAddress.toLowerCase()) {
    stages.activity = "FAILED";
    return {
      overallStatus: "FAILED",
      blockerCode: "INVALID_ACCOUNT",
      blockerMessage: `Expected Batch 1 account ${BATCH_1_VERIFIED_STATE.ownerAddress}, got ${accountAddress}`,
      stages,
      targetBatchIds,
      nextRequiredAction: `Use verified Batch 1 account ${BATCH_1_VERIFIED_STATE.ownerAddress}.`
    };
  }

  const provider =
    options.provider ??
    new ethers.JsonRpcProvider(DEFAULT_DIANA_RPC, undefined, {
      staticNetwork: ethers.Network.from(chainId)
    });

  const net = await provider.getNetwork();
  if (Number(net.chainId) !== chainId) {
    stages.watchtower = "FAILED";
    return {
      overallStatus: "FAILED",
      blockerCode: "PROVIDER_CHAIN_MISMATCH",
      blockerMessage: `Provider reported chainId ${net.chainId}, expected ${chainId}`,
      stages,
      targetBatchIds,
      nextRequiredAction: "Connect provider to Diana Testnet (chainId 9800)."
    };
  }

  // =========================================================================
  // DYNAMIC GAS PRICING & SPENDING SAFEGUARDS
  // =========================================================================
  const maxGasPriceWei = options.maxGasPriceWei ?? DEFAULT_MAX_GAS_PRICE_WEI;
  const maxTotalSpendWei = options.maxTotalSpendWei ?? DEFAULT_MAX_TOTAL_SPEND_WEI;
  let effectiveGasPriceWei: bigint;
  try {
    effectiveGasPriceWei = options.estimateGasPriceFn
      ? await options.estimateGasPriceFn(provider, restUrl)
      : (await estimateCompliantGasPrice(provider, { restUrl })).effectiveGasPriceWei;
  } catch (gasErr: any) {
    stages.activity = "FAILED";
    return {
      overallStatus: "FAILED",
      blockerCode: "GAS_PRICE_UNAVAILABLE_OR_EXCEEDED",
      blockerMessage: `Unable to estimate compliant gas price: ${gasErr?.message ?? String(gasErr)}`,
      stages,
      targetBatchIds,
      nextRequiredAction: "Check Diana RPC/REST feemarket availability before retrying."
    };
  }
  if (effectiveGasPriceWei < DIANA_MIN_GAS_FLOOR_WEI || effectiveGasPriceWei > maxGasPriceWei) {
    stages.activity = "FAILED";
    return {
      overallStatus: "FAILED",
      blockerCode: "GAS_PRICE_UNAVAILABLE_OR_EXCEEDED",
      blockerMessage: `Effective gas price ${effectiveGasPriceWei} wei outside safe bounds [${DIANA_MIN_GAS_FLOOR_WEI}..${maxGasPriceWei}]`,
      stages,
      targetBatchIds,
      nextRequiredAction: "Verify Diana gas market conditions or adjust approved maxGasPriceWei."
    };
  }

  let plannedDepositTotalWei = 0n;
  for (const bid of targetBatchIds) {
    plannedDepositTotalWei +=
      options.perBatchDepositWei?.[bid] ??
      (bid === 2 ? depositAmountWei : DEFAULT_SUBSEQUENT_BATCH_DEPOSIT_WEI);
  }
  const totalDepositGasWei = BigInt(targetBatchIds.length) * DEFAULT_DEPOSIT_GAS_LIMIT * effectiveGasPriceWei;
  const totalSettleGasWei = BigInt(targetBatchIds.length) * DEFAULT_SETTLE_BATCH_GAS_LIMIT * effectiveGasPriceWei;
  const cosmosWindowFeeWei = DEFAULT_EVM_WINDOW_COSMOS_FEE_UQOR * WEI_PER_UQOR;
  const maxTotalExposureWei =
    cosmosWindowFeeWei + plannedDepositTotalWei + totalDepositGasWei + totalSettleGasWei;
  if (maxTotalExposureWei > maxTotalSpendWei) {
    stages.activity = "BLOCKED";
    return {
      overallStatus: "BLOCKED",
      blockerCode: "MAX_SPENDING_LIMIT_EXCEEDED",
      blockerMessage: `Planned max QOR exposure ${ethers.formatEther(maxTotalExposureWei)} QOR exceeds limit ${ethers.formatEther(maxTotalSpendWei)} QOR`,
      stages,
      targetBatchIds,
      nextRequiredAction: "Reduce batch count/deposits or obtain explicit approval for higher maxTotalSpendWei."
    };
  }

  const preloadedOrchState = fs.existsSync(stateFilePath)
    ? loadOrchestratorState(stateFilePath, { chainId, settlerAddress, accountAddress })
    : undefined;

  // =========================================================================
  // STAGE A: WATCHTOWER READINESS (Evidence-based protocol-activity policy)
  // =========================================================================
  const wtReport =
    options.overrideWatchtowerInspection ??
    (await inspectWatchtowerReadiness({
      provider,
      watchtowerDbPath,
      watchtowerLockPath,
      settlerAddress,
      chainId,
      persistedBatches: preloadedOrchState?.batches,
      maxAllowedLagBlocks: options.maxAllowedLagBlocks,
      requireZeroLag: options.requireZeroLag,
      minVerifiedBlock: options.minVerifiedBlock ?? BATCH_1_VERIFIED_STATE.depositCutoffBlockNumber,
      isPidAliveFn: options.isPidAliveFn
    }));

  if (wtReport.status === "WATCHTOWER_DIVERGENT" || wtReport.status === "WATCHTOWER_DEGRADED") {
    stages.watchtower = "BLOCKED";
    const blockerCode = wtReport.reason?.startsWith("WATCHTOWER_UNVERIFIED_RECENT_ACTIVITY")
      ? "WATCHTOWER_UNVERIFIED_RECENT_ACTIVITY"
      : wtReport.status;
    return {
      overallStatus: "BLOCKED",
      blockerCode,
      blockerMessage: wtReport.reason ?? `Watchtower status is ${wtReport.status}`,
      stages,
      watchtower: wtReport,
      targetBatchIds,
      nextRequiredAction: "Inspect and resolve Watchtower health/lag before proceeding."
    };
  }
  stages.watchtower =
    wtReport.status === "WATCHTOWER_READY"
      ? "VERIFIED"
      : "VERIFIED_PROTOCOL_ACTIVITY_CATCHING_UP";

  // =========================================================================
  // STAGE B: ON-CHAIN STATE & VERIFIED LEDGER HYDRATION
  // =========================================================================
  const settler = OreVeilSettler__factory.connect(settlerAddress, provider);
  const [
    latestBatchIdBig,
    latestStateRootRaw,
    lastCutoffBig,
    depositLogLenBig,
    sequencerStatusBig,
    trustedFeeVaultRaw,
    totalUserLiabilitiesBig,
    contractBalanceWei,
    accountBalanceWei
  ] = await Promise.all([
    settler.latestBatchId(),
    settler.latestStateRoot(),
    settler.lastDepositCutoffBlock(),
    settler.getDepositLogLength(),
    settler.sequencerStatus(),
    settler.trustedFeeVault(),
    settler.totalUserLiabilitiesNative(),
    provider.getBalance(settlerAddress),
    provider.getBalance(accountAddress)
  ]);

  let latestBatchId = Number(latestBatchIdBig);
  let latestStateRoot = String(latestStateRootRaw).toLowerCase();
  let lastDepositCutoffBlock = Number(lastCutoffBig);
  const depositLogLength = Number(depositLogLenBig);
  const sequencerStatus = Number(sequencerStatusBig);

  if (sequencerStatus !== 1) {
    stages.activity = "BLOCKED";
    return {
      overallStatus: "BLOCKED",
      blockerCode: "SEQUENCER_NOT_ACTIVE",
      blockerMessage: `Sequencer status is ${sequencerStatus}, expected 1 (ACTIVE)`,
      stages,
      watchtower: wtReport,
      targetBatchIds,
      nextRequiredAction: "Ensure V2 sequencer is ACTIVE before preparing batches."
    };
  }

  if (contractBalanceWei < totalUserLiabilitiesBig) {
    stages.activity = "BLOCKED";
    return {
      overallStatus: "BLOCKED",
      blockerCode: "CUSTODY_SHORTFALL",
      blockerMessage: `Contract balance ${contractBalanceWei} < totalUserLiabilitiesNative ${totalUserLiabilitiesBig}`,
      stages,
      watchtower: wtReport,
      targetBatchIds,
      nextRequiredAction: "Reconcile L1 custody shortfall before settling any batch."
    };
  }

  const orchState = loadOrchestratorState(stateFilePath, {
    chainId,
    settlerAddress,
    accountAddress
  });

  // Refuse automatic retry if any batch has an uncertain broadcast
  for (const bid of targetBatchIds) {
    const bs = getOrInitBatchState(orchState, bid);
    if (bs.depositStatus === "UNCERTAIN_BROADCAST") {
      stages.deposit = "BLOCKED";
      return {
        overallStatus: "BLOCKED",
        blockerCode: "UNCERTAIN_DEPOSIT_BROADCAST",
        blockerMessage: `Batch ${bid} deposit broadcast (${bs.depositTxHash ?? "unknown"}) had uncertain outcome. Refusing automatic retry.`,
        stages,
        watchtower: wtReport,
        targetBatchIds,
        nextRequiredAction: `Verify tx ${bs.depositTxHash ?? ""} on Diana explorer before clearing state.`
      };
    }
    if (bs.settleStatus === "UNCERTAIN_BROADCAST") {
      stages.settlement = "BLOCKED";
      return {
        overallStatus: "BLOCKED",
        blockerCode: "UNCERTAIN_SETTLEMENT_BROADCAST",
        blockerMessage: `Batch ${bid} settlement broadcast (${bs.settleTxHash ?? "unknown"}) had uncertain outcome. Refusing automatic retry.`,
        stages,
        watchtower: wtReport,
        targetBatchIds,
        nextRequiredAction: `Verify tx ${bs.settleTxHash ?? ""} on Diana explorer before clearing state.`
      };
    }
  }

  const ledger = hydratePostBatch1Ledger();
  if (latestBatchId === 1) {
    if (latestStateRoot !== BATCH_1_VERIFIED_STATE.stateRoot.toLowerCase()) {
      stages.activity = "BLOCKED";
      return {
        overallStatus: "BLOCKED",
        blockerCode: "UNEXPECTED_ONCHAIN_BATCH_STATE",
        blockerMessage: `Expected latestBatchId=1 & stateRoot=${BATCH_1_VERIFIED_STATE.stateRoot}, got batchId=${latestBatchId} & root=${latestStateRoot}`,
        stages,
        watchtower: wtReport,
        targetBatchIds,
        nextRequiredAction: "Reconcile on-chain Batch 1 state before running Batch 2."
      };
    }
  } else if (latestBatchId > 1 && latestBatchId <= targetBatchIds[targetBatchIds.length - 1]) {
    // Resuming mid-sequence: every settled batch 2..latestBatchId MUST be verified
    for (let b = 2; b <= latestBatchId; b++) {
      const bs = getOrInitBatchState(orchState, b);
      if (bs.settleStatus !== "CONFIRMED" || bs.verificationStatus !== "VERIFIED" || !bs.newStateRoot) {
        stages.activity = "BLOCKED";
        return {
          overallStatus: "BLOCKED",
          blockerCode: "UNVERIFIED_PRECEDING_BATCH",
          blockerMessage: `Cannot resume past Batch ${b}: preceding batch settlement is not locally CONFIRMED and VERIFIED.`,
          stages,
          watchtower: wtReport,
          targetBatchIds,
          nextRequiredAction: `Verify Batch ${b} settlement receipt and state root before preparing Batch ${b + 1}.`
        };
      }
      const [onchainRoot, onchainWRoot, onchainDHash] = await Promise.all([
        settler.batchStateRoots(BigInt(b)),
        settler.batchWithdrawalRoots(BigInt(b)),
        settler.batchDataHashes(BigInt(b))
      ]);
      if (
        String(onchainRoot).toLowerCase() !== bs.newStateRoot.toLowerCase() ||
        (bs.withdrawalRoot && String(onchainWRoot).toLowerCase() !== bs.withdrawalRoot.toLowerCase()) ||
        (bs.dataHash && String(onchainDHash).toLowerCase() !== bs.dataHash.toLowerCase())
      ) {
        stages.activity = "BLOCKED";
        return {
          overallStatus: "BLOCKED",
          blockerCode: "PRECEDING_BATCH_STATE_MISMATCH",
          blockerMessage: `Batch ${b} on-chain roots/dataHash do not match verified orchestrator record.`,
          stages,
          watchtower: wtReport,
          targetBatchIds,
          nextRequiredAction: `Reconcile Batch ${b} state before preparing Batch ${b + 1}.`
        };
      }
      if (bs.depositAmountWei && BigInt(bs.depositAmountWei) > 0n) {
        ledger.credit(accountAddress, ethers.ZeroAddress, BigInt(bs.depositAmountWei));
      }
    }
    const reconstructedRoot = ledger.computeStateRoot("V2_ACTIVE").toLowerCase();
    if (reconstructedRoot !== latestStateRoot) {
      stages.activity = "BLOCKED";
      return {
        overallStatus: "BLOCKED",
        blockerCode: "PRECEDING_BATCH_STATE_MISMATCH",
        blockerMessage: `Reconstructed ledger root ${reconstructedRoot} != on-chain latestStateRoot ${latestStateRoot}`,
        stages,
        watchtower: wtReport,
        targetBatchIds,
        nextRequiredAction: "Reconcile off-chain ledger with on-chain settled state before continuing."
      };
    }
  } else {
    stages.activity = "BLOCKED";
    return {
      overallStatus: "BLOCKED",
      blockerCode: "UNEXPECTED_ONCHAIN_BATCH_STATE",
      blockerMessage: `Unexpected on-chain latestBatchId=${latestBatchId} for target batches [${targetBatchIds.join(", ")}]`,
      stages,
      watchtower: wtReport,
      targetBatchIds,
      nextRequiredAction: "Inspect on-chain latestBatchId before running orchestrator."
    };
  }

  const batchResults: BatchRunSummary[] = [];
  const consumedDepositIndices = new Set<number>();
  const keyInfo = resolveAndVerifyV2SigningKey({
    dsaKeyPath: options.dsaKeyPath,
    expectedPublicKeyHash: options.expectedDsaPublicKeyHash
  });
  const b1ReceiptPath = path.join(process.cwd(), "deployments", "receipt-v2-batch1.json");
  const b1Receipt = JSON.parse(fs.readFileSync(b1ReceiptPath, "utf8")) as PortableSettlementReceipt;
  const completedWatchtowerBatches: Array<{
    batchId: number;
    prevStateRoot: string;
    newStateRoot: string;
    withdrawalRoot: string;
    dataHash: string;
    settlementBlockNumber: number;
    settleTxHash: string;
    daBytes: Uint8Array;
    prevCutoffBlock: number;
    cutoffBlock: number;
    cutoffBlockHash: string;
    depositTxHash: string;
    depositBlockNumber: number;
    depositTrader: string;
    depositAsset: string;
    depositAmount: bigint;
  }> = [];

  let lastActivityPreview: OrchestratorReport["activityPreview"];
  let lastWindowPreview: OrchestratorReport["windowPreview"];
  let lastDryRunReport: OrchestratorReport["dryRunReport"];
  let lastPostSettlement: OrchestratorReport["postSettlement"];

  for (const batchId of targetBatchIds) {
    const batchState = getOrInitBatchState(orchState, batchId);
    if (
      batchId <= latestBatchId &&
      batchState.settleStatus === "CONFIRMED" &&
      batchState.verificationStatus === "VERIFIED"
    ) {
      if (batchState.daPayloadHex && batchState.cutoffBlock && batchState.cutoffBlockHash) {
        completedWatchtowerBatches.push({
          batchId,
          prevStateRoot: batchState.prevStateRoot ?? ethers.ZeroHash,
          newStateRoot: batchState.newStateRoot ?? ethers.ZeroHash,
          withdrawalRoot: batchState.withdrawalRoot ?? ethers.ZeroHash,
          dataHash: batchState.dataHash ?? ethers.ZeroHash,
          settlementBlockNumber: batchState.settleBlockNumber ?? 0,
          settleTxHash: batchState.settleTxHash ?? ethers.ZeroHash,
          daBytes: ethers.getBytes(batchState.daPayloadHex),
          prevCutoffBlock: batchState.prevCutoffBlock ?? BATCH_1_VERIFIED_STATE.depositCutoffBlockNumber,
          cutoffBlock: batchState.cutoffBlock,
          cutoffBlockHash: batchState.cutoffBlockHash,
          depositTxHash:
            batchState.depositTxHash ?? ethers.keccak256(ethers.toUtf8Bytes(`POST_B${batchId - 1}_DEP`)),
          depositBlockNumber: batchState.depositBlockNumber ?? batchState.cutoffBlock,
          depositTrader: batchState.depositTrader ?? accountAddress,
          depositAsset: batchState.depositAsset ?? ethers.ZeroAddress,
          depositAmount: BigInt(batchState.depositAmountWei ?? "0")
        });
        lastDepositCutoffBlock = batchState.cutoffBlock;
      }
      batchResults.push({
        batchId,
        depositTxHash: batchState.depositTxHash,
        depositAmountWei: batchState.depositAmountWei,
        prevStateRoot: batchState.prevStateRoot ?? "",
        newStateRoot: batchState.newStateRoot ?? "",
        withdrawalRoot: batchState.withdrawalRoot ?? "",
        dataHash: batchState.dataHash ?? "",
        settleTxHash: batchState.settleTxHash ?? "",
        settleBlockNumber: batchState.settleBlockNumber ?? 0,
        verified: true
      });
      continue;
    }

    // Preceding batch verification gate for Batches 3..5
    if (batchId >= 3) {
      const prevBatchId = batchId - 1;
      const prevRecord = getOrInitBatchState(orchState, prevBatchId);
      if (
        prevRecord.settleStatus !== "CONFIRMED" ||
        prevRecord.verificationStatus !== "VERIFIED" ||
        !prevRecord.newStateRoot
      ) {
        stages.activity = "BLOCKED";
        return {
          overallStatus: "BLOCKED",
          blockerCode: "UNVERIFIED_PRECEDING_BATCH",
          blockerMessage: `Batch ${batchId} blocked: Batch ${prevBatchId} has not been settled and independently verified.`,
          stages,
          watchtower: wtReport,
          batchResults,
          targetBatchIds,
          nextRequiredAction: `Settle and verify Batch ${prevBatchId} before preparing Batch ${batchId}.`
        };
      }
      const [curBatchIdOnChain, curRootOnChain, prevRootOnChain, prevWRootOnChain, prevDHashOnChain] =
        await Promise.all([
          settler.latestBatchId(),
          settler.latestStateRoot(),
          settler.batchStateRoots(BigInt(prevBatchId)),
          settler.batchWithdrawalRoots(BigInt(prevBatchId)),
          settler.batchDataHashes(BigInt(prevBatchId))
        ]);
      if (
        Number(curBatchIdOnChain) !== prevBatchId ||
        String(curRootOnChain).toLowerCase() !== prevRecord.newStateRoot.toLowerCase() ||
        String(prevRootOnChain).toLowerCase() !== prevRecord.newStateRoot.toLowerCase() ||
        (prevRecord.withdrawalRoot &&
          String(prevWRootOnChain).toLowerCase() !== prevRecord.withdrawalRoot.toLowerCase()) ||
        (prevRecord.dataHash &&
          String(prevDHashOnChain).toLowerCase() !== prevRecord.dataHash.toLowerCase()) ||
        ledger.computeStateRoot("V2_ACTIVE").toLowerCase() !== String(curRootOnChain).toLowerCase()
      ) {
        stages.activity = "BLOCKED";
        return {
          overallStatus: "BLOCKED",
          blockerCode: "PRECEDING_BATCH_STATE_MISMATCH",
          blockerMessage: `Batch ${batchId} blocked: Batch ${prevBatchId} on-chain state/withdrawal/data roots do not match verified ledger.`,
          stages,
          watchtower: wtReport,
          batchResults,
          targetBatchIds,
          nextRequiredAction: `Verify Batch ${prevBatchId} state on Diana before proceeding to Batch ${batchId}.`
        };
      }
    }

    const batchDepositWei =
      options.perBatchDepositWei?.[batchId] ??
      (batchId === 2 ? depositAmountWei : DEFAULT_SUBSEQUENT_BATCH_DEPOSIT_WEI);

    // Check if an unconsumed post-cutoff deposit is already on-chain
    let existingDeposit: {
      trader: string;
      asset: string;
      amount: bigint;
      blockNumber: number;
    } | null = null;
    const curDepositLogLen = Number(await settler.getDepositLogLength());
    if (curDepositLogLen > 1) {
      for (let i = 1; i < curDepositLogLen; i++) {
        if (consumedDepositIndices.has(i)) continue;
        const rec = await settler.depositLog(BigInt(i));
        const bn = Number(rec.blockNumber);
        if (bn > lastDepositCutoffBlock) {
          existingDeposit = {
            trader: ethers.getAddress(rec.user),
            asset: ethers.getAddress(rec.asset),
            amount: BigInt(rec.amount),
            blockNumber: bn
          };
          consumedDepositIndices.add(i);
          break;
        }
      }
    }

    const curAcctBal = await provider.getBalance(accountAddress);
    const curContractBal = await provider.getBalance(settlerAddress);
    const curLiab = await settler.totalUserLiabilitiesNative();
    if (!existingDeposit && curAcctBal < batchDepositWei) {
      stages.activity = "BLOCKED";
      return {
        overallStatus: "BLOCKED",
        blockerCode: "INSUFFICIENT_ACCOUNT_BALANCE",
        blockerMessage: `Account ${accountAddress} balance ${ethers.formatEther(curAcctBal)} QOR is below required Batch ${batchId} deposit ${ethers.formatEther(batchDepositWei)} QOR`,
        stages,
        watchtower: wtReport,
        batchResults,
        targetBatchIds,
        nextRequiredAction: `Fund ${accountAddress} with at least ${ethers.formatEther(batchDepositWei)} QOR plus gas.`
      };
    }

    const activityPreview = {
      chainId,
      settlerAddress,
      accountAddress,
      accountBalanceWei: curAcctBal.toString(),
      proposedDepositWei: batchDepositWei.toString(),
      existingBatch1LiabilityWei: curLiab.toString(),
      contractBalanceWei: curContractBal.toString(),
      depositLogLength: curDepositLogLen,
      lastDepositCutoffBlock,
      existingPostBatch1DepositFound: Boolean(existingDeposit)
    };
    lastActivityPreview = activityPreview;
    stages.activity = "PREPARED";

    // =========================================================================
    // STAGE C: SCOPED EVM WINDOW (+ HUMAN APPROVAL GATE 1)
    // =========================================================================
    let winReport =
      options.overrideWindowReport ??
      (await queryEvmWindowStatus({ restUrl, address: cosmosAddress }));

    const remainingBatchesCount = targetBatchIds.filter((id) => id >= batchId).length;
    const windowReq = estimateMultiBatchWindowRequirements({
      remainingBatches: remainingBatchesCount,
      perBatchDepositWei: batchDepositWei,
      gasPriceWei: effectiveGasPriceWei
    });
    const requiredMinTxs = remainingBatchesCount === 1 ? DEFAULT_ORCHESTRATOR_MIN_TXS : windowReq.minTxs;
    const requiredMinValueUqor =
      remainingBatchesCount === 1 ? DEFAULT_ORCHESTRATOR_MIN_VALUE_UQOR : windowReq.minValueUqor;

    const windowSufficient =
      winReport.live &&
      winReport.remainingBlocks >= 10n &&
      winReport.remainingTxs >= requiredMinTxs &&
      winReport.remainingValue >= requiredMinValueUqor &&
      (!winReport.allowedTargets ||
        winReport.allowedTargets.length === 0 ||
        winReport.allowedTargets.some((t) => t.toLowerCase() === settlerAddress.toLowerCase()));

    const windowPreview = {
      chainId,
      accountAddress,
      cosmosAddress,
      targetSettler: settlerAddress,
      requestedBlocks: DEFAULT_EVM_WINDOW_BLOCKS.toString(),
      maxTxs: DEFAULT_ORCHESTRATOR_WINDOW_MAX_TXS.toString(),
      maxValueUqor: DEFAULT_ORCHESTRATOR_WINDOW_MAX_VALUE_UQOR.toString(),
      expectedCosmosFeeUqor: DEFAULT_EVM_WINDOW_COSMOS_FEE_UQOR.toString(),
      currentLive: winReport.live,
      remainingBlocks: winReport.remainingBlocks.toString(),
      remainingTxs: winReport.remainingTxs.toString(),
      remainingValueUqor: winReport.remainingValue.toString()
    };
    lastWindowPreview = windowPreview;

    if (windowSufficient) {
      stages.evmWindow = "VERIFIED";
    } else {
      stages.evmWindow = "APPROVAL REQUIRED";
      if (mode === "check-only" || mode === "prepare") {
        return {
          overallStatus: mode === "check-only" ? "CHECK_ONLY_COMPLETE" : "PREPARE_COMPLETE",
          blockerCode: "EVM_WINDOW_APPROVAL_REQUIRED",
          blockerMessage: winReport.statusText,
          stages,
          watchtower: wtReport,
          activityPreview,
          windowPreview,
          batchResults,
          targetBatchIds,
          nextRequiredAction:
            "Authorize Human Approval Gate 1 to open a scoped EVM window for the V2 settler."
        };
      }

      if (!options.approvalGate) {
        return {
          overallStatus: "APPROVAL_REQUIRED",
          blockerCode: "EVM_WINDOW_APPROVAL_REQUIRED",
          blockerMessage: "Human Approval Gate 1 required to open scoped EVM window.",
          stages,
          watchtower: wtReport,
          activityPreview,
          windowPreview,
          batchResults,
          targetBatchIds,
          nextRequiredAction: "Provide approval for OPEN_EVM_WINDOW with the exact preview parameters."
        };
      }

      const digest = computeApprovalDigest("OPEN_EVM_WINDOW", windowPreview);
      const decision = await options.approvalGate("OPEN_EVM_WINDOW", windowPreview, digest);
      if (!decision.approved) {
        stages.evmWindow = "BLOCKED";
        return {
          overallStatus: "BLOCKED",
          blockerCode: "APPROVAL_REJECTED_OR_CANCELLED",
          blockerMessage: decision.reason ?? "Human Approval Gate 1 rejected/cancelled.",
          stages,
          watchtower: wtReport,
          activityPreview,
          windowPreview,
          batchResults,
          targetBatchIds,
          nextRequiredAction: "Re-run orchestrator when ready to approve scoped EVM window."
        };
      }
      if (decision.approvedDigest && decision.approvedDigest !== digest) {
        stages.evmWindow = "FAILED";
        return {
          overallStatus: "FAILED",
          blockerCode: "APPROVAL_INVALIDATED_PARAMETER_CHANGE",
          blockerMessage: "Approval digest mismatch: window parameters changed after approval.",
          stages,
          watchtower: wtReport,
          activityPreview,
          windowPreview,
          batchResults,
          targetBatchIds,
          nextRequiredAction: "Re-approve with updated parameters."
        };
      }
      if (!options.openWindowFn) {
        throw new Error(
          "OPEN_EVM_WINDOW_HANDLER_MISSING: live window opening requires explicit openWindowFn"
        );
      }
      const opened = await options.openWindowFn({
        chainId,
        cosmosAddress,
        targetSettler: settlerAddress,
        blocks: DEFAULT_EVM_WINDOW_BLOCKS,
        maxTxs: DEFAULT_ORCHESTRATOR_WINDOW_MAX_TXS,
        maxValueUqor: DEFAULT_ORCHESTRATOR_WINDOW_MAX_VALUE_UQOR
      });
      winReport = opened.window;
      assertScopedEvmWindow(winReport, settlerAddress, 10n);
      stages.evmWindow = "VERIFIED";
    }

    if (mode === "check-only") {
      return {
        overallStatus: "CHECK_ONLY_COMPLETE",
        stages,
        watchtower: wtReport,
        activityPreview,
        windowPreview,
        batchResults,
        targetBatchIds,
        nextRequiredAction: `Run full orchestrator to proceed to Batch ${batchId} Stage D (Native Deposit).`
      };
    }

    // =========================================================================
    // STAGE D: NATIVE DEPOSIT (+ HUMAN APPROVAL GATE 2)
    // =========================================================================
    let verifiedDeposit = existingDeposit;
    if (verifiedDeposit) {
      batchState.depositStatus = "CONFIRMED";
      batchState.depositBlockNumber = verifiedDeposit.blockNumber;
      batchState.depositAmountWei = verifiedDeposit.amount.toString();
      saveOrchestratorState(stateFilePath, orchState);
      stages.deposit = "VERIFIED";
    } else {
      stages.deposit = "APPROVAL REQUIRED";
      const depositPreview = {
        batchId,
        accountAddress,
        recipientContract: settlerAddress,
        chainId,
        depositAmountWei: batchDepositWei.toString(),
        depositAmountQor: ethers.formatEther(batchDepositWei),
        estimatedGasLimit: DEFAULT_DEPOSIT_GAS_LIMIT.toString(),
        expectedEvent: "Deposited(address,address,uint256)",
        currentAccountBalanceWei: curAcctBal.toString(),
        existingLiabilityWei: curLiab.toString()
      };

      if (mode === "prepare") {
        return {
          overallStatus: "PREPARE_COMPLETE",
          blockerCode: "DEPOSIT_APPROVAL_REQUIRED",
          blockerMessage: `Preparation complete; Batch ${batchId} Stage D native deposit awaits human approval.`,
          stages,
          watchtower: wtReport,
          activityPreview,
          windowPreview,
          batchResults,
          targetBatchIds,
          nextRequiredAction: `Authorize Human Approval Gate 2 to submit ${ethers.formatEther(batchDepositWei)} QOR native deposit for Batch ${batchId}.`
        };
      }

      if (!options.approvalGate) {
        return {
          overallStatus: "APPROVAL_REQUIRED",
          blockerCode: "DEPOSIT_APPROVAL_REQUIRED",
          blockerMessage: `Human Approval Gate 2 required before Batch ${batchId} native deposit.`,
          stages,
          watchtower: wtReport,
          activityPreview,
          windowPreview,
          batchResults,
          targetBatchIds,
          nextRequiredAction: "Provide approval for SUBMIT_NATIVE_DEPOSIT."
        };
      }

      const depDigest = computeApprovalDigest("SUBMIT_NATIVE_DEPOSIT", depositPreview);
      const depDecision = await options.approvalGate("SUBMIT_NATIVE_DEPOSIT", depositPreview, depDigest);
      if (!depDecision.approved) {
        stages.deposit = "BLOCKED";
        return {
          overallStatus: "BLOCKED",
          blockerCode: "APPROVAL_REJECTED_OR_CANCELLED",
          blockerMessage: depDecision.reason ?? "Human Approval Gate 2 rejected/cancelled.",
          stages,
          watchtower: wtReport,
          activityPreview,
          windowPreview,
          batchResults,
          targetBatchIds,
          nextRequiredAction: "Re-run orchestrator when ready to approve native deposit."
        };
      }
      if (depDecision.approvedDigest && depDecision.approvedDigest !== depDigest) {
        stages.deposit = "FAILED";
        return {
          overallStatus: "FAILED",
          blockerCode: "APPROVAL_INVALIDATED_PARAMETER_CHANGE",
          blockerMessage: "Deposit approval digest mismatch: parameters changed after approval.",
          stages,
          watchtower: wtReport,
          activityPreview,
          windowPreview,
          batchResults,
          targetBatchIds,
          nextRequiredAction: "Re-approve deposit with updated parameters."
        };
      }

      if (!options.submitDepositFn) {
        throw new Error("SUBMIT_DEPOSIT_HANDLER_MISSING: live deposit requires submitDepositFn");
      }

      batchState.depositStatus = "BROADCASTING";
      if (batchId === 2) orchState.depositStatus = "BROADCASTING";
      saveOrchestratorState(stateFilePath, orchState);

      let depTxHash: string;
      try {
        const depSub = await options.submitDepositFn({
          account: accountAddress,
          settlerAddress,
          amountWei: batchDepositWei
        });
        depTxHash = depSub.txHash;
        batchState.depositTxHash = depTxHash;
        if (batchId === 2) orchState.depositTxHash = depTxHash;
        saveOrchestratorState(stateFilePath, orchState);
      } catch (broadcastErr: any) {
        batchState.depositStatus = "UNCERTAIN_BROADCAST";
        if (batchId === 2) orchState.depositStatus = "UNCERTAIN_BROADCAST";
        saveOrchestratorState(stateFilePath, orchState);
        stages.deposit = "FAILED";
        return {
          overallStatus: "FAILED",
          blockerCode: "UNCERTAIN_DEPOSIT_BROADCAST",
          blockerMessage: broadcastErr?.message ?? String(broadcastErr),
          stages,
          watchtower: wtReport,
          activityPreview,
          windowPreview,
          batchResults,
          targetBatchIds,
          nextRequiredAction: "Inspect Diana RPC/explorer for deposit tx status; never auto-retry."
        };
      }

      const depRcpt = await provider.getTransactionReceipt(depTxHash);
      if (!depRcpt || depRcpt.status !== 1) {
        stages.deposit = "FAILED";
        return {
          overallStatus: "FAILED",
          blockerCode: "DEPOSIT_RECEIPT_FAILED",
          blockerMessage: `Deposit transaction ${depTxHash} failed or receipt missing`,
          stages,
          watchtower: wtReport,
          activityPreview,
          windowPreview,
          batchResults,
          targetBatchIds,
          nextRequiredAction: "Investigate failed deposit receipt on Diana."
        };
      }
      const parsedDep = parseDepositEvent(depRcpt, settlerAddress);
      if (
        !parsedDep ||
        parsedDep.depositor.toLowerCase() !== accountAddress.toLowerCase() ||
        parsedDep.amount !== batchDepositWei
      ) {
        stages.deposit = "FAILED";
        return {
          overallStatus: "FAILED",
          blockerCode: "MISSING_DEPOSIT_EVENT",
          blockerMessage: `Expected Deposited event for ${accountAddress} (${batchDepositWei}) missing in ${depTxHash}`,
          stages,
          watchtower: wtReport,
          activityPreview,
          windowPreview,
          batchResults,
          targetBatchIds,
          nextRequiredAction: "Verify deposit event logs before proceeding."
        };
      }

      batchState.depositStatus = "CONFIRMED";
      batchState.depositBlockNumber = depRcpt.blockNumber;
      batchState.depositAmountWei = parsedDep.amount.toString();
      if (batchId === 2) {
        orchState.depositStatus = "CONFIRMED";
        orchState.depositBlockNumber = depRcpt.blockNumber;
      }
      saveOrchestratorState(stateFilePath, orchState);

      verifiedDeposit = {
        trader: parsedDep.depositor,
        asset: parsedDep.asset,
        amount: parsedDep.amount,
        blockNumber: depRcpt.blockNumber
      };
      stages.deposit = "VERIFIED";
    }

    // =========================================================================
    // CHALLENGE WINDOW CHECK (before dry-run staticCall & settlement)
    // =========================================================================
    const [challengeWindowBig, prevBatchTsBig, latestBlkForTs] = await Promise.all([
      settler.challengeWindow(),
      settler.batchTimestamps(BigInt(batchId - 1)),
      provider.getBlock("latest")
    ]);
    const challengeWindowSec = Number(challengeWindowBig);
    const prevBatchTs = Number(prevBatchTsBig);
    const curTimestamp = Number(latestBlkForTs?.timestamp ?? 0);
    if (prevBatchTs > 0 && curTimestamp < prevBatchTs + challengeWindowSec) {
      const remainingSec = prevBatchTs + challengeWindowSec - curTimestamp;
      if (options.waitForChallengeWindowFn) {
        await options.waitForChallengeWindowFn(remainingSec, batchId - 1);
      } else {
        stages.dryRun = "BLOCKED";
        return {
          overallStatus: "BLOCKED",
          blockerCode: "CHALLENGE_WINDOW_ACTIVE",
          blockerMessage: `Challenge window active for Batch ${batchId - 1}: ${remainingSec}s remaining before Batch ${batchId} can settle.`,
          stages,
          watchtower: wtReport,
          activityPreview,
          windowPreview,
          batchResults,
          targetBatchIds,
          nextRequiredAction: `Wait ${remainingSec}s for Batch ${batchId - 1} challenge window to expire, then --resume.`
        };
      }
    }

    // =========================================================================
    // STAGE E: COMPLETE BATCH DRY-RUN
    // =========================================================================
    const workingLedger = cloneAccountLedger(ledger);
    const pipeline = new OffchainRollupPipeline({
      chainId,
      settlerAddress,
      dsaKeypair: { publicKey: keyInfo.publicKey, secretKey: keyInfo.secretKey },
      sequencerKemKeyPath: options.kemKeyPath,
      initialLedger: workingLedger
    });

    let cutoffBlockNum = 0;
    let cutoffBlkHash = ethers.ZeroHash;
    let simSettlementBlockNum = 0;
    try {
      const snap = await resolveVerifiedDepositCutoffSnapshot({
        provider,
        settlerAddress,
        onChainLastCutoffBlock: lastDepositCutoffBlock,
        requiredDepositBlocks: [verifiedDeposit.blockNumber],
        waitForSettlementBlock: true,
        maxWaitAttempts: 10,
        pollIntervalMs: 400
      });
      cutoffBlockNum = snap.cutoffBlockNumber;
      cutoffBlkHash = snap.cutoffBlockHash;
      simSettlementBlockNum = snap.observedTipAfter;
    } catch (cutoffErr: any) {
      stages.dryRun = "FAILED";
      const msg = cutoffErr?.message ?? String(cutoffErr);
      return {
        overallStatus: "FAILED",
        blockerCode: msg.startsWith("CUTOFF_REORG_DETECTED")
          ? "CUTOFF_REORG_DETECTED"
          : "CUTOFF_BLOCK_UNAVAILABLE",
        blockerMessage: msg,
        stages,
        watchtower: wtReport,
        activityPreview,
        windowPreview,
        batchResults,
        targetBatchIds,
        nextRequiredAction: "Retry once L1 block tip advances strictly past deposit cutoff block."
      };
    }
    const cutoffBlk = { number: cutoffBlockNum, hash: cutoffBlkHash };

    const batchResult = await pipeline.processBatch({
      batchId,
      epochId: batchId,
      chainId,
      settlerAddress,
      currentL1BlockNumber: cutoffBlockNum,
      feeVault: ethers.getAddress(String(trustedFeeVaultRaw)),
      depositCutoff: {
        blockNumber: cutoffBlockNum,
        blockHash: cutoffBlk.hash
      },
      deposits: [
        {
          trader: verifiedDeposit.trader,
          asset: verifiedDeposit.asset,
          amount: verifiedDeposit.amount
        }
      ],
      baseToken: ethers.ZeroAddress,
      quoteToken: "0x0000000000000000000000000000000000000001",
      orders: [],
      withdrawals: []
    });

    const exec = batchResult.executionResult;
    const commit = batchResult.commitmentPayload;
    const daBytes = ethers.getBytes(commit.daPayload!);
    const decodedDa = decodeBatchDA(daBytes);

    const sigValidLocal = pipeline.sequencer.verifySignatureLocally(
      commit.commitmentHash,
      commit.signature,
      keyInfo.publicKey
    );
    if (!sigValidLocal) {
      stages.dryRun = "FAILED";
      return {
        overallStatus: "FAILED",
        blockerCode: "SIGNATURE_VERIFICATION_FAILED",
        blockerMessage: `ML-DSA-87 Batch ${batchId} signature failed local verification`,
        stages,
        watchtower: wtReport,
        activityPreview,
        windowPreview,
        batchResults,
        targetBatchIds,
        nextRequiredAction: "Check V2 sequencer keypair."
      };
    }

    const simReceipt: PortableSettlementReceipt = {
      schemaVersion: "oreveil-settlement-receipt-v1",
      network: "qorechain-diana",
      chainId,
      settlerAddress,
      batchId,
      settleTxHash: ethers.ZeroHash,
      l1BlockNumber: cutoffBlockNum,
      l1BlockHash: cutoffBlk.hash,
      prevStateRoot: exec.prevStateRoot,
      newStateRoot: exec.newStateRoot,
      withdrawalRoot: exec.withdrawalRoot,
      dataHash: exec.dataHash,
      daPayload: commit.daPayload!,
      mlDsaSignature: commit.signature,
      sequencerAddress: accountAddress,
      sequencerPublicKey: ethers.hexlify(keyInfo.publicKey),
      sequencerPublicKeyHash: keyInfo.publicKeyHash,
      feeVault: ethers.getAddress(String(trustedFeeVaultRaw)),
      depositCutoffBlockNumber: cutoffBlockNum,
      depositCutoffBlockHash: cutoffBlk.hash,
      postAccountCount: decodedDa.postAccountCount ?? 0,
      challengeWindowSeconds: challengeWindowSec,
      generatedAt: new Date().toISOString()
    };
    const receiptVerify = verifySettlementReceiptOffline(simReceipt);
    if (!receiptVerify.valid) {
      stages.dryRun = "FAILED";
      return {
        overallStatus: "FAILED",
        blockerCode: "RECEIPT_VERIFICATION_FAILED",
        blockerMessage: `Offline receipt verification failed: ${JSON.stringify(receiptVerify.checks)}`,
        stages,
        watchtower: wtReport,
        activityPreview,
        windowPreview,
        batchResults,
        targetBatchIds,
        nextRequiredAction: "Inspect DA payload and commitment hash."
      };
    }

    let staticCallPassed = false;
    try {
      await settler.settleBatch.staticCall(
        BigInt(batchId),
        exec.prevStateRoot,
        exec.newStateRoot,
        exec.withdrawalRoot,
        commit.daPayload!,
        commit.signature,
        { from: accountAddress }
      );
      staticCallPassed = true;
    } catch (scErr: any) {
      stages.dryRun = "FAILED";
      return {
        overallStatus: "FAILED",
        blockerCode: "SETTLE_STATIC_CALL_FAILED",
        blockerMessage: scErr?.shortMessage ?? scErr?.message ?? String(scErr),
        stages,
        watchtower: wtReport,
        activityPreview,
        windowPreview,
        batchResults,
        targetBatchIds,
        nextRequiredAction: "Inspect contract preconditions and ML-DSA-87 precompile check."
      };
    }

    // Independent Watchtower replay in isolated :memory: DB across Batch 1..batchId
    let watchtowerReplayVerified = false;
    const simWt = new OreVeilWatchtower({
      provider: new ethers.JsonRpcProvider("http://127.0.0.1:1"),
      settlerAddress,
      contractVersion: "V2_ACTIVE",
      chainId,
      startBlock: 10845301,
      dbPath: ":memory:",
      feeVault: ethers.getAddress(String(trustedFeeVaultRaw)),
      insecureTestOnlyDisableCometBft: true,
      insecureTestOnlyDisableMpt: true
    });
    try {
      const insBlk = (simWt as any).wtDb.prepare(
        `INSERT OR IGNORE INTO wt_verified_blocks (chain_id, settler_address, block_number, block_hash, parent_hash, state_root, verified_algo_version)
         VALUES (?, ?, ?, ?, ?, ?, 2)`
      );
      insBlk.run(
        chainId,
        settlerAddress.toLowerCase(),
        BATCH_1_VERIFIED_STATE.depositCutoffBlockNumber,
        BATCH_1_VERIFIED_STATE.depositCutoffBlockHash.toLowerCase(),
        ethers.ZeroHash,
        ethers.ZeroHash
      );
      simWt.ingestFinalizedDeposits([
        {
          txHash: "0x9e07a7b75ac81386ff1a28fc960f8c71ae981462395765afe5c22846cdada7d9",
          logIndex: 0,
          blockNumber: 10862493,
          blockHash: "0xe0e83f42b07a6bfa2b82c5bb01232cc6b9c1476270913ee0bc1cb4f75c16ca0b",
          userAddress: BATCH_1_VERIFIED_STATE.ownerAddress,
          assetAddress: ethers.ZeroAddress,
          amountWei: ethers.parseEther("0.02")
        }
      ]);
      let allReplaysOk = simWt.processBatchWithDeposits({
        batchEvent: {
          batchId: 1,
          prevStateRoot: ethers.ZeroHash,
          newStateRoot: BATCH_1_VERIFIED_STATE.stateRoot,
          withdrawalRoot: BATCH_1_VERIFIED_STATE.withdrawalRoot,
          dataHash: BATCH_1_VERIFIED_STATE.dataHash,
          blockNumber: 10862739,
          transactionHash: b1Receipt.settleTxHash,
          logIndex: 0
        },
        daPayload: ethers.getBytes(b1Receipt.daPayload),
        prevCutoffBlock: 10845300,
        depositCutoffBlock: BATCH_1_VERIFIED_STATE.depositCutoffBlockNumber,
        feeVault: ethers.getAddress(String(trustedFeeVaultRaw))
      }).success;

      let prevCutoffForWt: number = BATCH_1_VERIFIED_STATE.depositCutoffBlockNumber;
      for (const prevWtBatch of completedWatchtowerBatches) {
        insBlk.run(
          chainId,
          settlerAddress.toLowerCase(),
          prevWtBatch.cutoffBlock,
          prevWtBatch.cutoffBlockHash.toLowerCase(),
          ethers.ZeroHash,
          ethers.ZeroHash
        );
        simWt.ingestFinalizedDeposits([
          {
            txHash: prevWtBatch.depositTxHash,
            logIndex: 0,
            blockNumber: prevWtBatch.depositBlockNumber,
            blockHash: prevWtBatch.cutoffBlockHash,
            userAddress: prevWtBatch.depositTrader,
            assetAddress: prevWtBatch.depositAsset,
            amountWei: prevWtBatch.depositAmount
          }
        ]);
        const prevRes = simWt.processBatchWithDeposits({
          batchEvent: {
            batchId: prevWtBatch.batchId,
            prevStateRoot: prevWtBatch.prevStateRoot,
            newStateRoot: prevWtBatch.newStateRoot,
            withdrawalRoot: prevWtBatch.withdrawalRoot,
            dataHash: prevWtBatch.dataHash,
            blockNumber: prevWtBatch.settlementBlockNumber,
            transactionHash: prevWtBatch.settleTxHash,
            logIndex: 0
          },
          daPayload: prevWtBatch.daBytes,
          prevCutoffBlock: prevCutoffForWt,
          depositCutoffBlock: prevWtBatch.cutoffBlock,
          feeVault: ethers.getAddress(String(trustedFeeVaultRaw))
        });
        allReplaysOk = allReplaysOk && prevRes.success;
        prevCutoffForWt = prevWtBatch.cutoffBlock;
      }

      insBlk.run(
        chainId,
        settlerAddress.toLowerCase(),
        cutoffBlockNum,
        cutoffBlk.hash.toLowerCase(),
        ethers.ZeroHash,
        ethers.ZeroHash
      );
      const curDepTxHash =
        batchState.depositTxHash ?? ethers.keccak256(ethers.toUtf8Bytes(`POST_B${batchId - 1}_DEP`));
      simWt.ingestFinalizedDeposits([
        {
          txHash: curDepTxHash,
          logIndex: 0,
          blockNumber: verifiedDeposit.blockNumber,
          blockHash: cutoffBlk.hash,
          userAddress: verifiedDeposit.trader,
          assetAddress: verifiedDeposit.asset,
          amountWei: verifiedDeposit.amount
        }
      ]);
      const curRes = simWt.processBatchWithDeposits({
        batchEvent: {
          batchId,
          prevStateRoot: exec.prevStateRoot,
          newStateRoot: exec.newStateRoot,
          withdrawalRoot: exec.withdrawalRoot,
          dataHash: exec.dataHash,
          blockNumber: simSettlementBlockNum,
          transactionHash: ethers.keccak256(ethers.toUtf8Bytes(`SIM_B${batchId}_SETTLE`)),
          logIndex: 0
        },
        daPayload: daBytes,
        prevCutoffBlock: prevCutoffForWt,
        depositCutoffBlock: cutoffBlockNum,
        feeVault: ethers.getAddress(String(trustedFeeVaultRaw))
      });
      watchtowerReplayVerified =
        allReplaysOk && curRes.success && simWt.integrityStatus === "HEALTHY_AND_VERIFIED";
    } finally {
      simWt.close();
    }

    if (!watchtowerReplayVerified) {
      stages.dryRun = "FAILED";
      return {
        overallStatus: "FAILED",
        blockerCode: "WATCHTOWER_REPLAY_FAILED",
        blockerMessage: `Independent Watchtower replay rejected the proposed Batch ${batchId} transition`,
        stages,
        watchtower: wtReport,
        activityPreview,
        windowPreview,
        batchResults,
        targetBatchIds,
        nextRequiredAction: "Investigate state transition mismatch before settlement."
      };
    }

    stages.dryRun = "PASSED";
    const dryRunReport = {
      batchId,
      prevStateRoot: exec.prevStateRoot,
      newStateRoot: exec.newStateRoot,
      withdrawalRoot: exec.withdrawalRoot,
      dataHash: exec.dataHash,
      daPayloadLengthBytes: daBytes.length,
      signatureVerifiedLocally: true,
      offlineReceiptValid: true,
      staticCallPassed,
      watchtowerReplayVerified
    };
    lastDryRunReport = dryRunReport;

    // =========================================================================
    // STAGE F: BATCH SETTLEMENT (+ FRESH HUMAN APPROVAL GATE)
    // =========================================================================
    if (batchState.settleStatus === "UNCERTAIN_BROADCAST" || batchState.settleStatus === "CONFIRMED") {
      stages.settlement = "BLOCKED";
      return {
        overallStatus: "BLOCKED",
        blockerCode: "DUPLICATE_OR_UNCERTAIN_SETTLEMENT",
        blockerMessage: `Batch ${batchId} settlement state is ${batchState.settleStatus} (${batchState.settleTxHash ?? ""}). Refusing duplicate broadcast.`,
        stages,
        watchtower: wtReport,
        activityPreview,
        windowPreview,
        dryRunReport,
        batchResults,
        targetBatchIds,
        nextRequiredAction: "Verify settlement status on Diana before clearing state."
      };
    }

    const settleGate = settlementGateForBatch(batchId);
    const settlementPreview = {
      chainId,
      settlerAddress,
      sequencerAddress: accountAddress,
      batchId,
      prevStateRoot: exec.prevStateRoot,
      newStateRoot: exec.newStateRoot,
      withdrawalRoot: exec.withdrawalRoot,
      dataHash: exec.dataHash,
      daPayloadSize: daBytes.length,
      signatureVerifiedLocally: true,
      gasLimit: DEFAULT_SETTLE_BATCH_GAS_LIMIT.toString(),
      windowRemainingBlocks: winReport.remainingBlocks.toString()
    };

    stages.settlement = "APPROVAL REQUIRED";
    if (!options.approvalGate) {
      return {
        overallStatus: "APPROVAL_REQUIRED",
        blockerCode: "SETTLEMENT_APPROVAL_REQUIRED",
        blockerMessage: `Human Approval Gate required before Batch ${batchId} settlement.`,
        stages,
        watchtower: wtReport,
        activityPreview,
        windowPreview,
        dryRunReport,
        batchResults,
        targetBatchIds,
        nextRequiredAction: `Provide explicit approval for ${settleGate}.`
      };
    }

    const settleDigest = computeApprovalDigest(settleGate, settlementPreview);
    const settleDecision = await options.approvalGate(settleGate, settlementPreview, settleDigest);
    if (!settleDecision.approved) {
      stages.settlement = "BLOCKED";
      return {
        overallStatus: "BLOCKED",
        blockerCode: "APPROVAL_REJECTED_OR_CANCELLED",
        blockerMessage: settleDecision.reason ?? `Human approval for ${settleGate} rejected/cancelled.`,
        stages,
        watchtower: wtReport,
        activityPreview,
        windowPreview,
        dryRunReport,
        batchResults,
        targetBatchIds,
        nextRequiredAction: `Re-run orchestrator when ready to approve Batch ${batchId} settlement.`
      };
    }
    if (settleDecision.approvedDigest && settleDecision.approvedDigest !== settleDigest) {
      stages.settlement = "FAILED";
      return {
        overallStatus: "FAILED",
        blockerCode: "APPROVAL_INVALIDATED_PARAMETER_CHANGE",
        blockerMessage: "Settlement approval digest mismatch: payload changed after approval.",
        stages,
        watchtower: wtReport,
        activityPreview,
        windowPreview,
        dryRunReport,
        batchResults,
        targetBatchIds,
        nextRequiredAction: "Re-run dry-run and re-approve with updated payload."
      };
    }

    // Stale-state check immediately prior to broadcast
    const [liveBatchNow, liveRootNow] = await Promise.all([
      settler.latestBatchId(),
      settler.latestStateRoot()
    ]);
    if (
      Number(liveBatchNow) !== batchId - 1 ||
      String(liveRootNow).toLowerCase() !== exec.prevStateRoot.toLowerCase()
    ) {
      stages.settlement = "FAILED";
      return {
        overallStatus: "FAILED",
        blockerCode: "STALE_ONCHAIN_STATE",
        blockerMessage: `On-chain state changed before Batch ${batchId} settlement (batchId=${liveBatchNow}, root=${liveRootNow})`,
        stages,
        watchtower: wtReport,
        activityPreview,
        windowPreview,
        dryRunReport,
        batchResults,
        targetBatchIds,
        nextRequiredAction: "Aborting settlement; inspect on-chain state."
      };
    }

    if (!options.submitSettlementFn) {
      throw new Error(
        "SUBMIT_SETTLEMENT_HANDLER_MISSING: live settlement requires submitSettlementFn"
      );
    }

    batchState.settleStatus = "BROADCASTING";
    if (batchId === 2) orchState.settleStatus = "BROADCASTING";
    saveOrchestratorState(stateFilePath, orchState);

    let settleTxHash: string;
    try {
      const subRes = await options.submitSettlementFn({
        batchId,
        prevStateRoot: exec.prevStateRoot,
        newStateRoot: exec.newStateRoot,
        withdrawalRoot: exec.withdrawalRoot,
        daPayloadHex: commit.daPayload!,
        signatureHex: commit.signature,
        gasPriceWei: effectiveGasPriceWei
      });
      settleTxHash = subRes.txHash;
      batchState.settleTxHash = settleTxHash;
      if (batchId === 2) orchState.settleTxHash = settleTxHash;
      saveOrchestratorState(stateFilePath, orchState);
    } catch (err: any) {
      batchState.settleStatus = "UNCERTAIN_BROADCAST";
      if (batchId === 2) orchState.settleStatus = "UNCERTAIN_BROADCAST";
      saveOrchestratorState(stateFilePath, orchState);
      stages.settlement = "FAILED";
      return {
        overallStatus: "FAILED",
        blockerCode: "UNCERTAIN_SETTLEMENT_BROADCAST",
        blockerMessage: err?.message ?? String(err),
        stages,
        watchtower: wtReport,
        activityPreview,
        windowPreview,
        dryRunReport,
        batchResults,
        targetBatchIds,
        nextRequiredAction: "Inspect Diana RPC/explorer for settlement tx status; never auto-retry."
      };
    }

    // =========================================================================
    // STAGE G: INDEPENDENT POST-SETTLEMENT VERIFICATION
    // =========================================================================
    const settleRcpt = await provider.getTransactionReceipt(settleTxHash);
    if (!settleRcpt || settleRcpt.status !== 1) {
      stages.settlement = "FAILED";
      return {
        overallStatus: "FAILED",
        blockerCode: "SETTLEMENT_RECEIPT_FAILED",
        blockerMessage: `Batch ${batchId} settlement tx ${settleTxHash} failed or missing receipt`,
        stages,
        watchtower: wtReport,
        activityPreview,
        windowPreview,
        dryRunReport,
        batchResults,
        targetBatchIds,
        nextRequiredAction: "Inspect failed settlement transaction on Diana."
      };
    }

    const iface = OreVeilSettler__factory.createInterface();
    let matchedBatchSettled = false;
    for (const l of settleRcpt.logs) {
      if (l.address.toLowerCase() !== settlerAddress.toLowerCase()) continue;
      try {
        const parsed = iface.parseLog({ topics: [...l.topics], data: l.data });
        if (
          parsed &&
          parsed.name === "BatchSettled" &&
          Number(parsed.args.batchId) === batchId &&
          String(parsed.args.newStateRoot).toLowerCase() === exec.newStateRoot.toLowerCase() &&
          String(parsed.args.dataHash).toLowerCase() === exec.dataHash.toLowerCase()
        ) {
          matchedBatchSettled = true;
          break;
        }
      } catch {
        // ignore non-matching logs
      }
    }
    if (!matchedBatchSettled) {
      stages.verification = "FAILED";
      return {
        overallStatus: "FAILED",
        blockerCode: "BATCH_SETTLED_EVENT_MISSING",
        blockerMessage: `BatchSettled(${batchId}) event mismatch or missing in ${settleTxHash}`,
        stages,
        watchtower: wtReport,
        activityPreview,
        windowPreview,
        dryRunReport,
        batchResults,
        targetBatchIds,
        nextRequiredAction: "Verify BatchSettled logs on Diana."
      };
    }

    const [
      afterBatchId,
      afterStateRoot,
      afterBatchStateRoot,
      afterWithdrawalRoot,
      afterDataHash,
      afterSeqStatus,
      afterBal,
      afterLiab
    ] = await Promise.all([
      settler.latestBatchId(),
      settler.latestStateRoot(),
      settler.batchStateRoots(BigInt(batchId)),
      settler.batchWithdrawalRoots(BigInt(batchId)),
      settler.batchDataHashes(BigInt(batchId)),
      settler.sequencerStatus(),
      provider.getBalance(settlerAddress),
      settler.totalUserLiabilitiesNative()
    ]);

    if (
      Number(afterBatchId) !== batchId ||
      String(afterStateRoot).toLowerCase() !== exec.newStateRoot.toLowerCase() ||
      String(afterBatchStateRoot).toLowerCase() !== exec.newStateRoot.toLowerCase() ||
      String(afterWithdrawalRoot).toLowerCase() !== exec.withdrawalRoot.toLowerCase() ||
      String(afterDataHash).toLowerCase() !== exec.dataHash.toLowerCase() ||
      afterBal < afterLiab
    ) {
      stages.verification = "FAILED";
      return {
        overallStatus: "FAILED",
        blockerCode: "POST_SETTLEMENT_STATE_MISMATCH",
        blockerMessage: `Batch ${batchId} post-settlement state/root/custody verification failed (batchId=${afterBatchId}, root=${afterStateRoot})`,
        stages,
        watchtower: wtReport,
        activityPreview,
        windowPreview,
        dryRunReport,
        batchResults,
        targetBatchIds,
        nextRequiredAction: "Investigate on-chain contract state."
      };
    }

    // Advance verified off-chain ledger & persisted state ONLY after full verification
    ledger.credit(verifiedDeposit.trader, verifiedDeposit.asset, verifiedDeposit.amount);
    if (ledger.computeStateRoot("V2_ACTIVE").toLowerCase() !== exec.newStateRoot.toLowerCase()) {
      stages.verification = "FAILED";
      return {
        overallStatus: "FAILED",
        blockerCode: "LEDGER_ROOT_DIVERGENCE",
        blockerMessage: `Verified ledger root diverged from settled Batch ${batchId} root`,
        stages,
        watchtower: wtReport,
        batchResults,
        targetBatchIds,
        nextRequiredAction: "Halt sequence; investigate ledger divergence."
      };
    }

    batchState.settleStatus = "CONFIRMED";
    batchState.settleBlockNumber = settleRcpt.blockNumber;
    batchState.prevStateRoot = exec.prevStateRoot;
    batchState.newStateRoot = exec.newStateRoot;
    batchState.withdrawalRoot = exec.withdrawalRoot;
    batchState.dataHash = exec.dataHash;
    batchState.daPayloadHex = commit.daPayload!;
    batchState.prevCutoffBlock = lastDepositCutoffBlock;
    batchState.cutoffBlock = cutoffBlockNum;
    batchState.cutoffBlockHash = cutoffBlk.hash;
    batchState.depositTrader = verifiedDeposit.trader;
    batchState.depositAsset = verifiedDeposit.asset;
    batchState.verificationStatus = "VERIFIED";
    if (batchId === 2) {
      orchState.settleStatus = "CONFIRMED";
      orchState.settleBlockNumber = settleRcpt.blockNumber;
    }
    saveOrchestratorState(stateFilePath, orchState);

    completedWatchtowerBatches.push({
      batchId,
      prevStateRoot: exec.prevStateRoot,
      newStateRoot: exec.newStateRoot,
      withdrawalRoot: exec.withdrawalRoot,
      dataHash: exec.dataHash,
      settlementBlockNumber: settleRcpt.blockNumber,
      settleTxHash,
      daBytes,
      prevCutoffBlock: lastDepositCutoffBlock,
      cutoffBlock: cutoffBlockNum,
      cutoffBlockHash: cutoffBlk.hash,
      depositTxHash:
        batchState.depositTxHash ?? ethers.keccak256(ethers.toUtf8Bytes(`POST_B${batchId - 1}_DEP`)),
      depositBlockNumber: verifiedDeposit.blockNumber,
      depositTrader: verifiedDeposit.trader,
      depositAsset: verifiedDeposit.asset,
      depositAmount: verifiedDeposit.amount
    });

    latestBatchId = batchId;
    latestStateRoot = String(afterStateRoot).toLowerCase();
    lastDepositCutoffBlock = cutoffBlockNum;

    batchResults.push({
      batchId,
      depositTxHash: batchState.depositTxHash,
      depositAmountWei: verifiedDeposit.amount.toString(),
      prevStateRoot: exec.prevStateRoot,
      newStateRoot: exec.newStateRoot,
      withdrawalRoot: exec.withdrawalRoot,
      dataHash: exec.dataHash,
      settleTxHash,
      settleBlockNumber: settleRcpt.blockNumber,
      verified: true
    });

    lastPostSettlement = {
      txHash: settleTxHash,
      blockNumber: settleRcpt.blockNumber,
      latestBatchIdAfter: Number(afterBatchId),
      latestStateRootAfter: String(afterStateRoot),
      contractBalanceWei: afterBal.toString(),
      totalUserLiabilitiesNativeWei: afterLiab.toString(),
      sequencerStatus: Number(afterSeqStatus),
      receiptVerifiedOffline: true
    };

    stages.settlement = "PASSED";
    stages.verification = "VERIFIED";
  }

  const batchRangeLabel =
    targetBatchIds.length === 1
      ? `Batch ${targetBatchIds[0]}`
      : `Batches ${targetBatchIds[0]}-${targetBatchIds[targetBatchIds.length - 1]}`;

  return {
    overallStatus: "COMPLETED",
    stages,
    watchtower: wtReport,
    activityPreview: lastActivityPreview,
    windowPreview: lastWindowPreview,
    dryRunReport: lastDryRunReport,
    postSettlement: lastPostSettlement,
    batchResults,
    targetBatchIds,
    nextRequiredAction: `${batchRangeLabel} settled and verified. Monitor Watchtower catch-up through settlement block.`
  };
}

/**
 * Backward-compatible single-batch wrapper for Batch 2 orchestration.
 */
export async function orchestrateBatch2(
  options: OrchestratorOptions = {}
): Promise<OrchestratorReport> {
  return orchestrateMultiBatch({
    ...options,
    targetBatchIds: options.targetBatchIds ?? [2]
  });
}
