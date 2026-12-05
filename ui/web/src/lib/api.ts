/**
 * Typed read-only and local-simulation API client for ui/server.ts.
 * Browser-safe: imports no Node.js crypto, SQLite, or server-only modules.
 */

export type DataProvenance =
  | "LIVE_DIANA_READ_ONLY"
  | "OFFLINE_AND_LIVE_DIANA"
  | "OFFLINE_ONLY"
  | "LOCAL_SIMULATION";

export interface HealthResponse {
  status: string;
  mode: string;
  chainId: number;
  settlerAddress: string;
  timestamp: string;
}

export interface PqcKeyStatus {
  available: boolean;
  registered?: boolean;
  algorithmId?: number;
  possessionProven?: boolean;
  publicKeyBytes?: number;
  matchesSettlerKey?: boolean;
  publicKeyHash?: string;
  error?: string;
}

export interface DepositRecord {
  index: number;
  user: string;
  asset: string;
  assetSymbol: string;
  amountWei: string;
  amountFormatted: string;
  blockNumber: number;
  explorerBlockUrl: string;
}

export interface OverviewResponse {
  source: "LIVE_DIANA_READ_ONLY";
  fetchedAt: string;
  network: {
    name: string;
    cosmosChainId: string;
    chainId: number;
    rpcUrl: string;
    blockNumber: number;
    blockHash: string | null;
    blockTimestamp: number | null;
    explorerBase: string;
  };
  contract: {
    version: string;
    address: string;
    explorerUrl: string;
    deploymentBlock: number;
    deploymentTxHash: string | null;
    latestBatchId: number;
    latestStateRoot: string;
    lastDepositCutoffBlock: number;
    challengeWindowSeconds: number;
    livenessTimeoutSeconds: number;
    trustedFeeVault: string;
    pqcVerifierPrecompile: string;
    pqcStatusPrecompile: string;
  };
  sequencer: {
    address: string;
    bech32Address: string;
    refundAddress: string;
    statusCode: number;
    statusLabel: string;
    bondWei: string;
    bondQor: string;
    publicKeyBytes: number;
    publicKeyHash: string;
    kemKeyHash: string;
    lastActivityTimestamp: number;
    rotationPending: boolean;
    pqcKeyStatus: PqcKeyStatus | null;
  };
  custody: {
    vaultBalanceWei: string;
    vaultBalanceQor: string;
    totalNativeDepositedWei: string;
    totalNativeDepositedQor: string;
    totalNativeWithdrawnWei: string;
    totalNativeWithdrawnQor: string;
    totalUserLiabilitiesNativeWei: string;
    totalUserLiabilitiesNativeQor: string;
    expectedVaultWei: string;
    solvencyExact: boolean;
    depositLogLength: number;
    deposits: DepositRecord[];
  };
  inspectedAccount: {
    validAddress: boolean;
    input?: string;
    address?: string;
    l1NativeBalanceWei?: string;
    l1NativeBalanceQor?: string;
    cumulativeDepositedNativeWei?: string;
    cumulativeDepositedNativeQor?: string;
    explorerUrl?: string;
    error?: string;
  } | null;
}

export interface BatchMarketSummary {
  baseToken: string;
  quoteToken: string;
  clearingPriceWei: string;
  clearingPriceFormatted: string;
  totalVolumeWei: string;
  totalVolumeFormatted: string;
  fillsCount: number;
}

export interface BatchDaSummary {
  version: number;
  payloadBytes: number;
  epochId: number;
  marketsCount: number;
  fillsCount: number;
  withdrawalsCount: number;
  markets: BatchMarketSummary[];
}

export type BatchFinalityStatus =
  | "CHALLENGED"
  | "CHALLENGE_WINDOW_ACTIVE"
  | "CHALLENGE_WINDOW_ELAPSED_UNPROVEN_COMET"
  | "WATCHTOWER_COMET_VERIFIED"
  | "UNKNOWN";

export interface BatchRecord {
  batchId: number;
  prevStateRoot: string;
  newStateRoot: string;
  withdrawalRoot: string;
  dataHash: string;
  settledTimestamp: number;
  unlockTimestamp: number;
  challengeWindowSeconds: number;
  remainingChallengeSeconds: number;
  challenged: boolean;
  finalityStatus: BatchFinalityStatus;
  feeVault: string;
  depositCutoffBlockNumber: number;
  depositCutoffBlockHash: string;
  postAccountCount: number;
  settleTxHash: string | null;
  l1BlockNumber: number | null;
  l1BlockHash: string | null;
  explorerTxUrl: string | null;
  mlDsaSignatureBytes: number;
  mlDsaSignaturePreview: string | null;
  receiptAvailable: boolean;
  receiptOfflineValid: boolean | null;
  daSummary: BatchDaSummary | null;
}

export interface WithdrawalRecord {
  batchId: number;
  withdrawalIndex: number;
  recipient: string;
  asset: string;
  assetSymbol: string;
  amountWei: string;
  amountFormatted: string;
  leafHash: string;
  executed: boolean;
  finalityStatus: BatchFinalityStatus;
  remainingChallengeSeconds: number;
  withdrawalTxHash: string | null;
  withdrawalBlockNumber: number | null;
  explorerTxUrl: string | null;
}

export interface BatchesResponse {
  source: "LIVE_DIANA_READ_ONLY";
  fetchedAt: string;
  settlerAddress: string;
  latestBatchId: number;
  challengeWindowSeconds: number;
  chainTimestamp: number;
  batches: BatchRecord[];
  withdrawals: WithdrawalRecord[];
}

export interface PortableWithdrawalProof {
  withdrawalIndex: number;
  recipient: string;
  asset: string;
  amountWei: string;
  leafHash: string;
  merkleProof: string[];
  withdrawalTxHash?: string;
  withdrawalBlockNumber?: number;
}

export interface PortableSettlementReceipt {
  schemaVersion: string;
  network: string;
  chainId: number;
  settlerAddress: string;
  batchId: number;
  settleTxHash: string;
  l1BlockNumber: number;
  l1BlockHash: string;
  prevStateRoot: string;
  newStateRoot: string;
  withdrawalRoot: string;
  dataHash: string;
  daPayload: string;
  mlDsaSignature: string;
  sequencerAddress: string;
  sequencerPublicKey: string;
  sequencerPublicKeyHash: string;
  feeVault: string;
  depositCutoffBlockNumber: number;
  depositCutoffBlockHash: string;
  postAccountCount: number;
  challengeWindowSeconds: number;
  withdrawalProof?: PortableWithdrawalProof;
  generatedAt: string;
}

export interface ReceiptVerificationCheck {
  name: string;
  passed: boolean;
  details: string;
}

export type ReceiptVerificationClassification =
  | "SELF_SIGNED_OFFLINE_ONLY"
  | "L1_AUTHENTICATED"
  | "INVALID";

export type ReceiptChallengerFinalityState =
  | "NOT_CHECKED"
  | "CHALLENGED_OR_INVALID"
  | "CHALLENGE_WINDOW_ACTIVE"
  | "CHALLENGE_WINDOW_ELAPSED_ON_EVM_UNPROVEN_COMET_FINALITY";

export interface ReceiptVerificationSummary {
  classification: ReceiptVerificationClassification;
  offlineConsistent: boolean;
  l1Authenticated: boolean | null;
  daSource: "EMBEDDED_RECEIPT_DA_ONLY" | "CROSS_CHECKED_WITH_L1_SETTLE_TX_CALLDATA";
  targetSettlerAddress: string;
  snapshotBlockNumber: number | null;
  settleTxVerified: boolean | null;
  challengerFinalityState: ReceiptChallengerFinalityState;
  caveats: string[];
}

export interface ReceiptVerificationReport {
  valid: boolean;
  mode: "OFFLINE" | "ON_CHAIN";
  schemaVersion: string;
  chainId: number;
  settlerAddress: string;
  batchId: number;
  summary: ReceiptVerificationSummary;
  checks: ReceiptVerificationCheck[];
}

export interface ReceiptVerifyResponse {
  offlineReport: ReceiptVerificationReport;
  onChainReport: ReceiptVerificationReport | null;
}

export interface ReceiptLookupResponse {
  source: "OFFLINE_AND_LIVE_DIANA" | "OFFLINE_ONLY";
  receipt: PortableSettlementReceipt;
  offlineReport: ReceiptVerificationReport;
  onChainReport: ReceiptVerificationReport | null;
}

export type WatchtowerIntegrityStatus =
  | "INITIALIZING"
  | "HEALTHY_AND_VERIFIED"
  | "STALE"
  | "DIVERGENT"
  | "UNAVAILABLE"
  | "AUTHENTICATION_INCOMPLETE";

export interface WatchtowerCometCheckpoint {
  cosmosChainId: string;
  trustedHeight: number | null;
  trustedBlockHash: string;
  trustedValidatorsHash: string;
  validatorCount: number;
  commitTimestamp: string | null;
  checkpointVerified: boolean;
  checkpointVerificationError: string | null;
}

export interface WatchtowerDbTrustedCheckpoint {
  cosmosChainId: string;
  trustedHeight: number;
  trustedTimeIso: string;
  trustedBlockHash: string;
  trustedValidatorsHash: string;
  updatedAt: string;
}

export interface WatchtowerCometLive {
  reachable: boolean;
  network?: string;
  latestBlockHeight?: number | null;
  latestBlockHash?: string | null;
  latestBlockTime?: string | null;
  catchingUp?: boolean;
  error?: string;
}

export interface WatchtowerKemRegistry {
  reachable: boolean;
  found?: boolean;
  address?: string;
  algorithmId?: number | null;
  algorithmName?: string | null;
  registeredHeight?: number | null;
  error?: string;
}

export interface WatchtowerSolvencySnapshot {
  batchId: number;
  blockNumber: number;
  assetAddress: string;
  vaultBalanceWei: string;
  userLiabilitiesWei: string;
  feeLiabilitiesWei: string;
  pendingWithdrawalsWei: string;
  isSolvent: boolean;
  createdAt: string;
}

export interface WatchtowerFraudAlert {
  id: number;
  batchId: number;
  blockNumber: number;
  transactionHash: string;
  reason: string;
  detectedAt: string;
}

export interface WatchtowerAuditSummary {
  source: "WATCHTOWER_SQLITE_READ_ONLY";
  blockRange: string | null;
  integrityStatus: WatchtowerIntegrityStatus;
  rawDbIntegrityStatus: string | null;
  verificationAlgoVersion: number;
  requiredVerificationAlgoVersion: number;
  requiresReverification: boolean;
  stale: boolean;
  syncedBlock: number | null;
  verifiedHeight?: number | null;
  observedNetworkTip?: number | null;
  remainingLagBlocks?: number | null;
  syncComplete?: boolean;
  verificationScope?: string;
  lastVerifiedBatchId: number;
  lastVerifiedCutoff: number;
  lastVerifiedRoot?: string | null;
  depositsIngested: number;
  batchesVerified: number;
  withdrawalsTracked: number;
  withdrawalsExecuted: number;
  fraudAlertCount: number;
  divergentBatches: number;
  continuityValid: boolean;
  updatedAt: string | null;
  latestSolvency: WatchtowerSolvencySnapshot | null;
  recentAlerts: WatchtowerFraudAlert[];
}

export interface WatchtowerCryptoAsset {
  name: string;
  primitive: string;
  nistQuantumLevel: number | null;
  description: string;
}

export interface WatchtowerCbomSummary {
  bomFormat: string | null;
  specVersion: string | null;
  cryptoAssetCount: number;
  cryptoAssets: WatchtowerCryptoAsset[];
}

export interface WatchtowerEvmWindow {
  reachable: boolean;
  found?: boolean;
  live?: boolean;
  openedHeight?: number | null;
  expiryHeight?: number | null;
  usedTxs?: number;
  remainingTxs?: number;
  nativeOnly?: boolean;
  allowedTargets?: string[];
  scopesV2Settler?: boolean;
  qorexSafeContractWindow?: boolean;
  error?: string;
}

export interface WatchtowerRdkParams {
  reachable: boolean;
  minStakeForRollupUqor?: string | null;
  minSubmitterBondUqor?: string | null;
  defaultChallengeWindowSec?: number | null;
  maxDaBlobSize?: number | null;
  error?: string;
}

export interface WatchtowerResponse {
  source: "WATCHTOWER_SQLITE_AND_LIVE_DIANA" | "UNAVAILABLE_WATCHTOWER_DB_AND_LIVE_DIANA";
  fetchedAt: string;
  publicVerification: {
    dbAvailable: boolean;
    integrityStatus: WatchtowerIntegrityStatus;
    statusReason: string;
    cometCheckpoint: WatchtowerCometCheckpoint | null;
    dbTrustedCheckpoint: WatchtowerDbTrustedCheckpoint | null;
    cometLive: WatchtowerCometLive;
    blocksSinceCheckpoint: number | null;
    kemRegistry: WatchtowerKemRegistry;
    lastVerifiedAuditSummary: WatchtowerAuditSummary | null;
    cbomSummary: WatchtowerCbomSummary;
  };
  operatorDiagnostics: {
    note: string;
    watchtowerDbPath: string;
    evmWindow: WatchtowerEvmWindow;
    rdkReferenceParams: WatchtowerRdkParams;
    autoChallengeBroadcastEnabled: boolean;
  };
}

export interface SealPreviewRequest {
  side?: "BUY" | "SELL";
  amount: number | string;
  limitPrice: number | string;
  orderNonce?: number;
  epochId?: number;
}

export interface SealPreviewDimensions {
  packedOrderBytes: number;
  mlDsa44PublicKeyBytes: number;
  mlDsa44SignatureBytes: number;
  mlKem1024CiphertextBytes: number;
  aesGcmIvBytes: number;
  aesGcmAuthTagBytes: number;
  encryptedPayloadBytes: number;
}

export interface SealPreviewEnvelope {
  protocolVersion: number;
  chainId: number;
  settlerAddress: string;
  epochId: number;
  kemKeyFingerprint: string;
  kemCiphertextPreview: string;
  iv: string;
  authTag: string;
  encryptedPayloadPreview: string;
  mlDsa44SignaturePreview: string;
}

export interface SealPreviewResponse {
  mode: "LOCAL_SANDBOX_NO_BROADCAST";
  disclaimer: string;
  elapsedMs: number;
  derivedL2Trader: string;
  derivedAddressMatchesPubKey: boolean;
  roundTripVerified: boolean;
  dimensions: SealPreviewDimensions;
  envelopePreview: SealPreviewEnvelope;
}

export interface ClearPreviewOrderInput {
  side: "BUY" | "SELL";
  amount: number | string;
  limitPrice: number | string;
  label?: string;
}

export interface ClearPreviewRequest {
  orders?: ClearPreviewOrderInput[];
}

export interface ClearPreviewCurvePoint {
  price: number;
  cumulativeDemand: number;
  cumulativeSupply: number;
  executableVolume: number;
}

export interface ClearPreviewFill {
  orderNonce: string;
  trader: string;
  side: "BUY" | "SELL";
  baseFilled: string;
  quoteFilled: string;
  clearingPrice: string;
  feeAmount: string;
}

export interface ClearPreviewResponse {
  mode: "LOCAL_FBA_SIMULATOR_DEMO_DATA";
  disclaimer: string;
  clearingPriceFormatted: string;
  totalVolumeFormatted: string;
  fillsCount: number;
  unfilledCount: number;
  newStateRoot: string;
  dataHash: string;
  daPayloadBytes: number;
  curve: ClearPreviewCurvePoint[];
  fills: ClearPreviewFill[];
}

export class ApiError extends Error {
  readonly status: number;
  readonly endpoint: string;

  constructor(message: string, status: number, endpoint: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.endpoint = endpoint;
  }
}

async function requestJson<T>(
  endpoint: string,
  init?: RequestInit,
  validate?: (data: unknown) => data is T
): Promise<T> {
  const res = await fetch(endpoint, {
    ...init,
    headers: {
      Accept: "application/json",
      ...(init?.body ? { "Content-Type": "application/json" } : {}),
      ...(init?.headers ?? {})
    }
  });

  const text = await res.text();
  let parsed: unknown = null;
  if (text.length > 0) {
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new ApiError(`Invalid JSON returned from ${endpoint}`, res.status, endpoint);
    }
  }

  if (!res.ok) {
    const errMsg =
      typeof parsed === "object" && parsed !== null && "error" in parsed
        ? String((parsed as { error: unknown }).error)
        : `HTTP ${res.status} from ${endpoint}`;
    throw new ApiError(errMsg, res.status, endpoint);
  }

  if (validate && !validate(parsed)) {
    throw new ApiError(`Unexpected response shape from ${endpoint}`, res.status, endpoint);
  }

  return parsed as T;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function isHealthResponse(value: unknown): value is HealthResponse {
  return (
    isObject(value) &&
    typeof value.status === "string" &&
    typeof value.mode === "string" &&
    typeof value.chainId === "number" &&
    typeof value.settlerAddress === "string" &&
    typeof value.timestamp === "string"
  );
}

export const oreveilApi = {
  getHealth: (signal?: AbortSignal): Promise<HealthResponse> =>
    requestJson<HealthResponse>("/api/health", { method: "GET", signal }, isHealthResponse),

  getOverview: (account?: string, refresh = false): Promise<OverviewResponse> => {
    const params = new URLSearchParams();
    if (account) params.set("account", account);
    if (refresh) params.set("refresh", "1");
    const qs = params.toString();
    return requestJson<OverviewResponse>(`/api/overview${qs ? `?${qs}` : ""}`, { method: "GET" });
  },

  getBatches: (refresh = false): Promise<BatchesResponse> =>
    requestJson<BatchesResponse>(`/api/batches${refresh ? "?refresh=1" : ""}`, { method: "GET" }),

  getReceipt: (batchId: number, offlineOnly = false, refresh = false): Promise<ReceiptLookupResponse> => {
    const params = new URLSearchParams();
    if (offlineOnly) params.set("offline", "1");
    if (refresh) params.set("refresh", "1");
    const qs = params.toString();
    return requestJson<ReceiptLookupResponse>(
      `/api/receipt/${encodeURIComponent(String(batchId))}${qs ? `?${qs}` : ""}`,
      { method: "GET" }
    );
  },

  verifyReceipt: (
    receipt: PortableSettlementReceipt | Record<string, unknown>,
    checkOnChain = false
  ): Promise<ReceiptVerifyResponse> =>
    requestJson<ReceiptVerifyResponse>("/api/receipt/verify", {
      method: "POST",
      body: JSON.stringify({ receipt, checkOnChain })
    }),

  getWatchtower: (refresh = false): Promise<WatchtowerResponse> =>
    requestJson<WatchtowerResponse>(`/api/watchtower${refresh ? "?refresh=1" : ""}`, {
      method: "GET"
    }),

  previewSealOrder: (payload: SealPreviewRequest): Promise<SealPreviewResponse> =>
    requestJson<SealPreviewResponse>("/api/sandbox/seal-preview", {
      method: "POST",
      body: JSON.stringify(payload)
    }),

  previewClearBatch: (payload: ClearPreviewRequest): Promise<ClearPreviewResponse> =>
    requestJson<ClearPreviewResponse>("/api/sandbox/clear-preview", {
      method: "POST",
      body: JSON.stringify(payload)
    })
};
