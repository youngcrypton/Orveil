import * as http from "http";
import * as fs from "fs";
import * as path from "path";
import { URL } from "url";
import { DatabaseSync } from "node:sqlite";
import { ethers } from "ethers";
import { OreVeilSettler__factory } from "../typechain-types/factories/contracts/OreVeilSettler__factory";
import { decodeBatchDA } from "../sequencer/batchEncoding";
import { AccountLedger, executeBatchFBA, registerTokenDecimals } from "../sequencer/matchingEngine";
import {
  generateL2AccountMLDSA44,
  deriveL2AddressFromMLDSA44,
  generateKemKeypair,
  createVerifiedKemContext,
  signOrderMLDSA44,
  sealOrder,
  unsealOrder,
  encodeOrderBinary,
  OrderParams,
  QoreChainKemKeyResponse
} from "../client/orderClient";
import {
  PortableSettlementReceipt,
  SETTLEMENT_RECEIPT_SCHEMA,
  verifySettlementReceiptOffline,
  verifySettlementReceiptOnChain
} from "../scripts/lib/settlementReceipt";
import { verifyCometBftCommitQuorum } from "../sequencer/depositIngestor";
import { WATCHTOWER_VERIFICATION_ALGO_VERSION } from "../watchtower/watcher";

export const DIANA_EVM_RPC = process.env.DIANA_EVM_RPC || "https://evm-testnet.qore.host";
export const DIANA_COSMOS_REST = process.env.DIANA_COSMOS_REST || "https://api-testnet.qore.host";
export const DIANA_COMET_RPC = process.env.DIANA_COMET_RPC || "https://rpc-testnet.qore.host";
export const DIANA_CHAIN_ID = 9800;
export const V2_SETTLER_ADDRESS = "0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0";
export const SEQUENCER_BECH32 = "qor10hnadnrnqqh5ffmrxsuj24wf5nwupdtp0zw8kt";
export const PQC_VERIFIER_PRECOMPILE = "0x0000000000000000000000000000000000000a01";
export const PQC_STATUS_PRECOMPILE = "0x0000000000000000000000000000000000000a02";
export const EXPLORER_BASE = "https://explore.qore.network";

const PQC_STATUS_ABI = [
  "function pqcKeyStatus(address account) external view returns (bool registered, uint8 algorithmId, bytes memory publicKey, bool possessionProven)"
];

const SEQUENCER_STATUS_LABELS: Record<number, string> = {
  0: "UNREGISTERED",
  1: "ACTIVE",
  2: "UNBONDING",
  3: "UNBONDED",
  4: "HALTED"
};

export interface UiServerOptions {
  port?: number;
  host?: string;
  provider?: ethers.Provider;
  fetchJson?: (url: string) => Promise<any>;
  workspaceRoot?: string;
  deploymentsDir?: string;
  watchtowerDbPath?: string;
  expectedSettlerAddress?: string;
  nowMs?: () => number;
  staleThresholdMs?: number;
  staleBlockLag?: number;
  cacheTtlMs?: number;
  readRetryMaxAttempts?: number;
  readRetryBaseDelayMs?: number;
}

class PayloadTooLargeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PayloadTooLargeError";
  }
}

class BadRequestError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "BadRequestError";
  }
}

class HttpStatusError extends Error {
  readonly status: number;
  constructor(status: number, url: string) {
    super(`HTTP ${status} from ${url}`);
    this.name = "HttpStatusError";
    this.status = status;
  }
}

function isRetryableReadError(err: any): boolean {
  if (!err) return false;
  if (err instanceof BadRequestError || err instanceof PayloadTooLargeError) return false;
  if (err instanceof HttpStatusError) {
    return err.status === 429 || err.status >= 500;
  }
  const code = String(err.code || err?.cause?.code || "").toUpperCase();
  if (
    ["ENOTFOUND", "EAI_AGAIN", "ECONNRESET", "ECONNREFUSED", "ETIMEDOUT", "UND_ERR_CONNECT_TIMEOUT", "UND_ERR_SOCKET", "NETWORK_ERROR", "TIMEOUT", "SERVER_ERROR"].includes(code)
  ) {
    return true;
  }
  const msg = String(err.message || "").toLowerCase();
  if (err.name === "AbortError") return true;
  return (
    msg.includes("fetch failed") ||
    msg.includes("enotfound") ||
    msg.includes("eai_again") ||
    msg.includes("econnreset") ||
    msg.includes("etimedout") ||
    msg.includes("socket hang up") ||
    msg.includes("network error") ||
    msg.includes("http 429") ||
    msg.includes("http 502") ||
    msg.includes("http 503") ||
    msg.includes("http 504") ||
    msg.includes("timeout")
  );
}

async function withReadOnlyRetry<T>(
  op: () => Promise<T>,
  maxAttempts: number,
  baseDelayMs: number
): Promise<T> {
  const attempts = Math.max(1, Math.min(5, Math.floor(maxAttempts)));
  let lastErr: unknown;
  for (let i = 1; i <= attempts; i++) {
    try {
      return await op();
    } catch (err) {
      lastErr = err;
      if (i >= attempts || !isRetryableReadError(err)) {
        throw err;
      }
      const delayMs = Math.max(0, baseDelayMs) * Math.pow(2, i - 1);
      if (delayMs > 0) {
        await new Promise((resolve) => setTimeout(resolve, delayMs));
      }
    }
  }
  throw lastErr;
}

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".woff2": "font/woff2",
  ".woff": "font/woff"
};

async function defaultFetchJson(url: string, timeoutMs = 8000): Promise<any> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      headers: { Accept: "application/json" },
      signal: controller.signal
    });
    if (!res.ok) {
      throw new HttpStatusError(res.status, url);
    }
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

function readJsonSafe<T>(filePath: string): T | null {
  try {
    if (!fs.existsSync(filePath)) return null;
    return JSON.parse(fs.readFileSync(filePath, "utf8")) as T;
  } catch {
    return null;
  }
}

function sendJson(
  res: http.ServerResponse,
  statusCode: number,
  body: unknown,
  extraHeaders?: http.OutgoingHttpHeaders
): void {
  const payload = JSON.stringify(body, (_k, v) => (typeof v === "bigint" ? v.toString() : v));
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    ...extraHeaders
  });
  res.end(payload);
}

async function readRequestBody(req: http.IncomingMessage, maxBytes = 1_048_576): Promise<string> {
  return await new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;
    req.on("data", (chunk: Buffer) => {
      if (settled) return;
      total += chunk.length;
      if (total > maxBytes) {
        settled = true;
        chunks.length = 0;
        req.pause();
        reject(new PayloadTooLargeError("Request payload exceeds 1 MiB limit"));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (!settled) {
        settled = true;
        resolve(Buffer.concat(chunks).toString("utf8"));
      }
    });
    req.on("error", (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
  });
}

function serveStaticFile(res: http.ServerResponse, baseDir: string, relativePath: string): void {
  const cleanRel = relativePath.replace(/^\/+/, "");
  const resolvedBase = path.resolve(baseDir);
  const fullPath = path.resolve(resolvedBase, cleanRel);
  if (!fullPath.startsWith(resolvedBase + path.sep) && fullPath !== resolvedBase) {
    res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Forbidden");
    return;
  }
  let lstat: fs.Stats;
  try {
    lstat = fs.lstatSync(fullPath);
  } catch {
    res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Not Found");
    return;
  }
  if (lstat.isSymbolicLink() || lstat.isDirectory() || !lstat.isFile()) {
    res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Not Found");
    return;
  }
  try {
    const realBase = fs.realpathSync(resolvedBase);
    const realFile = fs.realpathSync(fullPath);
    if (!realFile.startsWith(realBase + path.sep)) {
      res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Forbidden");
      return;
    }
  } catch {
    res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
    res.end("Not Found");
    return;
  }
  const ext = path.extname(fullPath).toLowerCase();
  res.writeHead(200, {
    "Content-Type": MIME_TYPES[ext] || "application/octet-stream",
    "X-Content-Type-Options": "nosniff"
  });
  fs.createReadStream(fullPath).pipe(res);
}

export function createOreVeilUiServer(options: UiServerOptions = {}) {
  const workspaceRoot = options.workspaceRoot ?? path.resolve(__dirname, "..");
  const publicDir = path.join(workspaceRoot, "ui", "public");
  const brandDir = path.join(workspaceRoot, "assets", "brand");
  const deploymentsDir = options.deploymentsDir ?? path.join(workspaceRoot, "deployments");
  const watchtowerDbPath = options.watchtowerDbPath ?? path.join(deploymentsDir, "watchtower-v2.db");
  const expectedSettlerAddress = options.expectedSettlerAddress;
  const nowMs = options.nowMs ?? (() => Date.now());
  const staleThresholdMs = options.staleThresholdMs ?? 30 * 60 * 1000;
  const staleBlockLag = options.staleBlockLag ?? 200;
  const cacheTtlMs = options.cacheTtlMs ?? 10_000;
  const readRetryMaxAttempts = options.readRetryMaxAttempts ?? 3;
  const readRetryBaseDelayMs = options.readRetryBaseDelayMs ?? 250;

  const provider =
    options.provider ?? new ethers.JsonRpcProvider(DIANA_EVM_RPC, DIANA_CHAIN_ID, { staticNetwork: true });
  const rawFetchJson = options.fetchJson ?? defaultFetchJson;
  const fetchJson = (url: string): Promise<any> =>
    withReadOnlyRetry(() => rawFetchJson(url), readRetryMaxAttempts, readRetryBaseDelayMs);

  const cache = new Map<string, { expiresAt: number; data: any }>();

  async function cached<T>(key: string, bypass: boolean, loader: () => Promise<T>): Promise<T> {
    const now = Date.now();
    const hit = cache.get(key);
    if (!bypass && hit && hit.expiresAt > now) {
      return hit.data as T;
    }
    const data = await loader();
    cache.set(key, { expiresAt: now + cacheTtlMs, data });
    return data;
  }

  function loadStoredReceipts(): Map<number, PortableSettlementReceipt> {
    const map = new Map<number, PortableSettlementReceipt>();
    const resolvedDeployments = path.resolve(deploymentsDir);
    if (!fs.existsSync(resolvedDeployments)) {
      return map;
    }
    let entries: string[] = [];
    try {
      entries = fs.readdirSync(resolvedDeployments);
    } catch {
      return map;
    }

    const strictNameRegex = /^receipt-v2-batch([1-9]\d*)\.json$/;
    for (const fileName of entries.sort()) {
      const match = fileName.match(strictNameRegex);
      if (!match) continue;
      const expectedBatchId = Number(match[1]);
      if (!Number.isInteger(expectedBatchId) || expectedBatchId < 1) continue;

      const candidatePath = path.resolve(resolvedDeployments, fileName);
      if (!candidatePath.startsWith(resolvedDeployments + path.sep)) continue;

      try {
        const stat = fs.lstatSync(candidatePath);
        if (!stat.isFile() || stat.isSymbolicLink()) continue;
      } catch {
        continue;
      }

      const parsed = readJsonSafe<PortableSettlementReceipt>(candidatePath);
      if (
        !parsed ||
        typeof parsed !== "object" ||
        Array.isArray(parsed) ||
        parsed.schemaVersion !== SETTLEMENT_RECEIPT_SCHEMA ||
        !Number.isInteger(parsed.batchId) ||
        parsed.batchId !== expectedBatchId ||
        map.has(parsed.batchId)
      ) {
        continue;
      }
      map.set(parsed.batchId, parsed);
    }
    return map;
  }

  async function queryOverview(accountParam?: string): Promise<any> {
    const deployMeta = readJsonSafe<any>(path.join(deploymentsDir, "diana-v2.json"));
    const settlerAddress = ethers.getAddress(deployMeta?.contractAddress || V2_SETTLER_ADDRESS);
    const settler = OreVeilSettler__factory.connect(settlerAddress, provider);
    const pqcStatusContract = new ethers.Contract(PQC_STATUS_PRECOMPILE, PQC_STATUS_ABI, provider);

    const [
      network,
      blockNumber,
      vaultBalanceWei,
      latestBatchIdBn,
      latestStateRoot,
      sequencerAddress,
      sequencerRefundAddress,
      sequencerStatusBn,
      sequencerBondWei,
      sequencerPublicKey,
      sequencerKemKeyHash,
      trustedFeeVault,
      challengeWindowBn,
      livenessTimeoutBn,
      lastSequencerActivityBn,
      rotationPending,
      totalNativeDepositedWei,
      totalNativeWithdrawnWei,
      totalUserLiabilitiesNativeWei,
      depositLogLenBn,
      lastDepositCutoffBlockBn
    ] = await Promise.all([
      provider.getNetwork(),
      provider.getBlockNumber(),
      provider.getBalance(settlerAddress),
      settler.latestBatchId(),
      settler.latestStateRoot(),
      settler.sequencerAddress(),
      settler.sequencerRefundAddress(),
      settler.sequencerStatus(),
      settler.sequencerBond(),
      settler.sequencerPublicKey(),
      settler.sequencerKemKeyHash(),
      settler.trustedFeeVault(),
      settler.challengeWindow(),
      settler.livenessTimeout(),
      settler.lastSequencerActivityTime(),
      settler.rotationPending(),
      settler.totalNativeDeposited(),
      settler.totalNativeWithdrawn(),
      settler.totalUserLiabilitiesNative(),
      settler.getDepositLogLength(),
      settler.lastDepositCutoffBlock()
    ]);

    const latestBlock = await provider.getBlock(blockNumber);

    let pqcKeyStatus: any = { available: false };
    try {
      const [registered, algorithmId, registeredPubKey, possessionProven] =
        await pqcStatusContract.pqcKeyStatus(sequencerAddress);
      const regBytes = ethers.getBytes(registeredPubKey);
      const onChainPkHash = ethers.keccak256(ethers.getBytes(sequencerPublicKey));
      const precompilePkHash = ethers.keccak256(regBytes);
      pqcKeyStatus = {
        available: true,
        registered: Boolean(registered),
        algorithmId: Number(algorithmId),
        possessionProven: Boolean(possessionProven),
        publicKeyBytes: regBytes.length,
        matchesSettlerKey: onChainPkHash.toLowerCase() === precompilePkHash.toLowerCase(),
        publicKeyHash: onChainPkHash
      };
    } catch (err: any) {
      pqcKeyStatus = { available: false, error: err?.message ?? String(err) };
    }

    const depositLogLen = Number(depositLogLenBn);
    const deposits: any[] = [];
    const maxDepositsToRead = Math.min(depositLogLen, 50);
    for (let i = 0; i < maxDepositsToRead; i++) {
      const rec = await settler.depositLog(i);
      deposits.push({
        index: i,
        user: ethers.getAddress(rec.user),
        asset: ethers.getAddress(rec.asset),
        assetSymbol: rec.asset === ethers.ZeroAddress ? "QOR" : "ERC20",
        amountWei: rec.amount.toString(),
        amountFormatted: ethers.formatEther(rec.amount),
        blockNumber: Number(rec.blockNumber),
        explorerBlockUrl: `${EXPLORER_BASE}/block/${Number(rec.blockNumber)}`
      });
    }

    const expectedVaultWei = sequencerBondWei + totalUserLiabilitiesNativeWei;
    const solvencyExact = vaultBalanceWei === expectedVaultWei;

    let inspectedAccount: any = null;
    if (accountParam && accountParam.trim()) {
      if (!ethers.isAddress(accountParam.trim())) {
        inspectedAccount = { validAddress: false, input: accountParam.trim(), error: "Invalid EVM address" };
      } else {
        const addr = ethers.getAddress(accountParam.trim());
        const [l1BalanceWei, l1DepositedWei] = await Promise.all([
          provider.getBalance(addr),
          settler.deposits(addr, ethers.ZeroAddress)
        ]);
        inspectedAccount = {
          validAddress: true,
          address: addr,
          l1NativeBalanceWei: l1BalanceWei.toString(),
          l1NativeBalanceQor: ethers.formatEther(l1BalanceWei),
          cumulativeDepositedNativeWei: l1DepositedWei.toString(),
          cumulativeDepositedNativeQor: ethers.formatEther(l1DepositedWei),
          explorerUrl: `${EXPLORER_BASE}/address/${addr}`
        };
      }
    }

    const statusNum = Number(sequencerStatusBn);
    return {
      source: "LIVE_DIANA_READ_ONLY",
      fetchedAt: new Date().toISOString(),
      network: {
        name: "QoreChain Diana Testnet",
        cosmosChainId: "qorechain-diana",
        chainId: Number(network.chainId),
        rpcUrl: DIANA_EVM_RPC,
        blockNumber,
        blockHash: latestBlock?.hash ?? null,
        blockTimestamp: latestBlock ? Number(latestBlock.timestamp) : null,
        explorerBase: EXPLORER_BASE
      },
      contract: {
        version: "V2",
        address: settlerAddress,
        explorerUrl: `${EXPLORER_BASE}/address/${settlerAddress}`,
        deploymentBlock: deployMeta?.blockNumber ?? 10845301,
        deploymentTxHash: deployMeta?.deploymentTxHash ?? null,
        latestBatchId: Number(latestBatchIdBn),
        latestStateRoot,
        lastDepositCutoffBlock: Number(lastDepositCutoffBlockBn),
        challengeWindowSeconds: Number(challengeWindowBn),
        livenessTimeoutSeconds: Number(livenessTimeoutBn),
        trustedFeeVault: ethers.getAddress(trustedFeeVault),
        pqcVerifierPrecompile: PQC_VERIFIER_PRECOMPILE,
        pqcStatusPrecompile: PQC_STATUS_PRECOMPILE
      },
      sequencer: {
        address: ethers.getAddress(sequencerAddress),
        bech32Address: SEQUENCER_BECH32,
        refundAddress: ethers.getAddress(sequencerRefundAddress),
        statusCode: statusNum,
        statusLabel: SEQUENCER_STATUS_LABELS[statusNum] ?? `UNKNOWN(${statusNum})`,
        bondWei: sequencerBondWei.toString(),
        bondQor: ethers.formatEther(sequencerBondWei),
        publicKeyBytes: ethers.getBytes(sequencerPublicKey).length,
        publicKeyHash: ethers.keccak256(ethers.getBytes(sequencerPublicKey)),
        kemKeyHash: sequencerKemKeyHash,
        lastActivityTimestamp: Number(lastSequencerActivityBn),
        rotationPending: Boolean(rotationPending),
        pqcKeyStatus
      },
      custody: {
        vaultBalanceWei: vaultBalanceWei.toString(),
        vaultBalanceQor: ethers.formatEther(vaultBalanceWei),
        totalNativeDepositedWei: totalNativeDepositedWei.toString(),
        totalNativeDepositedQor: ethers.formatEther(totalNativeDepositedWei),
        totalNativeWithdrawnWei: totalNativeWithdrawnWei.toString(),
        totalNativeWithdrawnQor: ethers.formatEther(totalNativeWithdrawnWei),
        totalUserLiabilitiesNativeWei: totalUserLiabilitiesNativeWei.toString(),
        totalUserLiabilitiesNativeQor: ethers.formatEther(totalUserLiabilitiesNativeWei),
        expectedVaultWei: expectedVaultWei.toString(),
        solvencyExact,
        depositLogLength: depositLogLen,
        deposits
      },
      inspectedAccount
    };
  }

  async function queryBatches(): Promise<any> {
    const deployMeta = readJsonSafe<any>(path.join(deploymentsDir, "diana-v2.json"));
    const settlerAddress = ethers.getAddress(deployMeta?.contractAddress || V2_SETTLER_ADDRESS);
    const settler = OreVeilSettler__factory.connect(settlerAddress, provider);
    const storedReceipts = loadStoredReceipts();

    const [latestBatchIdBn, challengeWindowBn, blockNumber] = await Promise.all([
      settler.latestBatchId(),
      settler.challengeWindow(),
      provider.getBlockNumber()
    ]);
    const latestBlock = await provider.getBlock(blockNumber);
    const chainNow = latestBlock ? Number(latestBlock.timestamp) : Math.floor(Date.now() / 1000);
    const latestBatchId = Number(latestBatchIdBn);
    const challengeWindowSeconds = Number(challengeWindowBn);
    const watchtowerAudit = readWatchtowerDbAudit(null, settlerAddress.toLowerCase());

    const batches: any[] = [];
    const withdrawals: any[] = [];

    for (let id = latestBatchId; id >= 1; id--) {
      const [
        stateRoot,
        prevStateRoot,
        withdrawalRoot,
        dataHash,
        timestampBn,
        challenged,
        feeVault,
        cutoffBlockBn,
        cutoffHash,
        postAccountCountBn
      ] = await Promise.all([
        settler.batchStateRoots(id),
        settler.batchPrevStateRoots(id),
        settler.batchWithdrawalRoots(id),
        settler.batchDataHashes(id),
        settler.batchTimestamps(id),
        settler.batchChallenged(id),
        settler.batchFeeVaults(id),
        settler.batchDepositCutoffBlocks(id),
        settler.batchDepositCutoffHashes(id),
        settler.batchPostAccountCounts(id)
      ]);

      const settledTimestamp = Number(timestampBn);
      const unlockTimestamp = settledTimestamp + challengeWindowSeconds;
      const remainingSeconds = Math.max(0, unlockTimestamp - chainNow);
      const wtBatch = watchtowerAudit.verifiedBatchRoots.get(id);
      const wtVerifiedForBatch =
        watchtowerAudit.integrityStatus === "HEALTHY_AND_VERIFIED" &&
        Boolean(wtBatch) &&
        wtBatch!.newStateRoot.toLowerCase() === String(stateRoot).toLowerCase() &&
        wtBatch!.verifiedAlgoVersion >= WATCHTOWER_VERIFICATION_ALGO_VERSION;

      const finalityStatus = challenged
        ? "CHALLENGED"
        : settledTimestamp <= 0
          ? "UNKNOWN"
          : remainingSeconds > 0
            ? "CHALLENGE_WINDOW_ACTIVE"
            : wtVerifiedForBatch
              ? "WATCHTOWER_COMET_VERIFIED"
              : "CHALLENGE_WINDOW_ELAPSED_UNPROVEN_COMET";

      const receipt = storedReceipts.get(id) ?? null;
      let daSummary: any = null;
      let receiptOfflineValid: boolean | null = null;

      if (receipt) {
        const offline = verifySettlementReceiptOffline(receipt);
        receiptOfflineValid = offline.valid;
        try {
          const decoded = decodeBatchDA(ethers.getBytes(receipt.daPayload));
          const fillsCount = decoded.markets.reduce((sum, m) => sum + m.fills.length, 0);
          daSummary = {
            version: decoded.version,
            payloadBytes: ethers.getBytes(receipt.daPayload).length,
            epochId: Number(decoded.epochId),
            marketsCount: decoded.markets.length,
            fillsCount,
            withdrawalsCount: decoded.withdrawals.length,
            markets: decoded.markets.map((m) => ({
              baseToken: m.baseToken,
              quoteToken: m.quoteToken,
              clearingPriceWei: m.clearingPrice.toString(),
              clearingPriceFormatted: ethers.formatEther(m.clearingPrice),
              totalVolumeWei: m.totalVolume.toString(),
              totalVolumeFormatted: ethers.formatEther(m.totalVolume),
              fillsCount: m.fills.length
            }))
          };
          for (const w of decoded.withdrawals) {
            const leafHash =
              receipt.withdrawalProof && receipt.withdrawalProof.withdrawalIndex === w.index
                ? receipt.withdrawalProof.leafHash
                : ethers.keccak256(
                  ethers.AbiCoder.defaultAbiCoder().encode(
                    ["uint256", "address", "uint256", "uint256", "address", "address", "uint256"],
                    [DIANA_CHAIN_ID, settlerAddress, BigInt(id), BigInt(w.index), w.recipient, w.asset, w.amount]
                  )
                );
            const executed = await settler.executedWithdrawals(leafHash);
            withdrawals.push({
              batchId: id,
              withdrawalIndex: w.index,
              recipient: ethers.getAddress(w.recipient),
              asset: ethers.getAddress(w.asset),
              assetSymbol: w.asset === ethers.ZeroAddress ? "QOR" : "ERC20",
              amountWei: w.amount.toString(),
              amountFormatted: ethers.formatEther(w.amount),
              leafHash,
              executed,
              finalityStatus,
              remainingChallengeSeconds: remainingSeconds,
              withdrawalTxHash: receipt.withdrawalProof?.withdrawalTxHash ?? null,
              withdrawalBlockNumber: receipt.withdrawalProof?.withdrawalBlockNumber ?? null,
              explorerTxUrl: receipt.withdrawalProof?.withdrawalTxHash
                ? `${EXPLORER_BASE}/tx/${receipt.withdrawalProof.withdrawalTxHash}`
                : null
            });
          }
        } catch {
          daSummary = null;
        }
      }

      batches.push({
        batchId: id,
        prevStateRoot,
        newStateRoot: stateRoot,
        withdrawalRoot,
        dataHash,
        settledTimestamp,
        unlockTimestamp,
        challengeWindowSeconds,
        remainingChallengeSeconds: remainingSeconds,
        challenged: Boolean(challenged),
        finalityStatus,
        feeVault: ethers.getAddress(feeVault),
        depositCutoffBlockNumber: Number(cutoffBlockBn),
        depositCutoffBlockHash: cutoffHash,
        postAccountCount: Number(postAccountCountBn),
        settleTxHash: receipt?.settleTxHash ?? null,
        l1BlockNumber: receipt?.l1BlockNumber ?? null,
        l1BlockHash: receipt?.l1BlockHash ?? null,
        explorerTxUrl: receipt?.settleTxHash ? `${EXPLORER_BASE}/tx/${receipt.settleTxHash}` : null,
        mlDsaSignatureBytes: receipt ? ethers.getBytes(receipt.mlDsaSignature).length : 4627,
        mlDsaSignaturePreview: receipt
          ? `${receipt.mlDsaSignature.slice(0, 18)}...${receipt.mlDsaSignature.slice(-12)}`
          : null,
        receiptAvailable: Boolean(receipt),
        receiptOfflineValid,
        daSummary
      });
    }

    return {
      source: "LIVE_DIANA_READ_ONLY",
      fetchedAt: new Date().toISOString(),
      settlerAddress,
      latestBatchId,
      challengeWindowSeconds,
      chainTimestamp: chainNow,
      batches,
      withdrawals
    };
  }

  function readWatchtowerDbAudit(
    cometLatestHeight: number | null,
    overrideSettlerLower?: string
  ): {
    dbAvailable: boolean;
    dbPath: string;
    integrityStatus:
    | "INITIALIZING"
    | "HEALTHY_AND_VERIFIED"
    | "STALE"
    | "DIVERGENT"
    | "UNAVAILABLE"
    | "AUTHENTICATION_INCOMPLETE";
    statusReason: string;
    dbTrustedCheckpoint: any | null;
    lastVerifiedAuditSummary: any | null;
    verifiedBatchRoots: Map<number, { newStateRoot: string; verifiedAlgoVersion: number }>;
  } {
    const emptyRoots = new Map<number, { newStateRoot: string; verifiedAlgoVersion: number }>();
    if (!fs.existsSync(watchtowerDbPath)) {
      return {
        dbAvailable: false,
        dbPath: watchtowerDbPath,
        integrityStatus: "UNAVAILABLE",
        statusReason: "Watchtower SQLite database file not found.",
        dbTrustedCheckpoint: null,
        lastVerifiedAuditSummary: null,
        verifiedBatchRoots: emptyRoots
      };
    }

    let db: DatabaseSync | null = null;
    try {
      // STRICT READ-ONLY OPEN: Never create, migrate, checkpoint WAL, or modify watchtower-v2.db.
      db = new DatabaseSync(watchtowerDbPath, { readOnly: true });

      const tableRows = db
        .prepare("SELECT name FROM sqlite_master WHERE type='table'")
        .all() as Array<{ name: string }>;
      const tables = new Set(tableRows.map((r) => r.name));
      if (!tables.has("wt_sync_state")) {
        return {
          dbAvailable: false,
          dbPath: watchtowerDbPath,
          integrityStatus: "UNAVAILABLE",
          statusReason: "Watchtower SQLite database is missing required wt_sync_state table.",
          dbTrustedCheckpoint: null,
          lastVerifiedAuditSummary: null,
          verifiedBatchRoots: emptyRoots
        };
      }

      const syncCols = db.prepare("PRAGMA table_info(wt_sync_state)").all() as Array<{ name: string }>;
      const hasAlgoVersionCol = syncCols.some((c) => c.name === "verification_algo_version");

      const targetSettlerLower = (overrideSettlerLower ?? expectedSettlerAddress ?? V2_SETTLER_ADDRESS).toLowerCase();
      const syncRow = db
        .prepare("SELECT * FROM wt_sync_state WHERE chain_id = ? AND LOWER(settler_address) = ? LIMIT 1")
        .get(DIANA_CHAIN_ID, targetSettlerLower) as Record<string, any> | undefined;

      const depositsRow = tables.has("wt_finalized_deposits")
        ? (db
          .prepare("SELECT COUNT(*) as cnt FROM wt_finalized_deposits WHERE chain_id = ? AND LOWER(settler_address) = ?")
          .get(DIANA_CHAIN_ID, targetSettlerLower) as { cnt: number })
        : { cnt: 0 };
      const batchesRow = tables.has("wt_batches")
        ? (db
          .prepare(
            "SELECT COUNT(*) as cnt, MIN(block_number) as minBlk, MAX(block_number) as maxBlk FROM wt_batches WHERE chain_id = ? AND LOWER(settler_address) = ?"
          )
          .get(DIANA_CHAIN_ID, targetSettlerLower) as { cnt: number; minBlk: number | null; maxBlk: number | null })
        : { cnt: 0, minBlk: null, maxBlk: null };
      const verifiedBlocksRow = tables.has("wt_verified_blocks")
        ? (db
          .prepare(
            "SELECT COUNT(*) as cnt, MIN(block_number) as minBlk, MAX(block_number) as maxBlk FROM wt_verified_blocks WHERE chain_id = ? AND LOWER(settler_address) = ?"
          )
          .get(DIANA_CHAIN_ID, targetSettlerLower) as { cnt: number; minBlk: number | null; maxBlk: number | null })
        : { cnt: 0, minBlk: null, maxBlk: null };
      const withdrawalsRow = tables.has("wt_pending_withdrawals")
        ? ((db
          .prepare(
            "SELECT COUNT(*) as totalCnt, COALESCE(SUM(CASE WHEN status = 'EXECUTED' THEN 1 ELSE 0 END), 0) as execCnt FROM wt_pending_withdrawals WHERE chain_id = ? AND LOWER(settler_address) = ?"
          )
          .get(DIANA_CHAIN_ID, targetSettlerLower) as { totalCnt: number; execCnt: number } | undefined) ?? {
          totalCnt: 0,
          execCnt: 0
        })
        : { totalCnt: 0, execCnt: 0 };
      const fraudAgg = tables.has("wt_fraud_alerts")
        ? (db
          .prepare(
            "SELECT COUNT(*) as totalCnt, COUNT(DISTINCT batch_id) as divergentBatches FROM wt_fraud_alerts WHERE chain_id = ? AND LOWER(settler_address) = ?"
          )
          .get(DIANA_CHAIN_ID, targetSettlerLower) as { totalCnt: number; divergentBatches: number })
        : { totalCnt: 0, divergentBatches: 0 };
      const recentAlerts = tables.has("wt_fraud_alerts")
        ? (db
          .prepare(
            "SELECT id, batch_id, block_number, transaction_hash, reason, timestamp FROM wt_fraud_alerts WHERE chain_id = ? AND LOWER(settler_address) = ? ORDER BY id DESC LIMIT 10"
          )
          .all(DIANA_CHAIN_ID, targetSettlerLower) as Array<Record<string, any>>)
        : [];

      const hasFailedSolvencyRow = tables.has("wt_solvency_checks")
        ? (db
          .prepare(
            "SELECT EXISTS(SELECT 1 FROM wt_solvency_checks WHERE chain_id = ? AND LOWER(settler_address) = ? AND passed = 0) as hasFailed"
          )
          .get(DIANA_CHAIN_ID, targetSettlerLower) as { hasFailed: number })
        : { hasFailed: 0 };
      const hasAnyInsolventAsset = Boolean(hasFailedSolvencyRow?.hasFailed);
      const latestSolvencyRow = tables.has("wt_solvency_checks")
        ? ((hasAnyInsolventAsset
          ? db
            .prepare(
              "SELECT batch_id, block_number, asset_address, vault_balance_wei, user_liabilities_wei, fee_liabilities_wei, pending_withdrawals_wei, passed, created_at FROM wt_solvency_checks WHERE chain_id = ? AND LOWER(settler_address) = ? AND passed = 0 ORDER BY id DESC LIMIT 1"
            )
            .get(DIANA_CHAIN_ID, targetSettlerLower)
          : db
            .prepare(
              "SELECT batch_id, block_number, asset_address, vault_balance_wei, user_liabilities_wei, fee_liabilities_wei, pending_withdrawals_wei, passed, created_at FROM wt_solvency_checks WHERE chain_id = ? AND LOWER(settler_address) = ? ORDER BY id DESC LIMIT 1"
            )
            .get(DIANA_CHAIN_ID, targetSettlerLower)) as Record<string, any> | undefined)
        : undefined;

      const dbCpRow = tables.has("wt_trusted_checkpoint")
        ? (db
          .prepare(
            "SELECT chain_id, settler_address, cosmos_chain_id, trusted_height, trusted_time_iso, trusted_block_hash, trusted_validators_hash, updated_at FROM wt_trusted_checkpoint WHERE chain_id = ? AND LOWER(settler_address) = ? ORDER BY trusted_height DESC LIMIT 1"
          )
          .get(DIANA_CHAIN_ID, targetSettlerLower) as Record<string, any> | undefined)
        : undefined;

      const dbTrustedCheckpoint = dbCpRow
        ? {
          cosmosChainId: String(dbCpRow.cosmos_chain_id),
          trustedHeight: Number(dbCpRow.trusted_height),
          trustedTimeIso: String(dbCpRow.trusted_time_iso),
          trustedBlockHash: String(dbCpRow.trusted_block_hash),
          trustedValidatorsHash: String(dbCpRow.trusted_validators_hash),
          updatedAt: String(dbCpRow.updated_at)
        }
        : null;

      if (!syncRow) {
        return {
          dbAvailable: true,
          dbPath: watchtowerDbPath,
          integrityStatus: "INITIALIZING",
          statusReason: `Watchtower database has no wt_sync_state entry for chainId=${DIANA_CHAIN_ID}, settler=${targetSettlerLower} yet.`,
          dbTrustedCheckpoint,
          lastVerifiedAuditSummary: {
            source: "WATCHTOWER_SQLITE_READ_ONLY",
            blockRange: null,
            integrityStatus: "INITIALIZING",
            rawDbIntegrityStatus: null,
            verificationAlgoVersion: hasAlgoVersionCol ? 1 : 1,
            requiredVerificationAlgoVersion: WATCHTOWER_VERIFICATION_ALGO_VERSION,
            requiresReverification: !hasAlgoVersionCol,
            stale: false,
            syncedBlock: null,
            lastVerifiedBatchId: 0,
            lastVerifiedCutoff: 0,
            depositsIngested: Number(depositsRow?.cnt ?? 0),
            batchesVerified: Number(batchesRow?.cnt ?? 0),
            withdrawalsTracked: Number(withdrawalsRow?.totalCnt ?? 0),
            withdrawalsExecuted: Number(withdrawalsRow?.execCnt ?? 0),
            fraudAlertCount: Number(fraudAgg?.totalCnt ?? 0),
            divergentBatches: Number(fraudAgg?.divergentBatches ?? 0),
            continuityValid: false,
            updatedAt: null,
            latestSolvency: null,
            recentAlerts: []
          },
          verifiedBatchRoots: emptyRoots
        };
      }

      const rawStatus = String(syncRow.integrity_status || "INITIALIZING");
      const syncedBlock = Number(syncRow.synced_block ?? 0);
      const lastVerifiedBatchId = Number(syncRow.last_verified_batch_id ?? 0);
      const lastVerifiedCutoff = Number(syncRow.last_verified_cutoff ?? 0);
      const updatedAt = syncRow.updated_at ? String(syncRow.updated_at) : null;
      const updatedAtMs = updatedAt ? Date.parse(updatedAt) : Number.NaN;
      const updatedAtInvalid = !updatedAt || !Number.isFinite(updatedAtMs);
      const verificationAlgoVersion =
        hasAlgoVersionCol && syncRow.verification_algo_version !== undefined && syncRow.verification_algo_version !== null
          ? Number(syncRow.verification_algo_version)
          : 1;

      const batchCols = tables.has("wt_batches")
        ? ((db.prepare("PRAGMA table_info(wt_batches)").all() as Array<{ name: string }>).map((c) => c.name))
        : [];
      const hasBatchesAlgoCol = batchCols.includes("verified_algo_version");
      let hasLegacyUnverifiedBatches = false;
      if (tables.has("wt_batches") && hasBatchesAlgoCol) {
        const legacyBatchRow = db
          .prepare(
            "SELECT EXISTS(SELECT 1 FROM wt_batches WHERE chain_id = ? AND LOWER(settler_address) = ? AND verified_algo_version < ?) as hasLegacy"
          )
          .get(DIANA_CHAIN_ID, targetSettlerLower, WATCHTOWER_VERIFICATION_ALGO_VERSION) as { hasLegacy: number };
        hasLegacyUnverifiedBatches = Boolean(legacyBatchRow?.hasLegacy);
      }

      const requiresReverification =
        verificationAlgoVersion < WATCHTOWER_VERIFICATION_ALGO_VERSION || hasLegacyUnverifiedBatches;

      const fraudAlertCount = Number(fraudAgg?.totalCnt ?? 0);
      const unresolvedDivergentBatches = Number(fraudAgg?.divergentBatches ?? 0);
      const isSolvent = !hasAnyInsolventAsset;

      const ageMs = !updatedAtInvalid ? nowMs() - updatedAtMs : null;
      const isTimeStale = ageMs !== null && ageMs > staleThresholdMs;
      const blockLag =
        cometLatestHeight !== null && Number.isFinite(cometLatestHeight)
          ? cometLatestHeight - syncedBlock
          : null;
      const isBlockStale = blockLag !== null && blockLag > staleBlockLag;
      const batchesVerifiedCnt = Number(batchesRow?.cnt ?? 0);
      const inconsistentBatchCounts =
        lastVerifiedBatchId > 0 && (batchesVerifiedCnt === 0 || batchesVerifiedCnt < lastVerifiedBatchId);

      let effectiveStatus:
        | "INITIALIZING"
        | "HEALTHY_AND_VERIFIED"
        | "STALE"
        | "DIVERGENT"
        | "UNAVAILABLE"
        | "AUTHENTICATION_INCOMPLETE";
      let statusReason = "";
      let stale = false;

      if (rawStatus === "DIVERGENT" || fraudAlertCount > 0 || !isSolvent) {
        effectiveStatus = "DIVERGENT";
        statusReason =
          fraudAlertCount > 0
            ? `Watchtower recorded ${fraudAlertCount} fraud/divergence alert(s).`
            : !isSolvent
              ? "Watchtower solvency check recorded off-chain liability > on-chain balance for an asset."
              : "Watchtower database integrity_status is DIVERGENT.";
      } else if (rawStatus === "INITIALIZING") {
        effectiveStatus = "INITIALIZING";
        statusReason = requiresReverification
          ? `Watchtower database is INITIALIZING (0 verified batches; legacy schema v${verificationAlgoVersion} predates CometBFT Header.Hash() verification v${WATCHTOWER_VERIFICATION_ALGO_VERSION}).`
          : "Watchtower database is INITIALIZING and has not yet completed verified batch sync.";
      } else if (rawStatus === "HEALTHY_AND_VERIFIED") {
        if (requiresReverification) {
          effectiveStatus = "AUTHENTICATION_INCOMPLETE";
          statusReason = `Stored Watchtower verification used algorithm v${verificationAlgoVersion} (pre-CometBFT Header.Hash() enforcement); re-verification under v${WATCHTOWER_VERIFICATION_ALGO_VERSION} is required.`;
        } else if (!dbCpRow) {
          effectiveStatus = "AUTHENTICATION_INCOMPLETE";
          statusReason = "Watchtower database is missing trusted CometBFT checkpoint in wt_trusted_checkpoint.";
        } else if (inconsistentBatchCounts) {
          effectiveStatus = "AUTHENTICATION_INCOMPLETE";
          statusReason = `Watchtower wt_batches count (${batchesVerifiedCnt}) is inconsistent with last_verified_batch_id (${lastVerifiedBatchId}).`;
        } else if (updatedAtInvalid) {
          effectiveStatus = "AUTHENTICATION_INCOMPLETE";
          stale = true;
          statusReason = `Watchtower updated_at timestamp ("${updatedAt ?? "null"}") is missing or malformed.`;
        } else if (isTimeStale || isBlockStale) {
          effectiveStatus = "STALE";
          stale = true;
          statusReason = isBlockStale
            ? `Watchtower synced_block (#${syncedBlock}) trails CometBFT head (#${cometLatestHeight}) by ${blockLag} blocks.`
            : `Watchtower last update (${updatedAt}) exceeds freshness window (${Math.round(staleThresholdMs / 1000)}s).`;
        } else {
          effectiveStatus = "HEALTHY_AND_VERIFIED";
          statusReason =
            blockLag !== null && blockLag > 0
              ? `Watchtower verified through block #${syncedBlock} under canonical CometBFT Header.Hash() v${verificationAlgoVersion} (${blockLag} block(s) behind tip #${cometLatestHeight}).`
              : `Watchtower verified through block #${syncedBlock} under canonical CometBFT Header.Hash() v${verificationAlgoVersion}.`;
        }
      } else {
        effectiveStatus = "AUTHENTICATION_INCOMPLETE";
        statusReason = `Unrecognized Watchtower status "${rawStatus}".`;
      }

      if (tables.has("wt_batches")) {
        const batchSelectSql = hasBatchesAlgoCol
          ? "SELECT batch_id, new_state_root, verified_algo_version FROM wt_batches WHERE chain_id = ? AND LOWER(settler_address) = ?"
          : "SELECT batch_id, new_state_root FROM wt_batches WHERE chain_id = ? AND LOWER(settler_address) = ?";
        const batchRows = db.prepare(batchSelectSql).all(DIANA_CHAIN_ID, targetSettlerLower) as Array<
          Record<string, any>
        >;
        for (const r of batchRows) {
          emptyRoots.set(Number(r.batch_id), {
            newStateRoot: String(r.new_state_root),
            verifiedAlgoVersion: hasBatchesAlgoCol
              ? Number(r.verified_algo_version ?? 1)
              : verificationAlgoVersion
          });
        }
      }

      const minRangeBlk =
        verifiedBlocksRow.cnt > 0 && verifiedBlocksRow.minBlk !== null
          ? Number(verifiedBlocksRow.minBlk)
          : batchesRow.cnt > 0 && batchesRow.minBlk !== null
            ? Number(batchesRow.minBlk)
            : null;
      const maxRangeBlk =
        verifiedBlocksRow.cnt > 0 && verifiedBlocksRow.maxBlk !== null
          ? Number(verifiedBlocksRow.maxBlk)
          : batchesRow.cnt > 0 && batchesRow.maxBlk !== null
            ? Number(batchesRow.maxBlk)
            : null;
      const blockRange =
        minRangeBlk !== null && maxRangeBlk !== null ? `#${minRangeBlk}..#${maxRangeBlk}` : null;

      const remainingLagBlocks = blockLag !== null ? Math.max(0, blockLag) : null;
      const observedNetworkTip =
        cometLatestHeight !== null && Number.isFinite(cometLatestHeight) ? cometLatestHeight : null;
      const syncComplete =
        effectiveStatus === "HEALTHY_AND_VERIFIED" &&
        !requiresReverification &&
        remainingLagBlocks !== null &&
        remainingLagBlocks === 0;
      const verificationScope =
        effectiveStatus === "DIVERGENT"
          ? "DIVERGENT"
          : effectiveStatus === "INITIALIZING" || effectiveStatus === "AUTHENTICATION_INCOMPLETE"
            ? "INITIALIZING_OR_INCOMPLETE"
            : remainingLagBlocks !== null && remainingLagBlocks > 0
              ? "VERIFIED_THROUGH_SYNCED_BLOCK_BEHIND_TIP"
              : "HISTORY_VERIFIED_TO_TIP";

      return {
        dbAvailable: true,
        dbPath: watchtowerDbPath,
        integrityStatus: effectiveStatus,
        statusReason,
        dbTrustedCheckpoint,
        verifiedBatchRoots: emptyRoots,
        lastVerifiedAuditSummary: {
          source: "WATCHTOWER_SQLITE_READ_ONLY",
          blockRange,
          integrityStatus: effectiveStatus,
          rawDbIntegrityStatus: rawStatus,
          verificationAlgoVersion,
          requiredVerificationAlgoVersion: WATCHTOWER_VERIFICATION_ALGO_VERSION,
          requiresReverification,
          stale,
          syncedBlock,
          verifiedHeight: syncedBlock,
          observedNetworkTip,
          remainingLagBlocks,
          syncComplete,
          verificationScope,
          lastVerifiedBatchId,
          lastVerifiedCutoff,
          lastVerifiedRoot: syncRow.last_verified_root ? String(syncRow.last_verified_root) : null,
          depositsIngested: Number(depositsRow?.cnt ?? 0),
          batchesVerified: batchesVerifiedCnt,
          withdrawalsTracked: Number(withdrawalsRow?.totalCnt ?? 0),
          withdrawalsExecuted: Number(withdrawalsRow?.execCnt ?? 0),
          fraudAlertCount,
          divergentBatches: unresolvedDivergentBatches,
          continuityValid: effectiveStatus === "HEALTHY_AND_VERIFIED" && !requiresReverification,
          updatedAt,
          latestSolvency: latestSolvencyRow
            ? {
              batchId: Number(latestSolvencyRow.batch_id),
              blockNumber: Number(latestSolvencyRow.block_number),
              assetAddress: String(latestSolvencyRow.asset_address),
              vaultBalanceWei: String(latestSolvencyRow.vault_balance_wei),
              userLiabilitiesWei: String(latestSolvencyRow.user_liabilities_wei),
              feeLiabilitiesWei: String(latestSolvencyRow.fee_liabilities_wei),
              pendingWithdrawalsWei: String(latestSolvencyRow.pending_withdrawals_wei),
              isSolvent: Boolean(latestSolvencyRow.passed),
              createdAt: String(latestSolvencyRow.created_at)
            }
            : null,
          recentAlerts: recentAlerts.map((a) => ({
            id: Number(a.id),
            batchId: Number(a.batch_id),
            blockNumber: Number(a.block_number),
            transactionHash: String(a.transaction_hash),
            reason: String(a.reason),
            detectedAt: String(a.timestamp)
          }))
        }
      };
    } catch (err: any) {
      return {
        dbAvailable: false,
        dbPath: watchtowerDbPath,
        integrityStatus: "UNAVAILABLE",
        statusReason: `Failed to inspect Watchtower SQLite database read-only: ${err?.message ?? err}`,
        dbTrustedCheckpoint: null,
        lastVerifiedAuditSummary: null,
        verifiedBatchRoots: emptyRoots
      };
    } finally {
      if (db) {
        try {
          db.close();
        } catch {
          // ignore close errors on read-only handle
        }
      }
    }
  }

  async function queryWatchtower(): Promise<any> {
    const checkpoint = readJsonSafe<any>(path.join(deploymentsDir, "comet-checkpoint.json"));
    const cbom = readJsonSafe<any>(path.join(workspaceRoot, "cbom.json"));

    const [cometResult, kemResult, windowResult, rdkParamsResult] = await Promise.allSettled([
      fetchJson(`${DIANA_COMET_RPC}/status`),
      fetchJson(`${DIANA_COSMOS_REST}/qorechain/pqc/v1/kem/${SEQUENCER_BECH32}`),
      fetchJson(`${DIANA_COSMOS_REST}/qorechain/pqc/v1/evm_window/${SEQUENCER_BECH32}`),
      fetchJson(`${DIANA_COSMOS_REST}/qorechain/rdk/v1/params`)
    ]);

    let cometStatus: any = { reachable: false };
    if (cometResult.status === "fulfilled") {
      const sync = cometResult.value?.result?.sync_info ?? cometResult.value?.sync_info;
      const node = cometResult.value?.result?.node_info ?? cometResult.value?.node_info;
      cometStatus = {
        reachable: true,
        network: node?.network ?? "qorechain-diana",
        latestBlockHeight: sync?.latest_block_height ? Number(sync.latest_block_height) : null,
        latestBlockHash: sync?.latest_block_hash ? `0x${String(sync.latest_block_hash).toLowerCase()}` : null,
        latestBlockTime: sync?.latest_block_time ?? null,
        catchingUp: Boolean(sync?.catching_up)
      };
    } else {
      cometStatus = { reachable: false, error: cometResult.reason?.message ?? "CometBFT RPC unreachable" };
    }

    const dbAudit = readWatchtowerDbAudit(cometStatus.latestBlockHeight ?? null);

    let kemRegistry: any = { reachable: false };
    if (kemResult.status === "fulfilled") {
      const k = kemResult.value;
      kemRegistry = {
        reachable: true,
        found: Boolean(k?.found),
        address: k?.key?.address ?? SEQUENCER_BECH32,
        algorithmId: k?.key?.algorithm_id ?? null,
        algorithmName: k?.key?.algorithm_name ?? null,
        registeredHeight: k?.key?.registered_height ? Number(k.key.registered_height) : null
      };
    } else {
      kemRegistry = { reachable: false, error: kemResult.reason?.message ?? "Cosmos KEM REST unreachable" };
    }

    let evmWindow: any = { reachable: false };
    if (windowResult.status === "fulfilled") {
      const w = windowResult.value;
      const targets: string[] = Array.isArray(w?.allowed_targets) ? w.allowed_targets : [];
      const scopesV2 = targets.some((t) => t.toLowerCase() === V2_SETTLER_ADDRESS.toLowerCase());
      evmWindow = {
        reachable: true,
        found: Boolean(w?.found),
        live: Boolean(w?.live),
        openedHeight: w?.opened_height ? Number(w.opened_height) : null,
        expiryHeight: w?.expiry_height ? Number(w.expiry_height) : null,
        usedTxs: w?.used_txs ? Number(w.used_txs) : 0,
        remainingTxs: w?.remaining_txs ? Number(w.remaining_txs) : 0,
        nativeOnly: Boolean(w?.native_only),
        allowedTargets: targets,
        scopesV2Settler: scopesV2,
        qorexSafeContractWindow: !w?.native_only && scopesV2
      };
    } else {
      evmWindow = { reachable: false, error: windowResult.reason?.message ?? "Cosmos EVM window REST unreachable" };
    }

    let rdkParams: any = { reachable: false };
    if (rdkParamsResult.status === "fulfilled") {
      const p = rdkParamsResult.value?.params ?? rdkParamsResult.value;
      rdkParams = {
        reachable: true,
        minStakeForRollupUqor: p?.min_stake_for_rollup ?? null,
        minSubmitterBondUqor: p?.min_submitter_bond ?? null,
        defaultChallengeWindowSec: p?.default_challenge_window ? Number(p.default_challenge_window) : null,
        maxDaBlobSize: p?.max_da_blob_size ? Number(p.max_da_blob_size) : null
      };
    } else {
      rdkParams = { reachable: false, error: rdkParamsResult.reason?.message ?? "RDK params unreachable" };
    }

    const cbomComponents = Array.isArray(cbom?.components) ? cbom.components : [];
    const cryptoAssets = cbomComponents
      .filter((c: any) => c.type === "cryptographic-asset")
      .map((c: any) => ({
        name: c.name,
        primitive: c.cryptoProperties?.algorithmProperties?.primitive ?? c.cryptoProperties?.assetType ?? "crypto",
        nistQuantumLevel: c.cryptoProperties?.algorithmProperties?.nistQuantumSecurityLevel ?? null,
        description: c.description ?? ""
      }));

    const checkpointHeight = checkpoint?.trustedHeight ? Number(checkpoint.trustedHeight) : null;
    let checkpointVerified = false;
    let checkpointVerificationError: string | null = null;
    if (checkpoint) {
      try {
        const resCp = verifyCometBftCommitQuorum(
          checkpoint.signedHeader,
          checkpoint.validators,
          checkpoint.cosmosChainId,
          null,
          { verifyAppHashMatch: true }
        );
        if (checkpointHeight !== resCp.height) {
          throw new Error(`Checkpoint trustedHeight ${checkpointHeight} != verified height ${resCp.height}`);
        }
        if (
          String(checkpoint.trustedBlockHash ?? "").toLowerCase() !== resCp.blockHash0x.toLowerCase()
        ) {
          throw new Error(`Checkpoint trustedBlockHash mismatch vs Header.Hash()`);
        }
        if (
          String(checkpoint.trustedValidatorsHash ?? "").toLowerCase() !==
          resCp.validatorsHash0x.toLowerCase()
        ) {
          throw new Error(`Checkpoint trustedValidatorsHash mismatch`);
        }
        checkpointVerified = true;
      } catch (cpErr: any) {
        checkpointVerified = false;
        checkpointVerificationError = cpErr?.message ?? String(cpErr);
      }
    }
    const headDelta =
      cometStatus.latestBlockHeight && checkpointHeight
        ? cometStatus.latestBlockHeight - checkpointHeight
        : null;

    return {
      source: dbAudit.dbAvailable
        ? "WATCHTOWER_SQLITE_AND_LIVE_DIANA"
        : "UNAVAILABLE_WATCHTOWER_DB_AND_LIVE_DIANA",
      fetchedAt: new Date(nowMs()).toISOString(),
      publicVerification: {
        dbAvailable: dbAudit.dbAvailable,
        integrityStatus: dbAudit.integrityStatus,
        statusReason: dbAudit.statusReason,
        cometCheckpoint: checkpoint
          ? {
            cosmosChainId: checkpoint.cosmosChainId,
            trustedHeight: checkpointHeight,
            trustedBlockHash: checkpoint.trustedBlockHash,
            trustedValidatorsHash: checkpoint.trustedValidatorsHash,
            validatorCount: Array.isArray(checkpoint.validators) ? checkpoint.validators.length : 0,
            commitTimestamp: checkpoint.signedHeader?.signed_header?.header?.time ?? null,
            checkpointVerified,
            checkpointVerificationError
          }
          : null,
        dbTrustedCheckpoint: dbAudit.dbTrustedCheckpoint,
        cometLive: cometStatus,
        blocksSinceCheckpoint: headDelta,
        kemRegistry,
        lastVerifiedAuditSummary: dbAudit.lastVerifiedAuditSummary,
        cbomSummary: {
          bomFormat: cbom?.bomFormat ?? null,
          specVersion: cbom?.specVersion ?? null,
          cryptoAssetCount: cryptoAssets.length,
          cryptoAssets
        }
      },
      operatorDiagnostics: {
        note: "Read-only operator telemetry. No signing keys, raw deposit rows, or broadcast actions are exposed over HTTP.",
        watchtowerDbPath: path.basename(dbAudit.dbPath),
        evmWindow,
        rdkReferenceParams: rdkParams,
        autoChallengeBroadcastEnabled: false
      }
    };
  }

  function parsePositiveSafeInt(raw: unknown, fieldName: string): number {
    if (
      typeof raw === "boolean" ||
      raw === null ||
      raw === undefined ||
      (typeof raw === "string" && raw.trim() === "")
    ) {
      throw new BadRequestError(`${fieldName} must be a positive integer`);
    }
    const n = Number(raw);
    if (!Number.isSafeInteger(n) || n < 1) {
      throw new BadRequestError(`${fieldName} must be a positive integer`);
    }
    return n;
  }

  function parseSandboxDecimalWei(raw: unknown, fieldName: string, maxValue: number): bigint {
    if (typeof raw !== "number" && typeof raw !== "string") {
      throw new BadRequestError(`${fieldName} must be a positive number <= ${maxValue.toLocaleString("en-US")}`);
    }
    const trimmed = typeof raw === "string" ? raw.trim() : "";
    if (typeof raw === "string" && trimmed.length === 0) {
      throw new BadRequestError(`${fieldName} must be a positive number <= ${maxValue.toLocaleString("en-US")}`);
    }
    const num = typeof raw === "number" ? raw : Number(trimmed);
    if (!Number.isFinite(num) || num <= 0 || num > maxValue) {
      throw new BadRequestError(`${fieldName} must be a positive number <= ${maxValue.toLocaleString("en-US")}`);
    }
    const normalized =
      typeof raw === "number"
        ? raw.toLocaleString("en-US", { useGrouping: false, maximumFractionDigits: 18 })
        : trimmed;
    try {
      const wei = ethers.parseEther(normalized);
      if (wei <= 0n) {
        throw new BadRequestError(`${fieldName} must resolve to >= 1 wei`);
      }
      return wei;
    } catch (err: any) {
      if (err instanceof BadRequestError) throw err;
      throw new BadRequestError(`${fieldName} has invalid decimal format (max 18 decimal places)`);
    }
  }

  function handleSandboxSealPreview(body: any): any {
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      throw new BadRequestError("Request body must be a JSON object");
    }
    const start = Date.now();
    const side = body.side === undefined ? "BUY" : body.side;
    if (side !== "BUY" && side !== "SELL") {
      throw new BadRequestError("side must be 'BUY' or 'SELL'");
    }
    const amountWei = parseSandboxDecimalWei(body.amount, "amount", 1_000_000);
    const limitPriceWei = parseSandboxDecimalWei(body.limitPrice, "limitPrice", 10_000_000);
    const epochId = body.epochId === undefined ? 42 : parsePositiveSafeInt(body.epochId, "epochId");
    const orderNonce = BigInt(
      body.orderNonce === undefined ? 1 : parsePositiveSafeInt(body.orderNonce, "orderNonce")
    );

    const account = generateL2AccountMLDSA44();
    const kemKp = generateKemKeypair();
    const kemHash = ethers.keccak256(kemKp.publicKey);
    const regResp: QoreChainKemKeyResponse = {
      found: true,
      key: {
        address: V2_SETTLER_ADDRESS,
        algorithm_id: 2,
        algorithm_name: "ML-KEM-1024",
        public_key: Buffer.from(kemKp.publicKey).toString("base64")
      }
    };
    const kemCtx = createVerifiedKemContext({
      registryResponse: regResp,
      expectedSequencerAddress: V2_SETTLER_ADDRESS,
      contractKemKeyHash: kemHash,
      isRotationPaused: false
    });

    const quoteToken = "0x6666666666666666666666666666666666666666";
    const order: OrderParams = {
      trader: account.address,
      baseToken: ethers.ZeroAddress,
      quoteToken,
      side,
      amount: amountWei,
      limitPrice: limitPriceWei,
      orderNonce,
      expiryBlock: 12_500_000,
      epochId
    };

    const signed = signOrderMLDSA44(order, account.secretKey, DIANA_CHAIN_ID, V2_SETTLER_ADDRESS);
    const packedBinary = encodeOrderBinary(signed);
    const envelope = sealOrder(signed, kemCtx, epochId, DIANA_CHAIN_ID, V2_SETTLER_ADDRESS);
    const unsealed = unsealOrder(envelope, kemKp.secretKey, {
      expectedChainId: DIANA_CHAIN_ID,
      expectedSettlerAddress: V2_SETTLER_ADDRESS,
      expectedEpochId: epochId,
      traderMldsaPubKey: account.publicKey,
      requirePqOrderAuth: true
    });
    const elapsedMs = Math.max(1, Date.now() - start);

    return {
      mode: "LOCAL_SANDBOX_NO_BROADCAST",
      disclaimer:
        "Executed locally with real NIST FIPS 203 (ML-KEM-1024) + FIPS 204 (ML-DSA-44 qledger-v1) + AES-256-GCM cryptography against ephemeral sandbox keys. Nothing was broadcast to Diana.",
      elapsedMs,
      derivedL2Trader: account.address,
      derivedAddressMatchesPubKey: deriveL2AddressFromMLDSA44(account.publicKey) === account.address,
      roundTripVerified:
        unsealed.trader.toLowerCase() === account.address.toLowerCase() &&
        unsealed.amount === order.amount &&
        unsealed.limitPrice === order.limitPrice &&
        unsealed.sigType === "MLDSA44",
      dimensions: {
        packedOrderBytes: packedBinary.length,
        mlDsa44PublicKeyBytes: account.publicKey.length,
        mlDsa44SignatureBytes: ethers.getBytes(signed.signature).length,
        mlKem1024CiphertextBytes: ethers.getBytes(envelope.kemCiphertext).length,
        aesGcmIvBytes: ethers.getBytes(envelope.iv).length,
        aesGcmAuthTagBytes: ethers.getBytes(envelope.authTag).length,
        encryptedPayloadBytes: ethers.getBytes(envelope.encryptedPayload).length
      },
      envelopePreview: {
        protocolVersion: envelope.protocolVersion,
        chainId: envelope.chainId,
        settlerAddress: envelope.settlerAddress,
        epochId: envelope.epochId,
        kemKeyFingerprint: envelope.kemKeyFingerprint,
        kemCiphertextPreview: `${envelope.kemCiphertext.slice(0, 22)}...${envelope.kemCiphertext.slice(-12)}`,
        iv: envelope.iv,
        authTag: envelope.authTag,
        encryptedPayloadPreview: `${envelope.encryptedPayload.slice(0, 26)}...${envelope.encryptedPayload.slice(-12)}`,
        mlDsa44SignaturePreview: `${signed.signature.slice(0, 22)}...${signed.signature.slice(-12)}`
      }
    };
  }

  function handleSandboxClearPreview(body: any): any {
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      throw new BadRequestError("Request body must be a JSON object");
    }
    const baseToken = ethers.ZeroAddress;
    const quoteToken = "0x6666666666666666666666666666666666666666";
    registerTokenDecimals(baseToken, 18);
    registerTokenDecimals(quoteToken, 18);

    if (
      body.orders !== undefined &&
      (!Array.isArray(body.orders) || body.orders.length === 0 || body.orders.length > 24)
    ) {
      throw new BadRequestError("orders must be a non-empty array of at most 24 orders");
    }

    const rawOrders: Array<{ side: "BUY" | "SELL"; amount: number | string; limitPrice: number | string; label?: string }> =
      body.orders !== undefined
        ? body.orders
        : [
          { side: "BUY", amount: 12, limitPrice: 2.6, label: "Bid #1" },
          { side: "BUY", amount: 18, limitPrice: 2.5, label: "Bid #2" },
          { side: "BUY", amount: 10, limitPrice: 2.4, label: "Bid #3" },
          { side: "SELL", amount: 10, limitPrice: 2.35, label: "Ask #1" },
          { side: "SELL", amount: 15, limitPrice: 2.48, label: "Ask #2" },
          { side: "SELL", amount: 14, limitPrice: 2.55, label: "Ask #3" }
        ];

    const ledger = new AccountLedger();
    const feeVault = "0x7DE7d6CC73002f44A76334392555C9A4dDc0B561";
    const orders: OrderParams[] = [];
    const normalizedCurveOrders: Array<{ side: "BUY" | "SELL"; amount: number; limitPrice: number }> = [];

    rawOrders.forEach((o, idx) => {
      if (!o || typeof o !== "object" || Array.isArray(o)) {
        throw new BadRequestError(`orders[${idx}] must be an object`);
      }
      if (o.side !== "BUY" && o.side !== "SELL") {
        throw new BadRequestError(`orders[${idx}].side must be 'BUY' or 'SELL'`);
      }
      const amtWei = parseSandboxDecimalWei(o.amount, `orders[${idx}].amount`, 1_000_000);
      const pxWei = parseSandboxDecimalWei(o.limitPrice, `orders[${idx}].limitPrice`, 10_000_000);
      normalizedCurveOrders.push({
        side: o.side,
        amount: Number(ethers.formatEther(amtWei)),
        limitPrice: Number(ethers.formatEther(pxWei))
      });
      const trader = ethers.getAddress(`0x${(idx + 1).toString(16).padStart(40, "0")}`);
      if (o.side === "BUY") {
        const quoteNeeded = (amtWei * pxWei) / 10n ** 18n;
        ledger.credit(trader, quoteToken, quoteNeeded + ethers.parseEther("10"));
      } else {
        ledger.credit(trader, baseToken, amtWei + ethers.parseEther("1"));
      }
      orders.push({
        trader,
        baseToken,
        quoteToken,
        side: o.side,
        amount: amtWei,
        limitPrice: pxWei,
        orderNonce: BigInt(idx + 1),
        expiryBlock: 12_500_000,
        epochId: 1
      });
    });

    const result = executeBatchFBA(
      1,
      1,
      orders,
      ledger,
      [],
      DIANA_CHAIN_ID,
      V2_SETTLER_ADDRESS,
      10_862_750,
      10n, // 0.10% demo fee
      feeVault,
      undefined,
      {
        blockNumber: 10_862_718,
        blockHash: "0x677820bb3b970caaff3bda5f45ae2846c244e28fde3a280d6ed2d85e019999b7"
      }
    );

    // Build cumulative demand/supply curve points at all unique limit prices
    const prices = Array.from(new Set(normalizedCurveOrders.map((o) => o.limitPrice))).sort((a, b) => a - b);
    const curve = prices.map((p) => {
      const cumulativeDemand = normalizedCurveOrders
        .filter((o) => o.side === "BUY" && o.limitPrice >= p)
        .reduce((s, o) => s + o.amount, 0);
      const cumulativeSupply = normalizedCurveOrders
        .filter((o) => o.side === "SELL" && o.limitPrice <= p)
        .reduce((s, o) => s + o.amount, 0);
      return {
        price: p,
        cumulativeDemand: Number(cumulativeDemand.toFixed(4)),
        cumulativeSupply: Number(cumulativeSupply.toFixed(4)),
        executableVolume: Number(Math.min(cumulativeDemand, cumulativeSupply).toFixed(4))
      };
    });

    return {
      mode: "LOCAL_FBA_SIMULATOR_DEMO_DATA",
      disclaimer:
        "Deterministic local execution of sequencer/matchingEngine.ts (executeBatchFBA) on demo orders. Not live Diana liquidity.",
      clearingPriceFormatted: ethers.formatEther(result.clearingPrice),
      totalVolumeFormatted: ethers.formatEther(result.totalVolume),
      fillsCount: result.fills.length,
      unfilledCount: result.unfilledOrders.length,
      newStateRoot: result.newStateRoot,
      dataHash: result.dataHash,
      daPayloadBytes: result.daPayload ? result.daPayload.length : 0,
      curve,
      fills: result.fills.map((f) => ({
        orderNonce: f.orderNonce.toString(),
        trader: f.trader,
        side: f.side,
        baseFilled: ethers.formatEther(f.baseAmountFilled),
        quoteFilled: ethers.formatEther(f.quoteAmountFilled),
        clearingPrice: ethers.formatEther(f.clearingPrice),
        feeAmount: ethers.formatEther(f.feeAmount)
      }))
    };
  }

  const server = http.createServer(async (req, res) => {
    try {
      const reqUrl = new URL(req.url || "/", "http://127.0.0.1");
      const pathname = reqUrl.pathname;
      const method = (req.method || "GET").toUpperCase();
      const bypass = reqUrl.searchParams.get("refresh") === "1";

      // Strict read-only guard: never allow unexpected mutating HTTP verbs
      if (method !== "GET" && method !== "POST") {
        sendJson(res, 405, { error: `Method ${method} not allowed on read-only protocol UI server` });
        return;
      }

      if (method === "GET" && pathname === "/api/health") {
        sendJson(res, 200, {
          status: "ok",
          mode: "READ_ONLY_PROTOCOL_UI",
          chainId: DIANA_CHAIN_ID,
          settlerAddress: V2_SETTLER_ADDRESS,
          timestamp: new Date().toISOString()
        });
        return;
      }

      if (method === "GET" && pathname === "/api/overview") {
        const account = reqUrl.searchParams.get("account") || "";
        const key = account ? `overview:${account.toLowerCase()}` : "overview";
        const data = await cached(key, bypass, () =>
          withReadOnlyRetry(() => queryOverview(account || undefined), readRetryMaxAttempts, readRetryBaseDelayMs)
        );
        sendJson(res, 200, data);
        return;
      }

      if (method === "GET" && pathname === "/api/batches") {
        const data = await cached("batches", bypass, () =>
          withReadOnlyRetry(() => queryBatches(), readRetryMaxAttempts, readRetryBaseDelayMs)
        );
        sendJson(res, 200, data);
        return;
      }

      async function parseJsonRequestBody(incoming: http.IncomingMessage): Promise<any> {
        const raw = await readRequestBody(incoming);
        try {
          return JSON.parse(raw || "{}");
        } catch {
          throw new BadRequestError("Invalid JSON request body");
        }
      }

      if (method === "GET" && pathname.startsWith("/api/receipt/")) {
        const rawId = pathname.slice("/api/receipt/".length);
        if (!/^\d+$/.test(rawId)) {
          sendJson(res, 400, { error: "Invalid batchId" });
          return;
        }
        const batchId = Number(rawId);
        if (!Number.isSafeInteger(batchId) || batchId < 1) {
          sendJson(res, 400, { error: "Invalid batchId" });
          return;
        }
        const stored = loadStoredReceipts().get(batchId);
        if (!stored) {
          sendJson(res, 404, { error: `No portable settlement receipt stored for batch #${batchId}` });
          return;
        }
        const checkOnChain = reqUrl.searchParams.get("offline") !== "1";
        const key = `receipt:${batchId}:${checkOnChain ? "onchain" : "offline"}`;
        const data = await cached(key, bypass, async () => {
          const offlineReport = verifySettlementReceiptOffline(stored);
          const onChainReport = checkOnChain
            ? await withReadOnlyRetry(
                () => verifySettlementReceiptOnChain(stored, provider, { expectedSettlerAddress }),
                readRetryMaxAttempts,
                readRetryBaseDelayMs
              )
            : null;
          return {
            source: checkOnChain ? "OFFLINE_AND_LIVE_DIANA" : "OFFLINE_ONLY",
            receipt: stored,
            offlineReport,
            onChainReport
          };
        });
        sendJson(res, 200, data);
        return;
      }

      if (method === "POST" && pathname === "/api/receipt/verify") {
        const parsed = await parseJsonRequestBody(req);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          sendJson(res, 400, { error: "Request body must be a JSON object" });
          return;
        }
        const receipt = parsed.receipt !== undefined ? parsed.receipt : parsed;
        if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
          sendJson(res, 400, { error: "Body must contain a PortableSettlementReceipt JSON object" });
          return;
        }
        const requiredStrings = [
          "schemaVersion",
          "settlerAddress",
          "settleTxHash",
          "l1BlockHash",
          "prevStateRoot",
          "newStateRoot",
          "withdrawalRoot",
          "dataHash",
          "daPayload",
          "mlDsaSignature",
          "sequencerAddress",
          "sequencerPublicKey",
          "sequencerPublicKeyHash",
          "feeVault",
          "depositCutoffBlockHash"
        ];
        for (const field of requiredStrings) {
          if (typeof receipt[field] !== "string" || receipt[field].length === 0) {
            sendJson(res, 400, { error: `Missing or non-string required receipt field: ${field}` });
            return;
          }
        }
        const requiredNums = ["chainId", "batchId", "l1BlockNumber", "depositCutoffBlockNumber", "postAccountCount", "challengeWindowSeconds"];
        for (const field of requiredNums) {
          if (typeof receipt[field] !== "number" || !Number.isInteger(receipt[field]) || receipt[field] < 0) {
            sendJson(res, 400, { error: `Missing or invalid integer required receipt field: ${field}` });
            return;
          }
        }
        if (receipt.schemaVersion !== SETTLEMENT_RECEIPT_SCHEMA) {
          sendJson(res, 400, {
            error: `Unsupported schemaVersion "${String(receipt.schemaVersion)}"; expected ${SETTLEMENT_RECEIPT_SCHEMA}`
          });
          return;
        }

        const offlineReport = verifySettlementReceiptOffline(receipt as PortableSettlementReceipt);
        const onChainReport =
          parsed.checkOnChain === true
            ? await verifySettlementReceiptOnChain(receipt as PortableSettlementReceipt, provider, {
              expectedSettlerAddress
            })
            : null;
        sendJson(res, 200, { offlineReport, onChainReport });
        return;
      }

      if (method === "GET" && pathname === "/api/watchtower") {
        const data = await cached("watchtower", bypass, () => queryWatchtower());
        sendJson(res, 200, data);
        return;
      }

      if (method === "POST" && pathname === "/api/sandbox/seal-preview") {
        const body = await parseJsonRequestBody(req);
        const data = handleSandboxSealPreview(body);
        sendJson(res, 200, data);
        return;
      }

      if (method === "POST" && pathname === "/api/sandbox/clear-preview") {
        const body = await parseJsonRequestBody(req);
        const data = handleSandboxClearPreview(body);
        sendJson(res, 200, data);
        return;
      }

      // Static brand SVG/JPG assets from assets/brand/
      if (method === "GET" && pathname.startsWith("/brand/")) {
        serveStaticFile(res, brandDir, pathname.replace(/^\/brand\//, ""));
        return;
      }

      // Static UI files from ui/public/
      if (method === "GET") {
        const target = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
        serveStaticFile(res, publicDir, target);
        return;
      }

      sendJson(res, 404, { error: `Unknown endpoint ${method} ${pathname}` });
    } catch (err: any) {
      if (err instanceof PayloadTooLargeError) {
        res.shouldKeepAlive = false;
        sendJson(
          res,
          413,
          {
            error: err.message,
            mode: "READ_ONLY_PROTOCOL_UI"
          },
          { Connection: "close" }
        );
        return;
      }
      if (err instanceof BadRequestError) {
        sendJson(res, 400, {
          error: err.message,
          mode: "READ_ONLY_PROTOCOL_UI"
        });
        return;
      }
      sendJson(res, 500, {
        error: "Internal server error",
        mode: "READ_ONLY_PROTOCOL_UI"
      });
    }
  });

  return server;
}

if (require.main === module) {
  const port = Number(process.env.OREVEIL_UI_PORT || 4173);
  const host = process.env.OREVEIL_UI_HOST || "127.0.0.1";
  const server = createOreVeilUiServer({ port, host });
  server.listen(port, host, () => {
    console.log(`[OreVeil Protocol UI] Read-only server listening at http://${host}:${port}`);
    console.log(`[OreVeil Protocol UI] Target: QoreChain Diana Testnet (${DIANA_CHAIN_ID}) V2 ${V2_SETTLER_ADDRESS}`);
  });
}
