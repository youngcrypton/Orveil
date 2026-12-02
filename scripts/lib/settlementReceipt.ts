import { ethers } from "ethers";
import {
  pqVerify,
  ML_DSA_87_PUBLIC_KEY_LENGTH,
  ML_DSA_87_SIGNATURE_LENGTH
} from "@qorechain/qoresign";
import { decodeBatchDA, CANONICAL_DA_VERSION } from "../../sequencer/batchEncoding";
import { BatchSequencer } from "../../sequencer/batchSequencer";
import { computeWithdrawalLeaf, WithdrawalTree } from "./withdrawalTreePipeline";
import { OreVeilSettler__factory } from "../../typechain-types/factories/contracts/OreVeilSettler__factory";

export const SETTLEMENT_RECEIPT_SCHEMA = "oreveil-settlement-receipt-v1" as const;
export const PQC_STATUS_PRECOMPILE = "0x0000000000000000000000000000000000000a02";
const PQC_STATUS_ABI = [
  "function pqcKeyStatus(address target) external view returns (bool registered, uint8 algorithmId, bytes pubkey, bool possessionProven)"
];
const SEQUENCER_STATUS_LABELS: Record<number, string> = {
  0: "UNREGISTERED",
  1: "ACTIVE",
  2: "UNBONDING",
  3: "UNBONDED",
  4: "HALTED"
};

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
  schemaVersion: typeof SETTLEMENT_RECEIPT_SCHEMA;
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

export interface OnChainReceiptVerifyOptions {
  expectedSettlerAddress?: string;
}

function isStrictHex32(val: unknown): val is string {
  return typeof val === "string" && /^0x[0-9a-fA-F]{64}$/.test(val);
}

function isStrictAddress(val: unknown): boolean {
  if (typeof val !== "string" || !ethers.isAddress(val)) return false;
  return ethers.getAddress(val) !== ethers.ZeroAddress;
}

/**
 * Builds a self-contained Portable Settlement Receipt directly from on-chain L1 transaction data.
 */
export async function buildPortableSettlementReceiptFromChain(opts: {
  provider: ethers.Provider;
  settlerAddress: string;
  settleTxHash: string;
  network?: string;
  withdrawalTxHash?: string;
  withdrawalIndex?: number;
}): Promise<PortableSettlementReceipt> {
  const settlerAddress = ethers.getAddress(opts.settlerAddress);
  const net = await opts.provider.getNetwork();
  const chainId = Number(net.chainId);
  const settler = OreVeilSettler__factory.connect(settlerAddress, opts.provider);

  const [tx, receipt, seqAddr, seqPubKey, challengeWindow] = await Promise.all([
    opts.provider.getTransaction(opts.settleTxHash),
    opts.provider.getTransactionReceipt(opts.settleTxHash),
    settler.sequencerAddress(),
    settler.sequencerPublicKey(),
    settler.challengeWindow()
  ]);

  if (!tx || !receipt || receipt.status !== 1) {
    throw new Error(`settleBatch transaction ${opts.settleTxHash} not found or failed`);
  }

  const decoded = settler.interface.parseTransaction({ data: tx.data, value: tx.value });
  if (!decoded || decoded.name !== "settleBatch") {
    throw new Error(`Transaction ${opts.settleTxHash} is not a settleBatch call`);
  }

  const [batchIdBn, prevStateRoot, newStateRoot, withdrawalRoot, daHex, sigHex] = decoded.args;
  const batchId = Number(batchIdBn);
  const daBytes = ethers.getBytes(daHex);
  const dataHash = ethers.keccak256(daBytes);
  const da = decodeBatchDA(daBytes);

  let withdrawalProof: PortableWithdrawalProof | undefined;
  if (da.withdrawals.length > 0) {
    const entries = da.withdrawals.map((w) => ({
      withdrawalIndex: w.index,
      recipient: ethers.getAddress(w.recipient),
      asset: ethers.getAddress(w.asset),
      amount: w.amount
    }));
    const tree = new WithdrawalTree(entries, chainId, settlerAddress, batchId);
    const targetPos =
      opts.withdrawalIndex !== undefined
        ? entries.findIndex((e) => e.withdrawalIndex === opts.withdrawalIndex)
        : 0;
    if (targetPos < 0) {
      throw new Error(`Withdrawal index ${opts.withdrawalIndex} not found in batch #${batchId} DA`);
    }
    const target = entries[targetPos];
    let wdBlock: number | undefined;
    if (opts.withdrawalTxHash) {
      const wdReceipt = await opts.provider.getTransactionReceipt(opts.withdrawalTxHash);
      if (wdReceipt && wdReceipt.status === 1) {
        wdBlock = wdReceipt.blockNumber;
      }
    }
    withdrawalProof = {
      withdrawalIndex: target.withdrawalIndex,
      recipient: target.recipient,
      asset: target.asset,
      amountWei: target.amount.toString(),
      leafHash: tree.entries[targetPos].leafHash!,
      merkleProof: tree.getProof(targetPos),
      ...(opts.withdrawalTxHash ? { withdrawalTxHash: opts.withdrawalTxHash } : {}),
      ...(wdBlock !== undefined ? { withdrawalBlockNumber: wdBlock } : {})
    };
  }

  const seqPubBytes = ethers.getBytes(seqPubKey);
  return {
    schemaVersion: SETTLEMENT_RECEIPT_SCHEMA,
    network: opts.network ?? (chainId === 9800 ? "qorechain-diana" : `chain-${chainId}`),
    chainId,
    settlerAddress,
    batchId,
    settleTxHash: tx.hash,
    l1BlockNumber: receipt.blockNumber,
    l1BlockHash: receipt.blockHash,
    prevStateRoot,
    newStateRoot,
    withdrawalRoot,
    dataHash,
    daPayload: ethers.hexlify(daBytes),
    mlDsaSignature: ethers.hexlify(ethers.getBytes(sigHex)),
    sequencerAddress: ethers.getAddress(seqAddr),
    sequencerPublicKey: ethers.hexlify(seqPubBytes),
    sequencerPublicKeyHash: ethers.keccak256(seqPubBytes),
    feeVault: ethers.getAddress(da.feeVault!),
    depositCutoffBlockNumber: Number(da.depositCutoffBlockNumber ?? 0n),
    depositCutoffBlockHash: da.depositCutoffBlockHash ?? ethers.ZeroHash,
    postAccountCount: da.postAccountCount ?? 0,
    challengeWindowSeconds: Number(challengeWindow),
    ...(withdrawalProof ? { withdrawalProof } : {}),
    generatedAt: new Date().toISOString()
  };
}

/**
 * Verifies a Portable Settlement Receipt completely offline using real NIST FIPS 204 ML-DSA-87
 * (`@qorechain/qoresign`), canonical V2 DA decoding, and 7-field Merkle withdrawal proofs.
 *
 * SECURITY BOUNDARY: Offline mode proves only internal cryptographic consistency against the
 * embedded `sequencerPublicKey` and embedded `daPayload`. It does NOT authenticate sequencer
 * authority, `0x...0a02` PQC registration, challenge status, L1 execution, or CometBFT finality.
 */
export function verifySettlementReceiptOffline(
  receipt: PortableSettlementReceipt
): ReceiptVerificationReport {
  const checks: ReceiptVerificationCheck[] = [];

  // 1. Schema version & structural field validation
  const schemaOk = receipt?.schemaVersion === SETTLEMENT_RECEIPT_SCHEMA;
  checks.push({
    name: "Schema Version",
    passed: schemaOk,
    details: schemaOk
      ? `Matches ${SETTLEMENT_RECEIPT_SCHEMA}`
      : `Unexpected schemaVersion "${String(receipt?.schemaVersion)}"`
  });

  const safeBatchId = Number(receipt?.batchId);
  const safeChainId = Number(receipt?.chainId);
  const safeBlockNum = Number(receipt?.l1BlockNumber);
  const safeCutoffNum = Number(receipt?.depositCutoffBlockNumber);
  const safePostAccounts = Number(receipt?.postAccountCount);
  const fieldsOk =
    Number.isInteger(safeBatchId) &&
    safeBatchId >= 1 &&
    Number.isInteger(safeChainId) &&
    safeChainId >= 1 &&
    Number.isInteger(safeBlockNum) &&
    safeBlockNum >= 0 &&
    Number.isInteger(safeCutoffNum) &&
    safeCutoffNum >= 0 &&
    Number.isInteger(safePostAccounts) &&
    safePostAccounts >= 0 &&
    isStrictAddress(receipt?.settlerAddress) &&
    isStrictAddress(receipt?.sequencerAddress) &&
    isStrictAddress(receipt?.feeVault) &&
    isStrictHex32(receipt?.settleTxHash) &&
    isStrictHex32(receipt?.l1BlockHash) &&
    isStrictHex32(receipt?.prevStateRoot) &&
    isStrictHex32(receipt?.newStateRoot) &&
    isStrictHex32(receipt?.withdrawalRoot) &&
    isStrictHex32(receipt?.dataHash) &&
    isStrictHex32(receipt?.sequencerPublicKeyHash) &&
    isStrictHex32(receipt?.depositCutoffBlockHash);
  checks.push({
    name: "Receipt Field Format & Dimensions",
    passed: fieldsOk,
    details: fieldsOk
      ? `Valid canonical schema fields for batch #${safeBatchId} on chainId ${safeChainId}`
      : `Missing or malformed required receipt addresses, hex32 commitments, or numeric identifiers`
  });

  // 2. DA payload hash & canonical V2 decode (embedded DA only)
  let daOk = false;
  let daDetails = "";
  let decodedDa: ReturnType<typeof decodeBatchDA> | null = null;
  try {
    const daBytes = ethers.getBytes(receipt.daPayload);
    const computedHash = ethers.keccak256(daBytes);
    const hashMatch =
      isStrictHex32(receipt.dataHash) && computedHash.toLowerCase() === receipt.dataHash.toLowerCase();
    decodedDa = decodeBatchDA(daBytes);
    const headerMatch =
      fieldsOk &&
      decodedDa.version === CANONICAL_DA_VERSION &&
      Number(decodedDa.batchId) === safeBatchId &&
      ethers.getAddress(decodedDa.feeVault!).toLowerCase() ===
      ethers.getAddress(receipt.feeVault).toLowerCase() &&
      Number(decodedDa.depositCutoffBlockNumber ?? 0n) === safeCutoffNum &&
      (decodedDa.depositCutoffBlockHash ?? ethers.ZeroHash).toLowerCase() ===
      receipt.depositCutoffBlockHash.toLowerCase() &&
      (decodedDa.postAccountCount ?? 0) === safePostAccounts;
    daOk = hashMatch && headerMatch;
    daDetails = daOk
      ? `Embedded V2 DA (${daBytes.length}B), dataHash=${computedHash.slice(0, 14)}... (unauthenticated offline copy)`
      : `Embedded DA mismatch (hashMatch=${hashMatch}, headerMatch=${headerMatch})`;
  } catch (err: any) {
    daDetails = `DA decode error: ${err?.message ?? err}`;
  }
  checks.push({ name: "Canonical V2 DA & Hash", passed: daOk, details: daDetails });

  // 3. ML-DSA-87 public key & signature dimensions + pqVerify against embedded key
  let pqOk = false;
  let pqDetails = "";
  try {
    if (!fieldsOk) {
      pqDetails = "Skipped cryptographic commitment binding due to malformed receipt fields";
    } else {
      const pkBytes = ethers.getBytes(receipt.sequencerPublicKey);
      const sigBytes = ethers.getBytes(receipt.mlDsaSignature);
      const pkHash = ethers.keccak256(pkBytes);
      const dimsOk =
        pkBytes.length === ML_DSA_87_PUBLIC_KEY_LENGTH &&
        sigBytes.length === ML_DSA_87_SIGNATURE_LENGTH &&
        pkHash.toLowerCase() === receipt.sequencerPublicKeyHash.toLowerCase();

      const commitHash = BatchSequencer.computeCommitmentHash(
        safeChainId,
        ethers.getAddress(receipt.settlerAddress),
        safeBatchId,
        receipt.prevStateRoot,
        receipt.newStateRoot,
        receipt.withdrawalRoot,
        receipt.dataHash,
        ethers.getAddress(receipt.feeVault),
        BigInt(safeCutoffNum),
        receipt.depositCutoffBlockHash,
        safePostAccounts
      );
      const sigValid = dimsOk && pqVerify(pkBytes, ethers.getBytes(commitHash), sigBytes);
      pqOk = sigValid;
      pqDetails = pqOk
        ? `ML-DSA-87 self-signed signature verified against embedded pubkey (pk=${pkBytes.length}B, sig=${sigBytes.length}B, digest=${commitHash.slice(0, 14)}...)`
        : `ML-DSA-87 verification failed (dimsOk=${dimsOk}, pkLen=${pkBytes.length}, sigLen=${sigBytes.length})`;
    }
  } catch (err: any) {
    pqDetails = `ML-DSA-87 check threw: ${err?.message ?? err}`;
  }
  checks.push({ name: "ML-DSA-87 Batch Signature (FIPS 204)", passed: pqOk, details: pqDetails });

  // 4. Optional 7-field V2 Merkle Withdrawal Proof
  if (receipt?.withdrawalProof) {
    const wp = receipt.withdrawalProof;
    let wdOk = false;
    let wdDetails = "";
    try {
      const expectedLeaf = computeWithdrawalLeaf(
        safeChainId,
        ethers.getAddress(receipt.settlerAddress),
        safeBatchId,
        wp.withdrawalIndex,
        ethers.getAddress(wp.recipient),
        ethers.getAddress(wp.asset),
        BigInt(wp.amountWei)
      );
      const leafMatch = expectedLeaf.toLowerCase() === String(wp.leafHash).toLowerCase();
      const tree = new WithdrawalTree(
        [
          {
            withdrawalIndex: wp.withdrawalIndex,
            recipient: wp.recipient,
            asset: wp.asset,
            amount: BigInt(wp.amountWei)
          }
        ],
        safeChainId,
        ethers.getAddress(receipt.settlerAddress),
        safeBatchId
      );
      const proofValid = tree.verifyProof(wp.leafHash, wp.merkleProof, receipt.withdrawalRoot);
      const daEntry = decodedDa?.withdrawals.find((w) => w.index === wp.withdrawalIndex);
      const daMatch = Boolean(
        daEntry &&
        ethers.getAddress(daEntry.recipient).toLowerCase() ===
        ethers.getAddress(wp.recipient).toLowerCase() &&
        ethers.getAddress(daEntry.asset).toLowerCase() === ethers.getAddress(wp.asset).toLowerCase() &&
        daEntry.amount === BigInt(wp.amountWei)
      );
      wdOk = leafMatch && proofValid && daMatch;
      wdDetails = wdOk
        ? `7-field V2 leaf, Merkle proof & embedded DA entry match withdrawalRoot (${receipt.withdrawalRoot.slice(0, 14)}...)`
        : `Withdrawal proof mismatch (leafMatch=${leafMatch}, proofValid=${proofValid}, daMatch=${daMatch})`;
    } catch (err: any) {
      wdDetails = `Withdrawal proof error: ${err?.message ?? err}`;
    }
    checks.push({ name: "V2 Merkle Withdrawal Proof", passed: wdOk, details: wdDetails });
  }

  const allPassed = checks.every((c) => c.passed);
  const safeSettler = ethers.isAddress(receipt?.settlerAddress)
    ? ethers.getAddress(receipt.settlerAddress)
    : String(receipt?.settlerAddress ?? "");

  return {
    valid: allPassed,
    mode: "OFFLINE",
    schemaVersion: String(receipt?.schemaVersion ?? ""),
    chainId: Number.isFinite(safeChainId) ? safeChainId : 0,
    settlerAddress: safeSettler,
    batchId: Number.isFinite(safeBatchId) ? safeBatchId : 0,
    summary: {
      classification: allPassed ? "SELF_SIGNED_OFFLINE_ONLY" : "INVALID",
      offlineConsistent: allPassed,
      l1Authenticated: null,
      daSource: "EMBEDDED_RECEIPT_DA_ONLY",
      targetSettlerAddress: safeSettler,
      snapshotBlockNumber: null,
      settleTxVerified: null,
      challengerFinalityState: "NOT_CHECKED",
      caveats: [
        "Offline mode checks internal consistency against the embedded ML-DSA-87 public key and embedded DA payload only.",
        "L1 settlement execution, settler state roots, 0x...0a02 PQC registration, challenge status, and CometBFT finality are NOT verified offline."
      ]
    },
    checks
  };
}

/**
 * Verifies a Portable Settlement Receipt offline AND cross-checks every commitment,
 * transaction calldata/event, V2 metadata mapping, sequencer key status on 0x...0a02,
 * challenge state, and challenge window against live L1 state.
 */
export async function verifySettlementReceiptOnChain(
  receipt: PortableSettlementReceipt,
  provider: ethers.Provider,
  opts: OnChainReceiptVerifyOptions = {}
): Promise<ReceiptVerificationReport> {
  const offline = verifySettlementReceiptOffline(receipt);
  const checks: ReceiptVerificationCheck[] = [...offline.checks];
  const caveats: string[] = [];

  let snapshotBlockNumber: number | null = null;
  let daSource: "EMBEDDED_RECEIPT_DA_ONLY" | "CROSS_CHECKED_WITH_L1_SETTLE_TX_CALLDATA" =
    "EMBEDDED_RECEIPT_DA_ONLY";
  let settleTxVerified = false;
  let challengerFinalityState: ReceiptChallengerFinalityState = "NOT_CHECKED";
  const targetSettler = ethers.isAddress(receipt?.settlerAddress)
    ? ethers.getAddress(receipt.settlerAddress)
    : String(receipt?.settlerAddress ?? "");

  if (!offline.valid && !ethers.isAddress(receipt?.settlerAddress)) {
    return {
      valid: false,
      mode: "ON_CHAIN",
      schemaVersion: offline.schemaVersion,
      chainId: offline.chainId,
      settlerAddress: targetSettler,
      batchId: offline.batchId,
      summary: {
        classification: "INVALID",
        offlineConsistent: false,
        l1Authenticated: false,
        daSource,
        targetSettlerAddress: targetSettler,
        snapshotBlockNumber: null,
        settleTxVerified: false,
        challengerFinalityState: "CHALLENGED_OR_INVALID",
        caveats: ["Invalid receipt schema/address prevented on-chain cross-checking."]
      },
      checks
    };
  }

  try {
    const net = await provider.getNetwork();
    const chainOk = Number(net.chainId) === Number(receipt.chainId);
    checks.push({
      name: "L1 Network Chain ID",
      passed: chainOk,
      details: chainOk
        ? `Connected chainId ${net.chainId} matches receipt`
        : `ChainId mismatch: RPC=${net.chainId}, receipt=${receipt.chainId}`
    });

    snapshotBlockNumber = await provider.getBlockNumber();
    const snapshotTag = snapshotBlockNumber;
    const callOverrides = { blockTag: snapshotTag };

    const [snapshotBlk, settlerCode] = await Promise.all([
      provider.getBlock(snapshotTag),
      provider.getCode(targetSettler, snapshotTag)
    ]);

    const expectedSettlerOk = opts.expectedSettlerAddress
      ? targetSettler.toLowerCase() === ethers.getAddress(opts.expectedSettlerAddress).toLowerCase()
      : true;
    const hasCode = typeof settlerCode === "string" && settlerCode !== "0x" && settlerCode.length > 2;
    const contractOk = expectedSettlerOk && hasCode;
    checks.push({
      name: "Target Settler Contract Code & Address",
      passed: contractOk,
      details: contractOk
        ? `Verified deployed contract bytecode at ${targetSettler} (snapshot block #${snapshotTag})`
        : `Target settler invalid (hasCode=${hasCode}, expectedMatch=${expectedSettlerOk}, address=${targetSettler})`
    });

    const settler = OreVeilSettler__factory.connect(targetSettler, provider);
    const pqcStatusContract = new ethers.Contract(PQC_STATUS_PRECOMPILE, PQC_STATUS_ABI, provider);

    const [
      onStateRoot,
      onPrevRoot,
      onWithdrawalRoot,
      onDataHash,
      onFeeVault,
      onCutoffBlock,
      onCutoffHash,
      onPostAccountCount,
      onTimestamp,
      onChallenged,
      onChallengeWindow,
      onSeqAddr,
      onSeqStatusBn,
      onSeqPubKey,
      pqcStatusRes,
      blk,
      settleTx,
      settleTxReceipt
    ] = await Promise.all([
      settler.batchStateRoots(receipt.batchId, callOverrides),
      settler.batchPrevStateRoots(receipt.batchId, callOverrides),
      settler.batchWithdrawalRoots(receipt.batchId, callOverrides),
      settler.batchDataHashes(receipt.batchId, callOverrides),
      settler.batchFeeVaults(receipt.batchId, callOverrides),
      settler.batchDepositCutoffBlocks(receipt.batchId, callOverrides),
      settler.batchDepositCutoffHashes(receipt.batchId, callOverrides),
      settler.batchPostAccountCounts(receipt.batchId, callOverrides),
      settler.batchTimestamps(receipt.batchId, callOverrides),
      settler.batchChallenged(receipt.batchId, callOverrides),
      settler.challengeWindow(callOverrides),
      settler.sequencerAddress(callOverrides),
      settler.sequencerStatus(callOverrides),
      settler.sequencerPublicKey(callOverrides),
      pqcStatusContract
        .pqcKeyStatus(receipt.sequencerAddress, callOverrides)
        .then((r: any) => ({ ok: true as const, value: r }))
        .catch((e: any) => ({ ok: false as const, error: e?.message ?? String(e) })),
      provider.getBlock(receipt.l1BlockNumber),
      provider.getTransaction(receipt.settleTxHash),
      provider.getTransactionReceipt(receipt.settleTxHash)
    ]);

    // 1. All 8 V2 batch storage commitments
    const rootsOk =
      onStateRoot.toLowerCase() === receipt.newStateRoot.toLowerCase() &&
      onPrevRoot.toLowerCase() === receipt.prevStateRoot.toLowerCase() &&
      onWithdrawalRoot.toLowerCase() === receipt.withdrawalRoot.toLowerCase() &&
      onDataHash.toLowerCase() === receipt.dataHash.toLowerCase() &&
      ethers.getAddress(onFeeVault).toLowerCase() === ethers.getAddress(receipt.feeVault).toLowerCase() &&
      Number(onCutoffBlock) === receipt.depositCutoffBlockNumber &&
      onCutoffHash.toLowerCase() === receipt.depositCutoffBlockHash.toLowerCase() &&
      Number(onPostAccountCount) === receipt.postAccountCount &&
      onStateRoot !== ethers.ZeroHash;
    checks.push({
      name: "L1 On-Chain Batch Commitments",
      passed: rootsOk,
      details: rootsOk
        ? `All 8 V2 batch storage slots match OreVeilSettler batch #${receipt.batchId} at snapshot #${snapshotTag}`
        : `On-chain V2 storage commitment mismatch for batch #${receipt.batchId}`
    });

    // 2. Settlement transaction + receipt + BatchSettled event parity
    let txReceiptOk = false;
    let txReceiptDetails = "";
    if (!settleTx || !settleTxReceipt) {
      txReceiptDetails = `Settlement transaction ${receipt.settleTxHash} or its receipt not found on L1`;
    } else {
      const toOk =
        Boolean(settleTx.to) && ethers.getAddress(settleTx.to!).toLowerCase() === targetSettler.toLowerCase();
      const statusOk = Number(settleTxReceipt.status) === 1;
      const blkNumOk = Number(settleTxReceipt.blockNumber) === receipt.l1BlockNumber;
      const blkHashOk = settleTxReceipt.blockHash.toLowerCase() === receipt.l1BlockHash.toLowerCase();

      let eventMatched = false;
      for (const log of settleTxReceipt.logs ?? []) {
        if (!log?.address || ethers.getAddress(log.address).toLowerCase() !== targetSettler.toLowerCase()) {
          continue;
        }
        try {
          const parsedLog = settler.interface.parseLog({
            topics: [...log.topics],
            data: log.data
          });
          if (
            parsedLog &&
            parsedLog.name === "BatchSettled" &&
            Number(parsedLog.args[0]) === receipt.batchId &&
            String(parsedLog.args[1]).toLowerCase() === receipt.prevStateRoot.toLowerCase() &&
            String(parsedLog.args[2]).toLowerCase() === receipt.newStateRoot.toLowerCase() &&
            String(parsedLog.args[3]).toLowerCase() === receipt.withdrawalRoot.toLowerCase() &&
            String(parsedLog.args[4]).toLowerCase() === receipt.dataHash.toLowerCase()
          ) {
            eventMatched = true;
            break;
          }
        } catch {
          // Ignore non-BatchSettled logs from settler contract
        }
      }

      txReceiptOk = toOk && statusOk && blkNumOk && blkHashOk && eventMatched;
      txReceiptDetails = txReceiptOk
        ? `Verified tx ${receipt.settleTxHash.slice(0, 14)}... status=1, target=${targetSettler}, block=#${settleTxReceipt.blockNumber}, and BatchSettled event`
        : `Settlement tx/receipt mismatch (toOk=${toOk}, statusOk=${statusOk}, blkNumOk=${blkNumOk}, blkHashOk=${blkHashOk}, eventMatched=${eventMatched})`;
    }
    checks.push({
      name: "L1 Settlement Transaction & Event",
      passed: txReceiptOk,
      details: txReceiptDetails
    });

    // 3. Calldata DA & signature cross-check against L1 transaction input
    let calldataOk = false;
    let calldataDetails = "";
    if (!settleTx) {
      calldataDetails = "Skipped L1 calldata check: settleBatch transaction missing";
    } else {
      try {
        const parsedTx = settler.interface.parseTransaction({
          data: settleTx.data,
          value: settleTx.value
        });
        if (!parsedTx || parsedTx.name !== "settleBatch") {
          calldataDetails = `Transaction ${receipt.settleTxHash} is not a settleBatch call`;
        } else {
          const [txBatchId, txPrev, txNew, txWRoot, txDaHex, txSigHex] = parsedTx.args;
          const daBytesMatch =
            ethers.hexlify(ethers.getBytes(txDaHex)).toLowerCase() ===
            ethers.hexlify(ethers.getBytes(receipt.daPayload)).toLowerCase();
          const sigBytesMatch =
            ethers.hexlify(ethers.getBytes(txSigHex)).toLowerCase() ===
            ethers.hexlify(ethers.getBytes(receipt.mlDsaSignature)).toLowerCase();
          const argsMatch =
            Number(txBatchId) === receipt.batchId &&
            String(txPrev).toLowerCase() === receipt.prevStateRoot.toLowerCase() &&
            String(txNew).toLowerCase() === receipt.newStateRoot.toLowerCase() &&
            String(txWRoot).toLowerCase() === receipt.withdrawalRoot.toLowerCase() &&
            daBytesMatch &&
            sigBytesMatch;
          calldataOk = argsMatch;
          if (calldataOk) {
            daSource = "CROSS_CHECKED_WITH_L1_SETTLE_TX_CALLDATA";
            settleTxVerified = txReceiptOk;
            calldataDetails = `Full daPayload (${ethers.getBytes(txDaHex).length}B) and ML-DSA-87 signature match L1 settleBatch calldata`;
          } else {
            calldataDetails = `L1 settleBatch calldata mismatch vs receipt (daMatch=${daBytesMatch}, sigMatch=${sigBytesMatch})`;
          }
        }
      } catch (err: any) {
        calldataDetails = `Failed to decode settleBatch calldata: ${err?.message ?? err}`;
      }
    }
    checks.push({
      name: "L1 Calldata DA & Signature Parity",
      passed: calldataOk,
      details: calldataDetails
    });

    // 4. Sequencer Identity, Status, Key Parity & 5. 0x...0a02 PQC Precompile Status
    //    Includes safe historical fallback (archival L1 state at receipt.l1BlockNumber + rotation/unbond log analysis)
    //    without weakening active checks or trusting self-signed pubkeys blindly.
    const seqAddrMatch =
      ethers.getAddress(onSeqAddr).toLowerCase() === ethers.getAddress(receipt.sequencerAddress).toLowerCase();
    const seqStatusNum = Number(onSeqStatusBn);
    const seqStatusLabel = SEQUENCER_STATUS_LABELS[seqStatusNum] ?? `UNKNOWN(${seqStatusNum})`;
    let seqStatusHealthy = seqStatusNum === 1 || seqStatusNum === 2; // ACTIVE or UNBONDING
    let pkOk =
      ethers.keccak256(ethers.getBytes(onSeqPubKey)).toLowerCase() ===
      receipt.sequencerPublicKeyHash.toLowerCase();

    let precompileOk = false;
    let precompileDetails = "";
    if (!pqcStatusRes.ok) {
      precompileDetails = `0x...0a02 pqcKeyStatus call failed: ${pqcStatusRes.error}`;
    } else {
      const [registered, algorithmId, precompilePubKey, possessionProven] = pqcStatusRes.value;
      const algoNum = Number(algorithmId);
      const precompilePkHash = ethers.keccak256(ethers.getBytes(precompilePubKey));
      const pkMatches = precompilePkHash.toLowerCase() === receipt.sequencerPublicKeyHash.toLowerCase();
      precompileOk = Boolean(registered) && algoNum === 1 && Boolean(possessionProven) && pkMatches;
      precompileDetails = precompileOk
        ? `0x...0a02 verified: registered=true, algorithmId=1 (ML-DSA-87), possessionProven=true, pubkeyHash=${precompilePkHash.slice(0, 14)}...`
        : `0x...0a02 verification failed (registered=${registered}, algorithmId=${algoNum}, possessionProven=${possessionProven}, pkMatch=${pkMatches})`;
    }

    let seqStatusDetails =
      seqAddrMatch && seqStatusHealthy
        ? `Sequencer ${ethers.getAddress(onSeqAddr)} matches receipt and holds status ${seqStatusLabel}`
        : `Sequencer mismatch or inactive/halted status (addrMatch=${seqAddrMatch}, onChain=${onSeqAddr}, status=${seqStatusLabel})`;
    let pkDetails = pkOk
      ? `On-chain sequencerPublicKey matches ${receipt.sequencerPublicKeyHash.slice(0, 14)}...`
      : `On-chain sequencerPublicKey differs from receipt`;

    const needsHistoricalCheck =
      seqAddrMatch &&
      seqStatusNum !== 0 &&
      seqStatusNum !== 4 && // Never forgive UNREGISTERED (0) or HALTED/slashed (4)
      (!seqStatusHealthy || !pkOk || !precompileOk) &&
      receipt.l1BlockNumber > 0;

    if (needsHistoricalCheck) {
      const histTag = { blockTag: receipt.l1BlockNumber };
      let archivalAttempted = false;
      try {
        const [histAddr, histStatusBn, histPubKey, histPqc] = await Promise.all([
          settler.sequencerAddress(histTag),
          settler.sequencerStatus(histTag),
          settler.sequencerPublicKey(histTag),
          pqcStatusContract.pqcKeyStatus(receipt.sequencerAddress, histTag)
        ]);
        archivalAttempted = true;
        const histStatusNum = Number(histStatusBn);
        const histStatusLabel = SEQUENCER_STATUS_LABELS[histStatusNum] ?? `UNKNOWN(${histStatusNum})`;
        const histAddrOk =
          ethers.getAddress(histAddr).toLowerCase() === ethers.getAddress(receipt.sequencerAddress).toLowerCase();
        const histPkOk =
          ethers.keccak256(ethers.getBytes(histPubKey)).toLowerCase() ===
          receipt.sequencerPublicKeyHash.toLowerCase();
        const [hReg, hAlgo, hPqcPk, hPop] = histPqc;
        const hPqcPkHash = ethers.keccak256(ethers.getBytes(hPqcPk));
        const histPrecompileOk =
          Boolean(hReg) &&
          Number(hAlgo) === 1 &&
          Boolean(hPop) &&
          hPqcPkHash.toLowerCase() === receipt.sequencerPublicKeyHash.toLowerCase();

        if (histAddrOk && (histStatusNum === 1 || histStatusNum === 2) && histPkOk && histPrecompileOk) {
          seqStatusHealthy = true;
          pkOk = true;
          precompileOk = true;
          seqStatusDetails = `Sequencer status is currently ${seqStatusLabel}; archival L1 state at settlement block #${receipt.l1BlockNumber} verified active status=${histStatusLabel}`;
          pkDetails = `Archival sequencerPublicKey at block #${receipt.l1BlockNumber} matches ${receipt.sequencerPublicKeyHash.slice(0, 14)}... (since rotated/unbonded)`;
          precompileDetails = `0x...0a02 verified via archival state at block #${receipt.l1BlockNumber} (pubkeyHash=${hPqcPkHash.slice(0, 14)}...)`;
          caveats.push(
            `Sequencer key or bond status changed after batch #${receipt.batchId}; verified via archival L1 state at settlement block #${receipt.l1BlockNumber}.`
          );
        } else {
          pkDetails = `Historical mismatch even at archival block #${receipt.l1BlockNumber} (histStatus=${histStatusLabel}, histPkOk=${histPkOk}, hist0a02=${histPrecompileOk})`;
        }
      } catch {
        // RPC does not expose historical archival state at receipt.l1BlockNumber; inspect rotation/unbond events post-batch
      }

      if (!archivalAttempted && (!pkOk || !seqStatusHealthy)) {
        try {
          const fromBlk = receipt.l1BlockNumber + 1;
          const rotTopic = settler.interface.getEvent("KeyRotationActivated")!.topicHash;
          const unbondTopic = settler.interface.getEvent("SequencerUnbondingInitiated")!.topicHash;
          const [rotLogs, unbondLogs] = await Promise.all([
            provider.getLogs({
              address: targetSettler,
              fromBlock: fromBlk,
              toBlock: snapshotTag,
              topics: [rotTopic]
            }),
            provider.getLogs({
              address: targetSettler,
              fromBlock: fromBlk,
              toBlock: snapshotTag,
              topics: [unbondTopic]
            })
          ]);
          if (rotLogs.length > 0 || unbondLogs.length > 0) {
            const note = `HISTORICAL_ROTATED_OR_UNBONDED_UNVERIFIED_ARCHIVAL: settler emitted ${rotLogs.length} KeyRotationActivated and ${unbondLogs.length} SequencerUnbondingInitiated event(s) after block #${receipt.l1BlockNumber}, and RPC lacks archival state to re-verify historical key binding.`;
            if (!pkOk) pkDetails = note;
            if (!seqStatusHealthy) seqStatusDetails = note;
            caveats.push(note);
          }
        } catch {
          // Ignore log scan failures on restricted RPCs; checks remain failed-closed
        }
      }
    }

    checks.push({
      name: "L1 Sequencer Identity & Status",
      passed: seqAddrMatch && seqStatusHealthy,
      details: seqStatusDetails
    });
    checks.push({
      name: "L1 Sequencer Public Key Parity",
      passed: pkOk,
      details: pkDetails
    });
    checks.push({
      name: "QoreChain 0x0a02 PQC Registration & PoP",
      passed: precompileOk,
      details: precompileDetails
    });

    // 6. Challenge status & challenge window (fail-closed if snapshotBlk timestamp is missing)
    const timestampNum = Number(onTimestamp);
    const challengeWindowNum = Number(onChallengeWindow);
    const challenged = Boolean(onChallenged);
    const notChallengedOk = !challenged && timestampNum > 0;
    const windowMatchesReceipt = challengeWindowNum === receipt.challengeWindowSeconds;
    const snapshotTs = snapshotBlk ? Number(snapshotBlk.timestamp) : 0;
    const snapshotMissing = !snapshotBlk || !Number.isFinite(snapshotTs) || snapshotTs <= 0;
    const unlockTimestamp = timestampNum + challengeWindowNum;

    if (!notChallengedOk) {
      challengerFinalityState = "CHALLENGED_OR_INVALID";
    } else if (snapshotMissing) {
      challengerFinalityState = "NOT_CHECKED";
      caveats.push(
        "Snapshot block timestamp unavailable from L1 RPC; cannot verify whether the EVM challenge window has elapsed."
      );
    } else if (snapshotTs < unlockTimestamp) {
      challengerFinalityState = "CHALLENGE_WINDOW_ACTIVE";
      caveats.push(
        `Challenge window is still ACTIVE until L1 timestamp ${unlockTimestamp} (current snapshot timestamp ${snapshotTs}); batch can still be challenged.`
      );
    } else {
      challengerFinalityState = "CHALLENGE_WINDOW_ELAPSED_ON_EVM_UNPROVEN_COMET_FINALITY";
      caveats.push(
        "Challenge window elapsed according to L1 EVM block timestamps, which alone does NOT prove CometBFT consensus finality without Watchtower light-client commit verification."
      );
    }

    checks.push({
      name: "L1 Batch Challenge Status & Window",
      passed: notChallengedOk && windowMatchesReceipt && !snapshotMissing,
      details: !notChallengedOk
        ? `Batch challenged or unsettled (challenged=${challenged}, timestamp=${timestampNum}, challengeWindow=${challengeWindowNum}s)`
        : snapshotMissing
          ? `Snapshot block timestamp missing from L1 RPC (block=#${snapshotBlockNumber})`
          : `batchChallenged=false, settledAt=${timestampNum}, challengeWindow=${challengeWindowNum}s, state=${challengerFinalityState}`
    });

    // 7. Block Hash Anchor
    const blkOk = Boolean(blk?.hash && blk.hash.toLowerCase() === receipt.l1BlockHash.toLowerCase());
    checks.push({
      name: "L1 Block Hash Anchor",
      passed: blkOk,
      details: blkOk
        ? `Block #${receipt.l1BlockNumber} hash matches ${receipt.l1BlockHash.slice(0, 14)}...`
        : `Block #${receipt.l1BlockNumber} hash mismatch (RPC=${blk?.hash ?? "null"})`
    });

    // 8. Executed Withdrawal Check (strict WithdrawalExecuted log parsing if withdrawalProof present)
    if (receipt.withdrawalProof) {
      const wp = receipt.withdrawalProof;
      const executed = Boolean(await settler.executedWithdrawals(wp.leafHash, callOverrides));
      let wdStatusOk = true;
      let wdDetails = `executedWithdrawals[${wp.leafHash.slice(0, 14)}...] = ${executed}`;
      if (wp.withdrawalTxHash) {
        const wdRcpt = await provider.getTransactionReceipt(wp.withdrawalTxHash);
        const wdBaseOk =
          Boolean(wdRcpt) &&
          Number(wdRcpt!.status) === 1 &&
          Boolean(wdRcpt!.to) &&
          ethers.getAddress(wdRcpt!.to!).toLowerCase() === targetSettler.toLowerCase() &&
          (wp.withdrawalBlockNumber === undefined ||
            Number(wdRcpt!.blockNumber) === wp.withdrawalBlockNumber);

        let wdEventMatched = false;
        if (wdBaseOk) {
          for (const log of wdRcpt!.logs ?? []) {
            if (!log?.address || ethers.getAddress(log.address).toLowerCase() !== targetSettler.toLowerCase()) {
              continue;
            }
            try {
              const parsedWd = settler.interface.parseLog({
                topics: [...log.topics],
                data: log.data
              });
              if (
                parsedWd &&
                parsedWd.name === "WithdrawalExecuted" &&
                Number(parsedWd.args[0]) === receipt.batchId &&
                Number(parsedWd.args[1]) === wp.withdrawalIndex &&
                ethers.getAddress(parsedWd.args[2]).toLowerCase() === ethers.getAddress(wp.recipient).toLowerCase() &&
                ethers.getAddress(parsedWd.args[3]).toLowerCase() === ethers.getAddress(wp.asset).toLowerCase() &&
                BigInt(parsedWd.args[4]).toString(10) === BigInt(wp.amountWei).toString(10)
              ) {
                wdEventMatched = true;
                break;
              }
            } catch {
              // Ignore non-WithdrawalExecuted logs
            }
          }
        }

        if (!wdBaseOk || !wdEventMatched || !executed) {
          wdStatusOk = false;
          wdDetails = !wdRcpt
            ? `Withdrawal receipt missing for withdrawalTxHash ${wp.withdrawalTxHash}`
            : !wdBaseOk
              ? `Withdrawal tx receipt invalid (status=${wdRcpt.status}, to=${wdRcpt.to}, block=${wdRcpt.blockNumber})`
              : !wdEventMatched
                ? `Withdrawal tx ${wp.withdrawalTxHash} lacks matching WithdrawalExecuted(batch=${receipt.batchId}, index=${wp.withdrawalIndex}) log on ${targetSettler}`
                : `Withdrawal tx matched log, but executedWithdrawals[${wp.leafHash.slice(0, 14)}...] is false`;
        } else {
          wdDetails = `${wdDetails}; verified WithdrawalExecuted log in tx ${wp.withdrawalTxHash.slice(0, 14)}... block=#${wdRcpt!.blockNumber}`;
        }
      }
      checks.push({
        name: "L1 Withdrawal Execution Status",
        passed: wdStatusOk,
        details: wdDetails
      });
    }
  } catch (err: any) {
    checks.push({
      name: "L1 RPC Cross-Check",
      passed: false,
      details: `RPC verification failed: ${err?.message ?? err}`
    });
  }

  const allValid = checks.every((c) => c.passed);
  const snapshotCheckFailed = checks.some(
    (c) => c.name === "L1 Batch Challenge Status & Window" && !c.passed && challengerFinalityState === "NOT_CHECKED"
  );
  if (!allValid && challengerFinalityState === "NOT_CHECKED" && !snapshotCheckFailed) {
    challengerFinalityState = "CHALLENGED_OR_INVALID";
  }

  return {
    valid: allValid,
    mode: "ON_CHAIN",
    schemaVersion: String(receipt?.schemaVersion ?? ""),
    chainId: Number(receipt?.chainId ?? 0),
    settlerAddress: targetSettler,
    batchId: Number(receipt?.batchId ?? 0),
    summary: {
      classification: allValid ? "L1_AUTHENTICATED" : "INVALID",
      offlineConsistent: offline.valid,
      l1Authenticated: allValid,
      daSource,
      targetSettlerAddress: targetSettler,
      snapshotBlockNumber,
      settleTxVerified,
      challengerFinalityState,
      caveats
    },
    checks
  };
}
