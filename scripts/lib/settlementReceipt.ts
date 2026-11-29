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

export interface ReceiptVerificationReport {
  valid: boolean;
  mode: "OFFLINE" | "ON_CHAIN";
  schemaVersion: string;
  chainId: number;
  settlerAddress: string;
  batchId: number;
  checks: ReceiptVerificationCheck[];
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
 */
export function verifySettlementReceiptOffline(
  receipt: PortableSettlementReceipt
): ReceiptVerificationReport {
  const checks: ReceiptVerificationCheck[] = [];

  // 1. Schema version
  const schemaOk = receipt.schemaVersion === SETTLEMENT_RECEIPT_SCHEMA;
  checks.push({
    name: "Schema Version",
    passed: schemaOk,
    details: schemaOk
      ? `Matches ${SETTLEMENT_RECEIPT_SCHEMA}`
      : `Unexpected schemaVersion "${receipt.schemaVersion}"`
  });

  // 2. DA payload hash & canonical V2 decode
  let daOk = false;
  let daDetails = "";
  let decodedDa: ReturnType<typeof decodeBatchDA> | null = null;
  try {
    const daBytes = ethers.getBytes(receipt.daPayload);
    const computedHash = ethers.keccak256(daBytes);
    const hashMatch = computedHash.toLowerCase() === receipt.dataHash.toLowerCase();
    decodedDa = decodeBatchDA(daBytes);
    const headerMatch =
      decodedDa.version === CANONICAL_DA_VERSION &&
      Number(decodedDa.batchId) === receipt.batchId &&
      ethers.getAddress(decodedDa.feeVault!).toLowerCase() === ethers.getAddress(receipt.feeVault).toLowerCase() &&
      Number(decodedDa.depositCutoffBlockNumber ?? 0n) === receipt.depositCutoffBlockNumber &&
      (decodedDa.depositCutoffBlockHash ?? ethers.ZeroHash).toLowerCase() ===
        receipt.depositCutoffBlockHash.toLowerCase() &&
      (decodedDa.postAccountCount ?? 0) === receipt.postAccountCount;
    daOk = hashMatch && headerMatch;
    daDetails = daOk
      ? `Canonical V2 DA (${daBytes.length}B), dataHash=${computedHash.slice(0, 14)}...`
      : `DA mismatch (hashMatch=${hashMatch}, headerMatch=${headerMatch})`;
  } catch (err: any) {
    daDetails = `DA decode error: ${err?.message ?? err}`;
  }
  checks.push({ name: "Canonical V2 DA & Hash", passed: daOk, details: daDetails });

  // 3. ML-DSA-87 public key & signature dimensions + pqVerify
  let pqOk = false;
  let pqDetails = "";
  try {
    const pkBytes = ethers.getBytes(receipt.sequencerPublicKey);
    const sigBytes = ethers.getBytes(receipt.mlDsaSignature);
    const pkHash = ethers.keccak256(pkBytes);
    const dimsOk =
      pkBytes.length === ML_DSA_87_PUBLIC_KEY_LENGTH &&
      sigBytes.length === ML_DSA_87_SIGNATURE_LENGTH &&
      pkHash.toLowerCase() === receipt.sequencerPublicKeyHash.toLowerCase();

    const commitHash = BatchSequencer.computeCommitmentHash(
      receipt.chainId,
      receipt.settlerAddress,
      receipt.batchId,
      receipt.prevStateRoot,
      receipt.newStateRoot,
      receipt.withdrawalRoot,
      receipt.dataHash,
      receipt.feeVault,
      BigInt(receipt.depositCutoffBlockNumber),
      receipt.depositCutoffBlockHash,
      receipt.postAccountCount
    );
    const sigValid = dimsOk && pqVerify(pkBytes, ethers.getBytes(commitHash), sigBytes);
    pqOk = sigValid;
    pqDetails = pqOk
      ? `ML-DSA-87 verified (pk=${pkBytes.length}B, sig=${sigBytes.length}B, digest=${commitHash.slice(0, 14)}...)`
      : `ML-DSA-87 verification failed (dimsOk=${dimsOk}, pkLen=${pkBytes.length}, sigLen=${sigBytes.length})`;
  } catch (err: any) {
    pqDetails = `ML-DSA-87 check threw: ${err?.message ?? err}`;
  }
  checks.push({ name: "ML-DSA-87 Batch Signature (FIPS 204)", passed: pqOk, details: pqDetails });

  // 4. Optional 7-field V2 Merkle Withdrawal Proof
  if (receipt.withdrawalProof) {
    const wp = receipt.withdrawalProof;
    let wdOk = false;
    let wdDetails = "";
    try {
      const expectedLeaf = computeWithdrawalLeaf(
        receipt.chainId,
        receipt.settlerAddress,
        receipt.batchId,
        wp.withdrawalIndex,
        wp.recipient,
        wp.asset,
        BigInt(wp.amountWei)
      );
      const leafMatch = expectedLeaf.toLowerCase() === wp.leafHash.toLowerCase();
      const tree = new WithdrawalTree(
        [
          {
            withdrawalIndex: wp.withdrawalIndex,
            recipient: wp.recipient,
            asset: wp.asset,
            amount: BigInt(wp.amountWei)
          }
        ],
        receipt.chainId,
        receipt.settlerAddress,
        receipt.batchId
      );
      const proofValid = tree.verifyProof(wp.leafHash, wp.merkleProof, receipt.withdrawalRoot);
      const daEntry = decodedDa?.withdrawals.find((w) => w.index === wp.withdrawalIndex);
      const daMatch = Boolean(
        daEntry &&
          ethers.getAddress(daEntry.recipient).toLowerCase() === ethers.getAddress(wp.recipient).toLowerCase() &&
          ethers.getAddress(daEntry.asset).toLowerCase() === ethers.getAddress(wp.asset).toLowerCase() &&
          daEntry.amount === BigInt(wp.amountWei)
      );
      wdOk = leafMatch && proofValid && daMatch;
      wdDetails = wdOk
        ? `7-field V2 leaf, Merkle proof & decoded DA entry match withdrawalRoot (${receipt.withdrawalRoot.slice(0, 14)}...)`
        : `Withdrawal proof mismatch (leafMatch=${leafMatch}, proofValid=${proofValid}, daMatch=${daMatch})`;
    } catch (err: any) {
      wdDetails = `Withdrawal proof error: ${err?.message ?? err}`;
    }
    checks.push({ name: "V2 Merkle Withdrawal Proof", passed: wdOk, details: wdDetails });
  }

  return {
    valid: checks.every((c) => c.passed),
    mode: "OFFLINE",
    schemaVersion: receipt.schemaVersion,
    chainId: receipt.chainId,
    settlerAddress: receipt.settlerAddress,
    batchId: receipt.batchId,
    checks
  };
}

/**
 * Verifies a Portable Settlement Receipt offline AND cross-checks every commitment against live L1 state.
 */
export async function verifySettlementReceiptOnChain(
  receipt: PortableSettlementReceipt,
  provider: ethers.Provider
): Promise<ReceiptVerificationReport> {
  const offline = verifySettlementReceiptOffline(receipt);
  const checks: ReceiptVerificationCheck[] = [...offline.checks];

  try {
    const net = await provider.getNetwork();
    const chainOk = Number(net.chainId) === receipt.chainId;
    checks.push({
      name: "L1 Network Chain ID",
      passed: chainOk,
      details: chainOk
        ? `Connected chainId ${net.chainId} matches receipt`
        : `ChainId mismatch: RPC=${net.chainId}, receipt=${receipt.chainId}`
    });

    const settler = OreVeilSettler__factory.connect(receipt.settlerAddress, provider);
    const [onStateRoot, onPrevRoot, onWithdrawalRoot, onDataHash, onSeqPubKey, blk] = await Promise.all([
      settler.batchStateRoots(receipt.batchId),
      settler.batchPrevStateRoots(receipt.batchId),
      settler.batchWithdrawalRoots(receipt.batchId),
      settler.batchDataHashes(receipt.batchId),
      settler.sequencerPublicKey(),
      provider.getBlock(receipt.l1BlockNumber)
    ]);

    const rootsOk =
      onStateRoot.toLowerCase() === receipt.newStateRoot.toLowerCase() &&
      onPrevRoot.toLowerCase() === receipt.prevStateRoot.toLowerCase() &&
      onWithdrawalRoot.toLowerCase() === receipt.withdrawalRoot.toLowerCase() &&
      onDataHash.toLowerCase() === receipt.dataHash.toLowerCase();
    checks.push({
      name: "L1 On-Chain Batch Commitments",
      passed: rootsOk,
      details: rootsOk
        ? `All 4 on-chain roots/hashes match OreVeilSettler batch #${receipt.batchId}`
        : `On-chain root mismatch for batch #${receipt.batchId}`
    });

    const pkOk =
      ethers.keccak256(ethers.getBytes(onSeqPubKey)).toLowerCase() ===
      receipt.sequencerPublicKeyHash.toLowerCase();
    checks.push({
      name: "L1 Sequencer Public Key Parity",
      passed: pkOk,
      details: pkOk
        ? `On-chain sequencerPublicKey matches ${receipt.sequencerPublicKeyHash.slice(0, 14)}...`
        : `On-chain sequencerPublicKey differs from receipt`
    });

    const blkOk = Boolean(blk?.hash && blk.hash.toLowerCase() === receipt.l1BlockHash.toLowerCase());
    checks.push({
      name: "L1 Block Hash Anchor",
      passed: blkOk,
      details: blkOk
        ? `Block #${receipt.l1BlockNumber} hash matches ${receipt.l1BlockHash.slice(0, 14)}...`
        : `Block #${receipt.l1BlockNumber} hash mismatch (RPC=${blk?.hash ?? "null"})`
    });

    if (receipt.withdrawalProof) {
      const executed = await settler.executedWithdrawals(receipt.withdrawalProof.leafHash);
      checks.push({
        name: "L1 Withdrawal Execution Status",
        passed: true,
        details: `executedWithdrawals[${receipt.withdrawalProof.leafHash.slice(0, 14)}...] = ${executed}`
      });
    }
  } catch (err: any) {
    checks.push({
      name: "L1 RPC Cross-Check",
      passed: false,
      details: `RPC verification failed: ${err?.message ?? err}`
    });
  }

  return {
    valid: checks.every((c) => c.passed),
    mode: "ON_CHAIN",
    schemaVersion: receipt.schemaVersion,
    chainId: receipt.chainId,
    settlerAddress: receipt.settlerAddress,
    batchId: receipt.batchId,
    checks
  };
}
