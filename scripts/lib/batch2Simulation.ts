import * as crypto from "crypto";
import * as fs from "fs";
import * as path from "path";
import { ethers } from "ethers";
import {
  ML_DSA_87_PUBLIC_KEY_LENGTH,
  ML_DSA_87_SECRET_KEY_LENGTH,
  ML_DSA_87_SIGNATURE_LENGTH,
  pqKeyFromSeed,
  pqSign,
  pqVerify
} from "@qorechain/qoresign";
import { AccountLedger } from "../../sequencer/matchingEngine";
import { decodeBatchDA } from "../../sequencer/batchEncoding";
import { BatchSequencer, DIANA_CHAIN_ID } from "../../sequencer/batchSequencer";
import {
  DEFAULT_SETTLER_V2_ADDRESS,
  DEFAULT_V2_FEE_VAULT,
  OffchainRollupPipeline
} from "./offchainPipeline";
import {
  PortableSettlementReceipt,
  verifySettlementReceiptOffline
} from "./settlementReceipt";
import { WithdrawalTree } from "./withdrawalTreePipeline";
import { OreVeilWatchtower } from "../../watchtower/watcher";

export const BATCH_1_VERIFIED_STATE = {
  chainId: DIANA_CHAIN_ID,
  settlerAddress: DEFAULT_SETTLER_V2_ADDRESS,
  batchId: 1,
  stateRoot: "0x54cd92d56bfdcddc1d225dfbe20026368ca47d92ba91ac4a7ba49388f926e41e",
  withdrawalRoot: "0x738723376291e546fb9663f3bda6c0580ddd3ba9c4e11ff2ffb25fb25015b38d",
  dataHash: "0xf309739625c4ed881686186f25324f0ae612551676dff842a20e944e2068f117",
  depositCutoffBlockNumber: 10862718,
  depositCutoffBlockHash: "0x677820bb3b970caaff3bda5f45ae2846c244e28fde3a280d6ed2d85e019999b7",
  ownerAddress: DEFAULT_V2_FEE_VAULT,
  ownerRemainingNativeWei: ethers.parseEther("0.01"),
  registeredV2PubKeyHash: "0x4be854456127617ce58f5e3e4bc532f2a8bc9aacf74942f817cec95c790e6629"
} as const;

export interface VerifiedV2SigningKey {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  publicKeyHash: string;
  sourceLabel: string;
}

/**
 * Resolves and cryptographically verifies the V2 ML-DSA-87 signing keypair against
 * the registered on-chain V2 public key hash without ever exposing secret material.
 */
export function resolveAndVerifyV2SigningKey(options?: {
  dsaKeyPath?: string;
  expectedPublicKeyHash?: string;
  deploymentsDir?: string;
}): VerifiedV2SigningKey {
  const deploymentsDir = options?.deploymentsDir ?? path.join(process.cwd(), "deployments");
  const expectedHash = (
    options?.expectedPublicKeyHash ?? BATCH_1_VERIFIED_STATE.registeredV2PubKeyHash
  ).toLowerCase();

  const candidatePath =
    options?.dsaKeyPath?.trim() ||
    process.env.OREVEIL_SEQUENCER_KEY_PATH?.trim() ||
    path.join(deploymentsDir, "account-pqc-key.json");

  if (!fs.existsSync(candidatePath)) {
    throw new Error(`V2_KEY_MISSING: ML-DSA-87 keyfile not found at ${candidatePath}`);
  }

  const baseName = path.basename(candidatePath).toLowerCase();
  if (baseName === "sequencer-key.json") {
    throw new Error(
      "V2_KEY_REJECTED_V1: historical deployments/sequencer-key.json belongs to V1 and cannot sign V2 batches"
    );
  }
  if (baseName.includes("kem")) {
    throw new Error(
      `V2_KEY_REJECTED_KEM: ${baseName} is an ML-KEM key, not an ML-DSA-87 signing key`
    );
  }

  let parsed: { publicKey?: string; secretKey?: string };
  try {
    parsed = JSON.parse(fs.readFileSync(candidatePath, "utf8")) as {
      publicKey?: string;
      secretKey?: string;
    };
  } catch (err: any) {
    throw new Error(`V2_KEY_MALFORMED: failed to parse keyfile: ${err?.message ?? err}`);
  }

  if (!parsed.publicKey || !parsed.secretKey) {
    throw new Error("V2_KEY_MALFORMED: keyfile must contain publicKey and secretKey");
  }

  const pubBytes = ethers.getBytes(
    parsed.publicKey.startsWith("0x") ? parsed.publicKey : `0x${parsed.publicKey}`
  );
  const secBytes = ethers.getBytes(
    parsed.secretKey.startsWith("0x") ? parsed.secretKey : `0x${parsed.secretKey}`
  );

  if (pubBytes.length !== ML_DSA_87_PUBLIC_KEY_LENGTH) {
    throw new Error(
      `V2_KEY_INVALID_ALGORITHM: expected ${ML_DSA_87_PUBLIC_KEY_LENGTH}-byte ML-DSA-87 public key, got ${pubBytes.length}`
    );
  }
  if (secBytes.length !== ML_DSA_87_SECRET_KEY_LENGTH) {
    throw new Error(
      `V2_KEY_INVALID_SECRET_LENGTH: expected ${ML_DSA_87_SECRET_KEY_LENGTH}-byte ML-DSA-87 secret key, got ${secBytes.length}`
    );
  }

  const derivedHash = ethers.keccak256(pubBytes).toLowerCase();
  const derivedBytes = ethers.getBytes(derivedHash);
  const expectedBytes = ethers.getBytes(expectedHash);
  if (!crypto.timingSafeEqual(derivedBytes, expectedBytes)) {
    throw new Error(
      `V2_KEY_HASH_MISMATCH: derived public key hash ${derivedHash} does not match registered V2 hash ${expectedHash}`
    );
  }

  const selfTestDigest = ethers.getBytes(
    ethers.keccak256(ethers.toUtf8Bytes("OREVEIL_V2_KEY_OFFLINE_SELF_TEST"))
  );
  const testSig = pqSign(secBytes, selfTestDigest);
  if (testSig.length !== ML_DSA_87_SIGNATURE_LENGTH || !pqVerify(pubBytes, selfTestDigest, testSig)) {
    throw new Error("V2_KEY_SELF_TEST_FAILED: offline ML-DSA-87 sign/verify check failed");
  }

  return {
    publicKey: pubBytes,
    secretKey: secBytes,
    publicKeyHash: derivedHash,
    sourceLabel: path.basename(candidatePath)
  };
}

/**
 * Hydrates an isolated AccountLedger from the verified post-Batch-1 Diana state
 * and asserts exact state-root equality against Batch 1's on-chain root.
 */
export function hydratePostBatch1Ledger(options?: {
  ownerAddress?: string;
  ownerNativeBalanceWei?: bigint;
  expectedBatch1StateRoot?: string;
}): AccountLedger {
  const owner = ethers.getAddress(options?.ownerAddress ?? BATCH_1_VERIFIED_STATE.ownerAddress);
  const balance = options?.ownerNativeBalanceWei ?? BATCH_1_VERIFIED_STATE.ownerRemainingNativeWei;
  const expectedRoot = (
    options?.expectedBatch1StateRoot ?? BATCH_1_VERIFIED_STATE.stateRoot
  ).toLowerCase();

  const ledger = new AccountLedger();
  if (balance > 0n) {
    ledger.credit(owner, ethers.ZeroAddress, balance);
  }

  const actualRoot = ledger.computeStateRoot("V2_ACTIVE").toLowerCase();
  if (actualRoot !== expectedRoot) {
    throw new Error(
      `BATCH1_HYDRATION_MISMATCH: hydrated root ${actualRoot} != verified Batch 1 root ${expectedRoot}`
    );
  }
  return ledger;
}

export interface Batch2SimulationResult {
  simulationMode: "ISOLATED_SIMULATION";
  signingKeyVerified: boolean;
  signingKeyHash: string;
  batchId: number;
  prevStateRoot: string;
  newStateRoot: string;
  withdrawalRoot: string;
  dataHash: string;
  daPayloadLengthBytes: number;
  signatureLengthBytes: number;
  signatureVerifiedLocally: boolean;
  offlineReceiptValid: boolean;
  watchtowerVerified: boolean;
  watchtowerIntegrityStatus: string;
  watchtowerLatestBatchId: number;
  watchtowerStateRoot: string;
  watchtowerFraudAlerts: number;
  clearedVolumeWei: string;
  clearingPrice: string;
  postBatch2OwnerNativeWei: string;
  postBatch2CounterpartyNativeWei: string;
  receipt: PortableSettlementReceipt;
}

/**
 * Executes a complete isolated Batch 2 simulation starting from the verified post-Batch-1
 * state, verifying ML-DSA-87 signing, V2 DA encoding, offline receipt verification, and
 * independent Watchtower replay in a disposable in-memory SQLite database.
 */
export async function runIsolatedBatch2Simulation(options?: {
  dsaKeyPath?: string;
  kemKeyPath?: string;
  expectedPublicKeyHash?: string;
  batchId?: number;
  expectedPrevStateRoot?: string;
  overrideLedger?: AccountLedger;
  emptyOrders?: boolean;
}): Promise<Batch2SimulationResult> {
  const keyInfo = resolveAndVerifyV2SigningKey({
    dsaKeyPath: options?.dsaKeyPath,
    expectedPublicKeyHash: options?.expectedPublicKeyHash
  });
  const batchId = options?.batchId ?? 2;
  if (batchId !== 2) {
    throw new Error(`BATCH2_SIMULATION_INVALID_ID: expected batchId 2, got ${batchId}`);
  }

  const ledger = options?.overrideLedger ?? hydratePostBatch1Ledger();
  const prevStateRoot = ledger.computeStateRoot("V2_ACTIVE").toLowerCase();
  const expectedPrev = (
    options?.expectedPrevStateRoot ?? BATCH_1_VERIFIED_STATE.stateRoot
  ).toLowerCase();
  if (prevStateRoot !== expectedPrev) {
    throw new Error(
      `BATCH2_PREV_ROOT_MISMATCH: expected prevStateRoot ${expectedPrev}, got ${prevStateRoot}`
    );
  }

  const pipeline = new OffchainRollupPipeline({
    chainId: DIANA_CHAIN_ID,
    settlerAddress: BATCH_1_VERIFIED_STATE.settlerAddress,
    dsaKeypair: { publicKey: keyInfo.publicKey, secretKey: keyInfo.secretKey },
    sequencerKemKeyPath: options?.kemKeyPath,
    initialLedger: ledger
  });

  // Deterministic isolated counterparty ("bob") and isolated post-Batch-1 quote token
  const bob = OffchainRollupPipeline.createDeterministicTrader("batch2-sim-bob");
  const simQuoteToken = "0x0000000000000000000000000000000000000002";
  const simulatedCutoffBlock = 10863500;
  const simulatedCutoffHash = ethers.keccak256(
    ethers.toUtf8Bytes("ISOLATED_SIMULATION_CUTOFF_10863500")
  );
  const simulatedCurrentBlock = 10863510;
  const expiryBlock = simulatedCurrentBlock + 500;

  // Counterparty simulated L1 deposit (isolated simulation only, not live Diana)
  const simulatedDeposits = [
    {
      trader: bob.address,
      asset: simQuoteToken,
      amount: 10_000_000n // 10.000000 6-decimal quote units
    }
  ];

  // Owner (0x7DE7...) holds 0.01 QOR from Batch 1; sells 0.004 QOR to Bob and withdraws 0.002 QOR
  const ownerDsa = pqKeyFromSeed(
    ethers.getBytes(ethers.keccak256(ethers.toUtf8Bytes("batch2-sim-owner-mldsa")))
  );
  const bobDsa = pqKeyFromSeed(
    ethers.getBytes(ethers.keccak256(ethers.toUtf8Bytes("batch2-sim-bob-mldsa")))
  );
  const traderDsaKeypairs = new Map([
    [BATCH_1_VERIFIED_STATE.ownerAddress.toLowerCase(), ownerDsa],
    [bob.address.toLowerCase(), bobDsa]
  ]);

  const orders = options?.emptyOrders
    ? []
    : [
        {
          trader: BATCH_1_VERIFIED_STATE.ownerAddress,
          baseToken: ethers.ZeroAddress,
          quoteToken: simQuoteToken,
          side: "SELL" as const,
          isBuy: false,
          amount: ethers.parseEther("0.004"),
          limitPrice: ethers.parseEther("2000"),
          orderNonce: 1,
          expiryBlock
        },
        {
          trader: bob.address,
          baseToken: ethers.ZeroAddress,
          quoteToken: simQuoteToken,
          side: "BUY" as const,
          isBuy: true,
          amount: ethers.parseEther("0.004"),
          limitPrice: ethers.parseEther("2000"),
          orderNonce: 1,
          expiryBlock
        }
      ];

  const withdrawals = [
    {
      index: 0,
      recipient: BATCH_1_VERIFIED_STATE.ownerAddress,
      asset: ethers.ZeroAddress,
      amount: ethers.parseEther("0.002")
    }
  ];

  const tokenDecimals = new Map<string, number>([
    [ethers.ZeroAddress.toLowerCase(), 18],
    [simQuoteToken.toLowerCase(), 6]
  ]);

  const batchResult = await pipeline.processBatch({
    batchId: 2,
    epochId: 2,
    chainId: DIANA_CHAIN_ID,
    settlerAddress: BATCH_1_VERIFIED_STATE.settlerAddress,
    currentL1BlockNumber: simulatedCurrentBlock,
    tokenDecimals,
    feeVault: BATCH_1_VERIFIED_STATE.ownerAddress,
    depositCutoff: {
      blockNumber: simulatedCutoffBlock,
      blockHash: simulatedCutoffHash
    },
    orderAuthMode: "mldsa",
    requirePqOrderAuth: true,
    traderDsaKeypairs,
    deposits: simulatedDeposits,
    baseToken: ethers.ZeroAddress,
    quoteToken: simQuoteToken,
    orders,
    withdrawals
  });

  const exec = batchResult.executionResult;
  const commit = batchResult.commitmentPayload;
  const daBytes = ethers.getBytes(commit.daPayload!);
  const decodedDa = decodeBatchDA(daBytes);

  if (exec.prevStateRoot.toLowerCase() !== BATCH_1_VERIFIED_STATE.stateRoot.toLowerCase()) {
    throw new Error("Simulation prevStateRoot failed to match Batch 1 state root");
  }
  if (!pipeline.sequencer.verifySignatureLocally(commit.commitmentHash, commit.signature, keyInfo.publicKey)) {
    throw new Error("Simulation ML-DSA-87 signature failed local verification against V2 pubkey");
  }

  const wdEntries = decodedDa.withdrawals.map((w, idx) => ({
    withdrawalIndex: idx,
    recipient: w.recipient,
    asset: w.asset,
    amount: w.amount
  }));
  const wdTree = new WithdrawalTree(
    wdEntries,
    DIANA_CHAIN_ID,
    BATCH_1_VERIFIED_STATE.settlerAddress,
    2
  );
  const wdProofArr = wdTree.getProof(0);
  const wdEntry0 = wdTree.entries[0];

  const simReceipt: PortableSettlementReceipt = {
    schemaVersion: "oreveil-settlement-receipt-v1",
    network: "qorechain-diana-isolated-simulation",
    chainId: DIANA_CHAIN_ID,
    settlerAddress: BATCH_1_VERIFIED_STATE.settlerAddress,
    batchId: 2,
    settleTxHash: ethers.keccak256(ethers.toUtf8Bytes("ISOLATED_SIM_BATCH_2_TX")),
    l1BlockNumber: simulatedCurrentBlock,
    l1BlockHash: ethers.keccak256(ethers.toUtf8Bytes("ISOLATED_SIM_BATCH_2_BLOCK")),
    prevStateRoot: exec.prevStateRoot,
    newStateRoot: exec.newStateRoot,
    withdrawalRoot: exec.withdrawalRoot,
    dataHash: exec.dataHash,
    daPayload: commit.daPayload!,
    mlDsaSignature: commit.signature,
    sequencerAddress: BATCH_1_VERIFIED_STATE.ownerAddress,
    sequencerPublicKey: ethers.hexlify(keyInfo.publicKey),
    sequencerPublicKeyHash: keyInfo.publicKeyHash,
    feeVault: BATCH_1_VERIFIED_STATE.ownerAddress,
    depositCutoffBlockNumber: simulatedCutoffBlock,
    depositCutoffBlockHash: simulatedCutoffHash,
    postAccountCount: decodedDa.postAccountCount ?? 0,
    challengeWindowSeconds: 600,
    withdrawalProof: {
      withdrawalIndex: 0,
      recipient: wdEntry0.recipient,
      asset: wdEntry0.asset,
      amountWei: wdEntry0.amount.toString(),
      leafHash: wdEntry0.leafHash!,
      merkleProof: wdProofArr,
      withdrawalTxHash: ethers.keccak256(ethers.toUtf8Bytes("ISOLATED_SIM_WD_2_TX")),
      withdrawalBlockNumber: simulatedCurrentBlock + 5
    },
    generatedAt: new Date().toISOString()
  };

  const offlineVerification = verifySettlementReceiptOffline(simReceipt);
  if (!offlineVerification.valid) {
    throw new Error(
      `Offline receipt verification failed: ${JSON.stringify(offlineVerification.checks)}`
    );
  }

  // Independent Watchtower verification in an isolated in-memory SQLite database
  const batch1Receipt = JSON.parse(
    fs.readFileSync(path.join(process.cwd(), "deployments", "receipt-v2-batch1.json"), "utf8")
  ) as PortableSettlementReceipt;

  const wt = new OreVeilWatchtower({
    provider: new ethers.JsonRpcProvider("http://127.0.0.1:1"), // never called in offline replay
    settlerAddress: BATCH_1_VERIFIED_STATE.settlerAddress,
    contractVersion: "V2_ACTIVE",
    chainId: DIANA_CHAIN_ID,
    startBlock: 10845301,
    dbPath: ":memory:",
    feeVault: BATCH_1_VERIFIED_STATE.ownerAddress,
    insecureTestOnlyDisableCometBft: true,
    insecureTestOnlyDisableMpt: true
  });

  try {
    // 0. Seed cutoff block headers in the disposable :memory: Watchtower DB
    const insertBlockStmt = (wt as any).wtDb.prepare(
      `INSERT INTO wt_verified_blocks (chain_id, settler_address, block_number, block_hash, parent_hash, state_root, verified_algo_version)
       VALUES (?, ?, ?, ?, ?, ?, 2)`
    );
    insertBlockStmt.run(
      DIANA_CHAIN_ID,
      BATCH_1_VERIFIED_STATE.settlerAddress.toLowerCase(),
      BATCH_1_VERIFIED_STATE.depositCutoffBlockNumber,
      BATCH_1_VERIFIED_STATE.depositCutoffBlockHash.toLowerCase(),
      ethers.ZeroHash,
      ethers.ZeroHash
    );
    insertBlockStmt.run(
      DIANA_CHAIN_ID,
      BATCH_1_VERIFIED_STATE.settlerAddress.toLowerCase(),
      simulatedCutoffBlock,
      simulatedCutoffHash.toLowerCase(),
      ethers.ZeroHash,
      ethers.ZeroHash
    );

    // 1. Replay verified Batch 1 deposit & settlement into isolated Watchtower DB
    wt.ingestFinalizedDeposits([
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
    const b1Res = wt.processBatchWithDeposits({
      batchEvent: {
        batchId: 1,
        prevStateRoot: ethers.ZeroHash,
        newStateRoot: BATCH_1_VERIFIED_STATE.stateRoot,
        withdrawalRoot: BATCH_1_VERIFIED_STATE.withdrawalRoot,
        dataHash: BATCH_1_VERIFIED_STATE.dataHash,
        blockNumber: 10862739,
        transactionHash: batch1Receipt.settleTxHash,
        logIndex: 0
      },
      daPayload: ethers.getBytes(batch1Receipt.daPayload),
      prevCutoffBlock: 10845300,
      depositCutoffBlock: BATCH_1_VERIFIED_STATE.depositCutoffBlockNumber,
      feeVault: BATCH_1_VERIFIED_STATE.ownerAddress
    });
    if (!b1Res.success) {
      throw new Error("Isolated Watchtower failed to replay Batch 1 baseline");
    }

    // 2. Ingest simulated post-Batch-1 deposit and verify Batch 2 independently
    wt.ingestFinalizedDeposits([
      {
        txHash: ethers.keccak256(ethers.toUtf8Bytes("ISOLATED_SIM_DEP_2_TX")),
        logIndex: 0,
        blockNumber: simulatedCutoffBlock - 10,
        blockHash: ethers.keccak256(ethers.toUtf8Bytes("ISOLATED_SIM_DEP_2_BLK")),
        userAddress: bob.address,
        assetAddress: simQuoteToken,
        amountWei: 10_000_000n
      }
    ]);
    const b2Res = wt.processBatchWithDeposits({
      batchEvent: {
        batchId: 2,
        prevStateRoot: exec.prevStateRoot,
        newStateRoot: exec.newStateRoot,
        withdrawalRoot: exec.withdrawalRoot,
        dataHash: exec.dataHash,
        blockNumber: simulatedCurrentBlock,
        transactionHash: simReceipt.settleTxHash,
        logIndex: 0
      },
      daPayload: daBytes,
      prevCutoffBlock: BATCH_1_VERIFIED_STATE.depositCutoffBlockNumber,
      depositCutoffBlock: simulatedCutoffBlock,
      feeVault: BATCH_1_VERIFIED_STATE.ownerAddress
    });

    const wtAlerts = wt.divergentBatches.length;
    const ownerPostNative = ledger.getBalance(
      BATCH_1_VERIFIED_STATE.ownerAddress,
      ethers.ZeroAddress
    );
    const bobPostNative = ledger.getBalance(bob.address, ethers.ZeroAddress);

    return {
      simulationMode: "ISOLATED_SIMULATION",
      signingKeyVerified: true,
      signingKeyHash: keyInfo.publicKeyHash,
      batchId: 2,
      prevStateRoot: exec.prevStateRoot,
      newStateRoot: exec.newStateRoot,
      withdrawalRoot: exec.withdrawalRoot,
      dataHash: exec.dataHash,
      daPayloadLengthBytes: daBytes.length,
      signatureLengthBytes: ethers.getBytes(commit.signature).length,
      signatureVerifiedLocally: true,
      offlineReceiptValid: offlineVerification.valid,
      watchtowerVerified: b2Res.success && wt.integrityStatus === "HEALTHY_AND_VERIFIED",
      watchtowerIntegrityStatus: wt.integrityStatus,
      watchtowerLatestBatchId: wt.latestVerifiedBatchId,
      watchtowerStateRoot: wt.latestVerifiedStateRoot,
      watchtowerFraudAlerts: wtAlerts,
      clearedVolumeWei: exec.totalVolume.toString(),
      clearingPrice: exec.clearingPrice.toString(),
      postBatch2OwnerNativeWei: ownerPostNative.toString(),
      postBatch2CounterpartyNativeWei: bobPostNative.toString(),
      receipt: simReceipt
    };
  } finally {
    wt.close();
  }
}
