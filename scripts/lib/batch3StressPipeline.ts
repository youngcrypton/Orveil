import { ethers } from "ethers";
import * as fs from "fs";
import * as path from "path";
import * as dotenv from "dotenv";
import {
  ML_DSA_87_PUBLIC_KEY_LENGTH,
  ML_DSA_87_SIGNATURE_LENGTH,
  pqVerify
} from "@qorechain/qoresign";
import {
  DIANA_CHAIN_ID,
  DIANA_MIN_GAS_FLOOR_WEI,
  estimateCompliantGasPrice
} from "./safetyGuards";
import {
  DEFAULT_DIANA_RPC,
  DEFAULT_SETTLER_ADDRESS,
  DEFAULT_DEPLOYER_EVM
} from "./dryRunSimulation";
import {
  WithdrawalEntry,
  WithdrawalTree,
  loadSequencerKeypair
} from "./withdrawalTreePipeline";
import {
  BatchSequencer,
  SequencerKeypair,
  BatchCommitmentPayload
} from "../../sequencer/batchSequencer";
import { OreVeilSettler__factory } from "../../typechain-types/factories/contracts/OreVeilSettler__factory";
import {
  encodeBatchDA,
  computeCanonicalDataHash,
  CANONICAL_DA_VERSION,
  CanonicalBatchDAPayload
} from "../../sequencer/batchEncoding";
import {
  broadcastBatchSettlement,
  BroadcastOptions,
  BroadcastResult
} from "./liveBroadcast";

dotenv.config();

export interface Batch3Commitment extends BatchCommitmentPayload {
  withdrawalEntries: WithdrawalEntry[];
}

export interface Batch3SimulationReport {
  success: boolean;
  batchId: number;
  prevStateRoot: string;
  newStateRoot: string;
  withdrawalRoot: string;
  leafCount: number;
  totalWithdrawalQor: string;
  simulatedGas: bigint;
  effectiveGasPriceWei: bigint;
  estimatedFeeQor: string;
  settlerAddress: string;
  timestamp: string;
  error?: string;
}

/**
 * Generates 16 deterministic withdrawal entries totaling 120.0 QOR.
 * Leaf 0 is assigned to DEFAULT_DEPLOYER_EVM (10.0 QOR) for real on-chain withdrawal in Step 4.
 */
export function generate16WithdrawalEntries(): WithdrawalEntry[] {
  const entries: WithdrawalEntry[] = [];
  const baseAmountsQor = [
    10.0, // Index 0: Deployer (10.0 QOR)
    5.0,  // Index 1
    7.5,  // Index 2
    12.0, // Index 3
    8.5,  // Index 4
    4.0,  // Index 5
    15.0, // Index 6
    6.0,  // Index 7
    3.5,  // Index 8
    9.0,  // Index 9
    5.5,  // Index 10
    11.0, // Index 11
    4.5,  // Index 12
    8.0,  // Index 13
    6.5,  // Index 14
    4.0   // Index 15 -> Sum = 120.0 QOR
  ];

  for (let i = 0; i < 16; i++) {
    const recipient =
      i === 0
        ? DEFAULT_DEPLOYER_EVM
        : ethers.getAddress(
          "0x" +
          (0x1000 + i)
            .toString(16)
            .padStart(40, "0")
        );

    entries.push({
      withdrawalIndex: i,
      recipient,
      asset: ethers.ZeroAddress,
      amount: ethers.parseEther(baseAmountsQor[i].toFixed(4))
    });
  }

  return entries;
}

/**
 * Synchronizes with Diana Testnet and constructs Batch #3 carrying a dense 16-leaf withdrawal root.
 */
export async function prepareBatch3Payload(options?: {
  provider?: ethers.Provider;
  settlerAddress?: string;
  withdrawals?: WithdrawalEntry[];
  customSequencerKey?: SequencerKeypair;
}): Promise<Batch3Commitment> {
  const provider =
    options?.provider ||
    new ethers.JsonRpcProvider(DEFAULT_DIANA_RPC, undefined, {
      staticNetwork: ethers.Network.from(DIANA_CHAIN_ID)
    });

  const settlerAddress = options?.settlerAddress || DEFAULT_SETTLER_ADDRESS;
  const network = await provider.getNetwork();
  if (Number(network.chainId) !== DIANA_CHAIN_ID) {
    throw new Error(
      `prepareBatch3Payload: network chainId mismatch. Expected ${DIANA_CHAIN_ID}, connected provider reports ${network.chainId}`
    );
  }
  const settler = OreVeilSettler__factory.connect(settlerAddress, provider);

  // 1. Read live on-chain state
  const onChainLatestBatchId = Number(await settler.latestBatchId());
  const onChainLatestStateRoot = await settler.latestStateRoot();

  const targetBatchId = onChainLatestBatchId + 1;
  const prevStateRoot = onChainLatestStateRoot;

  // 2. Prepare 16 withdrawal entries
  const withdrawals =
    options?.withdrawals && options.withdrawals.length > 0
      ? options.withdrawals
      : generate16WithdrawalEntries();

  // 3. Build Merkle Withdrawal Tree (16 leaves)
  const tree = new WithdrawalTree(withdrawals, DIANA_CHAIN_ID, settlerAddress, targetBatchId);
  const withdrawalRoot = tree.getRoot();

  // 4. Compute state transition (Batch #3 state root)
  const newStateRoot = ethers.keccak256(
    ethers.solidityPacked(
      ["bytes32", "bytes32", "uint256"],
      [prevStateRoot, withdrawalRoot, BigInt(targetBatchId)]
    )
  );

  // 5. Compute DA payload and hash for Batch #3
  const daPayloadData: CanonicalBatchDAPayload = {
    version: CANONICAL_DA_VERSION,
    batchId: targetBatchId,
    epochId: targetBatchId,
    markets: [],
    withdrawals: withdrawals.map((w) => ({
      index: w.withdrawalIndex,
      recipient: w.recipient,
      asset: w.asset,
      amount: w.amount
    }))
  };
  const daPayloadBytes = encodeBatchDA(daPayloadData);
  const daPayload = ethers.hexlify(daPayloadBytes);
  const dataHash = computeCanonicalDataHash(daPayloadBytes);

  // 6. Compute commitment hash
  const commitmentHash = BatchSequencer.computeCommitmentHash(
    DIANA_CHAIN_ID,
    settlerAddress,
    targetBatchId,
    prevStateRoot,
    newStateRoot,
    withdrawalRoot,
    dataHash
  );

  // 7. Sign commitment with NIST FIPS 204 (ML-DSA-87)
  const keypair = options?.customSequencerKey || loadSequencerKeypair();
  const sequencer = new BatchSequencer(keypair, settlerAddress, DIANA_CHAIN_ID);
  const signature = sequencer.signCommitment(commitmentHash);

  // Validate local signature parity
  const validLocal = sequencer.verifySignatureLocally(commitmentHash, signature);
  if (!validLocal) {
    throw new Error("Batch #3 ML-DSA-87 signature failed local pqVerify validation");
  }

  return {
    batchId: targetBatchId,
    prevStateRoot,
    newStateRoot,
    withdrawalRoot,
    dataHash,
    daPayload,
    settlerAddress,
    commitmentHash,
    signature,
    chainId: DIANA_CHAIN_ID,
    withdrawalEntries: tree.getEntriesWithProofs()
  };
}

/**
 * Simulates settlement of Batch #3 on Diana Testnet via non-destructive EVM staticcall.
 */
export async function simulateBatch3Settlement(
  commitment: Batch3Commitment,
  options?: {
    provider?: ethers.Provider;
    settlerAddress?: string;
  }
): Promise<Batch3SimulationReport> {
  const provider =
    options?.provider ||
    new ethers.JsonRpcProvider(DEFAULT_DIANA_RPC, undefined, {
      staticNetwork: ethers.Network.from(DIANA_CHAIN_ID)
    });

  const settlerAddress = options?.settlerAddress || DEFAULT_SETTLER_ADDRESS;
  const settler = OreVeilSettler__factory.connect(settlerAddress, provider);

  const gasConfig = await estimateCompliantGasPrice(provider);
  const totalAmountWei = commitment.withdrawalEntries.reduce((acc, curr) => acc + curr.amount, 0n);

  try {
    // 1. Non-destructive EVM staticcall
    await settler.settleBatch.staticCall(
      commitment.batchId,
      commitment.prevStateRoot,
      commitment.newStateRoot,
      commitment.withdrawalRoot,
      commitment.daPayload!,
      commitment.signature,
      { from: DEFAULT_DEPLOYER_EVM }
    );

    // 2. Estimate gas
    let simulatedGas: bigint;
    try {
      simulatedGas = await settler.settleBatch.estimateGas(
        commitment.batchId,
        commitment.prevStateRoot,
        commitment.newStateRoot,
        commitment.withdrawalRoot,
        commitment.daPayload!,
        commitment.signature,
        { from: DEFAULT_DEPLOYER_EVM }
      );
    } catch {
      simulatedGas = 450_000n;
    }

    const estimatedFeeWei = simulatedGas * gasConfig.effectiveGasPriceWei;
    const estimatedFeeQor = ethers.formatEther(estimatedFeeWei);

    return {
      success: true,
      batchId: commitment.batchId,
      prevStateRoot: commitment.prevStateRoot,
      newStateRoot: commitment.newStateRoot,
      withdrawalRoot: commitment.withdrawalRoot,
      leafCount: commitment.withdrawalEntries.length,
      totalWithdrawalQor: ethers.formatEther(totalAmountWei),
      simulatedGas,
      effectiveGasPriceWei: gasConfig.effectiveGasPriceWei,
      estimatedFeeQor,
      settlerAddress,
      timestamp: new Date().toISOString()
    };
  } catch (err: any) {
    return {
      success: false,
      batchId: commitment.batchId,
      prevStateRoot: commitment.prevStateRoot,
      newStateRoot: commitment.newStateRoot,
      withdrawalRoot: commitment.withdrawalRoot,
      leafCount: commitment.withdrawalEntries.length,
      totalWithdrawalQor: ethers.formatEther(totalAmountWei),
      simulatedGas: 0n,
      effectiveGasPriceWei: gasConfig.effectiveGasPriceWei,
      estimatedFeeQor: "0.0",
      settlerAddress,
      timestamp: new Date().toISOString(),
      error: err?.message || String(err)
    };
  }
}

/**
 * Persists the 16 withdrawal entries, proofs, and active root to disk.
 */
export function saveBatch3Withdrawals(
  commitment: Batch3Commitment,
  outputPath?: string
): string {
  const filePath = outputPath || path.join(process.cwd(), "deployments", "batch-3-withdrawals.json");
  const payload = {
    batchId: commitment.batchId,
    timestamp: new Date().toISOString(),
    chainId: commitment.chainId,
    withdrawalRoot: commitment.withdrawalRoot,
    newStateRoot: commitment.newStateRoot,
    leafCount: commitment.withdrawalEntries.length,
    totalQor: ethers.formatEther(
      commitment.withdrawalEntries.reduce((acc, curr) => acc + curr.amount, 0n)
    ),
    entries: commitment.withdrawalEntries.map((e) => ({
      withdrawalIndex: e.withdrawalIndex,
      recipient: e.recipient,
      asset: e.asset,
      amount: e.amount.toString(),
      amountFormatted: ethers.formatEther(e.amount) + " QOR",
      leafHash: e.leafHash,
      proof: e.proof
    }))
  };

  fs.writeFileSync(filePath, JSON.stringify(payload, null, 2), "utf8");
  return filePath;
}

/**
 * Broadcasts Batch #3 settlement to Diana Testnet.
 */
export async function executeBatch3Broadcast(
  commitment: Batch3Commitment,
  options?: BroadcastOptions
): Promise<BroadcastResult> {
  // Pre-save the withdrawal artifact
  saveBatch3Withdrawals(commitment);

  // Broadcast using existing verified liveBroadcast infrastructure
  return broadcastBatchSettlement(commitment, options);
}
