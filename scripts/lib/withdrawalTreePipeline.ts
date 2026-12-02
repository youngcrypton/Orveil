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
  ARCHIVED_V1_SETTLER_ADDRESS,
  DEFAULT_DEPLOYER_EVM
} from "./dryRunSimulation";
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

dotenv.config();

export interface WithdrawalEntry {
  withdrawalIndex: number;
  recipient: string;
  asset: string;
  amount: bigint;
  leafHash?: string;
  proof?: string[];
}

export interface WithdrawalTreeResult {
  root: string;
  leaves: string[];
  entries: WithdrawalEntry[];
}

export interface Batch2Commitment extends BatchCommitmentPayload {
  withdrawalEntries: WithdrawalEntry[];
}

export interface Batch2SimulationReport {
  success: boolean;
  batchId: number;
  prevStateRoot: string;
  newStateRoot: string;
  withdrawalRoot: string;
  simulatedGas: bigint;
  effectiveGasPriceWei: bigint;
  estimatedFeeQor: string;
  settlerAddress: string;
  timestamp: string;
  error?: string;
}

/**
 * Computes the domain-separated Merkle leaf for an on-chain withdrawal (Canonical V2).
 * Strictly matches OreVeilSettler.sol LEAF_VERSION = 2:
 * keccak256(abi.encode(block.chainid, address(this), batchId, withdrawalIndex, recipient, asset, amount))
 */
export function computeWithdrawalLeaf(
  chainId: number,
  settlerAddress: string,
  batchId: number | bigint,
  withdrawalIndex: number,
  recipient: string,
  asset: string,
  amount: bigint
): string {
  if (typeof chainId !== "number" || !Number.isInteger(chainId) || chainId <= 0) {
    throw new Error(`computeWithdrawalLeaf: chainId must be a positive integer, got ${chainId}`);
  }
  if (!settlerAddress || typeof settlerAddress !== "string" || !ethers.isAddress(settlerAddress)) {
    throw new Error(`computeWithdrawalLeaf: invalid or missing settlerAddress "${settlerAddress}"`);
  }
  const normSettler = ethers.getAddress(settlerAddress);
  if (normSettler === ethers.ZeroAddress) {
    throw new Error("computeWithdrawalLeaf: settlerAddress cannot be the zero address");
  }
  if (batchId === undefined || batchId === null) {
    throw new Error("computeWithdrawalLeaf: batchId is required");
  }
  const batchIdBig = BigInt(batchId);
  if (batchIdBig < 0n) {
    throw new Error(`computeWithdrawalLeaf: batchId must be non-negative, got ${batchId}`);
  }
  if (typeof withdrawalIndex !== "number" || !Number.isInteger(withdrawalIndex) || withdrawalIndex < 0) {
    throw new Error(`computeWithdrawalLeaf: withdrawalIndex must be a non-negative integer, got ${withdrawalIndex}`);
  }

  const normalizedAsset =
    !asset || asset === ethers.ZeroAddress || asset === ""
      ? ethers.ZeroAddress
      : ethers.getAddress(asset);

  const encoded = ethers.AbiCoder.defaultAbiCoder().encode(
    ["uint256", "address", "uint256", "uint256", "address", "address", "uint256"],
    [
      BigInt(chainId),
      normSettler,
      batchIdBig,
      BigInt(withdrawalIndex),
      ethers.getAddress(recipient),
      normalizedAsset,
      amount
    ]
  );

  return ethers.keccak256(encoded);
}

/**
 * Historical V1 leaf hashing (legacy format).
 * keccak256(abi.encodePacked(block.chainid, withdrawalIndex, recipient, asset, amount))
 * Preserved strictly for verifying already-settled historical Diana batches (e.g. Batch #2).
 */
export function computeLegacyWithdrawalLeafV1(
  chainId: number,
  withdrawalIndex: number,
  recipient: string,
  asset: string,
  amount: bigint
): string {
  const normalizedAsset =
    !asset || asset === ethers.ZeroAddress || asset === ""
      ? ethers.ZeroAddress
      : ethers.getAddress(asset);

  return ethers.solidityPackedKeccak256(
    ["uint256", "uint256", "address", "address", "uint256"],
    [BigInt(chainId), BigInt(withdrawalIndex), ethers.getAddress(recipient), normalizedAsset, amount]
  );
}

/**
 * Commutative pair hashing matching OpenZeppelin MerkleProof.sol:
 * _hashPair(a, b) = a < b ? efficientHash(a, b) : efficientHash(b, a)
 */
export function hashPair(a: string, b: string): string {
  const aBig = BigInt(a);
  const bBig = BigInt(b);
  return aBig < bBig
    ? ethers.keccak256(ethers.concat([a, b]))
    : ethers.keccak256(ethers.concat([b, a]));
}

/**
 * Cryptographic Binary Merkle Tree for L1 Rollup Withdrawals
 * Guaranteed 100% compatible with OpenZeppelin MerkleProof.verify.
 */
export class WithdrawalTree {
  public chainId: number;
  public settlerAddress: string;
  public batchId: number | bigint;
  public entries: WithdrawalEntry[];
  public leaves: string[];
  public layers: string[][];

  constructor(
    entries: WithdrawalEntry[],
    chainId: number,
    settlerAddress: string,
    batchId: number | bigint
  ) {
    if (typeof chainId !== "number" || !Number.isInteger(chainId) || chainId <= 0) {
      throw new Error(`WithdrawalTree: chainId must be a positive integer, got ${chainId}`);
    }
    if (!settlerAddress || typeof settlerAddress !== "string" || !ethers.isAddress(settlerAddress)) {
      throw new Error(`WithdrawalTree: invalid or missing settlerAddress "${settlerAddress}"`);
    }
    const normSettler = ethers.getAddress(settlerAddress);
    if (normSettler === ethers.ZeroAddress) {
      throw new Error("WithdrawalTree: settlerAddress cannot be the zero address");
    }
    if (batchId === undefined || batchId === null || BigInt(batchId) < 0n) {
      throw new Error(`WithdrawalTree: batchId must be a non-negative integer, got ${batchId}`);
    }

    this.chainId = chainId;
    this.settlerAddress = normSettler;
    this.batchId = batchId;
    this.entries = entries.map((e) => ({ ...e }));
    this.leaves = [];
    this.layers = [];

    this.buildTree();
  }

  private buildTree(): void {
    if (this.entries.length === 0) {
      this.leaves = [];
      this.layers = [[ethers.ZeroHash]];
      return;
    }

    // Compute leaves
    this.leaves = this.entries.map((entry) => {
      const leaf = computeWithdrawalLeaf(
        this.chainId,
        this.settlerAddress,
        this.batchId,
        entry.withdrawalIndex,
        entry.recipient,
        entry.asset,
        entry.amount
      );
      entry.leafHash = leaf;
      return leaf;
    });

    // Build layers
    this.layers = [this.leaves];
    while (this.layers[this.layers.length - 1].length > 1) {
      const current = this.layers[this.layers.length - 1];
      const next: string[] = [];
      for (let i = 0; i < current.length; i += 2) {
        if (i + 1 < current.length) {
          next.push(hashPair(current[i], current[i + 1]));
        } else {
          next.push(current[i]);
        }
      }
      this.layers.push(next);
    }

    // Attach proofs to entries
    for (let i = 0; i < this.entries.length; i++) {
      this.entries[i].proof = this.getProof(i);
    }
  }

  public getRoot(): string {
    if (this.leaves.length === 0) return ethers.ZeroHash;
    return this.layers[this.layers.length - 1][0];
  }

  public getProof(index: number): string[] {
    if (index < 0 || index >= this.leaves.length) {
      throw new Error(`Index ${index} out of bounds for tree with ${this.leaves.length} leaves`);
    }

    const proof: string[] = [];
    let idx = index;
    for (let i = 0; i < this.layers.length - 1; i++) {
      const layer = this.layers[i];
      const isRight = idx % 2 === 1;
      const siblingIdx = isRight ? idx - 1 : idx + 1;
      if (siblingIdx < layer.length) {
        proof.push(layer[siblingIdx]);
      }
      idx = Math.floor(idx / 2);
    }
    return proof;
  }

  public verifyProof(leaf: string, proof: string[], root?: string): boolean {
    const targetRoot = root ?? this.getRoot();
    let computed = leaf.startsWith("0x") ? leaf : `0x${leaf}`;
    for (const sibling of proof) {
      computed = hashPair(computed, sibling);
    }
    return computed.toLowerCase() === targetRoot.toLowerCase();
  }

  public getEntriesWithProofs(): WithdrawalEntry[] {
    return this.entries;
  }
}

/**
 * Loads the authentic ML-DSA-87 sequencer keypair.
 */
export function loadSequencerKeypair(explicitKeyPath?: string): SequencerKeypair {
  const defaultPath =
    fs.existsSync(path.join(process.cwd(), "deployments", "account-pqc-key.json"))
      ? path.join(process.cwd(), "deployments", "account-pqc-key.json")
      : undefined;
  const keyPath = explicitKeyPath || process.env.OREVEIL_SEQUENCER_KEY_PATH?.trim() || defaultPath;
  if (!keyPath) {
    throw new Error(
      "Missing V2 Sequencer ML-DSA-87 key: deployments/account-pqc-key.json not found and OREVEIL_SEQUENCER_KEY_PATH is not set. Historical deployments/sequencer-key.json belongs to V1 and will not be silently selected for V2."
    );
  }
  if (!fs.existsSync(keyPath)) {
    throw new Error(`Sequencer keyfile missing at ${keyPath}`);
  }
  const rawKey = JSON.parse(fs.readFileSync(keyPath, "utf8"));
  const publicKeyBytes = ethers.getBytes(rawKey.publicKey);
  const secretKeyBytes = ethers.getBytes(rawKey.secretKey);

  if (publicKeyBytes.length !== ML_DSA_87_PUBLIC_KEY_LENGTH) {
    throw new Error(`Invalid sequencer pubkey length: ${publicKeyBytes.length}`);
  }

  return {
    publicKey: publicKeyBytes,
    secretKey: secretKeyBytes
  };
}

/**
 * Synchronizes with Diana Testnet and constructs Batch #2 carrying an active withdrawal root.
 */
export async function prepareBatch2Payload(options?: {
  provider?: ethers.Provider;
  settlerAddress?: string;
  withdrawals?: WithdrawalEntry[];
  feeVault?: string;
  depositCutoff?: { blockNumber: number | bigint; blockHash: string };
  customSequencerKey?: SequencerKeypair;
}): Promise<Batch2Commitment> {
  const provider =
    options?.provider ||
    new ethers.JsonRpcProvider(DEFAULT_DIANA_RPC, undefined, {
      staticNetwork: ethers.Network.from(DIANA_CHAIN_ID)
    });

  const settlerAddress = options?.settlerAddress || DEFAULT_SETTLER_ADDRESS;
  const network = await provider.getNetwork();
  if (Number(network.chainId) !== DIANA_CHAIN_ID) {
    throw new Error(
      `prepareBatch2Payload: network chainId mismatch. Expected ${DIANA_CHAIN_ID}, connected provider reports ${network.chainId}`
    );
  }
  const settler = OreVeilSettler__factory.connect(settlerAddress, provider);

  // 1. Read live on-chain state
  const onChainLatestBatchId = Number(await settler.latestBatchId());
  const onChainLatestStateRoot = await settler.latestStateRoot();

  const targetBatchId = onChainLatestBatchId + 1;
  const prevStateRoot = onChainLatestStateRoot;

  // 2. Prepare withdrawal entries
  const defaultWithdrawals: WithdrawalEntry[] = [
    {
      withdrawalIndex: 0,
      recipient: DEFAULT_DEPLOYER_EVM,
      asset: ethers.ZeroAddress,
      amount: ethers.parseEther("1.0") // 1.0 QOR
    }
  ];

  const withdrawals = options?.withdrawals && options.withdrawals.length > 0
    ? options.withdrawals
    : defaultWithdrawals;

  // 3. Build Merkle Withdrawal Tree
  const tree = new WithdrawalTree(withdrawals, DIANA_CHAIN_ID, settlerAddress, targetBatchId);
  const withdrawalRoot = tree.getRoot();

  // 4. Compute state transition (Batch #2 state root)
  const newStateRoot = ethers.keccak256(
    ethers.solidityPacked(
      ["bytes32", "bytes32", "uint256"],
      [prevStateRoot, withdrawalRoot, BigInt(targetBatchId)]
    )
  );

  // 5. Resolve V2 feeVault and depositCutoff if targeting non-V1 contract, then compute DA payload and hash
  const isHistoricalV1 =
    settlerAddress.toLowerCase() === ARCHIVED_V1_SETTLER_ADDRESS.toLowerCase();
  let resolvedFeeVault = options?.feeVault;
  if (!resolvedFeeVault && !isHistoricalV1) {
    try {
      resolvedFeeVault = await settler.trustedFeeVault();
    } catch {
      resolvedFeeVault = undefined;
    }
  }

  let resolvedCutoff = options?.depositCutoff;
  if (!resolvedCutoff && !isHistoricalV1) {
    try {
      const latestBlkNum = await provider.getBlockNumber();
      const latestBlk = await provider.getBlock(latestBlkNum);
      if (latestBlk?.hash) {
        resolvedCutoff = { blockNumber: latestBlkNum, blockHash: latestBlk.hash };
      }
    } catch {
      resolvedCutoff = undefined;
    }
  }

  const v2PostAccountCount = isHistoricalV1 ? 0 : 1;

  const daPayloadData: CanonicalBatchDAPayload = {
    version: CANONICAL_DA_VERSION,
    batchId: targetBatchId,
    epochId: targetBatchId,
    feeVault: resolvedFeeVault,
    depositCutoffBlockNumber: resolvedCutoff ? BigInt(resolvedCutoff.blockNumber) : undefined,
    depositCutoffBlockHash: resolvedCutoff?.blockHash,
    postAccountCount: v2PostAccountCount,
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
    dataHash,
    resolvedFeeVault,
    resolvedCutoff ? BigInt(resolvedCutoff.blockNumber) : undefined,
    resolvedCutoff?.blockHash,
    v2PostAccountCount
  );

  // 7. Sign commitment with NIST FIPS 204 (ML-DSA-87)
  const keypair = options?.customSequencerKey || loadSequencerKeypair();
  const sequencer = new BatchSequencer(keypair, settlerAddress, DIANA_CHAIN_ID);
  const signature = sequencer.signCommitment(commitmentHash);

  // Validate local signature parity
  const validLocal = sequencer.verifySignatureLocally(commitmentHash, signature);

  if (!validLocal) {
    throw new Error("Batch #2 ML-DSA-87 signature failed local pqVerify validation");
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
 * Simulates settlement of Batch #2 on Diana Testnet via non-destructive EVM staticcall.
 */
export async function simulateBatch2Settlement(
  commitment: Batch2Commitment,
  options?: {
    provider?: ethers.Provider;
    settlerAddress?: string;
  }
): Promise<Batch2SimulationReport> {
  const provider =
    options?.provider ||
    new ethers.JsonRpcProvider(DEFAULT_DIANA_RPC, undefined, {
      staticNetwork: ethers.Network.from(DIANA_CHAIN_ID)
    });

  const settlerAddress = options?.settlerAddress || DEFAULT_SETTLER_ADDRESS;
  const settler = OreVeilSettler__factory.connect(settlerAddress, provider);

  const gasConfig = await estimateCompliantGasPrice(provider);

  try {
    await settler.settleBatch.staticCall(
      commitment.batchId,
      commitment.prevStateRoot,
      commitment.newStateRoot,
      commitment.withdrawalRoot,
      commitment.daPayload!,
      commitment.signature,
      {
        from: DEFAULT_DEPLOYER_EVM
      }
    );

    let simulatedGas = 450_000n;
    try {
      simulatedGas = await settler.settleBatch.estimateGas(
        commitment.batchId,
        commitment.prevStateRoot,
        commitment.newStateRoot,
        commitment.withdrawalRoot,
        commitment.daPayload!,
        commitment.signature,
        {
          from: DEFAULT_DEPLOYER_EVM
        }
      );
    } catch {
      // Use fallback precompile gas estimate
    }

    const estimatedFeeWei = simulatedGas * gasConfig.effectiveGasPriceWei;

    return {
      success: true,
      batchId: commitment.batchId,
      prevStateRoot: commitment.prevStateRoot,
      newStateRoot: commitment.newStateRoot,
      withdrawalRoot: commitment.withdrawalRoot,
      simulatedGas,
      effectiveGasPriceWei: gasConfig.effectiveGasPriceWei,
      estimatedFeeQor: ethers.formatEther(estimatedFeeWei),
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
      simulatedGas: 0n,
      effectiveGasPriceWei: gasConfig.effectiveGasPriceWei,
      estimatedFeeQor: "0.0",
      settlerAddress,
      timestamp: new Date().toISOString(),
      error: err?.message || String(err)
    };
  }
}

export function formatBatch2SimulationReport(report: Batch2SimulationReport): string {
  const lines = [
    "================================================================================",
    "       OREVEIL BATCH #2 WITH ACTIVE MERKLE WITHDRAWAL ROOT REHEARSAL            ",
    "================================================================================",
    ` Status              : ${report.success ? "PASS [SIMULATED]" : "FAILED [REVERTED]"}`,
    ` Timestamp           : ${report.timestamp}`,
    ` Settler Vault       : ${report.settlerAddress}`,
    "--------------------------------------------------------------------------------",
    " BATCH #2 COMMITMENT INVARIANTS:",
    `   Target Batch ID   : ${report.batchId}`,
    `   Prev State Root   : ${report.prevStateRoot}`,
    `   New State Root    : ${report.newStateRoot}`,
    `   Withdrawal Root   : ${report.withdrawalRoot}`,
    "--------------------------------------------------------------------------------",
    " GAS CONSUMPTION & ECONOMIC SOLVENCY:",
    `   Simulated Gas     : ${report.simulatedGas.toLocaleString()} units`,
    `   Effective GasPrice: ${(Number(report.effectiveGasPriceWei) / 1e9).toFixed(2)} gwei (>= 100 gwei floor)`,
    `   Estimated Fee     : ${report.estimatedFeeQor} QOR`,
    "================================================================================"
  ];
  if (report.error) {
    lines.push(` REVERT REASON       : ${report.error}`);
    lines.push("================================================================================");
  }
  return lines.join("\n");
}
