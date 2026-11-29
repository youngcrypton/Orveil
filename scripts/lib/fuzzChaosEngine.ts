import { ethers } from "ethers";
import {
  OrderParams,
  OrderSide,
  KemKeypair,
  generateKemKeypair,
  createVerifiedKemContext,
  sealOrder,
  decapsulateAndDecryptOrder,
  ML_KEM_1024_CIPHERTEXT_SIZE
} from "../../client/orderClient";
import {
  calculateUniformClearingPrice,
  allocateFills,
  calculateQuoteAmount,
  buildWithdrawalTree,
  WithdrawalClaim,
  hashPair,
  TradeFill
} from "../../sequencer/matchingEngine";

export interface FuzzOrderOptions {
  count?: number;
  minPriceGwei?: number; // In gwei for convenience
  maxPriceGwei?: number;
  minAmountQor?: number;
  maxAmountQor?: number;
  buyRatio?: number; // 0.0 to 1.0 (default 0.5)
  baseToken?: string;
  quoteToken?: string;
  seed?: number;
}

export interface FuzzChaosReport {
  timestamp: string;
  ordersGenerated: number;
  buyCount: number;
  sellCount: number;
  clearingPrice: string;
  clearingPriceFormatted: string;
  maxVolume: string;
  maxVolumeFormatted: string;
  fillCount: number;
  unfilledCount: number;
  totalBaseBought: string;
  totalBaseSold: string;
  totalQuoteSpent: string;
  totalQuoteReceived: string;
  zeroWeiConservation: boolean;
  bitFlipTestsRun: number;
  bitFlipRejections: number;
  merkleScalabilityProven: boolean;
  merkleLeavesTested: number[];
  executionLatencyMs: number;
}

/**
 * Pseudo-random generator (Xorshift32) for deterministic, reproducible fuzz testing.
 */
class DeterministicPrng {
  private state: number;

  constructor(seed = 1337420) {
    this.state = seed === 0 ? 1337420 : seed;
  }

  public next(): number {
    let x = this.state;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    this.state = x >>> 0;
    return this.state / 4294967296;
  }

  public nextRange(min: number, max: number): number {
    return min + this.next() * (max - min);
  }

  public nextBigInt(min: bigint, max: bigint): bigint {
    const range = max - min;
    const factor = BigInt(Math.floor(this.next() * 1_000_000));
    return min + (range * factor) / 1_000_000n;
  }
}

/**
 * Generates an array of randomized OrderParams under specified distributions.
 */
export function generateFuzzOrders(options: FuzzOrderOptions = {}): OrderParams[] {
  const count = options.count ?? 500;
  const buyRatio = options.buyRatio ?? 0.5;
  const baseToken = options.baseToken ?? ethers.ZeroAddress; // Native QOR (6 dec)
  const quoteToken = options.quoteToken ?? "0x5FbDB2315678afecb367f032d93F642f64180aa3"; // Mock fUSD (18 dec)
  const prng = new DeterministicPrng(options.seed ?? 42);

  const orders: OrderParams[] = [];

  for (let i = 0; i < count; i++) {
    const isBuy = prng.next() < buyRatio;
    const side: OrderSide = isBuy ? "BUY" : "SELL";

    // Random trader address
    const traderHex = "0x" + Array.from({ length: 40 }, () =>
      Math.floor(prng.next() * 16).toString(16)
    ).join("");

    // Price between 1.0 and 100.0 with 18 decimal precision
    const priceEth = prng.nextRange(
      options.minPriceGwei ? options.minPriceGwei / 1e9 : 1.0,
      options.maxPriceGwei ? options.maxPriceGwei / 1e9 : 50.0
    );
    const limitPrice = ethers.parseEther(priceEth.toFixed(6));

    // Amount between 0.1 QOR and 10.0 QOR (18 decimals for EVM Native QOR)
    const amountQor = prng.nextRange(
      options.minAmountQor ?? 0.1,
      options.maxAmountQor ?? 10.0
    );
    const amount = ethers.parseUnits(amountQor.toFixed(6), 18);

    orders.push({
      trader: ethers.getAddress(traderHex),
      baseToken,
      quoteToken,
      side,
      amount,
      limitPrice,
      nonce: i + 1,
      expiryBlock: 11_000_000
    });
  }

  return orders;
}

/**
 * Validates exact conservation of value across all execution fills:
 * 1. sum(Base Filled for BUYs) == sum(Base Filled for SELLs) == maxVolume
 * 2. sum(Quote Spent by BUYs) == sum(Quote Received by SELLs)
 * Guarantees zero wei leakage.
 */
export function verifyZeroWeiConservation(
  fills: TradeFill[],
  maxVolume: bigint
): {
  isValid: boolean;
  totalBaseBought: bigint;
  totalBaseSold: bigint;
  totalQuoteSpent: bigint;
  totalQuoteReceived: bigint;
} {
  let totalBaseBought = 0n;
  let totalBaseSold = 0n;
  let totalQuoteSpent = 0n;
  let totalQuoteReceived = 0n;

  for (const fill of fills) {
    if (fill.side === "BUY") {
      totalBaseBought += fill.baseAmountFilled;
      totalQuoteSpent += fill.quoteAmountFilled;
    } else {
      totalBaseSold += fill.baseAmountFilled;
      totalQuoteReceived += fill.quoteAmountFilled;
    }
  }

  const baseMatches = totalBaseBought === totalBaseSold && totalBaseBought === maxVolume;
  const quoteMatches = totalQuoteSpent === totalQuoteReceived;

  return {
    isValid: baseMatches && quoteMatches,
    totalBaseBought,
    totalBaseSold,
    totalQuoteSpent,
    totalQuoteReceived
  };
}

/**
 * Runs a cryptographic bit-flip tamper gauntlet against ML-KEM-1024 sealed envelopes.
 * Asserts that any corrupted byte in the ciphertext, IV, authTag, or payload is strictly rejected.
 */
export function runBitFlipGauntlet(
  rounds = 50,
  keypair?: KemKeypair
): {
  roundsTested: number;
  rejections: number;
  allRejected: boolean;
} {
  const kp = keypair ?? generateKemKeypair();
  const sequencerAddress = "0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44";
  const kemFingerprint = ethers.keccak256(kp.publicKey);
  const kemContext = createVerifiedKemContext({
    registryResponse: {
      found: true,
      key: {
        address: sequencerAddress,
        algorithm_id: 2,
        algorithm_name: "ML-KEM-1024",
        public_key: Buffer.from(kp.publicKey).toString("base64")
      }
    },
    expectedSequencerAddress: sequencerAddress,
    contractKemKeyHash: kemFingerprint,
    isRotationPaused: false
  });
  let rejections = 0;

  for (let i = 0; i < rounds; i++) {
    const validOrder: OrderParams = {
      trader: "0x7DE7d6CC73002f44A76334392555C9A4dDc0B561",
      baseToken: ethers.ZeroAddress,
      quoteToken: "0x5FbDB2315678afecb367f032d93F642f64180aa3",
      side: i % 2 === 0 ? "BUY" : "SELL",
      amount: ethers.parseUnits((1 + (i % 5)).toString(), 6),
      limitPrice: ethers.parseEther((10 + i).toString()),
      nonce: i + 1,
      expiryBlock: 12_000_000,
      sigType: "ECDSA",
      signature: "0x" + "aa".repeat(65)
    };

    const envelope = sealOrder(
      validOrder,
      kemContext,
      100,
      9800,
      sequencerAddress
    );

    // Pick a tamper target: 0 = ciphertext, 1 = IV, 2 = authTag, 3 = payload
    const target = i % 4;

    if (target === 0) {
      // Flip a bit in the ML-KEM-1024 ciphertext
      const raw = Buffer.from(envelope.kemCiphertext.replace("0x", ""), "hex");
      const byteIdx = (i * 31) % raw.length;
      raw[byteIdx] ^= 0x01; // flip lowest bit
      envelope.kemCiphertext = "0x" + raw.toString("hex");
    } else if (target === 1) {
      // Corrupt the IV
      const raw = Buffer.from(envelope.iv.replace("0x", ""), "hex");
      raw[0] ^= 0xff;
      envelope.iv = "0x" + raw.toString("hex");
    } else if (target === 2) {
      // Corrupt the authTag
      const raw = Buffer.from(envelope.authTag.replace("0x", ""), "hex");
      raw[raw.length - 1] ^= 0x42;
      envelope.authTag = "0x" + raw.toString("hex");
    } else {
      // Corrupt the ciphertext payload
      const raw = Buffer.from(envelope.encryptedPayload.replace("0x", ""), "hex");
      raw[Math.floor(raw.length / 2)] ^= 0xaa;
      envelope.encryptedPayload = "0x" + raw.toString("hex");
    }

    try {
      decapsulateAndDecryptOrder(envelope, kp.secretKey, { skipSignatureVerification: true });
      // If it doesn't throw, tamper was not caught!
    } catch {
      rejections++;
    }
  }

  return {
    roundsTested: rounds,
    rejections,
    allRejected: rejections === rounds
  };
}

/**
 * Builds and verifies binary Merkle trees across escalating scale (16, 32, 64, 128 leaves).
 * Proves that 100% of generated Merkle inclusion proofs verify against the root using OpenZeppelin pair hashing.
 */
export function runMerkleScalabilityGauntlet(
  scales: number[] = [16, 32, 64, 128]
): {
  testedScales: number[];
  allProofsValid: boolean;
  totalProofsChecked: number;
} {
  let totalProofs = 0;
  let allValid = true;

  for (const size of scales) {
    const claims: WithdrawalClaim[] = [];
    for (let i = 0; i < size; i++) {
      claims.push({
        index: i,
        recipient: ethers.getAddress(
          "0x" +
            (i + 1).toString(16).padStart(40, "0")
        ),
        asset: ethers.ZeroAddress,
        amount: ethers.parseUnits((i + 1).toString(), 18)
      });
    }

    const { tree, root, getProof } = buildWithdrawalTree(
      claims,
      9800,
      "0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44",
      1
    );

    for (let i = 0; i < size; i++) {
      const leaf = tree.leaves[i];
      const proof = getProof(i);

      // Verify proof with OpenZeppelin pair hashing
      let computed = leaf;
      for (const sibling of proof) {
        computed = hashPair(computed, sibling);
      }

      if (computed !== root) {
        allValid = false;
      }
      totalProofs++;
    }
  }

  return {
    testedScales: scales,
    allProofsValid: allValid,
    totalProofsChecked: totalProofs
  };
}

/**
 * Master Chaos & Stress Test Orchestrator.
 */
export function runFuzzChaosEngine(options: FuzzOrderOptions = {}): FuzzChaosReport {
  const startTime = Date.now();

  // 1. Generate 500+ randomized orders
  const orders = generateFuzzOrders(options);
  const buyCount = orders.filter((o) => o.side === "BUY").length;
  const sellCount = orders.filter((o) => o.side === "SELL").length;

  // 2. Compute FBA Uniform Clearing Price
  const { clearingPrice, maxVolume } = calculateUniformClearingPrice(orders);

  // 3. Allocate execution fills
  const { fills, unfilledOrders } = allocateFills(orders, clearingPrice, maxVolume);

  // 4. Verify Zero-Wei Conservation
  const conservation = verifyZeroWeiConservation(fills, maxVolume);

  // 5. Run Cryptographic Bit-Flip Tamper Gauntlet (50 rounds)
  const bitFlip = runBitFlipGauntlet(50);

  // 6. Run Multi-Leaf Merkle Scalability Gauntlet (16, 32, 64, 128 leaves)
  const merkle = runMerkleScalabilityGauntlet([16, 32, 64, 128]);

  const latencyMs = Date.now() - startTime;

  return {
    timestamp: new Date().toISOString(),
    ordersGenerated: orders.length,
    buyCount,
    sellCount,
    clearingPrice: clearingPrice.toString(),
    clearingPriceFormatted: ethers.formatEther(clearingPrice),
    maxVolume: maxVolume.toString(),
    maxVolumeFormatted: ethers.formatUnits(maxVolume, 6),
    fillCount: fills.length,
    unfilledCount: unfilledOrders.length,
    totalBaseBought: conservation.totalBaseBought.toString(),
    totalBaseSold: conservation.totalBaseSold.toString(),
    totalQuoteSpent: conservation.totalQuoteSpent.toString(),
    totalQuoteReceived: conservation.totalQuoteReceived.toString(),
    zeroWeiConservation: conservation.isValid,
    bitFlipTestsRun: bitFlip.roundsTested,
    bitFlipRejections: bitFlip.rejections,
    merkleScalabilityProven: merkle.allProofsValid,
    merkleLeavesTested: merkle.testedScales,
    executionLatencyMs: latencyMs
  };
}
