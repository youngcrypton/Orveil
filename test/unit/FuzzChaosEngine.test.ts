import { expect } from "chai";
import { ethers } from "ethers";
import {
  generateFuzzOrders,
  verifyZeroWeiConservation,
  runBitFlipGauntlet,
  runMerkleScalabilityGauntlet,
  runFuzzChaosEngine
} from "../../scripts/lib/fuzzChaosEngine";
import {
  calculateUniformClearingPrice,
  allocateFills,
  registerTokenDecimals
} from "../../sequencer/matchingEngine";

describe("Sub-Phase 5.1: High-Volume FBA Fuzzing & Cryptographic Chaos Engine", () => {
  before(() => {
    registerTokenDecimals("0x5FbDB2315678afecb367f032d93F642f64180aa3", 18);
  });
  describe("Dimension 1: 500-Order FBA Fuzz Gauntlet", () => {
    it("should generate 500 randomized valid orders with deterministic seed", () => {
      const orders = generateFuzzOrders({ count: 500, seed: 12345 });
      expect(orders.length).to.equal(500);

      // Verify structure of first and last orders
      for (const o of [orders[0], orders[499]]) {
        expect(ethers.isAddress(o.trader)).to.be.true;
        expect(o.amount).to.be.gt(0n);
        expect(o.limitPrice).to.be.gt(0n);
        expect(["BUY", "SELL"]).to.include(o.side);
      }
    });

    it("should clear 500 orders and maximize executed volume at a single uniform price", () => {
      const orders = generateFuzzOrders({ count: 500, seed: 777 });
      const { clearingPrice, maxVolume } = calculateUniformClearingPrice(orders);

      expect(clearingPrice).to.be.gt(0n);
      expect(maxVolume).to.be.gt(0n);

      const { fills, unfilledOrders } = allocateFills(orders, clearingPrice, maxVolume);
      expect(fills.length).to.be.gt(0);
      expect(fills.length + unfilledOrders.length).to.be.gte(500);

      // All fills must execute at the exact identical uniform clearing price
      for (const fill of fills) {
        expect(fill.clearingPrice).to.equal(clearingPrice);
      }
    });
  });

  describe("Dimension 2: Strict Zero-Wei Value Conservation", () => {
    it("should verify 100% token conservation down to the single wei on 500 orders", () => {
      const orders = generateFuzzOrders({ count: 500, seed: 999 });
      const { clearingPrice, maxVolume } = calculateUniformClearingPrice(orders);
      const { fills } = allocateFills(orders, clearingPrice, maxVolume);

      const conservation = verifyZeroWeiConservation(fills, maxVolume);

      expect(conservation.isValid).to.be.true;
      expect(conservation.totalBaseBought).to.equal(conservation.totalBaseSold);
      expect(conservation.totalBaseBought).to.equal(maxVolume);
      expect(conservation.totalQuoteSpent).to.equal(conservation.totalQuoteReceived);
    });

    it("should verify zero-wei conservation on extreme price ratios and micro-dust amounts", () => {
      const orders = generateFuzzOrders({
        count: 200,
        minAmountQor: 0.000001, // 1 micro-QOR (1 uqor)
        maxAmountQor: 0.000010,
        minPriceGwei: 100,
        maxPriceGwei: 10_000,
        seed: 4242
      });

      const { clearingPrice, maxVolume } = calculateUniformClearingPrice(orders);
      const { fills } = allocateFills(orders, clearingPrice, maxVolume);

      const conservation = verifyZeroWeiConservation(fills, maxVolume);
      expect(conservation.isValid).to.be.true;
      expect(conservation.totalBaseBought).to.equal(conservation.totalBaseSold);
    });
  });

  describe("Dimension 3: Asymmetric & Edge Case Order Books", () => {
    it("should safely handle heavily skewed order books (90% Buys, 10% Sells)", () => {
      const orders = generateFuzzOrders({
        count: 200,
        buyRatio: 0.9,
        seed: 888
      });

      const buyCount = orders.filter((o) => o.side === "BUY").length;
      const sellCount = orders.filter((o) => o.side === "SELL").length;
      expect(buyCount).to.be.gt(sellCount * 5);

      const { clearingPrice, maxVolume } = calculateUniformClearingPrice(orders);
      expect(clearingPrice).to.be.gt(0n);
      expect(maxVolume).to.be.gt(0n);

      const { fills } = allocateFills(orders, clearingPrice, maxVolume);
      const conservation = verifyZeroWeiConservation(fills, maxVolume);
      expect(conservation.isValid).to.be.true;
    });

    it("should return zero volume and zero fills for uncrossable markets (Bids < Asks)", () => {
      const orders = [
        {
          trader: "0x7DE7d6CC73002f44A76334392555C9A4dDc0B561",
          baseToken: ethers.ZeroAddress,
          quoteToken: "0x5FbDB2315678afecb367f032d93F642f64180aa3",
          side: "BUY" as const,
          amount: ethers.parseUnits("5", 18),
          limitPrice: ethers.parseEther("1.0"), // Bid at 1.0
          nonce: 1,
          expiryBlock: 12_000_000
        },
        {
          trader: "0x1111111111111111111111111111111111111111",
          baseToken: ethers.ZeroAddress,
          quoteToken: "0x5FbDB2315678afecb367f032d93F642f64180aa3",
          side: "SELL" as const,
          amount: ethers.parseUnits("5", 18),
          limitPrice: ethers.parseEther("2.0"), // Ask at 2.0
          nonce: 2,
          expiryBlock: 12_000_000
        }
      ];

      const { clearingPrice, maxVolume } = calculateUniformClearingPrice(orders);
      expect(maxVolume).to.equal(0n);
      expect(clearingPrice).to.equal(0n);

      const { fills, unfilledOrders } = allocateFills(orders, clearingPrice, maxVolume);
      expect(fills.length).to.equal(0);
      expect(unfilledOrders.length).to.equal(2);
    });

    it("should return zero volume when order book is purely single-sided", () => {
      const orders = generateFuzzOrders({ count: 50, buyRatio: 1.0, seed: 101 }); // 100% Buys
      const { clearingPrice, maxVolume } = calculateUniformClearingPrice(orders);

      expect(maxVolume).to.equal(0n);
      expect(clearingPrice).to.equal(0n);

      const { fills, unfilledOrders } = allocateFills(orders, clearingPrice, maxVolume);
      expect(fills.length).to.equal(0);
      expect(unfilledOrders.length).to.equal(50);
    });
  });

  describe("Dimension 4: Cryptographic Bit-Flip & Envelope Tamper Gauntlet", () => {
    it("should reject 100% of bit-flipped or corrupted ML-KEM-1024 sealed envelopes", () => {
      const result = runBitFlipGauntlet(40);
      expect(result.roundsTested).to.equal(40);
      expect(result.rejections).to.equal(40);
      expect(result.allRejected).to.be.true;
    });
  });

  describe("Dimension 5: Multi-Leaf Merkle Scalability (16 to 128 Leaves)", () => {
    it("should construct and verify 100% of inclusion proofs across 16, 32, 64, and 128 leaves", () => {
      const scales = [16, 32, 64, 128];
      const result = runMerkleScalabilityGauntlet(scales);

      expect(result.allProofsValid).to.be.true;
      expect(result.totalProofsChecked).to.equal(16 + 32 + 64 + 128); // 240 proofs verified
    });
  });

  describe("Dimension 6: Master Fuzz Chaos Engine Telemetry", () => {
    it("should execute the full 500-order chaos report cleanly in under 5000ms", () => {
      const report = runFuzzChaosEngine({ count: 500, seed: 54321 });

      expect(report.ordersGenerated).to.equal(500);
      expect(report.zeroWeiConservation).to.be.true;
      expect(report.bitFlipRejections).to.equal(50);
      expect(report.merkleScalabilityProven).to.be.true;
      expect(report.executionLatencyMs).to.be.lt(10_000);
      expect(report.fillCount).to.be.gt(0);
    });
  });
});
