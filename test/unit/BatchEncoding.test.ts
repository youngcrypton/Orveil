import { expect } from "chai";
import { ethers } from "hardhat";
import {
  encodeBatchDA,
  decodeBatchDA,
  computeCanonicalDataHash,
  computeCanonicalOrderId,
  calculateQuoteAmountWithDecimals,
  createCanonicalEmptyBatchPayload,
  CanonicalBatchDAPayload,
  CanonicalMarketSection,
  CanonicalFillRecord,
  CanonicalWithdrawalRecord,
  CANONICAL_DA_VERSION,
  MIN_GLOBAL_HEADER_LENGTH,
  MARKET_HEADER_LENGTH,
  FILL_RECORD_LENGTH,
  WITHDRAWAL_HEADER_LENGTH,
  WITHDRAWAL_RECORD_LENGTH
} from "../../sequencer/batchEncoding";
import {
  AccountLedger,
  executeBatchFBA,
  buildWithdrawalTree,
  registerTokenDecimals
} from "../../sequencer/matchingEngine";
import { OreVeilWatchtower } from "../../watchtower/watcher";

describe("Stage 4: Atomic Data Availability & Batch Encoding Test Suite", function () {
  const ZERO_ADDR = ethers.ZeroAddress;
  const FUSD_ADDR = "0x1111111111111111111111111111111111111111";
  const FBTC_ADDR = "0x2222222222222222222222222222222222222222";
  const TRADER_A = "0x3333333333333333333333333333333333333333";
  const TRADER_B = "0x4444444444444444444444444444444444444444";

  // =========================================================================
  // Dimension 1: Canonical Serialization & Deterministic Round-Trip
  // =========================================================================
  describe("Dimension 1: Canonical Serialization & Deterministic Round-Trip", function () {
    it("D1-1: should correctly encode and decode an empty V2 batch (0 markets, 0 withdrawals)", function () {
      const emptyPayload = createCanonicalEmptyBatchPayload(1n, 100n);
      const encoded = encodeBatchDA(emptyPayload);

      // Exactly 79 bytes V2 global header + 2 bytes withdrawal count = 81 bytes
      expect(encoded.length).to.equal(MIN_GLOBAL_HEADER_LENGTH + WITHDRAWAL_HEADER_LENGTH);
      expect(encoded.length).to.equal(85);

      const decoded = decodeBatchDA(encoded);
      expect(decoded.version).to.equal(CANONICAL_DA_VERSION);
      expect(decoded.batchId).to.equal(1n);
      expect(decoded.epochId).to.equal(100n);
      expect(decoded.markets).to.have.lengthOf(0);
      expect(decoded.withdrawals).to.have.lengthOf(0);
    });

    it("D1-2b: should encode and decode uint128 fees (> 2^64-1) in 93-byte V2 fill records", function () {
      const largeFee = (1n << 70n) + 12345n;
      const payload: CanonicalBatchDAPayload = {
        version: CANONICAL_DA_VERSION,
        batchId: 3n,
        epochId: 20n,
        feeVault: "0x000000000000000000000000000000000000fee1",
        depositCutoffBlockNumber: 95n,
        depositCutoffBlockHash: ethers.keccak256(Buffer.from("blk-95")),
        markets: [
          {
            baseToken: ZERO_ADDR,
            quoteToken: FUSD_ADDR,
            clearingPrice: ethers.parseUnits("5", 18),
            totalVolume: 10n ** 18n,
            fills: [
              {
                orderNonce: 1n,
                trader: TRADER_A,
                orderId: computeCanonicalOrderId(TRADER_A, 1, 20),
                side: "BUY",
                baseAmountFilled: 10n ** 18n,
                quoteAmountFilled: largeFee + 10n ** 18n,
                feeAmount: 0n
              },
              {
                orderNonce: 2n,
                trader: TRADER_B,
                orderId: computeCanonicalOrderId(TRADER_B, 2, 20),
                side: "SELL",
                baseAmountFilled: 10n ** 18n,
                quoteAmountFilled: 10n ** 18n,
                feeAmount: largeFee
              }
            ]
          }
        ],
        withdrawals: []
      };
      const encoded = encodeBatchDA(payload);
      expect(encoded.length).to.equal(83 + MARKET_HEADER_LENGTH + 2 * 93 + 2);
      const decoded = decodeBatchDA(encoded);
      expect(decoded.markets[0].fills[1].feeAmount).to.equal(largeFee);
      expect(decoded.depositCutoffBlockNumber).to.equal(95n);
      expect(decoded.depositCutoffBlockHash).to.equal(ethers.keccak256(Buffer.from("blk-95")));
    });

    it("D1-2: should serialize and deserialize single-market batch with zero loss", function () {
      const orderIdA = computeCanonicalOrderId(TRADER_A, 1, 10);
      const orderIdB = computeCanonicalOrderId(TRADER_B, 2, 10);

      const fillA: CanonicalFillRecord = {
        orderNonce: 1n,
        trader: TRADER_A,
        orderId: orderIdA,
        side: "BUY",
        baseAmountFilled: 50n * 10n ** 6n,
        quoteAmountFilled: 250n * 10n ** 18n,
        feeAmount: 1000n
      };

      const fillB: CanonicalFillRecord = {
        orderNonce: 2n,
        trader: TRADER_B,
        orderId: orderIdB,
        side: "SELL",
        baseAmountFilled: 50n * 10n ** 6n,
        quoteAmountFilled: 250n * 10n ** 18n,
        feeAmount: 1000n
      };

      const market: CanonicalMarketSection = {
        baseToken: ZERO_ADDR,
        quoteToken: FUSD_ADDR,
        clearingPrice: ethers.parseUnits("5", 18),
        totalVolume: 50n * 10n ** 6n,
        fills: [fillA, fillB]
      };

      const payload: CanonicalBatchDAPayload = {
        version: CANONICAL_DA_VERSION,
        batchId: 2n,
        epochId: 10n,
        markets: [market],
        withdrawals: []
      };

      const encoded = encodeBatchDA(payload);
      // Expected size: 83 (global V2) + 74 (market) + 2 * 93 (fills) + 2 (withdrawal header) = 345 bytes
      const expectedSize = 83 + 74 + 2 * 93 + 2;
      expect(encoded.length).to.equal(expectedSize);

      const decoded = decodeBatchDA(encoded);
      expect(decoded.version).to.equal(2);
      expect(decoded.batchId).to.equal(2n);
      expect(decoded.epochId).to.equal(10n);
      expect(decoded.markets).to.have.lengthOf(1);

      const decMarket = decoded.markets[0];
      expect(decMarket.baseToken.toLowerCase()).to.equal(ZERO_ADDR.toLowerCase());
      expect(decMarket.quoteToken.toLowerCase()).to.equal(FUSD_ADDR.toLowerCase());
      expect(decMarket.clearingPrice).to.equal(ethers.parseUnits("5", 18));
      expect(decMarket.totalVolume).to.equal(50n * 10n ** 6n);
      expect(decMarket.fills).to.have.lengthOf(2);

      expect(decMarket.fills[0].trader.toLowerCase()).to.equal(TRADER_A.toLowerCase());
      expect(decMarket.fills[0].side).to.equal("BUY");
      expect(decMarket.fills[0].baseAmountFilled).to.equal(50n * 10n ** 6n);
      expect(decMarket.fills[0].quoteAmountFilled).to.equal(250n * 10n ** 18n);

      expect(decMarket.fills[1].trader.toLowerCase()).to.equal(TRADER_B.toLowerCase());
      expect(decMarket.fills[1].side).to.equal("SELL");
      expect(decMarket.fills[1].baseAmountFilled).to.equal(50n * 10n ** 6n);
      expect(decMarket.fills[1].quoteAmountFilled).to.equal(250n * 10n ** 18n);
    });

    it("D1-3: should serialize multi-market batch with withdrawals and enforce deterministic sorting", function () {
      const withdrawal1: CanonicalWithdrawalRecord = {
        index: 1,
        recipient: TRADER_B,
        asset: ZERO_ADDR,
        amount: ethers.parseEther("2.5")
      };

      const withdrawal0: CanonicalWithdrawalRecord = {
        index: 0,
        recipient: TRADER_A,
        asset: FUSD_ADDR,
        amount: ethers.parseUnits("100", 18)
      };

      const marketBtc: CanonicalMarketSection = {
        baseToken: FBTC_ADDR,
        quoteToken: FUSD_ADDR,
        clearingPrice: ethers.parseUnits("60000", 18),
        totalVolume: 1n * 10n ** 18n,
        fills: [
          {
            orderNonce: 10n,
            trader: TRADER_A,
            orderId: computeCanonicalOrderId(TRADER_A, 10, 5),
            side: "BUY",
            baseAmountFilled: 1n * 10n ** 18n,
            quoteAmountFilled: 60000n * 10n ** 18n,
            feeAmount: 0n
          }
        ]
      };

      const marketQor: CanonicalMarketSection = {
        baseToken: ZERO_ADDR,
        quoteToken: FUSD_ADDR,
        clearingPrice: ethers.parseUnits("5", 18),
        totalVolume: 100n * 10n ** 6n,
        fills: [
          {
            orderNonce: 20n,
            trader: TRADER_B,
            orderId: computeCanonicalOrderId(TRADER_B, 20, 5),
            side: "SELL",
            baseAmountFilled: 100n * 10n ** 6n,
            quoteAmountFilled: 500n * 10n ** 18n,
            feeAmount: 0n
          }
        ]
      };

      // Pass markets and withdrawals in non-canonical order
      const payload1: CanonicalBatchDAPayload = {
        version: CANONICAL_DA_VERSION,
        batchId: 5n,
        epochId: 5n,
        markets: [marketBtc, marketQor], // BTC > QOR (address(0))
        withdrawals: [withdrawal1, withdrawal0] // Index 1 before Index 0
      };

      // Pass same data in canonical order
      const payload2: CanonicalBatchDAPayload = {
        version: CANONICAL_DA_VERSION,
        batchId: 5n,
        epochId: 5n,
        markets: [marketQor, marketBtc],
        withdrawals: [withdrawal0, withdrawal1]
      };

      const bytes1 = encodeBatchDA(payload1);
      const bytes2 = encodeBatchDA(payload2);

      // Invariant: Both must produce bit-for-bit identical byte outputs
      expect(Buffer.from(bytes1).equals(Buffer.from(bytes2))).to.be.true;

      const decoded = decodeBatchDA(bytes1);
      expect(decoded.markets[0].baseToken.toLowerCase()).to.equal(ZERO_ADDR.toLowerCase());
      expect(decoded.markets[1].baseToken.toLowerCase()).to.equal(FBTC_ADDR.toLowerCase());
      expect(decoded.withdrawals[0].index).to.equal(0);
      expect(decoded.withdrawals[1].index).to.equal(1);
    });
  });

  // =========================================================================
  // Dimension 2: Multi-Asset Decimal Scaling & Integer Arithmetic
  // =========================================================================
  describe("Dimension 2: Multi-Asset Decimal Scaling & Integer Arithmetic", function () {
    it("D2-1: should accurately compute quote amounts with asymmetric token decimals (6-dec base, 18-dec quote)", function () {
      // 50.0 QOR (6 decimals: 50,000,000) at 5.0 fUSD/QOR (18 decimals: 5 * 10^18)
      // Expected: 250 fUSD (18 decimals: 250 * 10^18)
      const baseAmount = 50n * 10n ** 6n;
      const price = 5n * 10n ** 18n;
      const quote = calculateQuoteAmountWithDecimals(baseAmount, price, 6, 18);
      expect(quote).to.equal(250n * 10n ** 18n);
    });

    it("D2-2: should accurately compute quote amounts with 18-dec base and 6-dec quote", function () {
      // 2.0 fETH (18 decimals: 2 * 10^18) at 3,000 USDC/ETH (18 decimals fixed point)
      // Quote token USDC has 6 decimals
      // Expected: 6,000 USDC (6 decimals: 6,000,000,000)
      const baseAmount = 2n * 10n ** 18n;
      const price = 3000n * 10n ** 18n;
      const quote = calculateQuoteAmountWithDecimals(baseAmount, price, 18, 6);
      expect(quote).to.equal(6000n * 10n ** 6n);
    });

    it("D2-3: should strictly reject negative values and invalid decimal ranges", function () {
      expect(() => calculateQuoteAmountWithDecimals(-1n, 100n, 6, 18)).to.throw(
        "must be non-negative"
      );
      expect(() => calculateQuoteAmountWithDecimals(100n, -1n, 6, 18)).to.throw(
        "must be non-negative"
      );
      expect(() => calculateQuoteAmountWithDecimals(100n, 100n, -1, 18)).to.throw(
        "Invalid token decimals"
      );
      expect(() => calculateQuoteAmountWithDecimals(100n, 100n, 6, 37)).to.throw(
        "Invalid token decimals"
      );
    });
  });

  // =========================================================================
  // Dimension 3: Malformed Payload Rejection & Bit-Level Tampering
  // =========================================================================
  describe("Dimension 3: Malformed Payload Rejection & Bit-Level Tampering", function () {
    it("D3-1: should reject truncated global headers (< 85 bytes)", function () {
      const truncated = new Uint8Array(84);
      expect(() => decodeBatchDA(truncated)).to.throw(/payload truncated/i);
    });

    it("D3-2: should reject unsupported DA version byte", function () {
      const payload = createCanonicalEmptyBatchPayload(1n, 1n);
      const bytes = encodeBatchDA(payload);
      bytes[0] = 1; // Mutate version from 2 to 1
      expect(() => decodeBatchDA(bytes)).to.throw(/unsupported version 1/i);
    });

    it("D3-3: should reject truncated market header", function () {
      const payload = createCanonicalEmptyBatchPayload(1n, 1n);
      payload.markets.push({
        baseToken: ZERO_ADDR,
        quoteToken: FUSD_ADDR,
        clearingPrice: 100n,
        totalVolume: 10n,
        fills: []
      });
      const bytes = encodeBatchDA(payload);
      const truncated = bytes.slice(0, bytes.length - 10);
      expect(() => decodeBatchDA(truncated)).to.throw();
    });

    it("D3-4: should reject payloads containing trailing garbage bytes", function () {
      const payload = createCanonicalEmptyBatchPayload(1n, 1n);
      const bytes = encodeBatchDA(payload);
      const withGarbage = new Uint8Array(bytes.length + 5);
      withGarbage.set(bytes, 0);
      withGarbage.set([0xde, 0xad, 0xbe, 0xef, 0x01], bytes.length);

      expect(() => decodeBatchDA(withGarbage)).to.throw(/trailing.*garbage/i);
    });

    it("D3-5: single-bit modification causes avalanche effect on dataHash", function () {
      const payload = createCanonicalEmptyBatchPayload(1n, 1n);
      const originalBytes = encodeBatchDA(payload);
      const originalHash = computeCanonicalDataHash(originalBytes);

      const mutatedBytes = new Uint8Array(originalBytes);
      mutatedBytes[5] ^= 0x01; // Flip 1 bit in batchId

      const mutatedHash = computeCanonicalDataHash(mutatedBytes);
      expect(mutatedHash).to.not.equal(originalHash);
    });
  });

  // =========================================================================
  // Dimension 4: Watchtower Layer 1 State Replay & Reconstruction
  // =========================================================================
  describe("Dimension 4: Watchtower Layer 1 State Replay & Reconstruction", function () {
    it("D4-1: should reconstruct full ledger state and assert root match from DA payload alone", function () {
      registerTokenDecimals(FUSD_ADDR, 18);
      const MOCK_SETTLER = "0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44";
      const ledger = new AccountLedger();
      ledger.credit(TRADER_A, FUSD_ADDR, 500n * 10n ** 18n);
      ledger.credit(TRADER_B, ZERO_ADDR, 100n * 10n ** 18n);
      const genesisRoot = ledger.computeStateRoot();

      // Execute matching engine batch
      const buyOrder = {
        trader: TRADER_A,
        baseToken: ZERO_ADDR,
        quoteToken: FUSD_ADDR,
        side: "BUY" as const,
        amount: 50n * 10n ** 18n,
        limitPrice: 5n * 10n ** 18n,
        nonce: 1,
        expiryBlock: 1000,
        epochId: 1
      };
      const sellOrder = {
        trader: TRADER_B,
        baseToken: ZERO_ADDR,
        quoteToken: FUSD_ADDR,
        side: "SELL" as const,
        amount: 50n * 10n ** 18n,
        limitPrice: 5n * 10n ** 18n,
        nonce: 2,
        expiryBlock: 1000,
        epochId: 1
      };

      const batchResult = executeBatchFBA(1, 1, [buyOrder, sellOrder], ledger, [], 9800, MOCK_SETTLER, 500);
      expect(batchResult.daPayload).to.not.be.undefined;
      expect(batchResult.daPayload!.length).to.be.greaterThan(21);

      // Watchtower initializes from zero knowledge of sequencer matching engine:
      // only has genesis ledger and L1 DA payload
      const watchtower = new OreVeilWatchtower();
      watchtower.ledger.credit(TRADER_A, FUSD_ADDR, 500n * 10n ** 18n);
      watchtower.ledger.credit(TRADER_B, ZERO_ADDR, 100n * 10n ** 18n);
      expect(watchtower.ledger.computeStateRoot()).to.equal(genesisRoot);

      // Replay batch from DA payload
      const replay = watchtower.replayBatchFromDA(1, batchResult.daPayload!, batchResult.dataHash);
      expect(replay.success).to.be.true;
      expect(replay.computedStateRoot).to.equal(batchResult.newStateRoot);
    });

    it("D4-2: should detect adversarial state divergence when on-chain root disagrees with DA payload replay", function () {
      const ledger = new AccountLedger();
      ledger.credit(TRADER_A, ZERO_ADDR, 100n);
      const genesisRoot = ledger.computeStateRoot();

      const emptyBatch = createCanonicalEmptyBatchPayload(1n, 1n);
      const daBytes = encodeBatchDA(emptyBatch);
      const dataHash = computeCanonicalDataHash(daBytes);

      const watchtower = new OreVeilWatchtower();
      watchtower.ledger.credit(TRADER_A, ZERO_ADDR, 100n);

      // Honest replay produces genesisRoot
      const replay = watchtower.replayBatchFromDA(1, daBytes, dataHash);
      expect(replay.success).to.be.true;
      expect(replay.computedStateRoot).to.equal(genesisRoot);

      // If an attacker claims newStateRoot = 0x9999...
      const forgedStateRoot = "0x9999999999999999999999999999999999999999999999999999999999999999";
      const alert = watchtower.detectAdversarialDivergence(1, forgedStateRoot, replay.computedStateRoot);
      expect(alert).to.not.be.null;
      expect(alert!.reason).to.include("StateTransitionMismatch");
      expect(watchtower.integrityStatus).to.equal("DIVERGENT");
    });
  });

  // =========================================================================
  // Dimension 5: Calldata Dimensions & Scalability Invariants
  // =========================================================================
  describe("Dimension 5: Calldata Dimensions & Scalability Invariants", function () {
    it("D5-1: should measure exact byte sizes for 0, 10, 50, and 250 fills", function () {
      // 0 fills
      const da0 = encodeBatchDA(createCanonicalEmptyBatchPayload(1n, 1n));
      expect(da0.length).to.equal(85);

      // 10 fills in 1 market
      const fills10: CanonicalFillRecord[] = [];
      for (let i = 0; i < 10; i++) {
        fills10.push({
          orderNonce: BigInt(i),
          trader: TRADER_A,
          orderId: computeCanonicalOrderId(TRADER_A, i, 1),
          side: i % 2 === 0 ? "BUY" : "SELL",
          baseAmountFilled: 1000n,
          quoteAmountFilled: 5000n,
          feeAmount: 0n
        });
      }
      const da10 = encodeBatchDA({
        version: 2,
        batchId: 1n,
        epochId: 1n,
        markets: [
          {
            baseToken: ZERO_ADDR,
            quoteToken: FUSD_ADDR,
            clearingPrice: ethers.parseUnits("5", 18),
            totalVolume: 5000n,
            fills: fills10
          }
        ],
        withdrawals: []
      });
      // 83 + 74 + 10 * 93 + 2 = 1,089 bytes
      expect(da10.length).to.equal(1089);

      // 50 fills in 1 market: 83 + 74 + 50 * 93 + 2 = 4,809 bytes
      const fills50: CanonicalFillRecord[] = [];
      for (let i = 0; i < 50; i++) {
        fills50.push({
          orderNonce: BigInt(i),
          trader: TRADER_A,
          orderId: computeCanonicalOrderId(TRADER_A, i, 1),
          side: i % 2 === 0 ? "BUY" : "SELL",
          baseAmountFilled: 1000n,
          quoteAmountFilled: 5000n,
          feeAmount: 0n
        });
      }
      const da50 = encodeBatchDA({
        version: 2,
        batchId: 1n,
        epochId: 1n,
        markets: [
          {
            baseToken: ZERO_ADDR,
            quoteToken: FUSD_ADDR,
            clearingPrice: ethers.parseUnits("5", 18),
            totalVolume: 25000n,
            fills: fills50
          }
        ],
        withdrawals: []
      });
      expect(da50.length).to.equal(4809);

      // 250 fills in 1 market: 83 + 74 + 250 * 93 + 2 = 23,409 bytes
      const fills250: CanonicalFillRecord[] = [];
      for (let i = 0; i < 250; i++) {
        fills250.push({
          orderNonce: BigInt(i),
          trader: TRADER_A,
          orderId: computeCanonicalOrderId(TRADER_A, i, 1),
          side: i % 2 === 0 ? "BUY" : "SELL",
          baseAmountFilled: 1000n,
          quoteAmountFilled: 5000n,
          feeAmount: 0n
        });
      }
      const da250 = encodeBatchDA({
        version: 2,
        batchId: 1n,
        epochId: 1n,
        markets: [
          {
            baseToken: ZERO_ADDR,
            quoteToken: FUSD_ADDR,
            clearingPrice: ethers.parseUnits("5", 18),
            totalVolume: 125000n,
            fills: fills250
          }
        ],
        withdrawals: []
      });
      expect(da250.length).to.equal(23409);
      // Invariant: 23,405 bytes fits easily within L1 blocks (max calldata ~128KB - 2MB)
      expect(da250.length).to.be.lessThan(65536);
    });
  });
});
