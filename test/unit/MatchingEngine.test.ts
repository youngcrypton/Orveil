import { expect } from "chai";
import { ethers } from "hardhat";
import * as crypto from "crypto";
import {
  calculateUniformClearingPrice,
  allocateFills,
  calculateQuoteAmount,
  getTokenDecimals,
  registerTokenDecimals,
  AccountLedger,
  buildWithdrawalTree,
  computeDataHash,
  executeBatchFBA,
  TradeFill,
  WithdrawalClaim
} from "../../sequencer/matchingEngine";
import {
  generateKemKeypair,
  createVerifiedKemContext,
  sealOrder,
  unsealOrder,
  signOrderEIP712,
  OrderParams
} from "../../client/orderClient";
import { OreVeilSettler } from "../../typechain-types";
import {
  encodeBatchDA,
  decodeBatchDA,
  createCanonicalEmptyBatchPayload
} from "../../sequencer/batchEncoding";
import {
  SeededPRNG,
  calculateReferenceUniformClearingPrice,
  allocateReferenceFills,
  registerRefTokenDecimals
} from "../helpers/referenceMatcher";
import { OreVeilWatchtower, ParsedBatchSettledEvent } from "../../watchtower/watcher";

describe("Sub-Phase 2.2: Frequent Batch Auction (FBA) Matching Engine & State Root Pipeline", function () {
  const NATIVE_QOR = ethers.ZeroAddress;
  const FUSD_ADDRESS = "0x1111111111111111111111111111111111111111";
  const FETH_ADDRESS = "0x2222222222222222222222222222222222222222";
  const USDC_6DEC_ADDRESS = "0x3333333333333333333333333333333333333333";
  const MOCK_SETTLER_ADDR = "0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44";

  before(function () {
    registerTokenDecimals(FUSD_ADDRESS, 18);
    registerTokenDecimals(FETH_ADDRESS, 18);
    registerTokenDecimals(USDC_6DEC_ADDRESS, 6);
    registerRefTokenDecimals(FUSD_ADDRESS, 18);
    registerRefTokenDecimals(FETH_ADDRESS, 18);
    registerRefTokenDecimals(USDC_6DEC_ADDRESS, 6);
  });

  const trader1 = "0x7DE7d6CC73002f44A76334392555C9A4dDc0B561";
  const trader2 = "0x1111111111111111111111111111111111111111";
  const trader3 = "0x2222222222222222222222222222222222222222";
  const trader4 = "0x3333333333333333333333333333333333333333";

  // Fixed point 18-decimal price helper: 1 unit = 10^18
  const parsePrice = (p: string | number) => ethers.parseUnits(p.toString(), 18);

  describe("Layer 1: Core Economic & Mathematical Invariants", function () {
    it("should guarantee uniform clearing price P* across all executed fills", function () {
      const orders: OrderParams[] = [
        {
          trader: trader1,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "BUY",
          amount: 100n * 10n ** 6n, // 100 QOR
          limitPrice: parsePrice(12),
          nonce: 1,
          expiryBlock: 100
        },
        {
          trader: trader2,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "BUY",
          amount: 100n * 10n ** 6n, // 100 QOR
          limitPrice: parsePrice(10),
          nonce: 2,
          expiryBlock: 100
        },
        {
          trader: trader3,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "SELL",
          amount: 100n * 10n ** 6n, // 100 QOR
          limitPrice: parsePrice(8),
          nonce: 3,
          expiryBlock: 100
        },
        {
          trader: trader4,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "SELL",
          amount: 100n * 10n ** 6n, // 100 QOR
          limitPrice: parsePrice(10),
          nonce: 4,
          expiryBlock: 100
        }
      ];

      const { clearingPrice, maxVolume } = calculateUniformClearingPrice(orders);
      expect(clearingPrice).to.be.gt(0n);
      expect(maxVolume).to.equal(200n * 10n ** 6n); // 200 QOR can execute at P = 10

      const { fills } = allocateFills(orders, clearingPrice, maxVolume);
      expect(fills.length).to.equal(4);

      // Verify every single trade executed at the exact same uniform price
      for (const fill of fills) {
        expect(fill.clearingPrice).to.equal(clearingPrice);
      }
    });

    it("should maximize executed trade volume across candidate price levels", function () {
      // At price 10: Demand = 150, Supply = 150 -> Vol = 150
      // At price 12: Demand = 50, Supply = 150 -> Vol = 50
      // At price 8: Demand = 150, Supply = 50 -> Vol = 50
      const orders: OrderParams[] = [
        {
          trader: trader1,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "BUY",
          amount: 50n * 10n ** 6n,
          limitPrice: parsePrice(12),
          nonce: 1,
          expiryBlock: 100
        },
        {
          trader: trader2,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "BUY",
          amount: 100n * 10n ** 6n,
          limitPrice: parsePrice(10),
          nonce: 2,
          expiryBlock: 100
        },
        {
          trader: trader3,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "SELL",
          amount: 50n * 10n ** 6n,
          limitPrice: parsePrice(8),
          nonce: 3,
          expiryBlock: 100
        },
        {
          trader: trader4,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "SELL",
          amount: 100n * 10n ** 6n,
          limitPrice: parsePrice(10),
          nonce: 4,
          expiryBlock: 100
        }
      ];

      const { clearingPrice, maxVolume } = calculateUniformClearingPrice(orders);
      expect(clearingPrice).to.equal(parsePrice(10));
      expect(maxVolume).to.equal(150n * 10n ** 6n);
    });

    it("should resolve multiple volume-maximizing prices to the deterministic midpoint plateau (P_min + P_max) / 2", function () {
      // Buyer willing to buy at 20, seller willing to sell at 10.
      // Every price between 10 and 20 yields volume = 100.
      // Plateau min = 10, max = 20. Deterministic midpoint = (10 + 20) / 2 = 15.
      const orders: OrderParams[] = [
        {
          trader: trader1,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "BUY",
          amount: 100n * 10n ** 6n,
          limitPrice: parsePrice(20),
          nonce: 1,
          expiryBlock: 100
        },
        {
          trader: trader2,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "SELL",
          amount: 100n * 10n ** 6n,
          limitPrice: parsePrice(10),
          nonce: 2,
          expiryBlock: 100
        }
      ];

      const { clearingPrice, maxVolume } = calculateUniformClearingPrice(orders);
      expect(maxVolume).to.equal(100n * 10n ** 6n);
      expect(clearingPrice).to.equal(parsePrice(15));
    });

    it("should strictly enforce buyer and seller limit prices (zero negative surplus)", function () {
      const orders: OrderParams[] = [
        {
          trader: trader1,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "BUY",
          amount: 100n * 10n ** 6n,
          limitPrice: parsePrice(14),
          nonce: 1,
          expiryBlock: 100
        },
        {
          trader: trader2,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "SELL",
          amount: 100n * 10n ** 6n,
          limitPrice: parsePrice(8),
          nonce: 2,
          expiryBlock: 100
        }
      ];

      const { clearingPrice, maxVolume } = calculateUniformClearingPrice(orders);
      const { fills } = allocateFills(orders, clearingPrice, maxVolume);

      for (const fill of fills) {
        if (fill.side === "BUY") {
          expect(fill.clearingPrice).to.be.lte(parsePrice(14));
        } else {
          expect(fill.clearingPrice).to.be.gte(parsePrice(8));
        }
      }
    });

    it("should enforce exact conservation of token value (zero wei leakage) for base and quote assets", function () {
      const orders: OrderParams[] = [
        {
          trader: trader1,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "BUY",
          amount: 333333333n, // 333.333333 QOR
          limitPrice: parsePrice(3.141592),
          nonce: 1,
          expiryBlock: 100
        },
        {
          trader: trader2,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "SELL",
          amount: 333333333n,
          limitPrice: parsePrice(3.141592),
          nonce: 2,
          expiryBlock: 100
        }
      ];

      const { clearingPrice, maxVolume } = calculateUniformClearingPrice(orders);
      const { fills } = allocateFills(orders, clearingPrice, maxVolume);

      const buyFills = fills.filter((f) => f.side === "BUY");
      const sellFills = fills.filter((f) => f.side === "SELL");

      const totalBaseBought = buyFills.reduce((acc, f) => acc + f.baseAmountFilled, 0n);
      const totalBaseSold = sellFills.reduce((acc, f) => acc + f.baseAmountFilled, 0n);
      expect(totalBaseBought).to.equal(totalBaseSold);

      const totalQuotePaid = buyFills.reduce((acc, f) => acc + f.quoteAmountFilled, 0n);
      const totalQuoteReceived = sellFills.reduce((acc, f) => acc + f.quoteAmountFilled, 0n);
      expect(totalQuotePaid).to.equal(totalQuoteReceived);
    });
  });

  describe("Layer 2: Edge Cases & Boundary Conditions", function () {
    it("should clear zero volume for non-crossing orderbooks (highest bid < lowest ask)", function () {
      const orders: OrderParams[] = [
        {
          trader: trader1,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "BUY",
          amount: 100n * 10n ** 6n,
          limitPrice: parsePrice(9), // Bid 9
          nonce: 1,
          expiryBlock: 100
        },
        {
          trader: trader2,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "SELL",
          amount: 100n * 10n ** 6n,
          limitPrice: parsePrice(11), // Ask 11
          nonce: 2,
          expiryBlock: 100
        }
      ];

      const { clearingPrice, maxVolume } = calculateUniformClearingPrice(orders);
      expect(clearingPrice).to.equal(0n);
      expect(maxVolume).to.equal(0n);

      const { fills, unfilledOrders } = allocateFills(orders, clearingPrice, maxVolume);
      expect(fills.length).to.equal(0);
      expect(unfilledOrders.length).to.equal(2);
    });

    it("should clear zero volume when orderbook is one-sided (bids only or asks only)", function () {
      const bidsOnly: OrderParams[] = [
        {
          trader: trader1,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "BUY",
          amount: 100n * 10n ** 6n,
          limitPrice: parsePrice(10),
          nonce: 1,
          expiryBlock: 100
        }
      ];

      const resultBids = calculateUniformClearingPrice(bidsOnly);
      expect(resultBids.clearingPrice).to.equal(0n);
      expect(resultBids.maxVolume).to.equal(0n);

      const asksOnly: OrderParams[] = [
        {
          trader: trader2,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "SELL",
          amount: 100n * 10n ** 6n,
          limitPrice: parsePrice(10),
          nonce: 2,
          expiryBlock: 100
        }
      ];

      const resultAsks = calculateUniformClearingPrice(asksOnly);
      expect(resultAsks.clearingPrice).to.equal(0n);
      expect(resultAsks.maxVolume).to.equal(0n);
    });

    it("should handle completely empty auction epoch (0 orders) without reverting", function () {
      const emptyResult = calculateUniformClearingPrice([]);
      expect(emptyResult.clearingPrice).to.equal(0n);
      expect(emptyResult.maxVolume).to.equal(0n);

      const { fills, unfilledOrders } = allocateFills([], 0n, 0n);
      expect(fills.length).to.equal(0);
      expect(unfilledOrders.length).to.equal(0);
    });

    it("should correctly execute a single exact match (1 buyer at P, 1 seller at P)", function () {
      const orders: OrderParams[] = [
        {
          trader: trader1,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "BUY",
          amount: 50n * 10n ** 6n,
          limitPrice: parsePrice(10),
          nonce: 1,
          expiryBlock: 100
        },
        {
          trader: trader2,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "SELL",
          amount: 50n * 10n ** 6n,
          limitPrice: parsePrice(10),
          nonce: 2,
          expiryBlock: 100
        }
      ];

      const { clearingPrice, maxVolume } = calculateUniformClearingPrice(orders);
      expect(clearingPrice).to.equal(parsePrice(10));
      expect(maxVolume).to.equal(50n * 10n ** 6n);

      const { fills, unfilledOrders } = allocateFills(orders, clearingPrice, maxVolume);
      expect(fills.length).to.equal(2);
      expect(unfilledOrders.length).to.equal(0);
      expect(fills[0].baseAmountFilled).to.equal(50n * 10n ** 6n);
      expect(fills[1].baseAmountFilled).to.equal(50n * 10n ** 6n);
    });

    it("should filter out non-positive order amounts", function () {
      const orders: OrderParams[] = [
        {
          trader: trader1,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "BUY",
          amount: 0n,
          limitPrice: parsePrice(10),
          nonce: 1,
          expiryBlock: 100
        },
        {
          trader: trader2,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "SELL",
          amount: 100n * 10n ** 6n,
          limitPrice: parsePrice(10),
          nonce: 2,
          expiryBlock: 100
        }
      ];

      const { clearingPrice, maxVolume } = calculateUniformClearingPrice(orders);
      expect(clearingPrice).to.equal(0n);
      expect(maxVolume).to.equal(0n);
    });
  });

  describe("Layer 3: Pro-Rata Marginal Fairness & Remainder Allocation", function () {
    it("should fill inframarginal orders 100% before allocating to marginal orders", function () {
      // Buyer 1 bids 15 (inframarginal) for 100
      // Buyer 2 bids 10 (marginal) for 100
      // Seller 1 asks 10 (marginal) for 150
      // Clearing price = 10, max volume = 150
      // Buyer 1 gets 100% (100)
      // Buyer 2 gets remaining 50
      const orders: OrderParams[] = [
        {
          trader: trader1,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "BUY",
          amount: 100n * 10n ** 6n,
          limitPrice: parsePrice(15),
          nonce: 1,
          expiryBlock: 100
        },
        {
          trader: trader2,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "BUY",
          amount: 100n * 10n ** 6n,
          limitPrice: parsePrice(10),
          nonce: 2,
          expiryBlock: 100
        },
        {
          trader: trader3,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "SELL",
          amount: 150n * 10n ** 6n,
          limitPrice: parsePrice(10),
          nonce: 3,
          expiryBlock: 100
        }
      ];

      const { clearingPrice, maxVolume } = calculateUniformClearingPrice(orders);
      expect(clearingPrice).to.equal(parsePrice(10));
      expect(maxVolume).to.equal(150n * 10n ** 6n);

      const { fills, unfilledOrders } = allocateFills(orders, clearingPrice, maxVolume);
      const b1Fill = fills.find((f) => f.trader === trader1);
      const b2Fill = fills.find((f) => f.trader === trader2);

      expect(b1Fill?.baseAmountFilled).to.equal(100n * 10n ** 6n); // 100% filled
      expect(b2Fill?.baseAmountFilled).to.equal(50n * 10n ** 6n); // 50% marginal fill

      // Unfilled order has remaining 50
      const b2Unfilled = unfilledOrders.find((o) => o.trader === trader2);
      expect(b2Unfilled?.amount).to.equal(50n * 10n ** 6n);
    });

    it("should fairly divide marginal volume pro-rata among multiple competing marginal buyers", function () {
      // Buyer A bids 10 for 200 units
      // Buyer B bids 10 for 100 units
      // Seller offers 150 units at 10
      // Buyer A gets (200 * 150) / 300 = 100 units
      // Buyer B gets (100 * 150) / 300 = 50 units
      const orders: OrderParams[] = [
        {
          trader: trader1,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "BUY",
          amount: 200n * 10n ** 6n,
          limitPrice: parsePrice(10),
          nonce: 1,
          expiryBlock: 100
        },
        {
          trader: trader2,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "BUY",
          amount: 100n * 10n ** 6n,
          limitPrice: parsePrice(10),
          nonce: 2,
          expiryBlock: 100
        },
        {
          trader: trader3,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "SELL",
          amount: 150n * 10n ** 6n,
          limitPrice: parsePrice(10),
          nonce: 3,
          expiryBlock: 100
        }
      ];

      const { clearingPrice, maxVolume } = calculateUniformClearingPrice(orders);
      const { fills } = allocateFills(orders, clearingPrice, maxVolume);

      const fillA = fills.find((f) => f.trader === trader1);
      const fillB = fills.find((f) => f.trader === trader2);

      expect(fillA?.baseAmountFilled).to.equal(100n * 10n ** 6n);
      expect(fillB?.baseAmountFilled).to.equal(50n * 10n ** 6n);
    });

    it("should fairly divide marginal volume pro-rata among multiple competing marginal sellers", function () {
      // Seller A offers 300 units at 10
      // Seller B offers 100 units at 10
      // Buyer bids for 200 units at 10
      // Total seller supply = 400
      // Seller A gets (300 * 200) / 400 = 150 units
      // Seller B gets (100 * 200) / 400 = 50 units
      const orders: OrderParams[] = [
        {
          trader: trader1,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "BUY",
          amount: 200n * 10n ** 6n,
          limitPrice: parsePrice(10),
          nonce: 1,
          expiryBlock: 100
        },
        {
          trader: trader2,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "SELL",
          amount: 300n * 10n ** 6n,
          limitPrice: parsePrice(10),
          nonce: 2,
          expiryBlock: 100
        },
        {
          trader: trader3,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "SELL",
          amount: 100n * 10n ** 6n,
          limitPrice: parsePrice(10),
          nonce: 3,
          expiryBlock: 100
        }
      ];

      const { clearingPrice, maxVolume } = calculateUniformClearingPrice(orders);
      const { fills } = allocateFills(orders, clearingPrice, maxVolume);

      const fillA = fills.find((f) => f.trader === trader2);
      const fillB = fills.find((f) => f.trader === trader3);

      expect(fillA?.baseAmountFilled).to.equal(150n * 10n ** 6n);
      expect(fillB?.baseAmountFilled).to.equal(50n * 10n ** 6n);
    });

    it("should deterministically assign integer division remainder to first marginal order", function () {
      // 3 marginal buyers wanting 100 each (total 300).
      // Available sell volume = 100.
      // Pro-rata: 100 * 100 / 300 = 33 units each. Sum = 99. Remainder = 1.
      // First marginal order must get 33 + 1 = 34. Total filled = 100.
      const orders: OrderParams[] = [
        {
          trader: trader1,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "BUY",
          amount: 100n,
          limitPrice: parsePrice(10),
          nonce: 1,
          expiryBlock: 100
        },
        {
          trader: trader2,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "BUY",
          amount: 100n,
          limitPrice: parsePrice(10),
          nonce: 2,
          expiryBlock: 100
        },
        {
          trader: trader3,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "BUY",
          amount: 100n,
          limitPrice: parsePrice(10),
          nonce: 3,
          expiryBlock: 100
        },
        {
          trader: trader4,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "SELL",
          amount: 100n,
          limitPrice: parsePrice(10),
          nonce: 4,
          expiryBlock: 100
        }
      ];

      const { clearingPrice, maxVolume } = calculateUniformClearingPrice(orders);
      expect(maxVolume).to.equal(100n);

      const { fills } = allocateFills(orders, clearingPrice, maxVolume);
      const buyFills = fills.filter((f) => f.side === "BUY");
      const totalBuyFilled = buyFills.reduce((acc, f) => acc + f.baseAmountFilled, 0n);

      expect(totalBuyFilled).to.equal(100n);
      expect(buyFills[0].baseAmountFilled).to.equal(34n);
      expect(buyFills[1].baseAmountFilled).to.equal(33n);
      expect(buyFills[2].baseAmountFilled).to.equal(33n);
    });
  });

  describe("Layer 4: Heterogeneous Token Decimals & Scale Invariants", function () {
    it("should identify token decimals accurately (18 for EVM Native QOR, configured for ERC-20s) and reject unregistered ERC-20s", function () {
      expect(getTokenDecimals(NATIVE_QOR)).to.equal(18);
      expect(getTokenDecimals(FUSD_ADDRESS)).to.equal(18);
      expect(getTokenDecimals(FETH_ADDRESS)).to.equal(18);
      expect(getTokenDecimals(USDC_6DEC_ADDRESS)).to.equal(6);
      expect(() => getTokenDecimals("0x9999999999999999999999999999999999999999")).to.throw(
        "decimal configuration not registered"
      );
    });

    it("should scale Native QOR (18 decimals EVM wei) base token against ERC-20 (18 decimals) quote token", function () {
      // 10 QOR = 10 * 10^18 wei (18 decimals)
      // Price = 2.50 fUSD per QOR (18 decimals)
      // Expected quoteAmount = 25 * 10^18 fUSD wei
      const baseAmount = ethers.parseEther("10");
      const price = parsePrice(2.5);
      const quoteAmount = calculateQuoteAmount(baseAmount, price, NATIVE_QOR, FUSD_ADDRESS);

      expect(quoteAmount).to.equal(ethers.parseEther("25.0"));
    });

    it("should scale Native QOR (18 decimals) against 6-decimal ERC-20 (USDC) as quote or base", function () {
      // 10 QOR (18 dec) * 2.5 USDC (6 dec) = 25 * 10^6 USDC units
      const qorBaseAmount = ethers.parseEther("10");
      const priceQorUsdc = parsePrice(2.5);
      expect(calculateQuoteAmount(qorBaseAmount, priceQorUsdc, NATIVE_QOR, USDC_6DEC_ADDRESS)).to.equal(
        25n * 10n ** 6n
      );

      // 100 USDC (6 dec) * 0.5 QOR (18 dec) = 50 * 10^18 QOR wei
      const usdcBaseAmount = 100n * 10n ** 6n;
      const priceUsdcQor = parsePrice(0.5);
      expect(calculateQuoteAmount(usdcBaseAmount, priceUsdcQor, USDC_6DEC_ADDRESS, NATIVE_QOR)).to.equal(
        ethers.parseEther("50.0")
      );
    });

    it("should scale ERC-20 (18 decimals) base token against ERC-20 (18 decimals) quote token", function () {
      // 1 fETH = 10^18 wei
      // Price = 3,000 fUSD (18 decimals)
      // Expected quoteAmount = 3,000 * 10^18 wei
      const baseAmount = ethers.parseEther("1.0");
      const price = parsePrice(3000);
      const quoteAmount = calculateQuoteAmount(baseAmount, price, FETH_ADDRESS, FUSD_ADDRESS);

      expect(quoteAmount).to.equal(ethers.parseUnits("3000", 18));
    });

    it("should handle extreme token values up to 10^24 wei without precision loss", function () {
      // 1,000,000 fETH = 10^24 wei
      // Price = 3,250.75 fUSD
      const baseAmount = 10n ** 24n;
      const price = parsePrice("3250.75");
      const quoteAmount = calculateQuoteAmount(baseAmount, price, FETH_ADDRESS, FUSD_ADDRESS);

      // Expected = 10^24 * 3250.75 = 3.25075 * 10^27
      const expected = (10n ** 24n * parsePrice("3250.75")) / 10n ** 18n;
      expect(quoteAmount).to.equal(expected);
    });
  });

  describe("Layer 5: End-to-End Cryptographic State & Settler Proof Integration", function () {
    let settler: OreVeilSettler;
    let owner: any;
    let recipientSigner: any;
    let sequencerKeypair: { publicKey: Uint8Array; secretKey: Uint8Array };
    const validPubKey = "0x" + crypto.randomBytes(2592).toString("hex");
    const validSig = "0x" + crypto.randomBytes(4627).toString("hex");
    const PQC_PRECOMPILE = "0x0000000000000000000000000000000000000a01";
    const BYTECODE_RETURN_TRUE = "0x600160005260206000f3"; // PUSH1 0x01, PUSH1 0x00, MSTORE, PUSH1 0x20, PUSH1 0x00, RETURN (true)

    beforeEach(async function () {
      [owner, recipientSigner] = await ethers.getSigners();
      sequencerKeypair = generateKemKeypair();

      // Configure precompile mock on local Hardhat EVM to return true
      await ethers.provider.send("hardhat_setCode", [PQC_PRECOMPILE, BYTECODE_RETURN_TRUE]);

      // Install mock PQC status precompile (0x...a02)
      const statusController = await (await ethers.getContractFactory("MockPQCStatus")).deploy();
      await statusController.configure(true, 1, validPubKey, true, false);
      const statusRelay = await (await ethers.getContractFactory("MockPQCStatusRelay")).deploy(await statusController.getAddress());
      const statusRelayCode = await ethers.provider.getCode(await statusRelay.getAddress());
      await ethers.provider.send("hardhat_setCode", ["0x0000000000000000000000000000000000000a02", statusRelayCode]);

      // Deploy OreVeilSettler for L1 proof validation
      const OreVeilSettlerFactory = await ethers.getContractFactory("OreVeilSettler");
      settler = (await OreVeilSettlerFactory.deploy(owner.address)) as unknown as OreVeilSettler;
      await settler.waitForDeployment();

      await settler.connect(owner).setTrustedFeeVault("0x000000000000000000000000000000000000fee1");

      // Register sequencer with bond
      const kemHash = ethers.keccak256(crypto.randomBytes(1568));
      await settler.connect(owner).registerSequencer(validPubKey, kemHash, owner.address, { value: ethers.parseEther("10.0") });
    });

    it("should execute end-to-end confidential pipeline: sealOrder -> unsealOrder -> executeBatchFBA -> update ledger", async function () {
      const ledger = new AccountLedger();
      const wallet1 = ethers.Wallet.createRandom();
      const wallet2 = ethers.Wallet.createRandom();
      const t1 = wallet1.address;
      const t2 = wallet2.address;

      // 1. Initial State: Fund t1 with 1,000 fUSD and t2 with 100 QOR (18 decimals wei)
      ledger.credit(t1, FUSD_ADDRESS, ethers.parseEther("1000.0"));
      ledger.credit(t2, NATIVE_QOR, ethers.parseEther("100.0"));
      const initialRoot = ledger.computeStateRoot();
      expect(initialRoot).to.not.equal(ethers.ZeroHash);

      // 2. Client Side: Trader 1 seals BUY order (wants 100 QOR @ 5 fUSD max)
      const buyParams: OrderParams = {
        trader: t1,
        baseToken: NATIVE_QOR,
        quoteToken: FUSD_ADDRESS,
        side: "BUY",
        amount: ethers.parseEther("100.0"),
        limitPrice: parsePrice(5),
        nonce: 1,
        expiryBlock: 1000,
        epochId: 1
      };
      const sequencerAddress = "0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44";
      const signedBuy = await signOrderEIP712(buyParams, wallet1, 9800, sequencerAddress);
      const kemFingerprint = ethers.keccak256(sequencerKeypair.publicKey);
      const kemContext = createVerifiedKemContext({
        registryResponse: {
          found: true,
          key: {
            address: sequencerAddress,
            algorithm_id: 2,
            algorithm_name: "ML-KEM-1024",
            public_key: Buffer.from(sequencerKeypair.publicKey).toString("base64")
          }
        },
        expectedSequencerAddress: sequencerAddress,
        contractKemKeyHash: kemFingerprint,
        isRotationPaused: false
      });
      const sealedBuy = sealOrder(signedBuy, kemContext, 1, 9800, sequencerAddress);

      // 3. Client Side: Trader 2 seals SELL order (offers 100 QOR @ 5 fUSD min)
      const sellParams: OrderParams = {
        trader: t2,
        baseToken: NATIVE_QOR,
        quoteToken: FUSD_ADDRESS,
        side: "SELL",
        amount: ethers.parseEther("100.0"),
        limitPrice: parsePrice(5),
        nonce: 2,
        expiryBlock: 1000,
        epochId: 1
      };
      const signedSell = await signOrderEIP712(sellParams, wallet2, 9800, sequencerAddress);
      const sealedSell = sealOrder(signedSell, kemContext, 1, 9800, sequencerAddress);

      // 4. Sequencer Side: Unseal orders using secret key
      const unsealedBuy = unsealOrder(sealedBuy, sequencerKeypair.secretKey);
      const unsealedSell = unsealOrder(sealedSell, sequencerKeypair.secretKey);

      // 5. Sequencer Side: Execute batch
      const result = executeBatchFBA(1, 1, [unsealedBuy, unsealedSell], ledger, [], 9800, sequencerAddress, 500);

      expect(result.clearingPrice).to.equal(parsePrice(5));
      expect(result.totalVolume).to.equal(ethers.parseEther("100.0"));
      expect(result.fills.length).to.equal(2);
      expect(result.prevStateRoot).to.equal(initialRoot);
      expect(result.newStateRoot).to.not.equal(initialRoot);
      expect(result.dataHash).to.not.equal(ethers.ZeroHash);

      // 6. Verify Post-Trade Balances:
      // Trader 1 paid 500 fUSD (100 * 5) and received 100 QOR (10^20 wei)
      expect(ledger.getBalance(t1, FUSD_ADDRESS)).to.equal(ethers.parseEther("500.0"));
      expect(ledger.getBalance(t1, NATIVE_QOR)).to.equal(ethers.parseEther("100.0"));

      // Trader 2 sold 100 QOR and received 500 fUSD
      expect(ledger.getBalance(t2, NATIVE_QOR)).to.equal(0n);
      expect(ledger.getBalance(t2, FUSD_ADDRESS)).to.equal(ethers.parseEther("500.0"));
    });

    it("should generate valid L1 withdrawal Merkle tree verifiable on-chain by OreVeilSettler contract", async function () {
      const ledger = new AccountLedger();
      const recipient = recipientSigner.address;
      const withdrawalAmount = ethers.parseEther("5.0");

      // Fund contract with native QOR for withdrawals via depositNative
      await settler.connect(owner).depositNative({
        value: ethers.parseEther("10.0")
      });

      // Credit recipient and trader2 on L2 ledger
      ledger.credit(recipient, NATIVE_QOR, withdrawalAmount);
      ledger.credit(trader2, NATIVE_QOR, ethers.parseEther("1.0"));
      const genesisStateRoot = ledger.computeStateRoot();

      // Settle genesis batch 1 to initialize latestStateRoot on settler
      const genesisDA = encodeBatchDA(createCanonicalEmptyBatchPayload(1n, 1n, { postAccountCount: 2 }));
      await settler.settleBatch(
        1n,
        ethers.ZeroHash,
        genesisStateRoot,
        ethers.ZeroHash,
        genesisDA,
        validSig
      );

      // Advance past Batch 1 challenge window so Batch 2 can settle
      await ethers.provider.send("evm_increaseTime", [60]);
      await ethers.provider.send("evm_mine", []);

      // Create withdrawal claim
      const withdrawals: WithdrawalClaim[] = [
        {
          index: 0,
          recipient,
          asset: NATIVE_QOR,
          amount: withdrawalAmount
        },
        {
          index: 1,
          recipient: trader2,
          asset: NATIVE_QOR,
          amount: ethers.parseEther("1.0")
        }
      ];

      const currentChainId = Number((await ethers.provider.getNetwork()).chainId);
      const settlerAddress = await settler.getAddress();

      // Execute batch 2 with withdrawal bound to settler address and batchId
      const batchResult = executeBatchFBA(
        2,
        2,
        [],
        ledger,
        withdrawals,
        currentChainId,
        settlerAddress,
        500
      );
      expect(batchResult.withdrawalRoot).to.not.equal(ethers.ZeroHash);

      // Settle batch 2 on L1 Settler contract
      await settler.settleBatch(
        2n,
        genesisStateRoot,
        batchResult.newStateRoot,
        batchResult.withdrawalRoot,
        batchResult.daPayload!,
        validSig
      );

      // Get Merkle proof for recipient (index 0) bound to settlerAddress and batchId 2
      const { getProof } = buildWithdrawalTree(withdrawals, currentChainId, settlerAddress, 2);
      const proof = getProof(0);

      // Advance past CHALLENGE_WINDOW (60s)
      await ethers.provider.send("evm_increaseTime", [60]);
      await ethers.provider.send("evm_mine", []);

      // Execute withdrawal on-chain for batch 2
      const balanceBefore = await ethers.provider.getBalance(recipient);
      await expect(
        settler.executeWithdrawal(2n, 0n, recipient, NATIVE_QOR, withdrawalAmount, proof)
      )
        .to.emit(settler, "WithdrawalExecuted")
        .withArgs(2n, 0n, recipient, NATIVE_QOR, withdrawalAmount);

      const balanceAfter = await ethers.provider.getBalance(recipient);
      expect(balanceAfter - balanceBefore).to.equal(withdrawalAmount);
    });

    it("should execute 50-epoch randomized fuzzing stress test without balance underflows or invariant violations", function () {
      const ledger = new AccountLedger();
      const traders = [trader1, trader2, trader3, trader4];

      // Pre-fund all traders with massive balances to support 50 epochs of trading
      for (const t of traders) {
        ledger.credit(t, NATIVE_QOR, ethers.parseEther("10000000.0")); // 10M QOR
        ledger.credit(t, FUSD_ADDRESS, ethers.parseEther("100000000.0")); // 100M fUSD
      }

      for (let epoch = 1; epoch <= 50; epoch++) {
        const orderCount = 10 + (epoch % 15);
        const orders: OrderParams[] = [];

        for (let i = 0; i < orderCount; i++) {
          const t = traders[i % traders.length];
          const isBuy = (i + epoch) % 2 === 0;
          // Random price between 5 and 15
          const priceNum = 5 + ((epoch * 17 + i * 31) % 11);
          // Random amount between 10 and 100 QOR
          const amountNum = 10 + ((epoch * 13 + i * 7) % 91);

          orders.push({
            trader: t,
            baseToken: NATIVE_QOR,
            quoteToken: FUSD_ADDRESS,
            side: isBuy ? "BUY" : "SELL",
            amount: BigInt(amountNum) * 10n ** 18n,
            limitPrice: parsePrice(priceNum),
            nonce: epoch * 100 + i,
            expiryBlock: 10000
          });
        }

        const result = executeBatchFBA(epoch, epoch, orders, ledger, [], 9800, MOCK_SETTLER_ADDR, 5000);

        // Invariant 1: Uniform price on all fills
        for (const fill of result.fills) {
          expect(fill.clearingPrice).to.equal(result.clearingPrice);
        }

        // Invariant 2: Limit price enforcement
        for (const fill of result.fills) {
          const original = orders.find((o) => BigInt(o.nonce ?? 0) === BigInt(fill.orderNonce));
          expect(original).to.not.be.undefined;
          if (fill.side === "BUY") {
            expect(fill.clearingPrice).to.be.lte(original!.limitPrice);
          } else {
            expect(fill.clearingPrice).to.be.gte(original!.limitPrice);
          }
        }

        // Invariant 3: Conservation of value
        const buyFills = result.fills.filter((f) => f.side === "BUY");
        const sellFills = result.fills.filter((f) => f.side === "SELL");
        const baseBought = buyFills.reduce((acc, f) => acc + f.baseAmountFilled, 0n);
        const baseSold = sellFills.reduce((acc, f) => acc + f.baseAmountFilled, 0n);
        expect(baseBought).to.equal(baseSold);

        const quotePaid = buyFills.reduce((acc, f) => acc + f.quoteAmountFilled, 0n);
        const quoteRecv = sellFills.reduce((acc, f) => acc + f.quoteAmountFilled, 0n);
        expect(quotePaid).to.equal(quoteRecv);

        // Invariant 4: No balances went negative in ledger
        for (const t of traders) {
          expect(ledger.getBalance(t, NATIVE_QOR)).to.be.gte(0n);
          expect(ledger.getBalance(t, FUSD_ADDRESS)).to.be.gte(0n);
        }
      }
    });
  });

  describe("Layer 6: Decoupled Marginal Rationing & Plateau Tie-Breaking", function () {
    it("should resolve the mandatory asymmetric book (BUY A 10@100, BUY B 10@95, SELL A 5@90, SELL B 20@110) correctly", function () {
      // In this asymmetric book:
      // Maximum executable volume is Q* = 5.
      // Candidate price interval with volume 5 is [90, 100], deterministic midpoint P* = 95.
      // Buy side: Buy A (100) is marginal (P_M^B = 100), gets 5 units (50%).
      // Buy B (95) gets 0 units (0%) even though its limit 95 >= P*.
      // Sell side: Sell A (90) is marginal (P_M^S = 90), gets 5 units (100%).
      // Sell B (110) gets 0 units (0%).
      const orders: OrderParams[] = [
        {
          trader: trader1,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "BUY",
          amount: 10n * 10n ** 6n,
          limitPrice: parsePrice(100),
          nonce: 1,
          expiryBlock: 100
        },
        {
          trader: trader2,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "BUY",
          amount: 10n * 10n ** 6n,
          limitPrice: parsePrice(95),
          nonce: 2,
          expiryBlock: 100
        },
        {
          trader: trader3,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "SELL",
          amount: 5n * 10n ** 6n,
          limitPrice: parsePrice(90),
          nonce: 3,
          expiryBlock: 100
        },
        {
          trader: trader4,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "SELL",
          amount: 20n * 10n ** 6n,
          limitPrice: parsePrice(110),
          nonce: 4,
          expiryBlock: 100
        }
      ];

      const { clearingPrice, maxVolume } = calculateUniformClearingPrice(orders);
      expect(maxVolume).to.equal(5n * 10n ** 6n);
      expect(clearingPrice).to.equal(parsePrice(95));

      const { fills, unfilledOrders } = allocateFills(orders, clearingPrice, maxVolume);
      expect(fills.length).to.equal(2);

      const fillBuyA = fills.find((f) => f.trader === trader1 && f.side === "BUY");
      const fillBuyB = fills.find((f) => f.trader === trader2 && f.side === "BUY");
      const fillSellA = fills.find((f) => f.trader === trader3 && f.side === "SELL");
      const fillSellB = fills.find((f) => f.trader === trader4 && f.side === "SELL");

      expect(fillBuyA?.baseAmountFilled).to.equal(5n * 10n ** 6n);
      expect(fillBuyB).to.be.undefined;
      expect(fillSellA?.baseAmountFilled).to.equal(5n * 10n ** 6n);
      expect(fillSellB).to.be.undefined;

      // Both executed at uniform clearing price P* = 95
      expect(fillBuyA?.clearingPrice).to.equal(parsePrice(95));
      expect(fillSellA?.clearingPrice).to.equal(parsePrice(95));

      // Value conservation: quote paid by Buyer A equals quote received by Seller A
      expect(fillBuyA?.quoteAmountFilled).to.equal(fillSellA?.quoteAmountFilled);

      // Unfilled tracking
      const unBuyA = unfilledOrders.find((o) => o.trader === trader1);
      const unBuyB = unfilledOrders.find((o) => o.trader === trader2);
      const unSellB = unfilledOrders.find((o) => o.trader === trader4);
      expect(unBuyA?.amount).to.equal(5n * 10n ** 6n);
      expect(unBuyB?.amount).to.equal(10n * 10n ** 6n);
      expect(unSellB?.amount).to.equal(20n * 10n ** 6n);
    });

    it("should deterministically break base remainder ties when multiple marginal orders compete", function () {
      // 3 marginal buyers competing for 7 units (total demand = 9, 3 each)
      // Pro-rata: 7 * 3 / 9 = 2 each (sum = 6, remainder = 1)
      // Tie-breaking: nonce 1 gets the +1 remainder (fills 3), nonces 2 and 3 get 2
      const orders: OrderParams[] = [
        {
          trader: trader1,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "BUY",
          amount: 3n * 10n ** 6n,
          limitPrice: parsePrice(10),
          nonce: 1,
          expiryBlock: 100
        },
        {
          trader: trader2,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "BUY",
          amount: 3n * 10n ** 6n,
          limitPrice: parsePrice(10),
          nonce: 2,
          expiryBlock: 100
        },
        {
          trader: trader3,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "BUY",
          amount: 3n * 10n ** 6n,
          limitPrice: parsePrice(10),
          nonce: 3,
          expiryBlock: 100
        },
        {
          trader: trader4,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "SELL",
          amount: 7n * 10n ** 6n,
          limitPrice: parsePrice(10),
          nonce: 4,
          expiryBlock: 100
        }
      ];

      const { clearingPrice, maxVolume } = calculateUniformClearingPrice(orders);
      expect(maxVolume).to.equal(7n * 10n ** 6n);
      expect(clearingPrice).to.equal(parsePrice(10));

      const { fills } = allocateFills(orders, clearingPrice, maxVolume);
      const b1 = fills.find((f) => f.trader === trader1 && f.side === "BUY");
      const b2 = fills.find((f) => f.trader === trader2 && f.side === "BUY");
      const b3 = fills.find((f) => f.trader === trader3 && f.side === "BUY");

      // Pro-rata: 7,000,000 * 3,000,000 / 9,000,000 = 2,333,333. Sum = 6,999,999. Remainder = 1.
      // b1 (nonce 1) gets +1 remainder = 2,333,334
      // b2 (nonce 2) gets 2,333,333
      // b3 (nonce 3) gets 2,333,333
      // Total = 7,000,000
      expect(b1?.baseAmountFilled).to.equal(2333334n);
      expect(b2?.baseAmountFilled).to.equal(2333333n);
      expect(b3?.baseAmountFilled).to.equal(2333333n);
      expect(b1!.baseAmountFilled + b2!.baseAmountFilled + b3!.baseAmountFilled).to.equal(7n * 10n ** 6n);
    });
  });

  describe("Layer 7: Pre-Allocation Dust Filtering & Mutual Volume Recalculation", function () {
    it("should filter out orders below quantum deltaQMin before matching", function () {
      // With baseToken = NATIVE_QOR (6 decimals), quoteToken = FUSD (18 decimals)
      // clearingPrice = 2 * 10^18 (2 fUSD per QOR)
      // deltaQMin = ceil(10^6 * 10^18 / (2 * 10^18 * 10^18)) = ceil(10^24 / 2*10^36) = 1 uqor
      // If we test with extreme price where deltaQMin > 10:
      // Let price = 0.000001 (10^12 wei):
      // Numerator = 10^6 * 10^18 = 10^24
      // Denominator = 10^12 * 10^18 = 10^30
      // Now let quoteToken be a 6 decimal token or price be tiny:
      // If baseDec = 18 (FETH), quoteDec = 6 (USDC), price = 1000 * 10^18:
      // Numerator = 10^18 * 10^18 = 10^36
      // Denominator = 1000 * 10^18 * 10^6 = 10^27
      // deltaQMin = 10^9 wei!
      const orders: OrderParams[] = [
        {
          trader: trader1,
          baseToken: FETH_ADDRESS,
          quoteToken: USDC_6DEC_ADDRESS, // 6 decimals quote
          side: "BUY",
          amount: 500n, // below deltaQMin = 10^9
          limitPrice: parsePrice(1000),
          nonce: 1,
          expiryBlock: 100
        },
        {
          trader: trader2,
          baseToken: FETH_ADDRESS,
          quoteToken: USDC_6DEC_ADDRESS,
          side: "SELL",
          amount: 10n ** 18n,
          limitPrice: parsePrice(1000),
          nonce: 2,
          expiryBlock: 100
        }
      ];

      const { clearingPrice, maxVolume } = calculateUniformClearingPrice(orders);
      const { fills, unfilledOrders } = allocateFills(orders, clearingPrice, maxVolume);

      // Dust order was filtered out, so 0 fills produced
      expect(fills.length).to.equal(0);
      expect(unfilledOrders.length).to.equal(2);
    });

    it("should safely clear 0 volume when total quote evaluates to zero wei", function () {
      // Extremely tiny amount and price yielding 0 quote units
      const orders: OrderParams[] = [
        {
          trader: trader1,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "BUY",
          amount: 0n,
          limitPrice: parsePrice(10),
          nonce: 1,
          expiryBlock: 100
        }
      ];

      const { clearingPrice, maxVolume } = calculateUniformClearingPrice(orders);
      expect(clearingPrice).to.equal(0n);
      expect(maxVolume).to.equal(0n);
    });
  });

  describe("Layer 8: Hamilton-Hare Largest Remainder Quote Apportionment & Fee Accounting", function () {
    it("should apportion quote tokens via Hamilton-Hare with exact conservation down to the wei", function () {
      // 3 buyers and 1 seller
      // Buyers have fills: 3, 3, 3 units of base (total 9 units)
      // Clearing price produces an odd quote total not cleanly divisible by 3
      const orders: OrderParams[] = [
        {
          trader: trader1,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "BUY",
          amount: 1000000n, // 1 QOR
          limitPrice: parsePrice("1.000000000000000001"),
          nonce: 1,
          expiryBlock: 100
        },
        {
          trader: trader2,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "BUY",
          amount: 1000000n,
          limitPrice: parsePrice("1.000000000000000001"),
          nonce: 2,
          expiryBlock: 100
        },
        {
          trader: trader3,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "BUY",
          amount: 1000000n,
          limitPrice: parsePrice("1.000000000000000001"),
          nonce: 3,
          expiryBlock: 100
        },
        {
          trader: trader4,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "SELL",
          amount: 3000000n, // 3 QOR
          limitPrice: parsePrice("1.000000000000000001"),
          nonce: 4,
          expiryBlock: 100
        }
      ];

      const { clearingPrice, maxVolume } = calculateUniformClearingPrice(orders);
      const { fills } = allocateFills(orders, clearingPrice, maxVolume);

      const buyFills = fills.filter((f) => f.side === "BUY");
      const sellFills = fills.filter((f) => f.side === "SELL");

      const totalBuyQuote = buyFills.reduce((acc, f) => acc + f.quoteAmountFilled, 0n);
      const totalSellQuote = sellFills.reduce((acc, f) => acc + f.quoteAmountFilled, 0n);

      expect(totalBuyQuote).to.equal(totalSellQuote);
      expect(totalBuyQuote).to.be.gt(0n);
    });

    it("should deduct protocol fees from sellers and credit fee vault correctly", function () {
      const ledger = new AccountLedger();
      const feeVault = "0x9999999999999999999999999999999999999999";
      const protocolFeeBps = 50n; // 0.5% protocol fee

      ledger.credit(trader1, FUSD_ADDRESS, ethers.parseEther("100.0"));
      ledger.credit(trader2, NATIVE_QOR, ethers.parseEther("10.0"));

      const orders: OrderParams[] = [
        {
          trader: trader1,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "BUY",
          amount: ethers.parseEther("10.0"),
          limitPrice: parsePrice(5),
          nonce: 1,
          epochId: 1,
          expiryBlock: 1000
        },
        {
          trader: trader2,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "SELL",
          amount: ethers.parseEther("10.0"),
          limitPrice: parsePrice(5),
          nonce: 2,
          epochId: 1,
          expiryBlock: 1000
        }
      ];

      const result = executeBatchFBA(
        1,
        1,
        orders,
        ledger,
        [],
        9800,
        MOCK_SETTLER_ADDR,
        500,
        protocolFeeBps,
        feeVault
      );

      const buyFill = result.fills.find((f) => f.side === "BUY")!;
      const sellFill = result.fills.find((f) => f.side === "SELL")!;

      // Buyer pays gross quote = 10 * 5 = 50 fUSD
      expect(buyFill.quoteAmountFilled).to.equal(ethers.parseEther("50.0"));
      expect(buyFill.feeAmount).to.equal(0n);

      // Protocol fee = 50 fUSD * 50 / 10000 = 0.25 fUSD
      const expectedFee = ethers.parseEther("0.25");
      const expectedNet = ethers.parseEther("49.75");

      expect(sellFill.feeAmount).to.equal(expectedFee);
      expect(sellFill.quoteAmountFilled).to.equal(expectedNet);

      // Invariant: GrossQuote = NetQuote + FeeAmount
      expect(buyFill.quoteAmountFilled).to.equal(sellFill.quoteAmountFilled + sellFill.feeAmount);

      // Ledger balances:
      // Seller credited net quote
      expect(ledger.getBalance(trader2, FUSD_ADDRESS)).to.equal(expectedNet);
      // Fee vault credited fee amount
      expect(ledger.getBalance(feeVault, FUSD_ADDRESS)).to.equal(expectedFee);
      // Buyer debited gross quote
      expect(ledger.getBalance(trader1, FUSD_ADDRESS)).to.equal(ethers.parseEther("50.0"));
    });
  });

  describe("Layer 9: Model A Fill-Based Nonce Policy & Anti-Replay Invariants", function () {
    it("should drop unfilled orders upon epoch expiration without consuming their nonces", function () {
      const ledger = new AccountLedger();
      ledger.credit(trader1, FUSD_ADDRESS, ethers.parseEther("100.0"));

      // Unfilled buy order in Epoch 1 (no sellers exist)
      const unmatchingOrder: OrderParams = {
        trader: trader1,
        baseToken: NATIVE_QOR,
        quoteToken: FUSD_ADDRESS,
        side: "BUY",
        amount: ethers.parseEther("10.0"),
        limitPrice: parsePrice(5),
        nonce: 42,
        epochId: 1,
        expiryBlock: 1000
      };

      const result = executeBatchFBA(1, 1, [unmatchingOrder], ledger, [], 9800, MOCK_SETTLER_ADDR, 500);
      expect(result.fills.length).to.equal(0);
      expect(result.unfilledOrders.length).to.equal(1);

      // Model A invariant: Unfilled order did NOT consume its nonce
      expect(ledger.isFillNonceConsumed(trader1, 42)).to.be.false;

      // But order cannot be submitted in Epoch 2 because its signed epochId is 1
      const result2 = executeBatchFBA(2, 2, [unmatchingOrder], ledger, [], 9800, MOCK_SETTLER_ADDR, 500);
      expect(result2.fills.length).to.equal(0);
    });

    it("should drop all conflicting orders sharing (trader, nonce) within the same epoch", function () {
      const ledger = new AccountLedger();
      ledger.credit(trader1, FUSD_ADDRESS, ethers.parseEther("100.0"));
      ledger.credit(trader2, NATIVE_QOR, ethers.parseEther("10.0"));

      // Equivocating trader1 submits two orders with the same nonce 10 in Epoch 1
      const orderA: OrderParams = {
        trader: trader1,
        baseToken: NATIVE_QOR,
        quoteToken: FUSD_ADDRESS,
        side: "BUY",
        amount: ethers.parseEther("5.0"),
        limitPrice: parsePrice(5),
        nonce: 10,
        epochId: 1,
        expiryBlock: 1000
      };
      const orderB: OrderParams = {
        trader: trader1,
        baseToken: NATIVE_QOR,
        quoteToken: FUSD_ADDRESS,
        side: "BUY",
        amount: ethers.parseEther("10.0"),
        limitPrice: parsePrice(6),
        nonce: 10,
        epochId: 1,
        expiryBlock: 1000
      };
      const validSeller: OrderParams = {
        trader: trader2,
        baseToken: NATIVE_QOR,
        quoteToken: FUSD_ADDRESS,
        side: "SELL",
        amount: ethers.parseEther("5.0"),
        limitPrice: parsePrice(5),
        nonce: 20,
        epochId: 1,
        expiryBlock: 1000
      };

      const result = executeBatchFBA(1, 1, [orderA, orderB, validSeller], ledger, [], 9800, MOCK_SETTLER_ADDR, 500);
      // Both duplicates were dropped, so 0 fills occurred
      expect(result.fills.length).to.equal(0);
    });

    it("should reject replayed consumed fill nonces in subsequent batches", function () {
      const ledger = new AccountLedger();
      ledger.credit(trader1, FUSD_ADDRESS, ethers.parseEther("100.0"));
      ledger.credit(trader2, NATIVE_QOR, ethers.parseEther("20.0"));

      const buyOrder: OrderParams = {
        trader: trader1,
        baseToken: NATIVE_QOR,
        quoteToken: FUSD_ADDRESS,
        side: "BUY",
        amount: ethers.parseEther("10.0"),
        limitPrice: parsePrice(5),
        nonce: 99,
        epochId: 1,
        expiryBlock: 1000
      };
      const sellOrder: OrderParams = {
        trader: trader2,
        baseToken: NATIVE_QOR,
        quoteToken: FUSD_ADDRESS,
        side: "SELL",
        amount: ethers.parseEther("10.0"),
        limitPrice: parsePrice(5),
        nonce: 100,
        epochId: 1,
        expiryBlock: 1000
      };

      // Batch 1 executes successfully
      const result1 = executeBatchFBA(1, 1, [buyOrder, sellOrder], ledger, [], 9800, MOCK_SETTLER_ADDR, 500);
      expect(result1.fills.length).to.equal(2);
      expect(ledger.isFillNonceConsumed(trader1, 99)).to.be.true;

      // In Batch 2, attacker attempts to replay trader1 nonce 99
      const replayedBuy: OrderParams = {
        trader: trader1,
        baseToken: NATIVE_QOR,
        quoteToken: FUSD_ADDRESS,
        side: "BUY",
        amount: ethers.parseEther("10.0"),
        limitPrice: parsePrice(5),
        nonce: 99,
        epochId: 2,
        expiryBlock: 1000
      };
      const sellOrder2: OrderParams = {
        trader: trader2,
        baseToken: NATIVE_QOR,
        quoteToken: FUSD_ADDRESS,
        side: "SELL",
        amount: ethers.parseEther("10.0"),
        limitPrice: parsePrice(5),
        nonce: 101,
        epochId: 2,
        expiryBlock: 1000
      };

      const result2 = executeBatchFBA(2, 2, [replayedBuy, sellOrder2], ledger, [], 9800, MOCK_SETTLER_ADDR, 500);
      // Replayed order was rejected, so no trades cleared
      expect(result2.fills.length).to.equal(0);
    });

    it("should detect replayed fill nonce in watchtower calldata replay and reject batch", function () {
      const watchtower = new OreVeilWatchtower();

      // Pre-fund trader1 and trader2
      watchtower.ledger.credit(trader1, FUSD_ADDRESS, ethers.parseEther("100.0"));
      watchtower.ledger.credit(trader2, NATIVE_QOR, ethers.parseEther("20.0"));

      // Create a normal batch 1 payload
      const ledger1 = new AccountLedger();
      ledger1.credit(trader1, FUSD_ADDRESS, ethers.parseEther("100.0"));
      ledger1.credit(trader2, NATIVE_QOR, ethers.parseEther("20.0"));

      const batch1 = executeBatchFBA(
        1,
        1,
        [
          {
            trader: trader1,
            baseToken: NATIVE_QOR,
            quoteToken: FUSD_ADDRESS,
            side: "BUY",
            amount: ethers.parseEther("5.0"),
            limitPrice: parsePrice(5),
            nonce: 1,
            epochId: 1,
            expiryBlock: 1000
          },
          {
            trader: trader2,
            baseToken: NATIVE_QOR,
            quoteToken: FUSD_ADDRESS,
            side: "SELL",
            amount: ethers.parseEther("5.0"),
            limitPrice: parsePrice(5),
            nonce: 2,
            epochId: 1,
            expiryBlock: 1000
          }
        ],
        ledger1,
        [],
        9800,
        MOCK_SETTLER_ADDR,
        500
      );

      // Replay batch 1 on watchtower
      const replay1 = watchtower.replayBatchFromDA(1, batch1.daPayload!, batch1.dataHash);
      expect(replay1.success).to.be.true;
      expect(watchtower.isFillNonceConsumed(trader1, 1)).to.be.true;

      // Replay batch 1 again with same payload (simulating adversarial duplicate execution)
      const replayDuplicate = watchtower.replayBatchFromDA(1, batch1.daPayload!, batch1.dataHash);
      expect(replayDuplicate.success).to.be.false;
      expect(replayDuplicate.divergenceReason).to.include("REPLAYED_FILL_NONCE");
    });
  });

  describe("Layer 10: Cleanroom Reference Matcher Cross-Check & Shuffle Invariance", function () {
    it("should guarantee 20-permutation shuffle invariance using SeededPRNG (seed 0x05765001)", function () {
      const prng = new SeededPRNG(0x05765001);

      const baseOrders: OrderParams[] = [
        { trader: trader1, baseToken: NATIVE_QOR, quoteToken: FUSD_ADDRESS, side: "BUY", amount: 100n * 10n ** 6n, limitPrice: parsePrice(12), nonce: 1 },
        { trader: trader2, baseToken: NATIVE_QOR, quoteToken: FUSD_ADDRESS, side: "BUY", amount: 50n * 10n ** 6n, limitPrice: parsePrice(10), nonce: 2 },
        { trader: trader3, baseToken: NATIVE_QOR, quoteToken: FUSD_ADDRESS, side: "BUY", amount: 75n * 10n ** 6n, limitPrice: parsePrice(9), nonce: 3 },
        { trader: trader4, baseToken: NATIVE_QOR, quoteToken: FUSD_ADDRESS, side: "BUY", amount: 25n * 10n ** 6n, limitPrice: parsePrice(15), nonce: 4 },
        { trader: trader1, baseToken: NATIVE_QOR, quoteToken: FUSD_ADDRESS, side: "SELL", amount: 80n * 10n ** 6n, limitPrice: parsePrice(8), nonce: 5 },
        { trader: trader2, baseToken: NATIVE_QOR, quoteToken: FUSD_ADDRESS, side: "SELL", amount: 60n * 10n ** 6n, limitPrice: parsePrice(10), nonce: 6 },
        { trader: trader3, baseToken: NATIVE_QOR, quoteToken: FUSD_ADDRESS, side: "SELL", amount: 100n * 10n ** 6n, limitPrice: parsePrice(11), nonce: 7 },
        { trader: trader4, baseToken: NATIVE_QOR, quoteToken: FUSD_ADDRESS, side: "SELL", amount: 40n * 10n ** 6n, limitPrice: parsePrice(7), nonce: 8 }
      ];

      // Canonical baseline run
      const baselinePrice = calculateUniformClearingPrice(baseOrders);
      const baselineFills = allocateFills(baseOrders, baselinePrice.clearingPrice, baselinePrice.maxVolume);

      for (let perm = 0; perm < 20; perm++) {
        const shuffled = prng.shuffle(baseOrders);
        const permPrice = calculateUniformClearingPrice(shuffled);
        const permFills = allocateFills(shuffled, permPrice.clearingPrice, permPrice.maxVolume);

        expect(permPrice.clearingPrice).to.equal(baselinePrice.clearingPrice);
        expect(permPrice.maxVolume).to.equal(baselinePrice.maxVolume);
        expect(permFills.fills.length).to.equal(baselineFills.fills.length);

        for (const baselineFill of baselineFills.fills) {
          const match = permFills.fills.find(
            (f) => f.trader === baselineFill.trader && f.side === baselineFill.side && f.orderNonce === baselineFill.orderNonce
          );
          expect(match).to.not.be.undefined;
          expect(match!.baseAmountFilled).to.equal(baselineFill.baseAmountFilled);
          expect(match!.quoteAmountFilled).to.equal(baselineFill.quoteAmountFilled);
        }
      }
    });

    it("should achieve 100% equivalence across 50 randomized orderbooks against cleanroom referenceMatcher", function () {
      const prng = new SeededPRNG(0x05765001);
      const traders = [trader1, trader2, trader3, trader4];

      for (let book = 0; book < 50; book++) {
        const orderCount = prng.nextInt(6, 16);
        const orders: OrderParams[] = [];

        for (let i = 0; i < orderCount; i++) {
          const t = traders[i % traders.length];
          const isBuy = prng.next() > 0.5;
          const priceNum = prng.nextInt(5, 20);
          const amountNum = prng.nextInt(10, 100);

          orders.push({
            trader: t,
            baseToken: NATIVE_QOR,
            quoteToken: FUSD_ADDRESS,
            side: isBuy ? "BUY" : "SELL",
            amount: BigInt(amountNum) * 10n ** 6n,
            limitPrice: parsePrice(priceNum),
            nonce: book * 100 + i,
            expiryBlock: 1000
          });
        }

        // Run production engine
        const prodPrice = calculateUniformClearingPrice(orders);
        const prodFills = allocateFills(orders, prodPrice.clearingPrice, prodPrice.maxVolume);

        // Run cleanroom reference engine
        const refPrice = calculateReferenceUniformClearingPrice(orders);
        const refFills = allocateReferenceFills(orders, refPrice.clearingPrice, refPrice.maxVolume);

        // Assert 100% equivalence
        expect(prodPrice.clearingPrice).to.equal(refPrice.clearingPrice);
        expect(prodPrice.maxVolume).to.equal(refPrice.maxVolume);
        expect(prodFills.fills.length).to.equal(refFills.fills.length);

        for (const pf of prodFills.fills) {
          const rf = refFills.fills.find(
            (f) => f.trader === pf.trader && f.side === pf.side && f.orderNonce === pf.orderNonce
          );
          expect(rf).to.not.be.undefined;
          expect(pf.baseAmountFilled).to.equal(rf!.baseAmountFilled);
          expect(pf.quoteAmountFilled).to.equal(rf!.quoteAmountFilled);
          expect(pf.feeAmount).to.equal(rf!.feeAmount);
        }
      }
    });
  });

  describe("Layer 11: Stage 5 Gate Closure Hardening", function () {
    const deltaQMin = 1000000n; // 1 QOR = 1,000,000 uqor

    describe("11.1 Discrete Quantum Dust Trimming Post-Validation", function () {
      it("should eliminate sub-quantum dust fills during asymmetric mutual volume trimming", function () {
        // Base token: FUSD (18 decimals), Quote token: NATIVE_QOR (6 decimals)
        // At clearing price 10: deltaQMin = (10^18 * 10^18) / (10 * 10^18 * 10^6) = 100,000,000,000 wei (100 billion wei)
        // Buy A: 10 FUSD (10 * 10^18) @ 12
        // Buy B: 150 billion wei @ 11 (> deltaQMin)
        // Sell A: 10 FUSD + 80 billion wei @ 9
        // Midpoint clearing price is 10.
        // Buy demand: 10 FUSD + 150B wei.
        // Sell supply: 10 FUSD + 80B wei.
        // Buy side excess is 70B wei.
        // Trimming Buy B by 70B leaves 80B wei < deltaQMin (100B wei)!
        // Under the discrete quantum loop, Buy B CANNOT retain 80B sub-quantum dust.
        // Buy B is completely eliminated, remaining buy volume = 10 FUSD.
        // Sell A is trimmed from 10 FUSD + 80B down to 10 FUSD.
        // Both sides balance at 10 FUSD and all fills >= deltaQMin.
        const deltaQMinExpected = 100000000000n; // 100 billion wei
        const orders: OrderParams[] = [
          {
            trader: trader1,
            baseToken: FUSD_ADDRESS,
            quoteToken: USDC_6DEC_ADDRESS,
            side: "BUY",
            amount: 10n * 10n ** 18n, // 10 FUSD
            limitPrice: parsePrice(12),
            nonce: 1n,
            epochId: 1
          },
          {
            trader: trader2,
            baseToken: FUSD_ADDRESS,
            quoteToken: USDC_6DEC_ADDRESS,
            side: "BUY",
            amount: 150000000000n, // 150 billion wei
            limitPrice: parsePrice(11),
            nonce: 2n,
            epochId: 1
          },
          {
            trader: trader3,
            baseToken: FUSD_ADDRESS,
            quoteToken: USDC_6DEC_ADDRESS,
            side: "SELL",
            amount: 10n * 10n ** 18n + 80000000000n, // 10 FUSD + 80 billion wei
            limitPrice: parsePrice(9),
            nonce: 3n,
            epochId: 1
          }
        ];

        const { clearingPrice, maxVolume } = calculateUniformClearingPrice(orders);
        const { fills } = allocateFills(orders, clearingPrice, maxVolume, 1);

        expect(fills).to.have.lengthOf(2);
        const buyA = fills.find((f) => f.trader === trader1 && f.side === "BUY");
        const buyB = fills.find((f) => f.trader === trader2 && f.side === "BUY");
        const sellA = fills.find((f) => f.trader === trader3 && f.side === "SELL");

        expect(buyB).to.be.undefined; // Buy B completely eliminated (sub-quantum fill prevented)
        expect(buyA).to.not.be.undefined;
        expect(sellA).to.not.be.undefined;
        expect(buyA!.baseAmountFilled).to.equal(10n * 10n ** 18n);
        expect(sellA!.baseAmountFilled).to.equal(10n * 10n ** 18n);
        expect(buyA!.baseAmountFilled).to.be.gte(deltaQMinExpected);
        expect(sellA!.baseAmountFilled).to.be.gte(deltaQMinExpected);
      });
    });

    describe("11.2 64-Bit Nonce Precision & Anti-Replay", function () {
      it("should accept and correctly process nonces above Number.MAX_SAFE_INTEGER", function () {
        const testLedger = new AccountLedger();
        testLedger.credit(trader1, FUSD_ADDRESS, ethers.parseEther("5000.0"));
        testLedger.credit(trader2, NATIVE_QOR, ethers.parseEther("100.0"));

        const largeNonce1 = 9007199254740992n; // Number.MAX_SAFE_INTEGER + 1
        const largeNonce2 = 18446744073709551615n; // 2^64 - 1 (Max uint64)

        const orders: OrderParams[] = [
          {
            trader: trader1,
            baseToken: NATIVE_QOR,
            quoteToken: FUSD_ADDRESS,
            side: "BUY",
            amount: ethers.parseEther("10.0"),
            limitPrice: parsePrice(50),
            nonce: largeNonce1,
            epochId: 1,
            expiryBlock: 1000
          },
          {
            trader: trader2,
            baseToken: NATIVE_QOR,
            quoteToken: FUSD_ADDRESS,
            side: "SELL",
            amount: ethers.parseEther("10.0"),
            limitPrice: parsePrice(50),
            nonce: largeNonce2,
            epochId: 1,
            expiryBlock: 1000
          }
        ];

        const result = executeBatchFBA(1, 1, orders, testLedger, [], 9800, MOCK_SETTLER_ADDR, 500);
        expect(result.fills).to.have.lengthOf(2);

        const buyFill = result.fills.find((f) => f.side === "BUY")!;
        const sellFill = result.fills.find((f) => f.side === "SELL")!;

        expect(buyFill.orderNonce).to.equal(largeNonce1);
        expect(sellFill.orderNonce).to.equal(largeNonce2);
        expect(testLedger.isFillNonceConsumed(trader1, largeNonce1)).to.be.true;
        expect(testLedger.isFillNonceConsumed(trader2, largeNonce2)).to.be.true;

        // Verify DA encode/decode preserves exact 64-bit nonces
        expect(result.daPayload).to.not.be.undefined;
        const decoded = decodeBatchDA(result.daPayload!);
        expect(decoded.markets[0].fills[0].orderNonce).to.equal(largeNonce1);
        expect(decoded.markets[0].fills[1].orderNonce).to.equal(largeNonce2);
      });

      it("should reject orders with out-of-range nonces (< 0 or > 2^64-1)", function () {
        const testLedger = new AccountLedger();
        testLedger.credit(trader1, FUSD_ADDRESS, ethers.parseEther("100.0"));

        const orderNegativeNonce: OrderParams = {
          trader: trader1,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "BUY",
          amount: ethers.parseEther("10.0"),
          limitPrice: parsePrice(50),
          nonce: -1n,
          epochId: 1,
          expiryBlock: 1000
        };

        expect(() => {
          executeBatchFBA(1, 1, [orderNegativeNonce], testLedger, [], 9800, MOCK_SETTLER_ADDR, 500);
        }).to.throw("out of uint64 range");

        const orderOverflowNonce: OrderParams = {
          trader: trader1,
          baseToken: NATIVE_QOR,
          quoteToken: FUSD_ADDRESS,
          side: "BUY",
          amount: ethers.parseEther("10.0"),
          limitPrice: parsePrice(50),
          nonce: 18446744073709551616n, // 2^64
          epochId: 1,
          expiryBlock: 1000
        };

        expect(() => {
          executeBatchFBA(1, 1, [orderOverflowNonce], testLedger, [], 9800, MOCK_SETTLER_ADDR, 500);
        }).to.throw("out of uint64 range");
      });
    });

    describe("11.3 Fee Encoding Capacity Guard & Canonical DA Versioning", function () {
      it("should reject fees exceeding MAX_ENCODABLE_FEE (uint128 max)", function () {
        const testLedger = new AccountLedger();
        const massiveQuote = 10n ** 42n; // gigantic amount
        testLedger.credit(trader1, FUSD_ADDRESS, massiveQuote);
        testLedger.credit(trader2, NATIVE_QOR, 10n ** 23n);

        const orders: OrderParams[] = [
          {
            trader: trader1,
            baseToken: NATIVE_QOR,
            quoteToken: FUSD_ADDRESS,
            side: "BUY",
            amount: 10n ** 23n,
            limitPrice: parsePrice(1000000000000000000),
            nonce: 1n,
            epochId: 1,
            expiryBlock: 1000
          },
          {
            trader: trader2,
            baseToken: NATIVE_QOR,
            quoteToken: FUSD_ADDRESS,
            side: "SELL",
            amount: 10n ** 23n,
            limitPrice: parsePrice(1000000000000000000),
            nonce: 2n,
            epochId: 1,
            expiryBlock: 1000
          }
        ];

        // 50 bps protocol fee on gigantic quote amount generates fee > uint128 max
        expect(() => {
          executeBatchFBA(1, 1, orders, testLedger, [], 9800, MOCK_SETTLER_ADDR, 500, 50n);
        }).to.throw("exceeds 16-byte uint128 DA encoding limit");
      });
    });

    describe("11.4 Watchtower Chain Reorganization & Rollback Engine", function () {
      it("should execute automated chain reorg rollback, restore consumed nonces, and replay canonical batches", async function () {
        const tower = new OreVeilWatchtower();

        // 1. Setup initial ledger with balances
        tower.ledger.credit(trader1, FUSD_ADDRESS, ethers.parseEther("1000.0"));
        tower.ledger.credit(trader2, NATIVE_QOR, ethers.parseEther("100.0"));
        tower.ledger.credit(trader3, NATIVE_QOR, ethers.parseEther("100.0"));

        const startRoot = tower.ledger.computeStateRoot();

        // Batch 1: Trader 1 buys 10 QOR from Trader 2
        const ledger1 = new AccountLedger();
        ledger1.credit(trader1, FUSD_ADDRESS, ethers.parseEther("1000.0"));
        ledger1.credit(trader2, NATIVE_QOR, ethers.parseEther("100.0"));
        ledger1.credit(trader3, NATIVE_QOR, ethers.parseEther("100.0"));

        const ordersBatch1: OrderParams[] = [
          { trader: trader1, baseToken: NATIVE_QOR, quoteToken: FUSD_ADDRESS, side: "BUY", amount: ethers.parseEther("10.0"), limitPrice: parsePrice(10), nonce: 101n, epochId: 1, expiryBlock: 1000 },
          { trader: trader2, baseToken: NATIVE_QOR, quoteToken: FUSD_ADDRESS, side: "SELL", amount: ethers.parseEther("10.0"), limitPrice: parsePrice(10), nonce: 102n, epochId: 1, expiryBlock: 1000 }
        ];
        const res1 = executeBatchFBA(1, 1, ordersBatch1, ledger1, [], 9800, MOCK_SETTLER_ADDR, 500);

        const event1: ParsedBatchSettledEvent = {
          batchId: 1,
          prevStateRoot: startRoot,
          newStateRoot: res1.newStateRoot,
          withdrawalRoot: res1.withdrawalRoot,
          dataHash: res1.dataHash,
          blockNumber: 100,
          transactionHash: "0x1111111111111111111111111111111111111111111111111111111111111111",
          logIndex: 0
        };

        // Replay Batch 1 on tower
        tower.replayBatchFromDA(1, res1.daPayload!, res1.dataHash);
        tower.batches.set(1, event1);
        tower.batchHistory.get(1)!.event = event1;

        expect(tower.isFillNonceConsumed(trader1, 101n)).to.be.true;
        expect(tower.isFillNonceConsumed(trader2, 102n)).to.be.true;

        // Orphaned Batch 2: Trader 1 buys from Trader 3 (nonce 201n and 202n)
        const ledger2Orphan = new AccountLedger();
        ledger2Orphan.restoreBalances(tower.ledger.getBalancesSnapshot());
        ledger2Orphan.restoreConsumedNonces(tower.ledger.getConsumedNoncesSnapshot());

        const ordersOrphan2: OrderParams[] = [
          { trader: trader1, baseToken: NATIVE_QOR, quoteToken: FUSD_ADDRESS, side: "BUY", amount: ethers.parseEther("5.0"), limitPrice: parsePrice(10), nonce: 201n, epochId: 2, expiryBlock: 1000 },
          { trader: trader3, baseToken: NATIVE_QOR, quoteToken: FUSD_ADDRESS, side: "SELL", amount: ethers.parseEther("5.0"), limitPrice: parsePrice(10), nonce: 202n, epochId: 2, expiryBlock: 1000 }
        ];
        const res2Orphan = executeBatchFBA(2, 2, ordersOrphan2, ledger2Orphan, [], 9800, MOCK_SETTLER_ADDR, 500);

        const event2Orphan: ParsedBatchSettledEvent = {
          batchId: 2,
          prevStateRoot: res1.newStateRoot,
          newStateRoot: res2Orphan.newStateRoot,
          withdrawalRoot: res2Orphan.withdrawalRoot,
          dataHash: res2Orphan.dataHash,
          blockNumber: 101,
          transactionHash: "0x2222222222222222222222222222222222222222222222222222222222222222",
          logIndex: 0
        };

        tower.replayBatchFromDA(2, res2Orphan.daPayload!, res2Orphan.dataHash);
        tower.batches.set(2, event2Orphan);
        tower.batchHistory.get(2)!.event = event2Orphan;

        expect(tower.isFillNonceConsumed(trader1, 201n)).to.be.true;
        expect(tower.isFillNonceConsumed(trader3, 202n)).to.be.true;

        // Canonical Batch 2 on the winning chain: Trader 1 buys 8 QOR from Trader 2 (nonce 301n and 302n)
        const ledger2Canonical = new AccountLedger();
        ledger2Canonical.restoreBalances(tower.batchHistory.get(1)!.balancesSnapshot);
        ledger2Canonical.restoreConsumedNonces(tower.batchHistory.get(1)!.noncesSnapshot);

        const ordersCanonical2: OrderParams[] = [
          { trader: trader1, baseToken: NATIVE_QOR, quoteToken: FUSD_ADDRESS, side: "BUY", amount: ethers.parseEther("8.0"), limitPrice: parsePrice(10), nonce: 301n, epochId: 2, expiryBlock: 1000 },
          { trader: trader2, baseToken: NATIVE_QOR, quoteToken: FUSD_ADDRESS, side: "SELL", amount: ethers.parseEther("8.0"), limitPrice: parsePrice(10), nonce: 302n, epochId: 2, expiryBlock: 1000 }
        ];
        const res2Canonical = executeBatchFBA(2, 2, ordersCanonical2, ledger2Canonical, [], 9800, MOCK_SETTLER_ADDR, 500);

        const event2Canonical: ParsedBatchSettledEvent = {
          batchId: 2,
          prevStateRoot: res1.newStateRoot,
          newStateRoot: res2Canonical.newStateRoot,
          withdrawalRoot: res2Canonical.withdrawalRoot,
          dataHash: res2Canonical.dataHash,
          blockNumber: 101,
          transactionHash: "0x3333333333333333333333333333333333333333333333333333333333333333",
          logIndex: 0
        };

        const daPayloads = new Map<number, Uint8Array>([
          [1, res1.daPayload!],
          [2, res2Canonical.daPayload!]
        ]);

        // Trigger chain reorganization handling
        const reorgResult = await tower.handleReorg([event1, event2Canonical], daPayloads);

        expect(reorgResult.success).to.be.true;
        expect(reorgResult.verifiedBatches).to.equal(2);
        expect(reorgResult.finalStateRoot).to.equal(res2Canonical.newStateRoot);

        // Assert orphaned nonces (201n, 202n) were UN-CONSUMED
        expect(tower.isFillNonceConsumed(trader1, 201n)).to.be.false;
        expect(tower.isFillNonceConsumed(trader3, 202n)).to.be.false;

        // Assert canonical nonces (301n, 302n) ARE CONSUMED
        expect(tower.isFillNonceConsumed(trader1, 301n)).to.be.true;
        expect(tower.isFillNonceConsumed(trader2, 302n)).to.be.true;

        // Assert state root matches canonical Batch 2
        expect(tower.latestVerifiedStateRoot).to.equal(res2Canonical.newStateRoot);
        expect(tower.integrityStatus).to.equal("HEALTHY_AND_VERIFIED");
      });

      it("should halt and flag structured alert if DA payload is missing during reorg", async function () {
        const tower = new OreVeilWatchtower();

        const fakeEvent: ParsedBatchSettledEvent = {
          batchId: 1,
          prevStateRoot: ethers.ZeroHash,
          newStateRoot: ethers.keccak256(ethers.toUtf8Bytes("state")),
          withdrawalRoot: ethers.ZeroHash,
          dataHash: ethers.keccak256(ethers.toUtf8Bytes("data")),
          blockNumber: 50,
          transactionHash: "0x9999999999999999999999999999999999999999999999999999999999999999",
          logIndex: 0
        };

        const reorgResult = await tower.handleReorg([fakeEvent], new Map());
        expect(reorgResult.success).to.be.false;
        expect(reorgResult.divergenceReason).to.include("MISSING_DA_ON_REORG");
        expect(tower.integrityStatus).to.equal("DIVERGENT");
      });
    });
  });
});
