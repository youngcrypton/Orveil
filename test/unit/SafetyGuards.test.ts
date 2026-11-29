import { expect } from "chai";
import { ethers } from "hardhat";
import * as path from "path";
import { pathToFileURL } from "url";
import type { TransactionRequest } from "ethers";
import {
  estimateCompliantGasPrice,
  queryEvmWindowStatus,
  decorateTransaction,
  formatSafetyReport,
  DIANA_CHAIN_ID,
  DIANA_MIN_GAS_FLOOR_WEI,
  DEFAULT_DEPLOYER_COSMOS,
  DEFAULT_SETTLE_BATCH_GAS_LIMIT,
  UQOR_PER_QOR,
  WEI_PER_UQOR,
  DEFAULT_EVM_WINDOW_BLOCKS,
  DEFAULT_EVM_WINDOW_MAX_TXS,
  DEFAULT_EVM_WINDOW_MAX_VALUE_QOR,
  DEFAULT_EVM_WINDOW_MAX_VALUE_UQOR,
  DEFAULT_EVM_WINDOW_COSMOS_FEE_UQOR,
  qorToUqor,
  weiToUqorCeil,
  computeEvmTxWindowCostUqor,
  buildEvmWindowOpenParams,
  assertScopedEvmWindow,
  GasConfig,
  EvmWindowReport
} from "../../scripts/lib/safetyGuards";
import { MAX_EVM_WINDOW_BLOCKS, MAX_EVM_WINDOW_TXS } from "@qorechain/sdk";

describe("Sub-Phase 3.1 Layer 3: Diana Gas Floor & EVM Authorization Window Safety Guards", function () {
  this.timeout(30000);

  describe("Suite 1: Diana Gas Floor & Headroom Arithmetic", function () {
    it("should enforce strict 100 gwei floor even if provider reports sub-floor gas", async function () {
      // Create a mock provider returning sub-floor gas price (1 gwei)
      const mockLowGasProvider = {
        getFeeData: async () => ({
          gasPrice: 1_000_000_000n, // 1 gwei
          maxFeePerGas: null,
          maxPriorityFeePerGas: null
        })
      } as any;

      const gasConfig = await estimateCompliantGasPrice(mockLowGasProvider, {
        headroomPercent: 0
      });

      expect(gasConfig.minGasFloorWei).to.equal(DIANA_MIN_GAS_FLOOR_WEI);
      expect(gasConfig.effectiveGasPriceWei).to.be.greaterThanOrEqual(DIANA_MIN_GAS_FLOOR_WEI);
      expect(gasConfig.effectiveGasPriceWei).to.equal(DIANA_MIN_GAS_FLOOR_WEI);
    });

    it("should calculate exact headroom percentages above minimum floor", async function () {
      const mockProvider = {
        getFeeData: async () => ({
          gasPrice: DIANA_MIN_GAS_FLOOR_WEI,
          maxFeePerGas: null,
          maxPriorityFeePerGas: null
        })
      } as any;

      // 0% headroom -> 100 gwei
      const gas0 = await estimateCompliantGasPrice(mockProvider, { headroomPercent: 0 });
      expect(gas0.effectiveGasPriceWei).to.equal(100_000_000_000n);

      // 10% headroom -> 110 gwei
      const gas10 = await estimateCompliantGasPrice(mockProvider, { headroomPercent: 10 });
      expect(gas10.effectiveGasPriceWei).to.equal(110_000_000_000n);

      // 12.5% headroom -> 112.5 gwei
      const gas12_5 = await estimateCompliantGasPrice(mockProvider, { headroomPercent: 12.5 });
      expect(gas12_5.effectiveGasPriceWei).to.equal(112_500_000_000n);

      // 20% headroom -> 120 gwei
      const gas20 = await estimateCompliantGasPrice(mockProvider, { headroomPercent: 20 });
      expect(gas20.effectiveGasPriceWei).to.equal(120_000_000_000n);
    });

    it("should gracefully fall back to 100 gwei floor if getFeeData throws", async function () {
      const mockErrorProvider = {
        getFeeData: async () => {
          throw new Error("RPC socket hang up");
        }
      } as any;

      const gas = await estimateCompliantGasPrice(mockErrorProvider, { headroomPercent: 0 });
      expect(gas.effectiveGasPriceWei).to.equal(DIANA_MIN_GAS_FLOOR_WEI);
    });
  });

  describe("Suite 2: Transaction Request Decoration", function () {
    it("should decorate empty transaction request with compliant Diana parameters", async function () {
      const mockProvider = {
        getFeeData: async () => ({
          gasPrice: DIANA_MIN_GAS_FLOOR_WEI,
          maxFeePerGas: null,
          maxPriorityFeePerGas: null
        }),
        estimateGas: async () => 2_500_000n
      } as any;

      const rawTx: TransactionRequest = {
        to: "0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44",
        data: "0x1234"
      };

      const decorated = await decorateTransaction(rawTx, mockProvider, {
        headroomPercent: 10
      });

      expect(decorated.chainId).to.equal(DIANA_CHAIN_ID);
      expect(decorated.gasPrice).to.equal(110_000_000_000n);
      // Estimated 2.5M + 20% buffer = 3.0M
      expect(decorated.gasLimit).to.equal(3_000_000n);
      expect(decorated.to).to.equal(rawTx.to);
    });

    it("should preserve custom gasLimit when caller explicitly specifies one", async function () {
      const mockProvider = {
        getFeeData: async () => ({
          gasPrice: DIANA_MIN_GAS_FLOOR_WEI,
          maxFeePerGas: null,
          maxPriorityFeePerGas: null
        })
      } as any;

      const rawTx: TransactionRequest = {
        to: "0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44",
        gasLimit: 4_000_000n
      };

      const decorated = await decorateTransaction(rawTx, mockProvider);
      expect(decorated.gasLimit).to.equal(4_000_000n);
    });

    it("should fall back to default settle batch gas limit if gas estimation fails", async function () {
      const mockProvider = {
        getFeeData: async () => ({
          gasPrice: DIANA_MIN_GAS_FLOOR_WEI,
          maxFeePerGas: null,
          maxPriorityFeePerGas: null
        }),
        estimateGas: async () => {
          throw new Error("Execution reverted during simulation");
        }
      } as any;

      const rawTx: TransactionRequest = {
        to: "0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44"
      };

      const decorated = await decorateTransaction(rawTx, mockProvider);
      expect(decorated.gasLimit).to.equal(DEFAULT_SETTLE_BATCH_GAS_LIMIT);
    });
  });

  describe("Suite 3: Live Diana EVM Authorization Window Audit (Zero Mocks)", function () {
    let report: EvmWindowReport;

    before(async function () {
      report = await queryEvmWindowStatus({ address: DEFAULT_DEPLOYER_COSMOS });
    });

    it("should query live Diana Testnet REST and retrieve deployer window record", function () {
      expect(report.address).to.equal(DEFAULT_DEPLOYER_COSMOS);
      expect(report.found).to.be.true;
    });

    it("should report active EVM authorization window parameters on Diana Testnet", function () {
      expect(report.openedHeight).to.be.greaterThan(10323250n);
      expect(report.expiryHeight).to.be.greaterThan(report.openedHeight);
      expect(report.found).to.be.true;
      if (report.live) {
        expect(report.remainingBlocks).to.be.greaterThan(0n);
        expect(report.statusText).to.include("ACTIVE");
      } else {
        expect(report.statusText).to.include("EXPIRED");
      }
    });

    it("should format clean human-readable safety report", async function () {
      const gasConfig: GasConfig = {
        minGasFloorWei: DIANA_MIN_GAS_FLOOR_WEI,
        recommendedGasPriceWei: 115_000_000_000n,
        effectiveGasPriceWei: 112_500_000_000n,
        headroomPercent: 12.5,
        gasPriceGwei: "112.5"
      };

      const formatted = formatSafetyReport(gasConfig, report);
      expect(formatted).to.include("OreVeil Diana Gas & EVM Window Safety Guard Report");
      expect(formatted).to.include("9800");
      expect(formatted).to.include("100.0 gwei");
      expect(formatted).to.include("112.5 gwei");
      expect(formatted).to.include(DEFAULT_DEPLOYER_COSMOS);
    });

    it("should handle invalid or unrecorded Cosmos address gracefully without throwing", async function () {
      const randomCosmos = "qor1qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqyryqwh";
      const badReport = await queryEvmWindowStatus({ address: randomCosmos });
      expect(badReport.found).to.be.false;
      expect(badReport.live).to.be.false;
      expect(badReport.statusText).to.equal("NO_RECORD_FOUND");
    });
  });

  describe("Suite 4: EVM Authorization Window uqor Denomination & SDK Bounds", function () {
    it("should convert 100 QOR accurately to 100,000,000 uqor (not 10^20 wei)", function () {
      expect(UQOR_PER_QOR).to.equal(1_000_000n);
      expect(WEI_PER_UQOR).to.equal(1_000_000_000_000n);
      expect(DEFAULT_EVM_WINDOW_MAX_VALUE_QOR).to.equal(100n);
      expect(DEFAULT_EVM_WINDOW_MAX_VALUE_UQOR).to.equal(100_000_000n);
      expect(qorToUqor(100n)).to.equal(100_000_000n);
      // Explicitly guard against the historical wei-vs-uqor bug (100 * 10^18 uqor = 100 trillion QOR)
      expect(DEFAULT_EVM_WINDOW_MAX_VALUE_UQOR).to.not.equal(100_000_000_000_000_000_000n);
    });

    it("should match QoreChain weiToUqorCeil rounding-up semantics and evmWindowCost parity", async function () {
      const evmWindowUrl = pathToFileURL(
        path.resolve(__dirname, "../../node_modules/@qorechain/sdk/node_modules/@qorechain/evm/dist/window.js")
      ).href;
      const dynamicImport = new Function("u", "return import(u)") as (u: string) => Promise<any>;
      const sdkEvmWindow = await dynamicImport(evmWindowUrl);
      expect(weiToUqorCeil(0n)).to.equal(sdkEvmWindow.weiToUqorCeil(0n));
      expect(weiToUqorCeil(1n)).to.equal(1n);
      expect(weiToUqorCeil(WEI_PER_UQOR)).to.equal(1n);
      expect(weiToUqorCeil(WEI_PER_UQOR + 1n)).to.equal(2n);
      expect(weiToUqorCeil(WEI_PER_UQOR + 1n)).to.equal(sdkEvmWindow.weiToUqorCeil(WEI_PER_UQOR + 1n));

      // Verify deploy (0 value, 5M gas @ 135 gwei) + feeVault (0 value, 200k gas @ 135 gwei) + registerSequencer (10 QOR, 1M gas @ 135 gwei)
      const gasPriceWei = 135_000_000_000n;
      const deployCost = computeEvmTxWindowCostUqor({ valueWei: 0n, gasLimit: 5_000_000n, gasPriceWei });
      const feeVaultCost = computeEvmTxWindowCostUqor({ valueWei: 0n, gasLimit: 200_000n, gasPriceWei });
      const registerCost = computeEvmTxWindowCostUqor({
        valueWei: ethers.parseEther("10.0"),
        gasLimit: 1_000_000n,
        gasPriceWei
      });
      const sdkTotal =
        sdkEvmWindow.evmWindowCost({ value: 0n, gas: 5_000_000n, maxFeePerGas: gasPriceWei }) +
        sdkEvmWindow.evmWindowCost({ value: 0n, gas: 200_000n, maxFeePerGas: gasPriceWei }) +
        sdkEvmWindow.evmWindowCost({ value: ethers.parseEther("10.0"), gas: 1_000_000n, maxFeePerGas: gasPriceWei });

      const totalUqor = deployCost + feeVaultCost + registerCost;
      expect(totalUqor).to.equal(sdkTotal);
      // Total setup cost (~10.84 QOR = 10,837,000 uqor) fits easily within 100 QOR (100,000,000 uqor)
      expect(totalUqor).to.be.lessThan(DEFAULT_EVM_WINDOW_MAX_VALUE_UQOR);
    });

    it("should enforce SDK bounds for MsgOpenEVMWindow parameters", function () {
      expect(DEFAULT_EVM_WINDOW_BLOCKS).to.equal(MAX_EVM_WINDOW_BLOCKS);
      expect(DEFAULT_EVM_WINDOW_MAX_TXS).to.equal(MAX_EVM_WINDOW_TXS);
      expect(DEFAULT_EVM_WINDOW_COSMOS_FEE_UQOR).to.equal(200_000n);

      const msg = buildEvmWindowOpenParams({ sender: DEFAULT_DEPLOYER_COSMOS });
      expect(msg.typeUrl).to.equal("/qorechain.pqc.v1.MsgOpenEVMWindow");
      expect(msg.value.sender).to.equal(DEFAULT_DEPLOYER_COSMOS);
      expect(msg.value.blocks).to.equal("17280");
      expect(msg.value.maxTxs).to.equal("1000");
      expect(msg.value.maxValue).to.equal("100000000");

      expect(() =>
        buildEvmWindowOpenParams({ sender: DEFAULT_DEPLOYER_COSMOS, blocks: MAX_EVM_WINDOW_BLOCKS + 1n })
      ).to.throw(/outside chain range/);
      expect(() =>
        buildEvmWindowOpenParams({ sender: DEFAULT_DEPLOYER_COSMOS, maxTxs: MAX_EVM_WINDOW_TXS + 1n })
      ).to.throw(/outside chain range/);
      expect(() =>
        buildEvmWindowOpenParams({ sender: DEFAULT_DEPLOYER_COSMOS, maxValueUqor: 0n })
      ).to.throw(/must be > 0/);
    });
  });

  describe("Suite 5: QoreX 1.2.5 Scoped EVM Window Enforcement (assertScopedEvmWindow)", function () {
    const V2_TARGET = "0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0";
    const baseLive: EvmWindowReport = {
      found: true,
      live: true,
      address: DEFAULT_DEPLOYER_COSMOS,
      openedHeight: 10848748n,
      expiryHeight: 10866028n,
      remainingBlocks: 5000n,
      remainingTxs: 900n,
      remainingValue: 80_000_000n,
      nativeOnly: false,
      allowedTargets: [V2_TARGET],
      statusText: "ACTIVE"
    };

    it("accepts a live non-native-only window scoped to OreVeil V2", function () {
      expect(() => assertScopedEvmWindow(baseLive, V2_TARGET)).to.not.throw();
    });

    it("rejects QOR-only (nativeOnly=true) windows (QoreX 1.2.5 default)", function () {
      expect(() =>
        assertScopedEvmWindow({ ...baseLive, nativeOnly: true }, V2_TARGET)
      ).to.throw(/QOR-only/);
    });

    it("rejects windows whose allowedTargets exclude OreVeil V2", function () {
      expect(() =>
        assertScopedEvmWindow(
          { ...baseLive, allowedTargets: ["0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44"] },
          V2_TARGET
        )
      ).to.throw(/does not authorize/);
    });

    it("rejects expired or exhausted windows", function () {
      expect(() =>
        assertScopedEvmWindow({ ...baseLive, live: false, statusText: "EXPIRED" }, V2_TARGET)
      ).to.throw(/not live/);
      expect(() =>
        assertScopedEvmWindow({ ...baseLive, remainingTxs: 0n }, V2_TARGET)
      ).to.throw(/0 remaining transactions/);
    });
  });
});
