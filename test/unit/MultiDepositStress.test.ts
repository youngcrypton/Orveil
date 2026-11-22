import { expect } from "chai";
import { ethers } from "ethers";
import {
  DEFAULT_STRESS_DEPOSIT_AMOUNTS,
  formatMultiDepositSummary,
  MultiDepositReport
} from "../../scripts/lib/multiDepositStress";
import {
  simulateDeposit,
  isNativeAsset,
  formatDianaExplorerLink
} from "../../scripts/lib/vaultIngress";
import {
  DEFAULT_DIANA_RPC,
  DEFAULT_SETTLER_ADDRESS,
  DEFAULT_DEPLOYER_EVM
} from "../../scripts/lib/dryRunSimulation";
import { DIANA_CHAIN_ID, DIANA_MIN_GAS_FLOOR_WEI } from "../../scripts/lib/safetyGuards";

describe("Sub-Phase 5.2: Multi-Deposit Vault Ingress Stress Suite (Zero Mocks)", () => {
  let provider: ethers.JsonRpcProvider;

  before(function () {
    provider = new ethers.JsonRpcProvider(DEFAULT_DIANA_RPC);
  });

  describe("Dimension 1: Deposit Stress Invariants & Target Parameters", () => {
    it("should configure 3 distinct deposits totaling exactly 150.5 QOR", () => {
      expect(DEFAULT_STRESS_DEPOSIT_AMOUNTS.length).to.equal(3);
      expect(DEFAULT_STRESS_DEPOSIT_AMOUNTS[0]).to.equal(ethers.parseEther("50.0"));
      expect(DEFAULT_STRESS_DEPOSIT_AMOUNTS[1]).to.equal(ethers.parseEther("75.0"));
      expect(DEFAULT_STRESS_DEPOSIT_AMOUNTS[2]).to.equal(ethers.parseEther("25.5"));

      const total = DEFAULT_STRESS_DEPOSIT_AMOUNTS.reduce((acc, curr) => acc + curr, 0n);
      expect(total).to.equal(ethers.parseEther("150.5"));
    });

    it("should identify native asset identifier address(0) correctly", () => {
      expect(isNativeAsset(ethers.ZeroAddress)).to.be.true;
      expect(isNativeAsset("0x0000000000000000000000000000000000000000")).to.be.true;
      expect(isNativeAsset("0x5FbDB2315678afecb367f032d93F642f64180aa3")).to.be.false;
    });
  });

  describe("Dimension 2: Live Diana Network & Settler Verification", () => {
    it("should connect to live Diana Testnet RPC and assert chainId 9800", async () => {
      const network = await provider.getNetwork();
      expect(Number(network.chainId)).to.equal(DIANA_CHAIN_ID);
    });

    it("should verify deployer wallet has sufficient QOR for 150.5 QOR stress test", async () => {
      const bal = await provider.getBalance(DEFAULT_DEPLOYER_EVM);
      const needed = ethers.parseEther("155.0"); // 150.5 QOR + gas headroom
      expect(bal).to.be.gt(needed);
    });
  });

  describe("Dimension 3: Staticcall Multi-Deposit Simulation (Dry-Run Rehearsal)", () => {
    it("should simulate all 3 deposits via non-destructive EVM staticcalls", async function () {
      this.timeout(20000);

      const contractBalBefore = await provider.getBalance(DEFAULT_SETTLER_ADDRESS);

      for (const amount of DEFAULT_STRESS_DEPOSIT_AMOUNTS) {
        const report = await simulateDeposit(ethers.ZeroAddress, amount, { provider });
        expect(report.success).to.be.true;
        expect(report.simulatedGas).to.be.gt(20000n);
        expect(report.effectiveGasPriceWei).to.be.gte(DIANA_MIN_GAS_FLOOR_WEI);
      }

      // Proves EVM staticcall produced zero state mutation on the live vault contract
      const contractBalAfter = await provider.getBalance(DEFAULT_SETTLER_ADDRESS);
      expect(contractBalAfter).to.equal(contractBalBefore);
    });
  });

  describe("Dimension 4: Summary Formatting & Telemetry Verification", () => {
    it("should format clean human-readable ASCII summary table", () => {
      const mockReport: MultiDepositReport = {
        timestamp: new Date().toISOString(),
        totalDepositedWei: ethers.parseEther("150.5"),
        totalDepositedQor: "150.5",
        depositCount: 3,
        initialVaultBalance: 0n,
        finalVaultBalance: ethers.parseEther("150.5"),
        solvencyVerified: true,
        deposits: [
          {
            status: "SUCCESS",
            txHash: "0x1111111111111111111111111111111111111111111111111111111111111111",
            blockNumber: 10527800,
            blockHash: "0x2222222222222222222222222222222222222222222222222222222222222222",
            depositor: DEFAULT_DEPLOYER_EVM,
            asset: ethers.ZeroAddress,
            amount: ethers.parseEther("50.0"),
            amountFormatted: "50.0 QOR",
            gasUsed: 45000n,
            effectiveGasPriceWei: 112500000000n,
            feeBurnedQor: "0.0050625",
            contractBalanceBefore: 0n,
            contractBalanceAfter: ethers.parseEther("50.0"),
            userDepositsBefore: 0n,
            userDepositsAfter: ethers.parseEther("50.0"),
            explorerUrl: formatDianaExplorerLink("0x1111111111111111111111111111111111111111111111111111111111111111"),
            timestamp: new Date().toISOString(),
            eventVerified: true
          }
        ]
      };

      const table = formatMultiDepositSummary(mockReport);
      expect(table).to.include("OREVEIL LIVE MULTI-DEPOSIT STRESS EXECUTION SUMMARY");
      expect(table).to.include("150.5");
      expect(table).to.include("50.0 QOR");
      expect(table).to.include("10527800");
    });
  });
});
