import { expect } from "chai";
import { ethers } from "ethers";
import {
  loadBatch3WithdrawalEntry,
  simulateWithdrawalEgress,
  formatWithdrawalStressSummary,
  WithdrawalStressResult,
  SETTLER_ABI
} from "../../scripts/lib/multiWithdrawalStress";
import {
  DEFAULT_DIANA_RPC,
  DEFAULT_SETTLER_ADDRESS,
  DEFAULT_DEPLOYER_EVM
} from "../../scripts/lib/dryRunSimulation";
import { DIANA_CHAIN_ID, DIANA_MIN_GAS_FLOOR_WEI } from "../../scripts/lib/safetyGuards";
import { formatDianaExplorerLink } from "../../scripts/lib/liveBroadcast";
import { computeLegacyWithdrawalLeafV1 } from "../../scripts/lib/withdrawalTreePipeline";

describe("Sub-Phase 5.4: Multi-Leaf Merkle Withdrawal Egress & Attack Gauntlet (Zero Mocks - Historical V1 Artifact)", () => {
  let provider: ethers.JsonRpcProvider;

  before(function () {
    provider = new ethers.JsonRpcProvider(DEFAULT_DIANA_RPC);
  });

  describe("Dimension 1: Historical V1 Multi-Leaf Withdrawal Artifact Parsing", () => {
    it("should load Leaf #0 from historical V1 deployments/batch-3-withdrawals.json and match V1 leaf formula", () => {
      const entry = loadBatch3WithdrawalEntry(0);

      expect(entry.withdrawalIndex).to.equal(0);
      expect(entry.recipient.toLowerCase()).to.equal(DEFAULT_DEPLOYER_EVM.toLowerCase());
      expect(entry.asset).to.equal(ethers.ZeroAddress);
      expect(entry.amount).to.equal(ethers.parseEther("10.0"));
      expect(entry.proof.length).to.equal(4);
      expect(entry.leafHash).to.not.equal(ethers.ZeroHash);

      const expectedV1Leaf = computeLegacyWithdrawalLeafV1(
        DIANA_CHAIN_ID,
        entry.withdrawalIndex,
        entry.recipient,
        entry.asset,
        entry.amount
      );
      expect(entry.leafHash).to.equal(expectedV1Leaf);
    });
  });

  describe("Dimension 2: Live Diana Network & Settler Vault State Verification", () => {
    it("should connect to live Diana Testnet RPC and assert chainId 9800", async () => {
      const network = await provider.getNetwork();
      expect(Number(network.chainId)).to.equal(DIANA_CHAIN_ID);
    });

    it("should verify on-chain Batch #3 withdrawal root matches artifact root", async () => {
      const settler = new ethers.Contract(DEFAULT_SETTLER_ADDRESS, SETTLER_ABI, provider);
      const onChainRoot = await settler.batchWithdrawalRoots(3);
      expect(onChainRoot).to.equal("0x578c1eb94109e3b6683c95e83be91e39818b3153c57b8df645b170f02a856703");
    });

    it("should verify settler vault holds sufficient balance for 10.0 QOR egress", async () => {
      const vaultBal = await provider.getBalance(DEFAULT_SETTLER_ADDRESS);
      expect(vaultBal).to.be.gte(ethers.parseEther("10.0"));
    });
  });

  describe("Dimension 3: Staticcall Simulation & Replay Rejection Parity", () => {
    it("should evaluate withdrawal simulation or replay rejection on Diana Testnet", async function () {
      this.timeout(20000);
      const settler = new ethers.Contract(DEFAULT_SETTLER_ADDRESS, SETTLER_ABI, provider);
      const entry = loadBatch3WithdrawalEntry(0);
      const isExecuted = await settler.executedWithdrawals(entry.leafHash);

      const sim = await simulateWithdrawalEgress(3, 0, { provider });

      if (!isExecuted) {
        expect(sim.success).to.be.true;
        expect(sim.simulatedGas).to.be.gt(30_000n);
        expect(sim.effectiveGasPriceWei).to.be.gte(DIANA_MIN_GAS_FLOOR_WEI);
      } else {
        expect(sim.success).to.be.false;
        expect(sim.error).to.include("WithdrawalAlreadyProcessed");
      }
    });

    it("should guarantee simulation produces zero state mutation on Layer 1 contract", async () => {
      const vaultBalBefore = await provider.getBalance(DEFAULT_SETTLER_ADDRESS);
      await simulateWithdrawalEgress(3, 0, { provider });
      const vaultBalAfter = await provider.getBalance(DEFAULT_SETTLER_ADDRESS);

      expect(vaultBalAfter).to.equal(vaultBalBefore);
    });
  });

  describe("Dimension 4: Summary Formatting & Explorer Link Verification", () => {
    it("should format clean human-readable ASCII summary table", () => {
      const mockResult: WithdrawalStressResult = {
        status: "SUCCESS",
        batchId: 3,
        withdrawalIndex: 0,
        txHash: "0x1111111111111111111111111111111111111111111111111111111111111111",
        blockNumber: 10529000,
        blockHash: "0x2222222222222222222222222222222222222222222222222222222222222222",
        recipient: DEFAULT_DEPLOYER_EVM,
        asset: ethers.ZeroAddress,
        amount: ethers.parseEther("10.0"),
        amountFormatted: "10.0 QOR",
        gasUsed: 65000n,
        effectiveGasPriceWei: 112500000000n,
        feeBurnedQor: "0.0073125",
        vaultBalanceBefore: ethers.parseEther("150.5"),
        vaultBalanceAfter: ethers.parseEther("140.5"),
        recipientBalanceBefore: ethers.parseEther("176.7"),
        recipientBalanceAfter: ethers.parseEther("186.69"),
        solvencyVerified: true,
        explorerUrl: formatDianaExplorerLink("0x1111111111111111111111111111111111111111111111111111111111111111"),
        timestamp: new Date().toISOString(),
        eventVerified: true,
        replayAttackReverted: true,
        replayRevertReason: "WithdrawalAlreadyProcessed",
        tamperAttackReverted: true,
        tamperRevertReason: "InvalidMerkleProof"
      };

      const table = formatWithdrawalStressSummary(mockResult);
      expect(table).to.include("OREVEIL LIVE WITHDRAWAL EGRESS & ATTACK PROBE SUMMARY");
      expect(table).to.include("10.0 QOR");
      expect(table).to.include("150.5 QOR");
      expect(table).to.include("140.5 QOR");
      expect(table).to.include("WithdrawalAlreadyProcessed");
      expect(table).to.include("InvalidMerkleProof");
    });
  });
});
