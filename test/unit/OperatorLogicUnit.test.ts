import { expect } from "chai";
import { ethers } from "hardhat";
import type { Provider } from "ethers";
import * as crypto from "crypto";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import {
  pqKeyFromSeed,
  ML_DSA_87_PUBLIC_KEY_LENGTH,
  ML_DSA_87_SECRET_KEY_LENGTH
} from "@qorechain/qoresign";
import { ML_KEM_1024_PUBLIC_KEY_SIZE } from "@qorechain/sdk";
import {
  formatPreflightReport,
  runPreflightCheck,
  DEFAULT_CHAIN_ID,
  DEFAULT_DEPLOYER_ADDRESS,
  DEFAULT_SETTLER_ADDRESS,
  PreflightReport
} from "../../scripts/lib/preflightCheck";
import {
  computeWithdrawalLeaf,
  hashPair,
  prepareBatch2Payload,
  resolveVerifiedDepositCutoffSnapshot,
  simulateBatch2Settlement,
  WithdrawalEntry,
  WithdrawalTree
} from "../../scripts/lib/withdrawalTreePipeline";
import { encodeBatchDA, createCanonicalEmptyBatchPayload } from "../../sequencer/batchEncoding";
import { BatchSequencer } from "../../sequencer/batchSequencer";
import {
  assertBatchReadyForBroadcast,
  DryRunReport,
  parseContractRevert
} from "../../scripts/lib/dryRunSimulation";
import {
  BATCH_1_VERIFIED_STATE,
  hydratePostBatch1Ledger,
  resolveAndVerifyV2SigningKey,
  runIsolatedBatch2Simulation
} from "../../scripts/lib/batch2Simulation";
import { runLiveBatch2DryRun } from "../../scripts/live-batch2-run";
import { DIANA_CHAIN_ID } from "../../sequencer/batchSequencer";
import { OreVeilWatchtower } from "../../watchtower/watcher";
import { OreVeilSettler__factory } from "../../typechain-types/factories/contracts/OreVeilSettler__factory";
import { verifyV2Deployment, PQC_STATUS_PRECOMPILE } from "../../scripts/lib/deploymentGuards";
import { verifySettlementReceiptOffline } from "../../scripts/lib/settlementReceipt";
import {
  assertProviderRejectsBroadcast,
  createEphemeralV2KeyFixtures,
  createReadOnlyGuardProvider,
  EphemeralV2KeyFixtures,
  installReadOnlyEnvGuard
} from "../helpers/readOnlyOperatorGuard";

describe("Key-Free Operator Logic Unit Suite (Preflight, Withdrawal Tree, DryRun, Batch2 Simulation)", function () {
  this.timeout(60000);
  installReadOnlyEnvGuard();

  let tmpDir: string;
  let fixtures: EphemeralV2KeyFixtures;

  before(function () {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "oreveil-op-logic-"));
    fixtures = createEphemeralV2KeyFixtures(tmpDir, "logic");
  });

  after(function () {
    if (tmpDir && fs.existsSync(tmpDir)) {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  describe("1. Read-Only Broadcast Guard & Preflight Diagnostics", function () {
    it("enforces broadcast-denial guard and rejects missing, mismatched, or corrupted key files", async function () {
      const registeredPqc = pqKeyFromSeed(ethers.getBytes(ethers.keccak256(ethers.toUtf8Bytes("registered-on-0a02"))));
      const pqcStatusIface = new ethers.Interface([
        "function pqcKeyStatus(address addr) external view returns (bool registered, uint8 algorithmId, bytes pubkey, bool possessionProven)"
      ]);
      const mockRpcProvider = createReadOnlyGuardProvider({
        getNetwork: async () => ({ chainId: BigInt(DEFAULT_CHAIN_ID) }),
        getBlockNumber: async () => 10_900_000,
        getBalance: async () => ethers.parseEther("10.0"),
        getFeeData: async () => ({ gasPrice: 120_000_000_000n, maxFeePerGas: null, maxPriorityFeePerGas: null }),
        getCode: async (addr: string) =>
          addr === "0x0000000000000000000000000000000000000001" ? "0x" : "0x60806040",
        call: async (tx: { to?: string; data?: string }) => {
          if (tx.to?.toLowerCase() === PQC_STATUS_PRECOMPILE.toLowerCase()) {
            return pqcStatusIface.encodeFunctionResult("pqcKeyStatus", [
              true,
              1,
              ethers.hexlify(registeredPqc.publicKey),
              true
            ]);
          }
          return "0x";
        }
      } as unknown as Provider);

      await assertProviderRejectsBroadcast(mockRpcProvider);

      const reportMissingDsa = await runPreflightCheck({
        provider: mockRpcProvider,
        dsaKeyPath: path.join(tmpDir, "missing-dsa.json"),
        kemKeyPath: fixtures.kemKeyPath
      });
      expect(reportMissingDsa.checks.find((c) => c.name === "Sequencer ML-DSA-87 Key Integrity")?.passed).to.be.false;
      expect(reportMissingDsa.status).to.equal("FAILED");

      const corruptedDsa = path.join(tmpDir, "corrupted-dsa.json");
      fs.writeFileSync(corruptedDsa, JSON.stringify({ publicKey: "0x1234", secretKey: "0x5678" }));
      const reportCorruptDsa = await runPreflightCheck({
        provider: mockRpcProvider,
        dsaKeyPath: corruptedDsa,
        kemKeyPath: fixtures.kemKeyPath
      });
      expect(reportCorruptDsa.checks.find((c) => c.name === "Sequencer ML-DSA-87 Key Integrity")?.passed).to.be.false;
      expect(reportCorruptDsa.status).to.equal("FAILED");

      const corruptedKem = path.join(tmpDir, "corrupted-kem.json");
      fs.writeFileSync(corruptedKem, JSON.stringify({ publicKey: "0xdeadbeef" }));
      const reportCorruptKem = await runPreflightCheck({
        provider: mockRpcProvider,
        dsaKeyPath: fixtures.dsaKeyPath,
        kemKeyPath: corruptedKem
      });
      expect(reportCorruptKem.checks.find((c) => c.name === "Sequencer ML-KEM-1024 Key Integrity")?.passed).to.be.false;

      // Mismatched on-chain key filename / identity
      const wrongNamedDsa = path.join(tmpDir, "sequencer-key.json");
      fs.writeFileSync(
        wrongNamedDsa,
        JSON.stringify({
          publicKey: ethers.hexlify(fixtures.dsaKeypair.publicKey),
          secretKey: ethers.hexlify(fixtures.dsaKeypair.secretKey)
        })
      );
      const reportMismatch = await runPreflightCheck({
        provider: mockRpcProvider,
        dsaKeyPath: wrongNamedDsa,
        kemKeyPath: fixtures.kemKeyPath,
        deployerAddress: DEFAULT_DEPLOYER_ADDRESS
      });
      const dsaCheckMismatch = reportMismatch.checks.find((c) => c.name === "Sequencer ML-DSA-87 Key Integrity");
      expect(dsaCheckMismatch?.passed).to.be.false;
      expect(dsaCheckMismatch?.details).to.include("Mismatched key identity");
    });

    it("detects chainId mismatch, low block height, high gas floor, low solvency, and empty bytecode", async function () {
      const mockRpcProvider = createReadOnlyGuardProvider({
        getNetwork: async () => ({ chainId: 9800n }),
        getBlockNumber: async () => 10_400_000,
        getBalance: async () => ethers.parseEther("1.0"),
        getFeeData: async () => ({ gasPrice: 110_000_000_000n, maxFeePerGas: null, maxPriorityFeePerGas: null }),
        getCode: async () => "0x"
      } as unknown as Provider);

      const report = await runPreflightCheck({
        provider: mockRpcProvider,
        dsaKeyPath: fixtures.dsaKeyPath,
        kemKeyPath: fixtures.kemKeyPath,
        chainId: 1,
        minBlockNumber: 99_999_999,
        minGasFloor: 1_000_000_000_000_000n,
        minBalanceQor: ethers.parseEther("10.0"),
        contractAddress: "0x0000000000000000000000000000000000000001"
      });
      expect(report.status).to.equal("FAILED");
      expect(report.checks.find((c) => c.name === "RPC Connection & Chain ID")?.passed).to.be.false;
      expect(report.checks.find((c) => c.name === "Block Liveness")?.passed).to.be.false;
      expect(report.checks.find((c) => c.name === "Gas Price Floor")?.passed).to.be.false;
      expect(report.checks.find((c) => c.name === "Deployer Solvency")?.passed).to.be.false;
      expect(report.checks.find((c) => c.name === "Settler Contract Bytecode")?.passed).to.be.false;

      const dummyReport: PreflightReport = {
        status: "PASSED",
        timestamp: "2026-12-04T00:00:00.000Z",
        chainId: 9800,
        blockNumber: 10400000,
        deployerAddress: DEFAULT_DEPLOYER_ADDRESS,
        deployerBalanceQor: "128.99",
        contractAddress: DEFAULT_SETTLER_ADDRESS,
        contractBytecodeLength: 19861,
        sequencerDsaKeyLength: ML_DSA_87_PUBLIC_KEY_LENGTH,
        sequencerKemKeyLength: ML_KEM_1024_PUBLIC_KEY_SIZE,
        checks: [
          { name: "RPC Connection & Chain ID", passed: true, details: "Connected to chainId 9800" }
        ]
      };
      const formatted = formatPreflightReport(dummyReport);
      expect(formatted).to.include("[PASSED]");
      expect(formatted).to.include(DEFAULT_SETTLER_ADDRESS);
    });

    it("fails closed in verifyV2Deployment when 0x...0a02 drifts from stored sequencerPublicKey", async function () {
      const [owner, sequencer, feeVault, refundAddr] = await ethers.getSigners();
      const dsaOld = pqKeyFromSeed(crypto.randomBytes(32));
      const dsaNew = pqKeyFromSeed(crypto.randomBytes(32));
      const kemHash = ethers.keccak256(crypto.randomBytes(64));

      const StatusCtrlFactory = await ethers.getContractFactory("MockPQCStatus");
      const statusCtrl = (await StatusCtrlFactory.deploy()) as any;
      await statusCtrl.configure(true, 1, ethers.hexlify(dsaOld.publicKey), true, false);
      const StatusRelayFactory = await ethers.getContractFactory("MockPQCStatusRelay");
      const statusRelay = await StatusRelayFactory.deploy(await statusCtrl.getAddress());
      await ethers.provider.send("hardhat_setCode", [
        PQC_STATUS_PRECOMPILE,
        await ethers.provider.getCode(await statusRelay.getAddress())
      ]);

      const SettlerFactory = await ethers.getContractFactory("OreVeilSettler");
      const settler = (await SettlerFactory.deploy(owner.address)) as any;
      await settler.connect(owner).setTimingParameters(600, 3600);
      await settler.connect(owner).setTrustedFeeVault(feeVault.address);
      await settler.connect(sequencer).registerSequencer(dsaOld.publicKey, kemHash, refundAddr.address, {
        value: ethers.parseEther("10.0")
      });

      await statusCtrl.configure(true, 1, ethers.hexlify(dsaNew.publicKey), true, false);

      const report = await verifyV2Deployment({
        provider: createReadOnlyGuardProvider(ethers.provider),
        contractAddress: await settler.getAddress(),
        expectedChainId: 31337,
        expectedOwner: owner.address,
        expectedFeeVault: feeVault.address,
        expectedChallengeWindow: 600n,
        expectedLivenessTimeout: 3600n,
        expectedSequencerAddress: sequencer.address,
        expectedRefundAddress: refundAddr.address,
        expectedKemKeyHash: kemHash,
        checkPqcPrecompile: true
      });
      expect(report.status).to.equal("FAILED");
      const dsaCheck = report.checks.find((c) => c.name === "ML-DSA-87 Public-Key Hash");
      expect(dsaCheck?.passed).to.be.false;
      expect(dsaCheck?.details).to.include("0x...0a02 mismatch");
    });
  });

  describe("2. Domain-Separated Withdrawal Leaf & Merkle Tree Logic", function () {
    it("computes domain-separated withdrawal leaves and rejects altered parameters", function () {
      const leaf = computeWithdrawalLeaf(
        DIANA_CHAIN_ID,
        DEFAULT_SETTLER_ADDRESS,
        1,
        0,
        DEFAULT_DEPLOYER_ADDRESS,
        ethers.ZeroAddress,
        ethers.parseEther("1.0")
      );
      const manualHash = ethers.keccak256(
        ethers.AbiCoder.defaultAbiCoder().encode(
          ["uint256", "address", "uint256", "uint256", "address", "address", "uint256"],
          [BigInt(DIANA_CHAIN_ID), DEFAULT_SETTLER_ADDRESS, 1n, 0n, DEFAULT_DEPLOYER_ADDRESS, ethers.ZeroAddress, ethers.parseEther("1.0")]
        )
      );
      expect(leaf).to.equal(manualHash);

      const otherChain = computeWithdrawalLeaf(
        1,
        DEFAULT_SETTLER_ADDRESS,
        1,
        0,
        DEFAULT_DEPLOYER_ADDRESS,
        ethers.ZeroAddress,
        ethers.parseEther("1.0")
      );
      const nativeAlias = computeWithdrawalLeaf(
        DIANA_CHAIN_ID,
        DEFAULT_SETTLER_ADDRESS,
        1,
        0,
        DEFAULT_DEPLOYER_ADDRESS,
        "",
        ethers.parseEther("1.0")
      );
      const leafSmall = computeWithdrawalLeaf(
        DIANA_CHAIN_ID,
        DEFAULT_SETTLER_ADDRESS,
        1,
        0,
        DEFAULT_DEPLOYER_ADDRESS,
        ethers.ZeroAddress,
        ethers.parseEther("1.0")
      );
      expect(leafSmall).to.equal(nativeAlias);
      expect(leaf).to.not.equal(otherChain);
    });

    it("builds balanced & odd-sized WithdrawalTrees, verifies proofs, and rejects forged proofs", function () {
      const entries: WithdrawalEntry[] = [
        { withdrawalIndex: 0, recipient: DEFAULT_DEPLOYER_ADDRESS, asset: ethers.ZeroAddress, amount: 100n },
        { withdrawalIndex: 1, recipient: "0x2222222222222222222222222222222222222222", asset: ethers.ZeroAddress, amount: 200n },
        { withdrawalIndex: 2, recipient: "0x3333333333333333333333333333333333333333", asset: ethers.ZeroAddress, amount: 300n }
      ];
      const tree = new WithdrawalTree(entries, DIANA_CHAIN_ID, DEFAULT_SETTLER_ADDRESS, 1);
      for (let i = 0; i < entries.length; i++) {
        expect(tree.verifyProof(tree.leaves[i], tree.getProof(i))).to.be.true;
      }

      const twoTree = new WithdrawalTree(entries.slice(0, 2), DIANA_CHAIN_ID, DEFAULT_SETTLER_ADDRESS, 1);
      expect(twoTree.getRoot()).to.equal(hashPair(twoTree.leaves[0], twoTree.leaves[1]));
      expect(twoTree.verifyProof(ethers.keccak256(ethers.toUtf8Bytes("forged")), twoTree.getProof(0))).to.be.false;
      expect(twoTree.verifyProof(twoTree.leaves[0], [ethers.ZeroHash])).to.be.false;
    });
  });

  describe("3. Dry-Run Broadcast Safety & Revert Parsing", function () {
    it("parses Settler custom errors and enforces assertBatchReadyForBroadcast rejection", function () {
      const iface = OreVeilSettler__factory.createInterface();
      const errData = iface.encodeErrorResult("InvalidMLDSASignature", []);
      expect(parseContractRevert({ data: errData }, iface)).to.equal("InvalidMLDSASignature");
      expect(parseContractRevert({ shortMessage: "execution reverted: StateRootMismatch" }, iface)).to.equal("StateRootMismatch");

      const validReport: DryRunReport = {
        success: true,
        batchId: 2,
        onChainLatestBatchId: 1,
        prevStateRoot: ethers.ZeroHash,
        newStateRoot: ethers.ZeroHash,
        withdrawalRoot: ethers.ZeroHash,
        dataHash: ethers.ZeroHash,
        signatureLengthBytes: 4627,
        simulatedGasUnits: 500_000n,
        effectiveGasPriceWei: 112_500_000_000n,
        estimatedFeeWei: 56_250_000_000_000_000n,
        estimatedFeeQor: "0.05625",
        deployerBalanceWei: 128_000_000_000_000_000_000n,
        deployerBalanceQor: "128.0",
        solvencyMarginRatio: 2000,
        readyForBroadcast: true,
        timestamp: new Date().toISOString()
      };
      expect(() => assertBatchReadyForBroadcast(validReport)).to.not.throw();

      const failedReport: DryRunReport = {
        ...validReport,
        success: false,
        revertReason: "InvalidBatchId",
        readyForBroadcast: false
      };
      expect(() => assertBatchReadyForBroadcast(failedReport)).to.throw(/Batch settlement simulation failed: InvalidBatchId/);
    });
  });

  describe("4. Batch 2 Simulation & Readiness Logic (Ephemeral Keys + Mocked Providers)", function () {
    it("rejects missing, V1, KEM, and hash-mismatched keys using ephemeral temp files", function () {
      const localTmp = fs.mkdtempSync(path.join(os.tmpdir(), "oreveil-b2-neg-"));
      try {
        expect(() =>
          resolveAndVerifyV2SigningKey({ dsaKeyPath: path.join(localTmp, "missing.json") })
        ).to.throw(/V2_KEY_MISSING/);

        const v1Mock = path.join(localTmp, "sequencer-key.json");
        fs.writeFileSync(v1Mock, "{}");
        expect(() => resolveAndVerifyV2SigningKey({ dsaKeyPath: v1Mock })).to.throw(/V2_KEY_REJECTED_V1/);

        const kemMock = path.join(localTmp, "sequencer-kem-key.json");
        fs.writeFileSync(kemMock, "{}");
        expect(() => resolveAndVerifyV2SigningKey({ dsaKeyPath: kemMock })).to.throw(/V2_KEY_REJECTED_KEM/);

        expect(() => resolveAndVerifyV2SigningKey({ dsaKeyPath: fixtures.dsaKeyPath })).to.throw(
          /V2_KEY_HASH_MISMATCH/
        );

        const verified = resolveAndVerifyV2SigningKey({
          dsaKeyPath: fixtures.dsaKeyPath,
          expectedPublicKeyHash: fixtures.dsaPublicKeyHash
        });
        expect(verified.publicKey.length).to.equal(ML_DSA_87_PUBLIC_KEY_LENGTH);
        expect(verified.secretKey.length).to.equal(ML_DSA_87_SECRET_KEY_LENGTH);
      } finally {
        fs.rmSync(localTmp, { recursive: true, force: true });
      }
    });

    it("hydrates Batch 1 ledger, runs isolated Batch 2 simulation, and triggers Watchtower DIVERGENT on fraud", async function () {
      const ledger = hydratePostBatch1Ledger();
      expect(ledger.computeStateRoot("V2_ACTIVE").toLowerCase()).to.equal(
        BATCH_1_VERIFIED_STATE.stateRoot.toLowerCase()
      );
      expect(() =>
        hydratePostBatch1Ledger({ ownerNativeBalanceWei: ethers.parseEther("0.02") })
      ).to.throw(/BATCH1_HYDRATION_MISMATCH/);

      const simOpts = {
        dsaKeyPath: fixtures.dsaKeyPath,
        kemKeyPath: fixtures.kemKeyPath,
        expectedPublicKeyHash: fixtures.dsaPublicKeyHash
      };
      const res1 = await runIsolatedBatch2Simulation(simOpts);
      const res2 = await runIsolatedBatch2Simulation(simOpts);
      expect(res1.simulationMode).to.equal("ISOLATED_SIMULATION");
      expect(res1.newStateRoot).to.equal(res2.newStateRoot);
      expect(res1.dataHash).to.equal(res2.dataHash);
      expect(res1.offlineReceiptValid).to.be.true;
      expect(res1.watchtowerIntegrityStatus).to.equal("HEALTHY_AND_VERIFIED");

      const emptyRes = await runIsolatedBatch2Simulation({ ...simOpts, emptyOrders: true });
      expect(emptyRes.clearedVolumeWei).to.equal("0");

      const badSigReceipt = { ...res1.receipt, mlDsaSignature: "0x" + "aa".repeat(4627) };
      expect(verifySettlementReceiptOffline(badSigReceipt).valid).to.be.false;

      // Corrupted newStateRoot triggers Watchtower DIVERGENT alert
      const wt = new OreVeilWatchtower({
        provider: createReadOnlyGuardProvider(new ethers.JsonRpcProvider("http://127.0.0.1:1")),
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
        const batch1Receipt = JSON.parse(
          fs.readFileSync(path.join(process.cwd(), "deployments", "receipt-v2-batch1.json"), "utf8")
        );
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
          10863500,
          ethers.keccak256(ethers.toUtf8Bytes("ISOLATED_SIMULATION_CUTOFF_10863500")).toLowerCase(),
          ethers.ZeroHash,
          ethers.ZeroHash
        );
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
        wt.processBatchWithDeposits({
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

        const forgedRes = wt.processBatchWithDeposits({
          batchEvent: {
            batchId: 2,
            prevStateRoot: BATCH_1_VERIFIED_STATE.stateRoot,
            newStateRoot: ethers.keccak256(ethers.toUtf8Bytes("FORGED_STATE_ROOT")),
            withdrawalRoot: res1.withdrawalRoot,
            dataHash: res1.dataHash,
            blockNumber: 10863510,
            transactionHash: res1.receipt.settleTxHash,
            logIndex: 0
          },
          daPayload: ethers.getBytes(res1.receipt.daPayload),
          prevCutoffBlock: BATCH_1_VERIFIED_STATE.depositCutoffBlockNumber,
          depositCutoffBlock: 10863500,
          feeVault: BATCH_1_VERIFIED_STATE.ownerAddress
        });
        expect(forgedRes.success).to.be.false;
        expect(wt.integrityStatus).to.equal("DIVERGENT");
      } finally {
        wt.close();
      }
    });

    it("runLiveBatch2DryRun fails closed under read-only guard on missing activity, bad root/batch/window/sig/DA, and staticCall revert", async function () {
      const iface = OreVeilSettler__factory.createInterface();
      const makeMockProvider = (overrides?: {
        latestBatchId?: bigint;
        latestStateRoot?: string;
        sequencerStatus?: bigint;
        staticCallRevert?: boolean;
      }) =>
        createReadOnlyGuardProvider({
          getNetwork: async () => ({ chainId: BigInt(DIANA_CHAIN_ID) }),
          getBlockNumber: async () => 10863510,
          getBlock: async (bn: number | string) => ({
            number: typeof bn === "number" ? bn : 10863510,
            hash: ethers.keccak256(ethers.toUtf8Bytes(`blk-${bn}`)),
            timestamp: 2000
          }),
          call: async (tx: { data?: string }) => {
            const data = tx.data ?? "0x";
            const fn = iface.getFunction(data.slice(0, 10) as any);
            if (!fn) throw new Error("Unexpected selector");
            switch (fn.name) {
              case "latestBatchId":
                return iface.encodeFunctionResult("latestBatchId", [overrides?.latestBatchId ?? 1n]);
              case "latestStateRoot":
                return iface.encodeFunctionResult("latestStateRoot", [
                  overrides?.latestStateRoot ?? BATCH_1_VERIFIED_STATE.stateRoot
                ]);
              case "lastDepositCutoffBlock":
                return iface.encodeFunctionResult("lastDepositCutoffBlock", [
                  BigInt(BATCH_1_VERIFIED_STATE.depositCutoffBlockNumber)
                ]);
              case "sequencerStatus":
                return iface.encodeFunctionResult("sequencerStatus", [overrides?.sequencerStatus ?? 1n]);
              case "sequencerAddress":
                return iface.encodeFunctionResult("sequencerAddress", [BATCH_1_VERIFIED_STATE.ownerAddress]);
              case "trustedFeeVault":
                return iface.encodeFunctionResult("trustedFeeVault", [BATCH_1_VERIFIED_STATE.ownerAddress]);
              case "getDepositLogLength":
                return iface.encodeFunctionResult("getDepositLogLength", [1n]);
              case "challengeWindow":
                return iface.encodeFunctionResult("challengeWindow", [600n]);
              case "batchTimestamps":
                return iface.encodeFunctionResult("batchTimestamps", [1000n]);
              case "batchChallenged":
                return iface.encodeFunctionResult("batchChallenged", [false]);
              case "settleBatch":
                if (overrides?.staticCallRevert) {
                  throw new Error("execution reverted: InvalidMLDSASignature");
                }
                return "0x";
              default:
                throw new Error(`Unhandled function ${fn.name}`);
            }
          }
        } as unknown as Provider);

      const validWindow: any = {
        address: "qor1test",
        found: true,
        live: true,
        openedHeight: 100n,
        expiryHeight: 200n,
        currentHeight: 100n,
        hasWindow: true,
        allowedSettlers: [BATCH_1_VERIFIED_STATE.settlerAddress],
        remainingBlocks: 100n,
        remainingTxs: 5n,
        remainingGas: 10_000_000n,
        remainingValueUqor: 1_000_000n,
        maxGasPriceUqor: 1000n,
        raw: {}
      };
      const expiredWindow: any = { ...validWindow, live: false, hasWindow: false, remainingBlocks: 0n, remainingTxs: 0n };
      const keyOpts = {
        dsaKeyPath: fixtures.dsaKeyPath,
        kemKeyPath: fixtures.kemKeyPath,
        expectedDsaPublicKeyHash: fixtures.dsaPublicKeyHash
      };

      expect(
        (await runLiveBatch2DryRun({ ...keyOpts, provider: makeMockProvider(), windowReport: validWindow, silent: true })).status
      ).to.equal("BLOCKED_NO_GENUINE_ACTIVITY");
      expect(
        (await runLiveBatch2DryRun({ ...keyOpts, provider: makeMockProvider({ sequencerStatus: 4n }), windowReport: validWindow, silent: true })).status
      ).to.equal("BLOCKED_CONTRACT_NOT_READY");
      expect(
        (await runLiveBatch2DryRun({ ...keyOpts, provider: makeMockProvider({ latestBatchId: 2n }), windowReport: validWindow, silent: true })).status
      ).to.equal("BLOCKED_CONTRACT_NOT_READY");
      expect(
        (await runLiveBatch2DryRun({ ...keyOpts, provider: makeMockProvider({ latestStateRoot: ethers.ZeroHash }), windowReport: validWindow, silent: true })).status
      ).to.equal("BLOCKED_CONTRACT_NOT_READY");
      expect(
        (await runLiveBatch2DryRun({ ...keyOpts, provider: makeMockProvider(), windowReport: expiredWindow, silent: true })).status
      ).to.equal("BLOCKED_EVM_WINDOW");
      expect(
        (await runLiveBatch2DryRun({
          ...keyOpts,
          provider: makeMockProvider(),
          windowReport: validWindow,
          withdrawalWei: ethers.parseEther("0.002"),
          overrideSignatureHex: "0x" + "11".repeat(4627),
          silent: true
        })).status
      ).to.equal("FAILED");
      expect(
        (await runLiveBatch2DryRun({
          ...keyOpts,
          provider: makeMockProvider(),
          windowReport: validWindow,
          withdrawalWei: ethers.parseEther("0.002"),
          overrideDaPayloadHex: "0x02" + "00".repeat(84),
          silent: true
        })).status
      ).to.equal("FAILED");
      expect(
        (await runLiveBatch2DryRun({
          ...keyOpts,
          provider: makeMockProvider({ staticCallRevert: true }),
          windowReport: validWindow,
          withdrawalWei: ethers.parseEther("0.002"),
          silent: true
        })).status
      ).to.equal("FAILED");

      const rPass = await runLiveBatch2DryRun({
        ...keyOpts,
        provider: makeMockProvider(),
        windowReport: validWindow,
        withdrawalWei: ethers.parseEther("0.002"),
        silent: true
      });
      expect(rPass.status).to.equal("DRY_RUN_PASSED");
      expect(rPass.staticCallPassed).to.be.true;
    });
  });

  describe("5. Deterministic Deposit Cutoff Snapshot, Race & Reorg Tests (Controlled + Hardhat)", function () {
    function makeControlledCutoffProvider(opts?: {
      initialTip?: number;
      lastCutoff?: number;
      hashes?: Map<number, string>;
      nullBlock?: number;
      wrongNumberForBlock?: number;
      onAfterFetch?: () => void;
      reorgBlockOnSecondRead?: { blockNumber: number; newHash: string };
      blockStepBackwardAfterFirstTip?: boolean;
      staticCallEnforceStrictCutoff?: boolean;
    }) {
      const iface = OreVeilSettler__factory.createInterface();
      let tip = opts?.initialTip ?? 100;
      const lastCutoff = BigInt(opts?.lastCutoff ?? 90);
      const hashes = opts?.hashes ?? new Map<number, string>();
      const readCounts = new Map<number, number>();
      let tipReads = 0;
      const getHash = (bn: number) =>
        hashes.get(bn) ?? ethers.keccak256(ethers.toUtf8Bytes(`controlled-blk-${bn}`));

      const provider = createReadOnlyGuardProvider({
        getNetwork: async () => ({ chainId: BigInt(DIANA_CHAIN_ID) }),
        getFeeData: async () => ({ gasPrice: 120_000_000_000n, maxFeePerGas: null, maxPriorityFeePerGas: null }),
        getBlockNumber: async () => {
          tipReads++;
          if (opts?.blockStepBackwardAfterFirstTip && tipReads >= 2) {
            return tip - 2;
          }
          return tip;
        },
        getBlock: async (bn: number | string) => {
          const targetBn = typeof bn === "number" ? bn : tip;
          if (opts?.nullBlock === targetBn) return null;
          const cnt = (readCounts.get(targetBn) ?? 0) + 1;
          readCounts.set(targetBn, cnt);
          const hash =
            opts?.reorgBlockOnSecondRead &&
            opts.reorgBlockOnSecondRead.blockNumber === targetBn &&
            cnt >= 2
              ? opts.reorgBlockOnSecondRead.newHash
              : getHash(targetBn);
          return {
            number: opts?.wrongNumberForBlock === targetBn ? targetBn + 1 : targetBn,
            hash,
            timestamp: 2_000_000 + targetBn * 2
          };
        },
        call: async (tx: { data?: string }) => {
          const data = tx.data ?? "0x";
          const fn = iface.getFunction(data.slice(0, 10) as any);
          if (!fn) throw new Error("Unexpected selector");
          switch (fn.name) {
            case "latestBatchId":
              return iface.encodeFunctionResult("latestBatchId", [1n]);
            case "latestStateRoot":
              return iface.encodeFunctionResult("latestStateRoot", [BATCH_1_VERIFIED_STATE.stateRoot]);
            case "lastDepositCutoffBlock":
              return iface.encodeFunctionResult("lastDepositCutoffBlock", [lastCutoff]);
            case "trustedFeeVault":
              return iface.encodeFunctionResult("trustedFeeVault", [DEFAULT_DEPLOYER_ADDRESS]);
            case "settleBatch": {
              if (opts?.staticCallEnforceStrictCutoff) {
                const decoded = iface.decodeFunctionData("settleBatch", data);
                const daBytes = ethers.getBytes(decoded[4]);
                const cutoffInDa = Number(
                  daBytes.slice(37, 45).reduce((acc, b) => (acc << 8n) | BigInt(b), 0n)
                );
                if (cutoffInDa >= tip) {
                  throw new Error("execution reverted: InvalidDepositCutoff");
                }
              }
              return "0x";
            }
            default:
              throw new Error(`Unhandled fn ${fn.name}`);
          }
        }
      } as unknown as Provider);

      return {
        provider,
        advanceTip(by = 1) {
          tip += by;
        },
        currentTip() {
          return tip;
        }
      };
    }

    it("resolves D5-1 lag-safe cutoff < tip deterministically without relying on live Diana timing", async function () {
      const ctrl = makeControlledCutoffProvider({
        initialTip: 10863500,
        lastCutoff: 10862718,
        staticCallEnforceStrictCutoff: true
      });
      const payload = await prepareBatch2Payload({
        provider: ctrl.provider,
        settlerAddress: DEFAULT_SETTLER_ADDRESS,
        customSequencerKey: fixtures.dsaKeypair
      });
      const report = await simulateBatch2Settlement(payload, {
        provider: ctrl.provider,
        settlerAddress: DEFAULT_SETTLER_ADDRESS
      });
      expect(report.success, `D5-1 deterministic staticCall failed: ${report.error}`).to.be.true;
    });

    it("defers tip & mid-prep deposits deterministically while bounding included deposits to (prevCutoff, cutoff]", async function () {
      const ctrl = makeControlledCutoffProvider({ initialTip: 100, lastCutoff: 90 });
      const snap = await resolveVerifiedDepositCutoffSnapshot({
        provider: ctrl.provider,
        settlerAddress: DEFAULT_SETTLER_ADDRESS,
        fetchCandidateDeposits: async () => {
          // Simulate block mining to 101 mid-preparation and a fresh deposit arriving at 101
          ctrl.advanceTip(1);
          return [
            { trader: DEFAULT_DEPLOYER_ADDRESS, asset: ethers.ZeroAddress, amount: 1n, blockNumber: 90 }, // <= prevCutoff
            { trader: DEFAULT_DEPLOYER_ADDRESS, asset: ethers.ZeroAddress, amount: 2n, blockNumber: 95 }, // valid in (90, 99]
            { trader: DEFAULT_DEPLOYER_ADDRESS, asset: ethers.ZeroAddress, amount: 3n, blockNumber: 100 }, // tip deposit deferred
            { trader: DEFAULT_DEPLOYER_ADDRESS, asset: ethers.ZeroAddress, amount: 4n, blockNumber: 101 } // mid-prep deposit deferred
          ];
        }
      });

      expect(snap.cutoffBlockNumber).to.equal(99);
      expect(snap.includedDeposits.map((d) => Number(d.amount))).to.deep.equal([2]);
      expect(snap.deferredDeposits.map((d) => Number(d.amount))).to.deep.equal([3, 4]);
      expect(snap.observedTipAfter).to.be.greaterThan(snap.cutoffBlockNumber);
    });

    it("waits cleanly when an explicit tip deposit is required, and rejects null, delayed, backward, or reorged headers", async function () {
      // 1. Required deposit at tip=100 -> waits until tip advances to 101
      const tipWaitCtrl = makeControlledCutoffProvider({ initialTip: 100, lastCutoff: 90 });
      const waitedSnap = await resolveVerifiedDepositCutoffSnapshot({
        provider: tipWaitCtrl.provider,
        settlerAddress: DEFAULT_SETTLER_ADDRESS,
        requiredDepositBlocks: [100],
        waitForSettlementBlock: true,
        maxWaitAttempts: 2,
        pollIntervalMs: 1,
        sleepFn: async () => {
          tipWaitCtrl.advanceTip(1);
        }
      });
      expect(waitedSnap.cutoffBlockNumber).to.equal(100);
      expect(waitedSnap.observedTipAfter).to.equal(101);

      // 2. Tip never advances past cutoff -> fails closed with CUTOFF_AWAITING_NEXT_BLOCK
      const frozenCtrl = makeControlledCutoffProvider({ initialTip: 100, lastCutoff: 90 });
      let errAwait = "";
      try {
        await resolveVerifiedDepositCutoffSnapshot({
          provider: frozenCtrl.provider,
          settlerAddress: DEFAULT_SETTLER_ADDRESS,
          requiredDepositBlocks: [100],
          waitForSettlementBlock: false
        });
      } catch (e: any) {
        errAwait = String(e?.message ?? e);
      }
      expect(errAwait).to.include("CUTOFF_AWAITING_NEXT_BLOCK");

      // 3. Reorg / hash change between header read and confirmation -> CUTOFF_REORG_DETECTED
      const reorgCtrl = makeControlledCutoffProvider({
        initialTip: 100,
        lastCutoff: 90,
        reorgBlockOnSecondRead: {
          blockNumber: 99,
          newHash: ethers.keccak256(ethers.toUtf8Bytes("reorg-branch"))
        }
      });
      let errReorg = "";
      try {
        await resolveVerifiedDepositCutoffSnapshot({
          provider: reorgCtrl.provider,
          settlerAddress: DEFAULT_SETTLER_ADDRESS
        });
      } catch (e: any) {
        errReorg = String(e?.message ?? e);
      }
      expect(errReorg).to.include("CUTOFF_REORG_DETECTED");

      // 4. Null / delayed header -> CUTOFF_BLOCK_UNAVAILABLE
      const nullCtrl = makeControlledCutoffProvider({ initialTip: 100, lastCutoff: 90, nullBlock: 99 });
      let errNull = "";
      try {
        await resolveVerifiedDepositCutoffSnapshot({
          provider: nullCtrl.provider,
          settlerAddress: DEFAULT_SETTLER_ADDRESS
        });
      } catch (e: any) {
        errNull = String(e?.message ?? e);
      }
      expect(errNull).to.include("CUTOFF_BLOCK_UNAVAILABLE");

      // 5. Block-number mismatch in header -> CUTOFF_BLOCK_UNAVAILABLE
      const mismatchCtrl = makeControlledCutoffProvider({ initialTip: 100, lastCutoff: 90, wrongNumberForBlock: 99 });
      let errNum = "";
      try {
        await resolveVerifiedDepositCutoffSnapshot({
          provider: mismatchCtrl.provider,
          settlerAddress: DEFAULT_SETTLER_ADDRESS
        });
      } catch (e: any) {
        errNum = String(e?.message ?? e);
      }
      expect(errNum).to.include("CUTOFF_BLOCK_UNAVAILABLE");

      // 6. Stale RPC tip behind on-chain lastDepositCutoffBlock -> CUTOFF_STALE_RPC_TIP
      const staleCtrl = makeControlledCutoffProvider({ initialTip: 85, lastCutoff: 90 });
      let errStale = "";
      try {
        await resolveVerifiedDepositCutoffSnapshot({
          provider: staleCtrl.provider,
          settlerAddress: DEFAULT_SETTLER_ADDRESS
        });
      } catch (e: any) {
        errStale = String(e?.message ?? e);
      }
      expect(errStale).to.include("CUTOFF_STALE_RPC_TIP");

      // 7. Backward RPC tip step during stability check -> CUTOFF_RPC_REGRESSION
      const backwardCtrl = makeControlledCutoffProvider({
        initialTip: 100,
        lastCutoff: 90,
        blockStepBackwardAfterFirstTip: true
      });
      let errBack = "";
      try {
        await resolveVerifiedDepositCutoffSnapshot({
          provider: backwardCtrl.provider,
          settlerAddress: DEFAULT_SETTLER_ADDRESS
        });
      } catch (e: any) {
        errBack = String(e?.message ?? e);
      }
      expect(errBack).to.include("CUTOFF_RPC_REGRESSION");
    });

    it("enforces cutoff monotonicity and strict cutoff < settlement block.number on real Hardhat OreVeilSettler", async function () {
      const [owner, sequencer, feeVault, refundAddr] = await ethers.getSigners();
      const dsaKp = fixtures.dsaKeypair;
      const kemHash = fixtures.kemKeyHash;

      const StatusCtrlFactory = await ethers.getContractFactory("MockPQCStatus");
      const statusCtrl = (await StatusCtrlFactory.deploy()) as any;
      await statusCtrl.configure(true, 1, ethers.hexlify(dsaKp.publicKey), true, false);
      const StatusRelayFactory = await ethers.getContractFactory("MockPQCStatusRelay");
      const statusRelay = await StatusRelayFactory.deploy(await statusCtrl.getAddress());
      await ethers.provider.send("hardhat_setCode", [
        PQC_STATUS_PRECOMPILE,
        await ethers.provider.getCode(await statusRelay.getAddress())
      ]);

      const VerifierCtrlFactory = await ethers.getContractFactory("MockPQCVerifier");
      const verifierCtrl = (await VerifierCtrlFactory.deploy()) as any;
      await verifierCtrl.configure(true, false);
      const VerifierRelayFactory = await ethers.getContractFactory("MockPQCVerifierRelay");
      const verifierRelay = await VerifierRelayFactory.deploy(await verifierCtrl.getAddress());
      await ethers.provider.send("hardhat_setCode", [
        "0x0000000000000000000000000000000000000a01",
        await ethers.provider.getCode(await verifierRelay.getAddress())
      ]);

      const SettlerFactory = await ethers.getContractFactory("OreVeilSettler");
      const settler = (await SettlerFactory.deploy(owner.address)) as any;
      await settler.connect(owner).setTimingParameters(60, 3600);
      await settler.connect(owner).setTrustedFeeVault(feeVault.address);
      await settler.connect(sequencer).registerSequencer(dsaKp.publicKey, kemHash, refundAddr.address, {
        value: ethers.parseEther("10.0")
      });
      await ethers.provider.send("evm_mine", []);

      const settlerAddr = await settler.getAddress();
      const netChainId = Number((await ethers.provider.getNetwork()).chainId);
      const bSeq = new BatchSequencer(dsaKp, settlerAddr, netChainId);

      // Resolve verified cutoff snapshot (< current Hardhat tip)
      const snap = await resolveVerifiedDepositCutoffSnapshot({
        provider: createReadOnlyGuardProvider(ethers.provider),
        settlerAddress: settlerAddr,
        onChainLastCutoffBlock: 0
      });
      expect(snap.cutoffBlockNumber).to.be.lessThan(snap.observedTipAfter);

      const daBytes1 = encodeBatchDA(
        createCanonicalEmptyBatchPayload(1, 0n, {
          feeVault: feeVault.address,
          depositCutoffBlockNumber: BigInt(snap.cutoffBlockNumber),
          depositCutoffBlockHash: snap.cutoffBlockHash,
          postAccountCount: 0
        })
      );
      const dHash1 = ethers.keccak256(daBytes1);
      const ch1 = BatchSequencer.computeCommitmentHash(
        netChainId,
        settlerAddr,
        1,
        ethers.ZeroHash,
        ethers.ZeroHash,
        ethers.ZeroHash,
        dHash1,
        feeVault.address,
        BigInt(snap.cutoffBlockNumber),
        snap.cutoffBlockHash,
        0
      );
      const sig1 = bSeq.signCommitment(ch1);
      const tx1 = await settler.connect(sequencer).settleBatch(
        1,
        ethers.ZeroHash,
        ethers.ZeroHash,
        ethers.ZeroHash,
        daBytes1,
        sig1
      );
      const rcpt1 = await tx1.wait();
      expect(snap.cutoffBlockNumber).to.be.greaterThan(0);
      expect(snap.cutoffBlockNumber).to.be.lessThan(rcpt1.blockNumber);

      await ethers.provider.send("evm_increaseTime", [61]);
      await ethers.provider.send("evm_mine", []);

      // Equal-cutoff monotonicity boundary on Batch 2 (cutoff == lastDepositCutoffBlock) succeeds when tip > lastCutoff
      const daBytes2Eq = encodeBatchDA(
        createCanonicalEmptyBatchPayload(2, 0n, {
          feeVault: feeVault.address,
          depositCutoffBlockNumber: BigInt(snap.cutoffBlockNumber),
          depositCutoffBlockHash: snap.cutoffBlockHash,
          postAccountCount: 0
        })
      );
      const dHash2 = ethers.keccak256(daBytes2Eq);
      const ch2 = BatchSequencer.computeCommitmentHash(
        netChainId,
        settlerAddr,
        2,
        ethers.ZeroHash,
        ethers.ZeroHash,
        ethers.ZeroHash,
        dHash2,
        feeVault.address,
        BigInt(snap.cutoffBlockNumber),
        snap.cutoffBlockHash,
        0
      );
      const sig2 = bSeq.signCommitment(ch2);
      const tx2 = await settler.connect(sequencer).settleBatch(
        2,
        ethers.ZeroHash,
        ethers.ZeroHash,
        ethers.ZeroHash,
        daBytes2Eq,
        sig2
      );
      const rcpt2 = await tx2.wait();
      expect(snap.cutoffBlockNumber).to.be.lessThan(rcpt2.blockNumber);

      await ethers.provider.send("evm_increaseTime", [61]);
      await ethers.provider.send("evm_mine", []);

      // Decreasing cutoff below lastDepositCutoffBlock MUST revert with InvalidDepositCutoff
      const badCutoff = Math.max(0, snap.cutoffBlockNumber - 1);
      const badDa = encodeBatchDA(
        createCanonicalEmptyBatchPayload(3, 0n, {
          feeVault: feeVault.address,
          depositCutoffBlockNumber: BigInt(badCutoff),
          depositCutoffBlockHash: ethers.keccak256(ethers.toUtf8Bytes("earlier")),
          postAccountCount: 0
        })
      );
      const badHash = ethers.keccak256(badDa);
      const ch3 = BatchSequencer.computeCommitmentHash(
        netChainId,
        settlerAddr,
        3,
        ethers.ZeroHash,
        ethers.ZeroHash,
        ethers.ZeroHash,
        badHash,
        feeVault.address,
        BigInt(badCutoff),
        ethers.keccak256(ethers.toUtf8Bytes("earlier")),
        0
      );
      await expect(
        settler.connect(sequencer).settleBatch(
          3,
          ethers.ZeroHash,
          ethers.ZeroHash,
          ethers.ZeroHash,
          badDa,
          bSeq.signCommitment(ch3)
        )
      ).to.be.revertedWithCustomError(settler, "InvalidDepositCutoff");
    });
  });
});
