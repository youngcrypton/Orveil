import { expect } from "chai";
import { ethers } from "hardhat";
import { spawnSync } from "child_process";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import {
  APPROVED_DEPLOYER_ADDRESS,
  EXPECTED_V2_CHALLENGE_WINDOW,
  EXPECTED_V2_LIVENESS_TIMEOUT,
  LOCAL_HARDHAT_CHAIN_ID,
  assertLocalHardhatChainId,
  parseSolidityCborMetadata,
  compareDeployedBytecode,
  V1_DEPLOYMENT_FILENAME,
  V2_DEPLOYMENT_FILENAME,
  V2DeploymentArtifact,
  assertApprovedDeployer,
  assertNoExistingV2Deployment,
  resolveExpectedVerifyAddresses,
  writeV2DeploymentArtifact,
  verifyV2Deployment,
  formatPostDeploymentReport,
  PQC_STATUS_PRECOMPILE
} from "../../scripts/lib/deploymentGuards";
import {
  parseReopenWindowArgs,
  prepareReopenEvmWindow
} from "../../scripts/reopen-evm-window";
import {
  prepareConfigureSettlerV2,
  prepareRegisterSequencerV2
} from "../../scripts/lib/v2AdminActions";
import { OreVeilSettler, MockPQCStatus } from "../../typechain-types";

describe("OreVeil V2: Deployment Guards & Post-Deployment Verification", function () {
  let tempDir: string;

  beforeEach(function () {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "oreveil-deploy-guard-"));
  });

  afterEach(function () {
    if (tempDir && fs.existsSync(tempDir)) {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  describe("1. Duplicate Deployment Protection (diana-v2.json)", function () {
    const sampleArtifact: V2DeploymentArtifact = {
      protocolVersion: "V2",
      network: "diana",
      chainId: 9800,
      contractAddress: "0x1111111111111111111111111111111111111111",
      deploymentTxHash: "0x" + "aa".repeat(32),
      deployerAddress: "0x7DE7d6CC73002f44A76334392555C9A4dDc0B561",
      blockNumber: 10820000,
      gasUsed: "3200000",
      timestamp: "2026-11-26T10:00:00.000Z",
      explorerUrl: "https://explore.qore.network/tx/0x" + "aa".repeat(32)
    };

    it("should allow deployment when diana-v2.json does not exist and preserve historical V1 diana.json", function () {
      const v1Path = path.join(tempDir, V1_DEPLOYMENT_FILENAME);
      const v1Original = JSON.stringify({ contractAddress: "0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44" });
      fs.writeFileSync(v1Path, v1Original, "utf8");

      const targetPath = assertNoExistingV2Deployment(tempDir);
      expect(targetPath).to.equal(path.join(tempDir, V2_DEPLOYMENT_FILENAME));
      expect(fs.readFileSync(v1Path, "utf8")).to.equal(v1Original);
    });

    it("should refuse to deploy and never overwrite if diana-v2.json already exists", function () {
      const v1Path = path.join(tempDir, V1_DEPLOYMENT_FILENAME);
      const v1Original = JSON.stringify({ contractAddress: "0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44" });
      fs.writeFileSync(v1Path, v1Original, "utf8");

      const v2Path = path.join(tempDir, V2_DEPLOYMENT_FILENAME);
      const v2Original = JSON.stringify(sampleArtifact, null, 2);
      fs.writeFileSync(v2Path, v2Original, "utf8");

      expect(() => assertNoExistingV2Deployment(tempDir)).to.throw(
        /Duplicate deployment blocked: V2 deployment record already exists/
      );
      expect(() => writeV2DeploymentArtifact(tempDir, sampleArtifact, 1)).to.throw(
        /Duplicate deployment blocked/
      );
      expect(fs.readFileSync(v2Path, "utf8")).to.equal(v2Original);
      expect(fs.readFileSync(v1Path, "utf8")).to.equal(v1Original);
    });

    it("should refuse to write deployment metadata if receipt status is not 1", function () {
      expect(() => writeV2DeploymentArtifact(tempDir, sampleArtifact, 0)).to.throw(
        /receipt status is 0/
      );
      expect(() => writeV2DeploymentArtifact(tempDir, sampleArtifact, null)).to.throw(
        /receipt status is null/
      );
      expect(fs.existsSync(path.join(tempDir, V2_DEPLOYMENT_FILENAME))).to.be.false;
    });

    it("should write diana-v2.json cleanly when receipt status is 1 and no prior V2 record exists", function () {
      const writtenPath = writeV2DeploymentArtifact(tempDir, sampleArtifact, 1);
      expect(writtenPath).to.equal(path.join(tempDir, V2_DEPLOYMENT_FILENAME));
      const parsed = JSON.parse(fs.readFileSync(writtenPath, "utf8"));
      expect(parsed.protocolVersion).to.equal("V2");
      expect(parsed.contractAddress).to.equal(sampleArtifact.contractAddress);
    });
  });

  describe("2. Post-Deployment Read-Only Verification Safeguards", function () {
    it("should verify all 9 invariants on a properly configured OreVeilSettler V2 instance", async function () {
      const [owner, sequencer, feeVault, refundAddr] = await ethers.getSigners();
      const validPubKey = ethers.hexlify(ethers.randomBytes(2592));
      const kemKeyHash = ethers.keccak256(ethers.toUtf8Bytes("kem-pub-key"));
      const dsaKeyHash = ethers.keccak256(validPubKey);

      const StatusControllerFactory = await ethers.getContractFactory("MockPQCStatus");
      const statusController = (await StatusControllerFactory.deploy()) as unknown as MockPQCStatus;
      await statusController.configure(true, 1, validPubKey, true, false);

      const StatusRelayFactory = await ethers.getContractFactory("MockPQCStatusRelay");
      const statusRelay = await StatusRelayFactory.deploy(await statusController.getAddress());
      const relayCode = await ethers.provider.getCode(await statusRelay.getAddress());
      await ethers.provider.send("hardhat_setCode", [PQC_STATUS_PRECOMPILE, relayCode]);

      const SettlerFactory = await ethers.getContractFactory("OreVeilSettler");
      const settler = (await SettlerFactory.deploy(owner.address)) as unknown as OreVeilSettler;
      await settler.waitForDeployment();
      const settlerAddr = await settler.getAddress();

      await settler.connect(owner).setTrustedFeeVault(feeVault.address);
      await settler.connect(sequencer).registerSequencer(validPubKey, kemKeyHash, refundAddr.address, {
        value: ethers.parseEther("10.0")
      });

      const artifactJson = JSON.parse(
        fs.readFileSync(
          path.join(__dirname, "..", "..", "artifacts", "contracts", "OreVeilSettler.sol", "OreVeilSettler.json"),
          "utf8"
        )
      );
      const report = await verifyV2Deployment({
        provider: ethers.provider,
        contractAddress: settlerAddr,
        expectedChainId: 31337,
        expectedDeployedBytecode: artifactJson.deployedBytecode,
        expectedOwner: owner.address,
        expectedFeeVault: feeVault.address,
        expectedChallengeWindow: 60n,
        expectedLivenessTimeout: 3600n,
        expectedSequencerAddress: sequencer.address,
        expectedRefundAddress: refundAddr.address,
        expectedDsaKeyHash: dsaKeyHash,
        expectedKemKeyHash: kemKeyHash,
        expectedBondWei: ethers.parseEther("10.0"),
        requireActiveSequencer: true,
        checkPqcPrecompile: true
      });

      expect(report.status).to.equal("PASSED");
      expect(report.checks).to.have.lengthOf(9);
      expect(report.checks.every((c) => c.passed)).to.be.true;
      expect(formatPostDeploymentReport(report)).to.include("[PASSED]");
    });

    it("should fail closed if fee vault is unconfigured, sequencer is unregistered, or chainId mismatches", async function () {
      const [owner] = await ethers.getSigners();
      const SettlerFactory = await ethers.getContractFactory("OreVeilSettler");
      const settler = (await SettlerFactory.deploy(owner.address)) as unknown as OreVeilSettler;
      await settler.waitForDeployment();
      const settlerAddr = await settler.getAddress();

      const report = await verifyV2Deployment({
        provider: ethers.provider,
        contractAddress: settlerAddr,
        expectedChainId: 9800, // Hardhat is 31337 -> fails chainId
        expectedOwner: owner.address,
        requireActiveSequencer: true,
        checkPqcPrecompile: false
      });

      expect(report.status).to.equal("FAILED");
      const failedNames = report.checks.filter((c) => !c.passed).map((c) => c.name);
      expect(failedNames).to.include("Network & Chain ID");
      expect(failedNames).to.include("Fee Vault");
      expect(failedNames).to.include("Sequencer Status & Identity");
      expect(failedNames).to.include("ML-DSA-87 Public-Key Hash");
      expect(failedNames).to.include("ML-KEM-1024 Key Hash");
      expect(failedNames).to.include("Sequencer Bond Amount");
    });

    it("should fail closed when expectedRefundAddress, expectedFeeVault, timing, or key hashes mismatch an active settler", async function () {
      const [owner, sequencer, feeVault, refundAddr, wrongAddr] = await ethers.getSigners();
      const validPubKey = ethers.hexlify(ethers.randomBytes(2592));
      const kemKeyHash = ethers.keccak256(ethers.toUtf8Bytes("kem-pub-key"));

      const StatusControllerFactory = await ethers.getContractFactory("MockPQCStatus");
      const statusController = (await StatusControllerFactory.deploy()) as unknown as MockPQCStatus;
      await statusController.configure(true, 1, validPubKey, true, false);
      const StatusRelayFactory = await ethers.getContractFactory("MockPQCStatusRelay");
      const statusRelay = await StatusRelayFactory.deploy(await statusController.getAddress());
      const relayCode = await ethers.provider.getCode(await statusRelay.getAddress());
      await ethers.provider.send("hardhat_setCode", [PQC_STATUS_PRECOMPILE, relayCode]);

      const SettlerFactory = await ethers.getContractFactory("OreVeilSettler");
      const settler = (await SettlerFactory.deploy(owner.address)) as unknown as OreVeilSettler;
      await settler.waitForDeployment();
      const settlerAddr = await settler.getAddress();

      await settler.connect(owner).setTrustedFeeVault(feeVault.address);
      await settler.connect(sequencer).registerSequencer(validPubKey, kemKeyHash, refundAddr.address, {
        value: ethers.parseEther("10.0")
      });

      const report = await verifyV2Deployment({
        provider: ethers.provider,
        contractAddress: settlerAddr,
        expectedChainId: 31337,
        expectedOwner: owner.address,
        expectedFeeVault: wrongAddr.address,
        expectedRefundAddress: wrongAddr.address,
        expectedChallengeWindow: 600n,
        expectedLivenessTimeout: 7200n,
        expectedSequencerAddress: wrongAddr.address,
        expectedDsaKeyHash: ethers.keccak256(ethers.toUtf8Bytes("wrong-dsa")),
        expectedKemKeyHash: ethers.keccak256(ethers.toUtf8Bytes("wrong-kem")),
        expectedBondWei: ethers.parseEther("11.0"),
        requireActiveSequencer: true,
        checkPqcPrecompile: true
      });

      expect(report.status).to.equal("FAILED");
      const failedNames = report.checks.filter((c) => !c.passed).map((c) => c.name);
      expect(failedNames).to.include("Fee Vault");
      expect(failedNames).to.include("Timing Configuration");
      expect(failedNames).to.include("Sequencer Status & Identity");
      expect(failedNames).to.include("ML-DSA-87 Public-Key Hash");
      expect(failedNames).to.include("ML-KEM-1024 Key Hash");
      expect(failedNames).to.include("Sequencer Bond Amount");
    });
  });

  describe("3. Dry-Run-By-Default Configuration & Registration Guards", function () {
    it("should validate configure and register preconditions in DRY_RUN mode and reject invalid states", async function () {
      const [owner, sequencer, feeVault, refundAddr, nonOwner] = await ethers.getSigners();
      const validPubKey = ethers.hexlify(ethers.randomBytes(2592));
      const kemKeyHash = ethers.keccak256(ethers.toUtf8Bytes("kem-pub-key"));

      const StatusControllerFactory = await ethers.getContractFactory("MockPQCStatus");
      const statusController = (await StatusControllerFactory.deploy()) as unknown as MockPQCStatus;
      await statusController.configure(true, 1, validPubKey, true, false);
      const StatusRelayFactory = await ethers.getContractFactory("MockPQCStatusRelay");
      const statusRelay = await StatusRelayFactory.deploy(await statusController.getAddress());
      const relayCode = await ethers.provider.getCode(await statusRelay.getAddress());
      await ethers.provider.send("hardhat_setCode", [PQC_STATUS_PRECOMPILE, relayCode]);

      const SettlerFactory = await ethers.getContractFactory("OreVeilSettler");
      const settler = (await SettlerFactory.deploy(owner.address)) as unknown as OreVeilSettler;
      await settler.waitForDeployment();
      const settlerAddr = await settler.getAddress();

      // 1. Reject wrong chain ID
      await expect(
        prepareConfigureSettlerV2({
          provider: ethers.provider,
          contractAddress: settlerAddr,
          callerAddress: owner.address,
          feeVaultAddress: feeVault.address,
          expectedChainId: 9800
        })
      ).to.be.rejectedWith(/Chain ID mismatch/);

      // 2. Reject non-owner caller
      await expect(
        prepareConfigureSettlerV2({
          provider: ethers.provider,
          contractAddress: settlerAddr,
          callerAddress: nonOwner.address,
          feeVaultAddress: feeVault.address,
          expectedChainId: 31337
        })
      ).to.be.rejectedWith(/Unauthorized caller/);

      // 3. Reject registerSequencer before feeVault is configured
      await expect(
        prepareRegisterSequencerV2({
          provider: ethers.provider,
          contractAddress: settlerAddr,
          sequencerAddress: sequencer.address,
          refundAddress: refundAddr.address,
          mlDsaPubKeyHex: validPubKey,
          kemKeyHash,
          expectedChainId: 31337,
          checkEvmWindow: false
        })
      ).to.be.rejectedWith(/FeeVaultNotConfigured/);

      // 4. Succeed dry-run for configureSettlerV2
      const cfgPlan = await prepareConfigureSettlerV2({
        provider: ethers.provider,
        contractAddress: settlerAddr,
        callerAddress: owner.address,
        feeVaultAddress: feeVault.address,
        expectedChainId: 31337,
        broadcast: false
      });
      expect(cfgPlan.mode).to.equal("DRY_RUN");

      // Execute setTrustedFeeVault on local Hardhat, then reject duplicate configure
      await settler.connect(owner).setTrustedFeeVault(feeVault.address);
      await expect(
        prepareConfigureSettlerV2({
          provider: ethers.provider,
          contractAddress: settlerAddr,
          callerAddress: owner.address,
          feeVaultAddress: feeVault.address,
          expectedChainId: 31337
        })
      ).to.be.rejectedWith(/trustedFeeVault is already set/);

      // 5. Reject registerSequencer with mismatched ML-DSA key vs 0x...0a02
      const wrongPubKey = ethers.hexlify(ethers.randomBytes(2592));
      await expect(
        prepareRegisterSequencerV2({
          provider: ethers.provider,
          contractAddress: settlerAddr,
          sequencerAddress: sequencer.address,
          refundAddress: refundAddr.address,
          mlDsaPubKeyHex: wrongPubKey,
          kemKeyHash,
          expectedChainId: 31337,
          checkEvmWindow: false
        })
      ).to.be.rejectedWith(/PQC identity mismatch/);

      // 6. Succeed dry-run for registerSequencerV2
      const regPlan = await prepareRegisterSequencerV2({
        provider: ethers.provider,
        contractAddress: settlerAddr,
        sequencerAddress: sequencer.address,
        refundAddress: refundAddr.address,
        mlDsaPubKeyHex: validPubKey,
        kemKeyHash,
        expectedChainId: 31337,
        broadcast: false,
        checkEvmWindow: false
      });
      expect(regPlan.mode).to.equal("DRY_RUN");
    });

    it("should enforce explicit 600s challengeWindow and 3600s livenessTimeout pre-registration and in verification", async function () {
      const [owner, sequencer, feeVault, refundAddr] = await ethers.getSigners();
      const validPubKey = ethers.hexlify(ethers.randomBytes(2592));
      const kemKeyHash = ethers.keccak256(ethers.toUtf8Bytes("kem-timing"));

      const StatusControllerFactory = await ethers.getContractFactory("MockPQCStatus");
      const statusController = (await StatusControllerFactory.deploy()) as unknown as MockPQCStatus;
      await statusController.configure(true, 1, validPubKey, true, false);
      const StatusRelayFactory = await ethers.getContractFactory("MockPQCStatusRelay");
      const statusRelay = await StatusRelayFactory.deploy(await statusController.getAddress());
      await ethers.provider.send("hardhat_setCode", [
        PQC_STATUS_PRECOMPILE,
        await ethers.provider.getCode(await statusRelay.getAddress())
      ]);

      const SettlerFactory = await ethers.getContractFactory("OreVeilSettler");
      const settler = (await SettlerFactory.deploy(owner.address)) as any;
      await settler.waitForDeployment();
      const settlerAddr = await settler.getAddress();

      // Constructor defaults challengeWindow to 60s, NOT 600s
      expect(await settler.challengeWindow()).to.equal(60n);
      expect(await settler.livenessTimeout()).to.equal(3600n);
      expect(EXPECTED_V2_CHALLENGE_WINDOW).to.equal(600n);
      expect(EXPECTED_V2_LIVENESS_TIMEOUT).to.equal(3600n);

      // Post-deployment verifier must reject default 60s when expecting V2 600s
      const preConfigReport = await verifyV2Deployment({
        provider: ethers.provider,
        contractAddress: settlerAddr,
        expectedChainId: 31337,
        expectedOwner: owner.address,
        expectedChallengeWindow: EXPECTED_V2_CHALLENGE_WINDOW,
        expectedLivenessTimeout: EXPECTED_V2_LIVENESS_TIMEOUT,
        requireActiveSequencer: false,
        checkPqcPrecompile: false
      });
      expect(preConfigReport.status).to.equal("FAILED");
      expect(preConfigReport.checks.find((c) => c.name === "Timing Configuration")?.passed).to.be.false;

      // Explicit pre-registration configuration sets 600s / 3600s
      const cfgPlan = await prepareConfigureSettlerV2({
        provider: ethers.provider,
        contractAddress: settlerAddr,
        callerAddress: owner.address,
        feeVaultAddress: feeVault.address,
        expectedChainId: 31337,
        challengeWindow: EXPECTED_V2_CHALLENGE_WINDOW,
        livenessTimeout: EXPECTED_V2_LIVENESS_TIMEOUT,
        broadcast: false
      });
      expect(cfgPlan.checks.some((c) => c.includes("challengeWindow=600s, livenessTimeout=3600s"))).to.be.true;

      await settler.connect(owner).setTimingParameters(EXPECTED_V2_CHALLENGE_WINDOW, EXPECTED_V2_LIVENESS_TIMEOUT);
      await settler.connect(owner).setTrustedFeeVault(feeVault.address);
      await settler.connect(sequencer).registerSequencer(validPubKey, kemKeyHash, refundAddr.address, {
        value: ethers.parseEther("10.0")
      });

      // After registration, setTimingParameters reverts with SequencerAlreadyRegistered
      await expect(settler.connect(owner).setTimingParameters(120n, 3600n)).to.be.reverted;

      const postConfigReport = await verifyV2Deployment({
        provider: ethers.provider,
        contractAddress: settlerAddr,
        expectedChainId: 31337,
        expectedOwner: owner.address,
        expectedFeeVault: feeVault.address,
        expectedChallengeWindow: EXPECTED_V2_CHALLENGE_WINDOW,
        expectedLivenessTimeout: EXPECTED_V2_LIVENESS_TIMEOUT,
        expectedSequencerAddress: sequencer.address,
        expectedRefundAddress: refundAddr.address,
        requireActiveSequencer: true,
        checkPqcPrecompile: false
      });
      expect(postConfigReport.status).to.equal("PASSED");
      expect(postConfigReport.checks.find((c) => c.name === "Timing Configuration")?.details).to.equal(
        "challengeWindow=600s, livenessTimeout=3600s"
      );
    });
  });

  describe("4. Approved Deployer, Safe Reopen Dry-Run & Verifier Address Fallback", function () {
    it("enforces approved deployer address (case-insensitive) and fails closed on mismatch or invalid config", function () {
      const lower = APPROVED_DEPLOYER_ADDRESS.toLowerCase();
      expect(assertApprovedDeployer(lower, APPROVED_DEPLOYER_ADDRESS)).to.equal(APPROVED_DEPLOYER_ADDRESS);
      expect(assertApprovedDeployer(APPROVED_DEPLOYER_ADDRESS, lower)).to.equal(APPROVED_DEPLOYER_ADDRESS);

      expect(() =>
        assertApprovedDeployer("0x1111111111111111111111111111111111111111", APPROVED_DEPLOYER_ADDRESS)
      ).to.throw(/Unauthorized deployer signer/);
      expect(() => assertApprovedDeployer(APPROVED_DEPLOYER_ADDRESS, "")).to.throw(/missing or empty/);
      expect(() => assertApprovedDeployer(APPROVED_DEPLOYER_ADDRESS, ethers.ZeroAddress)).to.throw(/Invalid approved deployer/);
      expect(() => assertApprovedDeployer("not-an-address", APPROVED_DEPLOYER_ADDRESS)).to.throw(/Invalid active deployer/);
    });

    it("enforces dry-run by default on reopen-evm-window.ts and rejects invalid flags", function () {
      expect(parseReopenWindowArgs([])).to.deep.equal({ broadcast: false, mode: "DRY_RUN" });
      expect(parseReopenWindowArgs(["--dry-run"])).to.deep.equal({ broadcast: false, mode: "DRY_RUN" });
      expect(parseReopenWindowArgs(["--broadcast"])).to.deep.equal({ broadcast: true, mode: "BROADCAST" });

      expect(() => parseReopenWindowArgs(["--dry-run", "--broadcast"])).to.throw(/Conflicting flags/);
      expect(() => parseReopenWindowArgs(["--unknown"])).to.throw(/Invalid argument/);
      expect(() => parseReopenWindowArgs(["extra"])).to.throw(/Unexpected positional argument/);

      const plan = prepareReopenEvmWindow();
      expect(plan.mode).to.equal("DRY_RUN");
      expect(plan.evmChainId).to.equal(9800);
      expect(plan.cosmosChainId).to.equal("qorechain-diana");
      expect(plan.blocks).to.equal(17280n);
      expect(plan.maxTxs).to.equal(1000n);
      expect(plan.maxValueUqor).to.equal(100_000_000n);
      expect(plan.nativeOnly).to.equal(false);
      expect(plan.allowedTargets).to.deep.equal([]);

      // Real CLI execution path: default invocation must run dry-run without signing/broadcasting
      const tsNodeEntry = require.resolve("ts-node/dist/bin.js");
      const dryRunProc = spawnSync(
        process.execPath,
        [tsNodeEntry, "--transpile-only", "scripts/reopen-evm-window.ts"],
        {
          cwd: process.cwd(),
          encoding: "utf8"
        }
      );
      expect(dryRunProc.status).to.equal(0);
      expect(dryRunProc.stdout).to.include("DRY-RUN COMPLETE (SIMULATED ONLY — NO SIGNER INITIALIZED, NO TRANSACTION SIGNED OR BROADCAST)");

      const badFlagProc = spawnSync(
        process.execPath,
        [tsNodeEntry, "--transpile-only", "scripts/reopen-evm-window.ts", "--unknown"],
        {
          cwd: process.cwd(),
          encoding: "utf8"
        }
      );
      expect(badFlagProc.status).to.not.equal(0);
      expect(badFlagProc.stderr + badFlagProc.stdout).to.include("Invalid argument");
    });

    it("resolves verifier expected addresses with EXPECTED_* precedence, OREVEIL_* fallback, skip warnings, and invalid rejection", function () {
      const addrA = "0x1111111111111111111111111111111111111111";
      const addrB = "0x2222222222222222222222222222222222222222";

      const prec = resolveExpectedVerifyAddresses({
        OREVEIL_EXPECTED_FEE_VAULT: addrA,
        OREVEIL_FEE_VAULT: addrB,
        OREVEIL_EXPECTED_REFUND_ADDRESS: addrA,
        OREVEIL_REFUND_ADDRESS: addrB
      });
      expect(prec.expectedFeeVault).to.equal(addrA);
      expect(prec.feeVaultSource).to.equal("OREVEIL_EXPECTED_FEE_VAULT");
      expect(prec.expectedRefundAddress).to.equal(addrA);
      expect(prec.refundAddressSource).to.equal("OREVEIL_EXPECTED_REFUND_ADDRESS");
      expect(prec.skippedWarnings).to.have.lengthOf(0);

      const fb = resolveExpectedVerifyAddresses({
        OREVEIL_FEE_VAULT: addrB,
        OREVEIL_REFUND_ADDRESS: addrB
      });
      expect(fb.expectedFeeVault).to.equal(addrB);
      expect(fb.feeVaultSource).to.equal("OREVEIL_FEE_VAULT");
      expect(fb.expectedRefundAddress).to.equal(addrB);
      expect(fb.refundAddressSource).to.equal("OREVEIL_REFUND_ADDRESS");
      expect(fb.skippedWarnings).to.have.lengthOf(0);

      const none = resolveExpectedVerifyAddresses({});
      expect(none.expectedFeeVault).to.be.undefined;
      expect(none.expectedRefundAddress).to.be.undefined;
      expect(none.skippedWarnings).to.have.lengthOf(2);

      expect(() => resolveExpectedVerifyAddresses({ OREVEIL_EXPECTED_FEE_VAULT: "bad" })).to.throw(/Invalid OREVEIL_EXPECTED_FEE_VAULT/);
      expect(() => resolveExpectedVerifyAddresses({ OREVEIL_FEE_VAULT: ethers.ZeroAddress })).to.throw(/Invalid OREVEIL_FEE_VAULT/);
      expect(() => resolveExpectedVerifyAddresses({ OREVEIL_REFUND_ADDRESS: "bad" })).to.throw(/Invalid OREVEIL_REFUND_ADDRESS/);
    });

    it("enforces deploy-local chainId === 31337 and refuses external chain IDs (e.g. Diana 9800)", function () {
      expect(() => assertLocalHardhatChainId(LOCAL_HARDHAT_CHAIN_ID)).to.not.throw();
      expect(() => assertLocalHardhatChainId(31337)).to.not.throw();
      expect(() => assertLocalHardhatChainId(9800n)).to.throw(/refusing chainId 9800/);
      expect(() => assertLocalHardhatChainId(1)).to.throw(/refusing chainId 1/);
    });
  });

  describe("5. Bounded Solidity CBOR Parser & Value-Verified Bytecode Comparison", function () {
    function wrapWithCborTrailer(execBytes: Uint8Array, cborBody: Uint8Array): string {
      const lenHi = (cborBody.length >> 8) & 0xff;
      const lenLo = cborBody.length & 0xff;
      return ethers.hexlify(ethers.concat([execBytes, cborBody, new Uint8Array([lenHi, lenLo])]));
    }

    it("accepts matching executable code with differing valid CBOR IPFS digest and alternate compiler key ordering", function () {
      const exec = Uint8Array.from(Buffer.from("6080604052600080fd", "hex"));
      const ipfsHash1 = "1220" + "aa".repeat(32);
      const ipfsHash2 = "1220" + "bb".repeat(32);
      // Map 1: { "ipfs": <34B>, "solc": <3B> }
      const cbor1 = Uint8Array.from(
        Buffer.from(`a264697066735822${ipfsHash1}64736f6c6343000818`, "hex")
      );
      // Map 2: non-canonical reverse key ordering { "solc": <3B>, "ipfs": <34B> }
      const cbor2 = Uint8Array.from(
        Buffer.from(`a264736f6c634300081864697066735822${ipfsHash2}`, "hex")
      );

      const expectedHex = wrapWithCborTrailer(exec, cbor1);
      const actualHex = wrapWithCborTrailer(exec, cbor2);

      const cmp = compareDeployedBytecode({
        actualBytecodeHex: actualHex,
        expectedBytecodeHex: expectedHex
      });
      expect(cmp.passed).to.be.true;
      expect(cmp.executableMatched).to.be.true;
      expect(cmp.metadataMatched).to.be.false;
      expect(cmp.actualSolcVersion).to.equal("0.8.24");
      expect(cmp.details).to.include("CBOR metadata hash differs");

      const strictCmp = compareDeployedBytecode({
        actualBytecodeHex: actualHex,
        expectedBytecodeHex: expectedHex,
        strictMetadata: true
      });
      expect(strictCmp.passed).to.be.false;
    });

    it("rejects modified executable opcodes and unexpected runtime lengths", function () {
      const exec1 = Uint8Array.from(Buffer.from("6080604052600080fd", "hex"));
      const exec2 = Uint8Array.from(Buffer.from("6080604052600180fd", "hex")); // 0x00 -> 0x01
      const cbor = Uint8Array.from(
        Buffer.from(`a2646970667358221220${"11".repeat(32)}64736f6c6343000818`, "hex")
      );

      const cmpMut = compareDeployedBytecode({
        actualBytecodeHex: wrapWithCborTrailer(exec2, cbor),
        expectedBytecodeHex: wrapWithCborTrailer(exec1, cbor)
      });
      expect(cmpMut.passed).to.be.false;
      expect(cmpMut.details).to.include("Executable opcode mismatch");

      const execShort = Uint8Array.from(Buffer.from("6080604052", "hex"));
      const cmpLen = compareDeployedBytecode({
        actualBytecodeHex: wrapWithCborTrailer(execShort, cbor),
        expectedBytecodeHex: wrapWithCborTrailer(exec1, cbor)
      });
      expect(cmpLen.passed).to.be.false;
      expect(cmpLen.details).to.include("length mismatch");
    });

    it("fails closed without stripping on malformed, truncated, duplicate-key, trailing-byte, or zero-length CBOR metadata", function () {
      const exec = Uint8Array.from(Buffer.from("6080604052600080fd", "hex"));
      const validCbor = Uint8Array.from(
        Buffer.from(`a2646970667358221220${"11".repeat(32)}64736f6c6343000818`, "hex")
      );
      const expectedHex = wrapWithCborTrailer(exec, validCbor);

      // Zero trailer length
      const zeroTrailer = ethers.hexlify(ethers.concat([exec, new Uint8Array([0x00, 0x00])]));
      expect(parseSolidityCborMetadata(ethers.getBytes(zeroTrailer)).valid).to.be.false;
      expect(compareDeployedBytecode({ actualBytecodeHex: zeroTrailer, expectedBytecodeHex: expectedHex }).passed).to.be.false;

      // Oversized trailer length
      const hugeTrailer = ethers.hexlify(ethers.concat([exec, new Uint8Array([0x0f, 0xff])]));
      expect(parseSolidityCborMetadata(ethers.getBytes(hugeTrailer)).valid).to.be.false;
      expect(compareDeployedBytecode({ actualBytecodeHex: hugeTrailer, expectedBytecodeHex: expectedHex }).passed).to.be.false;

      // Duplicate critical key ("solc" twice)
      const dupSolc = Uint8Array.from(Buffer.from("a264736f6c634300081864736f6c6343000819", "hex"));
      expect(parseSolidityCborMetadata(ethers.getBytes(wrapWithCborTrailer(exec, dupSolc))).valid).to.be.false;

      // Trailing unconsumed garbage byte inside declared metadata length
      const trailingGarbage = Uint8Array.from(Buffer.from("a164736f6c6343000818ff", "hex"));
      expect(parseSolidityCborMetadata(ethers.getBytes(wrapWithCborTrailer(exec, trailingGarbage))).valid).to.be.false;

      // Truncated ipfs field
      const truncatedIpfs = Uint8Array.from(Buffer.from("a1646970667358221220aa", "hex"));
      expect(parseSolidityCborMetadata(ethers.getBytes(wrapWithCborTrailer(exec, truncatedIpfs))).valid).to.be.false;
    });

    it("enforces value-level immutable and linked-library address checks (rejecting wrong values/addresses even with matching opcodes)", function () {
      const ownerA = "0x1111111111111111111111111111111111111111";
      const ownerB = "0x2222222222222222222222222222222222222222";
      const libAddrA = "0x3333333333333333333333333333333333333333";
      const libAddrB = "0x4444444444444444444444444444444444444444";

      const immWordA = ethers.getBytes(ethers.zeroPadValue(ownerA, 32));
      const immWordB = ethers.getBytes(ethers.zeroPadValue(ownerB, 32));
      const libBytesA = ethers.getBytes(libAddrA);
      const libBytesB = ethers.getBytes(libAddrB);
      const placeholder = "__$1234567890abcdef1234567890abcdef12$__"; // 40 chars = 20 bytes

      const prefix = Uint8Array.from(Buffer.from("60806040", "hex")); // offset 0..4
      // offset 4..36 = immutable slot (32B), offset 36..38 = opcode "5b50", offset 38..58 = linked lib slot (20B)
      const mid = Uint8Array.from(Buffer.from("5b50", "hex"));
      const cbor = Uint8Array.from(Buffer.from(`a164736f6c6343000818`, "hex"));

      const expectedExecHex =
        Buffer.from(prefix).toString("hex") +
        "00".repeat(32) +
        Buffer.from(mid).toString("hex") +
        placeholder;
      const lenHi = (cbor.length >> 8) & 0xff;
      const lenLo = cbor.length & 0xff;
      const expectedHex =
        "0x" +
        expectedExecHex +
        Buffer.from(cbor).toString("hex") +
        Buffer.from([lenHi, lenLo]).toString("hex");

      const makeActual = (immBytes: Uint8Array, libBytes: Uint8Array) =>
        wrapWithCborTrailer(ethers.getBytes(ethers.concat([prefix, immBytes, mid, libBytes])), cbor);

      const immutableReferences = { "42": [{ start: 4, length: 32 }] };
      const linkReferences = { "contracts/Lib.sol": { MathLib: [{ start: 38, length: 20 }] } };

      // 1. Correct immutable value + correct library address -> PASS
      const okCmp = compareDeployedBytecode({
        actualBytecodeHex: makeActual(immWordA, libBytesA),
        expectedBytecodeHex: expectedHex,
        immutableReferences,
        expectedImmutableValues: { "42": ownerA },
        linkReferences,
        expectedLibraryAddresses: { "contracts/Lib.sol:MathLib": libAddrA }
      });
      expect(okCmp.passed).to.be.true;
      expect(okCmp.verifiedImmutableSlots).to.equal(1);
      expect(okCmp.verifiedLibrarySlots).to.equal(1);

      // 2. Wrong immutable value (matching opcodes!) -> MUST FAIL
      const badImmCmp = compareDeployedBytecode({
        actualBytecodeHex: makeActual(immWordB, libBytesA),
        expectedBytecodeHex: expectedHex,
        immutableReferences,
        expectedImmutableValues: { "42": ownerA },
        linkReferences,
        expectedLibraryAddresses: { "contracts/Lib.sol:MathLib": libAddrA }
      });
      expect(badImmCmp.passed).to.be.false;
      expect(badImmCmp.details).to.include("Immutable value mismatch");

      // 3. Missing immutable derivation -> MUST FAIL
      const missingImmCmp = compareDeployedBytecode({
        actualBytecodeHex: makeActual(immWordA, libBytesA),
        expectedBytecodeHex: expectedHex,
        immutableReferences,
        linkReferences,
        expectedLibraryAddresses: { "contracts/Lib.sol:MathLib": libAddrA }
      });
      expect(missingImmCmp.passed).to.be.false;
      expect(missingImmCmp.details).to.include("Missing derived expectedImmutableValues");

      // 4. Wrong linked library address (matching opcodes!) -> MUST FAIL
      const badLibCmp = compareDeployedBytecode({
        actualBytecodeHex: makeActual(immWordA, libBytesB),
        expectedBytecodeHex: expectedHex,
        immutableReferences,
        expectedImmutableValues: { "42": ownerA },
        linkReferences,
        expectedLibraryAddresses: { "contracts/Lib.sol:MathLib": libAddrA }
      });
      expect(badLibCmp.passed).to.be.false;
      expect(badLibCmp.details).to.include("Linked library address mismatch");

      // 5. Missing expected library address -> MUST FAIL
      const missingLibCmp = compareDeployedBytecode({
        actualBytecodeHex: makeActual(immWordA, libBytesA),
        expectedBytecodeHex: expectedHex,
        immutableReferences,
        expectedImmutableValues: { "42": ownerA },
        linkReferences
      });
      expect(missingLibCmp.passed).to.be.false;
      expect(missingLibCmp.details).to.include("Missing or invalid expectedLibraryAddresses");
    });
  });
});
