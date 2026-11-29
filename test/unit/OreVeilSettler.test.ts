import { expect } from "chai";
import { ethers } from "hardhat";
import * as crypto from "crypto";
import {
  OreVeilSettler,
  MockPQCStatus,
  MockPQCVerifier,
  MockERC20
} from "../../typechain-types";
import { SignerWithAddress } from "@nomicfoundation/hardhat-ethers/signers";
import {
  encodeBatchDA,
  createCanonicalEmptyBatchPayload,
  computeCanonicalDataHash
} from "../../sequencer/batchEncoding";

describe("Stage 3: OreVeilSettler Registration, Authorization & Bond Test Suite", function () {
  let settler: OreVeilSettler;
  let statusController: MockPQCStatus;
  let verifierController: MockPQCVerifier;
  let mockToken: MockERC20;

  let owner: SignerWithAddress;
  let sequencer: SignerWithAddress;
  let refundReceiver: SignerWithAddress;
  let trader: SignerWithAddress;
  let recipient: SignerWithAddress;
  let attacker: SignerWithAddress;

  const PQC_PRECOMPILE = "0x0000000000000000000000000000000000000a01";
  const PQC_STATUS_PRECOMPILE = "0x0000000000000000000000000000000000000a02";

  const ML_DSA_87_PUBKEY_LENGTH = 2592;
  const ML_DSA_87_SIGNATURE_LENGTH = 4627;
  const REQUIRED_BOND = ethers.parseEther("10.0"); // 10.0 QOR

  const validPubKey = "0x" + crypto.randomBytes(ML_DSA_87_PUBKEY_LENGTH).toString("hex");
  const validKemHash = ethers.keccak256(crypto.randomBytes(1568));
  const validSig = "0x" + crypto.randomBytes(ML_DSA_87_SIGNATURE_LENGTH).toString("hex");

  beforeEach(async function () {
    [owner, sequencer, refundReceiver, trader, recipient, attacker] = await ethers.getSigners();

    // 1. Deploy Controllers
    const StatusControllerFactory = await ethers.getContractFactory("MockPQCStatus");
    statusController = (await StatusControllerFactory.deploy()) as unknown as MockPQCStatus;
    await statusController.configure(true, 1, validPubKey, true, false);

    const VerifierControllerFactory = await ethers.getContractFactory("MockPQCVerifier");
    verifierController = (await VerifierControllerFactory.deploy()) as unknown as MockPQCVerifier;
    await verifierController.configure(true, false);

    // 2. Deploy Relays with immutable controller references
    const StatusRelayFactory = await ethers.getContractFactory("MockPQCStatusRelay");
    const statusRelay = await StatusRelayFactory.deploy(await statusController.getAddress());

    const VerifierRelayFactory = await ethers.getContractFactory("MockPQCVerifierRelay");
    const verifierRelay = await VerifierRelayFactory.deploy(await verifierController.getAddress());

    // 3. Inject relay bytecode into precompile addresses
    const statusRelayCode = await ethers.provider.getCode(await statusRelay.getAddress());
    const verifierRelayCode = await ethers.provider.getCode(await verifierRelay.getAddress());
    await ethers.provider.send("hardhat_setCode", [PQC_STATUS_PRECOMPILE, statusRelayCode]);
    await ethers.provider.send("hardhat_setCode", [PQC_PRECOMPILE, verifierRelayCode]);

    // 4. Deploy Mock ERC-20
    const MockERC20Factory = await ethers.getContractFactory("MockERC20");
    mockToken = (await MockERC20Factory.deploy("Test USD", "fUSD")) as unknown as MockERC20;

    // 5. Deploy OreVeilSettler & configure V2 trusted roles
    const OreVeilSettlerFactory = await ethers.getContractFactory("OreVeilSettler");
    settler = (await OreVeilSettlerFactory.deploy(owner.address)) as unknown as OreVeilSettler;
    await settler.waitForDeployment();
    await settler.connect(owner).setTrustedFeeVault("0x000000000000000000000000000000000000fee1");
  });

  afterEach(async function () {
    // Reset controllers to clean defaults
    if (statusController) {
      await statusController.configure(true, 1, validPubKey, true, false);
    }
    if (verifierController) {
      await verifierController.configure(true, false);
    }
  });

  describe("1. Deployment & Initial State Invariants", function () {
    it("should deploy with UNREGISTERED status and zeroed parameters", async function () {
      expect(await settler.owner()).to.equal(owner.address);
      expect(await settler.sequencerStatus()).to.equal(0n); // UNREGISTERED
      expect(await settler.sequencerAddress()).to.equal(ethers.ZeroAddress);
      expect(await settler.sequencerRefundAddress()).to.equal(ethers.ZeroAddress);
      expect(await settler.sequencerBond()).to.equal(0n);
      expect(await settler.latestBatchId()).to.equal(0n);
      expect(await settler.latestStateRoot()).to.equal(ethers.ZeroHash);
    });

    it("should revert deployment if initialOwner is zero address", async function () {
      const OreVeilSettlerFactory = await ethers.getContractFactory("OreVeilSettler");
      await expect(
        OreVeilSettlerFactory.deploy(ethers.ZeroAddress)
      ).to.be.revertedWithCustomError(settler, "OwnableInvalidOwner");
    });
  });

  describe("2. Sequencer Registration & Bond Locking Invariants", function () {
    it("should revert registration if bond is less than 10.0 QOR", async function () {
      const lowBond = ethers.parseEther("9.99");
      await expect(
        settler.connect(sequencer).registerSequencer(validPubKey, validKemHash, refundReceiver.address, {
          value: lowBond
        })
      ).to.be.revertedWithCustomError(settler, "InsufficientBond");
    });

    it("should revert registration if ML-DSA public key length != 2,592 bytes", async function () {
      const invalidKey = "0x" + crypto.randomBytes(500).toString("hex");
      await expect(
        settler.connect(sequencer).registerSequencer(invalidKey, validKemHash, refundReceiver.address, {
          value: REQUIRED_BOND
        })
      ).to.be.revertedWithCustomError(settler, "InvalidKeyLength");
    });

    it("should revert registration if KEM key hash is bytes32(0)", async function () {
      await expect(
        settler.connect(sequencer).registerSequencer(validPubKey, ethers.ZeroHash, refundReceiver.address, {
          value: REQUIRED_BOND
        })
      ).to.be.revertedWithCustomError(settler, "InvalidKEMKeyHash");
    });

    it("should revert registration if refund destination is zero address", async function () {
      await expect(
        settler.connect(sequencer).registerSequencer(validPubKey, validKemHash, ethers.ZeroAddress, {
          value: REQUIRED_BOND
        })
      ).to.be.revertedWithCustomError(settler, "InvalidAddress");
    });

    it("should revert registration if PQC status precompile reports unregistered", async function () {
      await statusController.configure(false, 1, validPubKey, true, false);

      await expect(
        settler.connect(sequencer).registerSequencer(validPubKey, validKemHash, refundReceiver.address, {
          value: REQUIRED_BOND
        })
      ).to.be.revertedWithCustomError(settler, "SequencerNotPQCRegistered");
    });

    it("should revert registration if PQC status precompile algorithmId != 1", async function () {
      await statusController.configure(true, 2, validPubKey, true, false); // algorithmId 2 != 1

      await expect(
        settler.connect(sequencer).registerSequencer(validPubKey, validKemHash, refundReceiver.address, {
          value: REQUIRED_BOND
        })
      ).to.be.revertedWithCustomError(settler, "UnsupportedAlgorithm");
    });

    it("should revert registration if proof-of-possession failed in consensus", async function () {
      await statusController.configure(true, 1, validPubKey, false, false); // possessionProven = false

      await expect(
        settler.connect(sequencer).registerSequencer(validPubKey, validKemHash, refundReceiver.address, {
          value: REQUIRED_BOND
        })
      ).to.be.revertedWithCustomError(settler, "ProofOfPossessionFailed");
    });

    it("should revert registration if precompile public key does not match supplied key", async function () {
      const differentKey = "0x" + crypto.randomBytes(ML_DSA_87_PUBKEY_LENGTH).toString("hex");
      await statusController.configure(true, 1, differentKey, true, false);

      await expect(
        settler.connect(sequencer).registerSequencer(validPubKey, validKemHash, refundReceiver.address, {
          value: REQUIRED_BOND
        })
      ).to.be.revertedWithCustomError(settler, "PublicKeyMismatch");
    });

    it("should successfully register sequencer, lock exact 10.0 QOR bond, and refund excess payment", async function () {
      const excessDeposit = ethers.parseEther("15.0"); // 5.0 QOR excess
      const sequencerBalBefore = await ethers.provider.getBalance(sequencer.address);

      const tx = await settler.connect(sequencer).registerSequencer(validPubKey, validKemHash, refundReceiver.address, {
        value: excessDeposit
      });
      const receipt = await tx.wait();
      const gasSpent = receipt!.gasUsed * receipt!.gasPrice;

      // Assert state parameters
      expect(await settler.sequencerStatus()).to.equal(1n); // ACTIVE
      expect(await settler.sequencerAddress()).to.equal(sequencer.address);
      expect(await settler.sequencerRefundAddress()).to.equal(refundReceiver.address);
      expect(await settler.sequencerPublicKey()).to.equal(validPubKey);
      expect(await settler.sequencerKemKeyHash()).to.equal(validKemHash);
      expect(await settler.sequencerBond()).to.equal(REQUIRED_BOND);

      // Assert contract holds exactly 10.0 QOR
      expect(await ethers.provider.getBalance(await settler.getAddress())).to.equal(REQUIRED_BOND);

      // Assert sequencer was refunded the 5.0 QOR excess
      const sequencerBalAfter = await ethers.provider.getBalance(sequencer.address);
      expect(sequencerBalBefore - sequencerBalAfter).to.equal(REQUIRED_BOND + gasSpent);
    });

    it("should revert subsequent registration attempts once already registered", async function () {
      await settler.connect(sequencer).registerSequencer(validPubKey, validKemHash, refundReceiver.address, {
        value: REQUIRED_BOND
      });

      await expect(
        settler.connect(attacker).registerSequencer(validPubKey, validKemHash, attacker.address, {
          value: REQUIRED_BOND
        })
      ).to.be.revertedWithCustomError(settler, "AlreadyRegistered");
    });
  });

  describe("3. Caller Authorization and Strict DA on Batch Settlement (settleBatch)", function () {
    const prevStateRoot = ethers.ZeroHash;
    const newStateRoot = ethers.keccak256(Buffer.from("state-root-1"));
    const withdrawalRoot = ethers.keccak256(Buffer.from("withdrawal-root-1"));
    const daPayload = encodeBatchDA(createCanonicalEmptyBatchPayload(1n, 1n, { postAccountCount: 1 }));
    const dataHash = computeCanonicalDataHash(daPayload);

    it("should revert settleBatch if sequencer is UNREGISTERED", async function () {
      await expect(
        settler.connect(sequencer).settleBatch(1n, prevStateRoot, newStateRoot, withdrawalRoot, daPayload, validSig)
      ).to.be.revertedWithCustomError(settler, "SequencerNotActive");
    });

    it("should revert settleBatch if caller is not the registered sequencer address", async function () {
      await settler.connect(sequencer).registerSequencer(validPubKey, validKemHash, refundReceiver.address, {
        value: REQUIRED_BOND
      });

      await expect(
        settler.connect(attacker).settleBatch(1n, prevStateRoot, newStateRoot, withdrawalRoot, daPayload, validSig)
      ).to.be.revertedWithCustomError(settler, "UnauthorizedCaller");
    });

    it("should revert settleBatch if daPayload is truncated (<85 bytes)", async function () {
      await settler.connect(sequencer).registerSequencer(validPubKey, validKemHash, refundReceiver.address, {
        value: REQUIRED_BOND
      });

      const truncated = daPayload.slice(0, 84);
      await expect(
        settler.connect(sequencer).settleBatch(1n, prevStateRoot, newStateRoot, withdrawalRoot, truncated, validSig)
      ).to.be.revertedWithCustomError(settler, "MalformedDAPayload");
    });

    it("should revert settleBatch if daVersion != 2", async function () {
      await settler.connect(sequencer).registerSequencer(validPubKey, validKemHash, refundReceiver.address, {
        value: REQUIRED_BOND
      });

      const badVersion = new Uint8Array(daPayload);
      badVersion[0] = 1; // Unsupported V1 version in V2
      await expect(
        settler.connect(sequencer).settleBatch(1n, prevStateRoot, newStateRoot, withdrawalRoot, badVersion, validSig)
      ).to.be.revertedWithCustomError(settler, "UnsupportedDAPayloadVersion");
    });

    it("should revert settleBatch if embedded batchId != settlement batchId", async function () {
      await settler.connect(sequencer).registerSequencer(validPubKey, validKemHash, refundReceiver.address, {
        value: REQUIRED_BOND
      });

      const badBatchId = encodeBatchDA(createCanonicalEmptyBatchPayload(2n, 1n));
      await expect(
        settler.connect(sequencer).settleBatch(1n, prevStateRoot, newStateRoot, withdrawalRoot, badBatchId, validSig)
      ).to.be.revertedWithCustomError(settler, "BatchIdMismatch");
    });

    it("should successfully settle batch and emit BatchSettled and BatchDataPublished", async function () {
      await settler.connect(sequencer).registerSequencer(validPubKey, validKemHash, refundReceiver.address, {
        value: REQUIRED_BOND
      });

      await expect(
        settler.connect(sequencer).settleBatch(1n, prevStateRoot, newStateRoot, withdrawalRoot, daPayload, validSig)
      )
        .to.emit(settler, "BatchSettled")
        .withArgs(1n, prevStateRoot, newStateRoot, withdrawalRoot, dataHash)
        .and.to.emit(settler, "BatchDataPublished")
        .withArgs(1n, dataHash, daPayload.length);

      expect(await settler.latestBatchId()).to.equal(1n);
      expect(await settler.latestStateRoot()).to.equal(newStateRoot);
    });
  });

  describe("4. Two-Phase Key Rotation & KEM Fingerprint Commitment", function () {
    const newMLDSAPubKey = "0x" + crypto.randomBytes(ML_DSA_87_PUBKEY_LENGTH).toString("hex");
    const newKemKeyHash = ethers.keccak256(crypto.randomBytes(1568));

    beforeEach(async function () {
      await settler.connect(sequencer).registerSequencer(validPubKey, validKemHash, refundReceiver.address, {
        value: REQUIRED_BOND
      });
    });

    it("should revert scheduleKeyRotation if caller is not authorized sequencer", async function () {
      await expect(
        settler.connect(attacker).scheduleKeyRotation(newMLDSAPubKey, newKemKeyHash)
      ).to.be.revertedWithCustomError(settler, "UnauthorizedCaller");
    });

    it("should revert scheduleKeyRotation if new candidate key is not registered on PQC precompile", async function () {
      // Mock precompile currently has validPubKey, not newMLDSAPubKey
      await expect(
        settler.connect(sequencer).scheduleKeyRotation(newMLDSAPubKey, newKemKeyHash)
      ).to.be.revertedWithCustomError(settler, "PublicKeyMismatch");
    });

    it("should successfully schedule key rotation and start 48-hour timelock", async function () {
      await statusController.configure(true, 1, newMLDSAPubKey, true, false);

      const tx = await settler.connect(sequencer).scheduleKeyRotation(newMLDSAPubKey, newKemKeyHash);
      const block = await ethers.provider.getBlock(tx.blockNumber!);

      expect(await settler.rotationPending()).to.be.true;
      expect(await settler.pendingSequencerPublicKey()).to.equal(newMLDSAPubKey);
      expect(await settler.pendingSequencerKemKeyHash()).to.equal(newKemKeyHash);
      expect(await settler.rotationScheduledTime()).to.equal(block!.timestamp);
    });

    it("should revert activateKeyRotation before 48-hour delay has elapsed", async function () {
      await statusController.configure(true, 1, newMLDSAPubKey, true, false);
      await settler.connect(sequencer).scheduleKeyRotation(newMLDSAPubKey, newKemKeyHash);

      // Attempt immediate activation
      await expect(
        settler.connect(sequencer).activateKeyRotation()
      ).to.be.revertedWithCustomError(settler, "RotationDelayNotMet");
    });

    it("should successfully activate key rotation after 48-hour delay", async function () {
      await statusController.configure(true, 1, newMLDSAPubKey, true, false);
      await settler.connect(sequencer).scheduleKeyRotation(newMLDSAPubKey, newKemKeyHash);

      // Fast-forward 48 hours (172,800 seconds)
      await ethers.provider.send("evm_increaseTime", [48 * 3600]);
      await ethers.provider.send("evm_mine", []);

      await expect(settler.connect(sequencer).activateKeyRotation())
        .to.emit(settler, "KeyRotationActivated")
        .withArgs(newMLDSAPubKey, newKemKeyHash);

      expect(await settler.sequencerPublicKey()).to.equal(newMLDSAPubKey);
      expect(await settler.sequencerKemKeyHash()).to.equal(newKemKeyHash);
      expect(await settler.rotationPending()).to.be.false;
      expect(await settler.pendingSequencerPublicKey()).to.equal("0x");
      expect(await settler.pendingSequencerKemKeyHash()).to.equal(ethers.ZeroHash);
    });
  });

  describe("5. Orderly Unbonding & 7-Day Quarantine Lifecycle", function () {
    beforeEach(async function () {
      await settler.connect(sequencer).registerSequencer(validPubKey, validKemHash, refundReceiver.address, {
        value: REQUIRED_BOND
      });
    });

    it("should revert initiateUnbonding if caller is not sequencer", async function () {
      await expect(
        settler.connect(attacker).initiateUnbonding()
      ).to.be.revertedWithCustomError(settler, "UnauthorizedCaller");
    });

    it("should successfully initiate unbonding and freeze settlement", async function () {
      const tx = await settler.connect(sequencer).initiateUnbonding();
      const block = await ethers.provider.getBlock(tx.blockNumber!);

      expect(await settler.sequencerStatus()).to.equal(2n); // UNBONDING
      expect(await settler.unbondingStartTime()).to.equal(block!.timestamp);
      expect(await settler.finalBatchId()).to.equal(0n); // Frozen at latestBatchId
    });

    it("should revert settleBatch when sequencer is in UNBONDING status", async function () {
      await settler.connect(sequencer).initiateUnbonding();

      const daPayload = encodeBatchDA(createCanonicalEmptyBatchPayload(1n, 1n, { postAccountCount: 1 }));
      await expect(
        settler.connect(sequencer).settleBatch(1n, ethers.ZeroHash, ethers.ZeroHash, ethers.ZeroHash, daPayload, validSig)
      ).to.be.revertedWithCustomError(settler, "SequencerNotActive");
    });

    it("should revert withdrawBond before 7-day quarantine has elapsed", async function () {
      await settler.connect(sequencer).initiateUnbonding();

      // Fast-forward only 6 days
      await ethers.provider.send("evm_increaseTime", [6 * 86400]);
      await ethers.provider.send("evm_mine", []);

      await expect(
        settler.connect(sequencer).withdrawBond()
      ).to.be.revertedWithCustomError(settler, "UnbondingPeriodActive");
    });

    it("should successfully disburse bond to sequencerRefundAddress after 7 days if zero user liabilities exist", async function () {
      await settler.connect(sequencer).initiateUnbonding();

      // Fast-forward 7 full days (604,800 seconds)
      await ethers.provider.send("evm_increaseTime", [7 * 86400]);
      await ethers.provider.send("evm_mine", []);

      const refundReceiverBalBefore = await ethers.provider.getBalance(refundReceiver.address);

      await expect(settler.connect(sequencer).withdrawBond())
        .to.emit(settler, "SequencerBondWithdrawn")
        .withArgs(refundReceiver.address, REQUIRED_BOND);

      const refundReceiverBalAfter = await ethers.provider.getBalance(refundReceiver.address);
      expect(refundReceiverBalAfter - refundReceiverBalBefore).to.equal(REQUIRED_BOND);

      expect(await settler.sequencerStatus()).to.equal(3n); // UNBONDED
      expect(await settler.sequencerBond()).to.equal(0n);
      expect(await ethers.provider.getBalance(await settler.getAddress())).to.equal(0n);
    });

    it("should revert withdrawBond if called a second time", async function () {
      await settler.connect(sequencer).initiateUnbonding();
      await ethers.provider.send("evm_increaseTime", [7 * 86400]);
      await ethers.provider.send("evm_mine", []);

      await settler.connect(sequencer).withdrawBond();

      await expect(
        settler.connect(sequencer).withdrawBond()
      ).to.be.revertedWithCustomError(settler, "InvalidSequencerStatus");
    });
  });

  describe("6. Complete Multi-Asset Liability Invariant Gate", function () {
    beforeEach(async function () {
      await settler.connect(sequencer).registerSequencer(validPubKey, validKemHash, refundReceiver.address, {
        value: REQUIRED_BOND
      });
      await settler.connect(owner).setSupportedToken(await mockToken.getAddress(), true);
    });

    it("should block bond withdrawal if unliquidated native QOR deposits exist", async function () {
      // Trader deposits 5.0 QOR
      await settler.connect(trader).depositNative({ value: ethers.parseEther("5.0") });
      expect(await settler.totalUserLiabilitiesNative()).to.equal(ethers.parseEther("5.0"));

      await settler.connect(sequencer).initiateUnbonding();
      await ethers.provider.send("evm_increaseTime", [7 * 86400]);
      await ethers.provider.send("evm_mine", []);

      // Reverts because totalUserLiabilitiesNative > 0
      await expect(
        settler.connect(sequencer).withdrawBond()
      ).to.be.revertedWithCustomError(settler, "BondLockedByUserLiabilities");
    });

    it("should block bond withdrawal if active ERC-20 token liabilities exist", async function () {
      const depositAmt = ethers.parseUnits("100", 18);
      await mockToken.transfer(trader.address, depositAmt);
      await mockToken.connect(trader).approve(await settler.getAddress(), depositAmt);
      await settler.connect(trader).depositERC20(await mockToken.getAddress(), depositAmt);

      expect(await settler.totalActiveTokenTypes()).to.equal(1n);

      await settler.connect(sequencer).initiateUnbonding();
      await ethers.provider.send("evm_increaseTime", [7 * 86400]);
      await ethers.provider.send("evm_mine", []);

      // Reverts because totalActiveTokenTypes > 0
      await expect(
        settler.connect(sequencer).withdrawBond()
      ).to.be.revertedWithCustomError(settler, "BondLockedByUserLiabilities");
    });
  });

  describe("7. Emergency Shutdown Lifecycle & Protections", function () {
    beforeEach(async function () {
      await settler.connect(sequencer).registerSequencer(validPubKey, validKemHash, refundReceiver.address, {
        value: REQUIRED_BOND
      });
    });

    it("should revert emergencyShutdown if called by non-owner", async function () {
      await expect(
        settler.connect(attacker).emergencyShutdown()
      ).to.be.revertedWithCustomError(settler, "OwnableUnauthorizedAccount");
    });

    it("should successfully halt rollup and freeze settlement when triggered by owner", async function () {
      const tx = await settler.connect(owner).emergencyShutdown();
      const block = await ethers.provider.getBlock(tx.blockNumber!);

      expect(await settler.sequencerStatus()).to.equal(4n); // HALTED
      expect(await settler.unbondingStartTime()).to.equal(block!.timestamp);
      expect(await settler.finalBatchId()).to.equal(0n);
    });

    it("should allow sequencer bond withdrawal after 7-day quarantine from emergency HALTED state", async function () {
      await settler.connect(owner).emergencyShutdown();

      await ethers.provider.send("evm_increaseTime", [7 * 86400]);
      await ethers.provider.send("evm_mine", []);

      const balBefore = await ethers.provider.getBalance(refundReceiver.address);
      // Can be called by refundReceiver itself even if sequencer private key was destroyed
      await settler.connect(refundReceiver).withdrawBond();
      const balAfter = await ethers.provider.getBalance(refundReceiver.address);

      expect(balAfter - balBefore).to.be.closeTo(REQUIRED_BOND, ethers.parseEther("0.01"));
      expect(await settler.sequencerStatus()).to.equal(3n); // UNBONDED
    });

    it("should continue allowing Merkle withdrawals during emergency shutdown for already-anchored roots", async function () {
      // 1. Settle Batch #1 with withdrawal leaf
      const network = await ethers.provider.getNetwork();
      const leaf = ethers.keccak256(
        ethers.AbiCoder.defaultAbiCoder().encode(
          ["uint256", "address", "uint256", "uint256", "address", "address", "uint256"],
          [
            network.chainId,
            await settler.getAddress(),
            1n,
            0n,
            recipient.address,
            ethers.ZeroAddress,
            ethers.parseEther("1.0")
          ]
        )
      );
      const root = leaf; // single leaf tree

      // Fund contract via depositNative
      await settler.connect(trader).depositNative({ value: ethers.parseEther("5.0") });

      const daPayload = encodeBatchDA(createCanonicalEmptyBatchPayload(1n, 1n, { postAccountCount: 1 }));
      const state1 = ethers.keccak256(Buffer.from("state-1"));
      await settler.connect(sequencer).settleBatch(
        1n,
        ethers.ZeroHash,
        state1,
        root,
        daPayload,
        validSig
      );

      // 2. Trigger emergency shutdown
      await settler.connect(owner).emergencyShutdown();
      expect(await settler.sequencerStatus()).to.equal(4n); // HALTED

      // Advance past CHALLENGE_WINDOW (60s)
      await ethers.provider.send("evm_increaseTime", [60]);
      await ethers.provider.send("evm_mine", []);

      // 3. User can still execute withdrawal trustlessly!
      const balBefore = await ethers.provider.getBalance(recipient.address);
      await settler.executeWithdrawal(1n, 0n, recipient.address, ethers.ZeroAddress, ethers.parseEther("1.0"), []);
      const balAfter = await ethers.provider.getBalance(recipient.address);

      expect(balAfter - balBefore).to.equal(ethers.parseEther("1.0"));
      expect(await settler.executedWithdrawals(leaf)).to.be.true;
    });
  });

  describe("9. Optimistic Challenge Window, Sequential Finalization, Fraud Proofs & Watchtower Gate", function () {
    const TRUSTED_FEE_VAULT = "0x000000000000000000000000000000000000fee1";

    beforeEach(async function () {
      await settler.connect(sequencer).registerSequencer(validPubKey, validKemHash, refundReceiver.address, {
        value: REQUIRED_BOND
      });
    });

    it("should reject setTimingParameters after sequencer registration", async function () {
      await expect(
        settler.connect(owner).setTimingParameters(120, 3600)
      ).to.be.revertedWithCustomError(settler, "ConfigurationLocked");
    });

    it("should enforce exact T_end - 1 / T_end boundaries across settleBatch, challengeBatch, and executeWithdrawal", async function () {
      const network = await ethers.provider.getNetwork();
      const amount = ethers.parseEther("1.0");
      const leaf = ethers.keccak256(
        ethers.AbiCoder.defaultAbiCoder().encode(
          ["uint256", "address", "uint256", "uint256", "address", "address", "uint256"],
          [network.chainId, await settler.getAddress(), 1n, 0n, recipient.address, ethers.ZeroAddress, amount]
        )
      );
      await settler.connect(trader).depositNative({ value: ethers.parseEther("2.0") });
      const daPayload = encodeBatchDA({
        version: 2,
        batchId: 1n,
        epochId: 1n,
        feeVault: TRUSTED_FEE_VAULT,
        postAccountCount: 1,
        markets: [],
        withdrawals: [{ index: 0, recipient: recipient.address, asset: ethers.ZeroAddress, amount }]
      });
      const state1 = ethers.keccak256(Buffer.from("state-1"));
      const tx1 = await settler.connect(sequencer).settleBatch(1n, ethers.ZeroHash, state1, leaf, daPayload, validSig);
      const rcpt1 = await tx1.wait();
      const blk1 = await ethers.provider.getBlock(rcpt1!.blockNumber);
      const tEnd = blk1!.timestamp + 60;

      // At T_end - 2 -> executeWithdrawal reverts ChallengeWindowActive (no Watchtower approval needed)
      await ethers.provider.send("evm_setNextBlockTimestamp", [tEnd - 2]);
      await expect(
        settler.executeWithdrawal(1n, 0n, recipient.address, ethers.ZeroAddress, amount, [])
      ).to.be.revertedWithCustomError(settler, "ChallengeWindowActive");

      // At exact T_end - 1 -> Batch 2 cannot settle (reverts ChallengeWindowActive)
      await ethers.provider.send("evm_setNextBlockTimestamp", [tEnd - 1]);
      const da2 = encodeBatchDA(createCanonicalEmptyBatchPayload(2n, 2n, { postAccountCount: 1 }));
      await expect(
        settler.connect(sequencer).settleBatch(2n, state1, ethers.keccak256(Buffer.from("state-2")), ethers.ZeroHash, da2, validSig)
      ).to.be.revertedWithCustomError(settler, "ChallengeWindowActive");

      // Advance to exact T_end (next block mined by challengeBatch/executeWithdrawal)
      await ethers.provider.send("evm_setNextBlockTimestamp", [tEnd]);

      // Challenge at T_end -> ChallengeWindowExpired
      await expect(
        settler.connect(attacker).challengeBatch(1n, daPayload, 0n, "0x")
      ).to.be.revertedWithCustomError(settler, "ChallengeWindowExpired");

      // Withdrawal & sequential Batch 2 both succeed at >= T_end
      await settler.executeWithdrawal(1n, 0n, recipient.address, ethers.ZeroAddress, amount, []);
      expect(await settler.executedWithdrawals(leaf)).to.be.true;

      await settler.connect(sequencer).settleBatch(2n, state1, ethers.keccak256(Buffer.from("state-2")), ethers.ZeroHash, da2, validSig);
      expect(await settler.latestBatchId()).to.equal(2n);
    });

    it("should reject FeeVaultMismatch and InvalidDepositCutoff (cutoff >= block.number)", async function () {
      const badVaultDa = encodeBatchDA({
        version: 2,
        batchId: 1n,
        epochId: 1n,
        feeVault: attacker.address,
        markets: [],
        withdrawals: []
      });
      await expect(
        settler.connect(sequencer).settleBatch(1n, ethers.ZeroHash, ethers.keccak256(Buffer.from("s1")), ethers.ZeroHash, badVaultDa, validSig)
      ).to.be.revertedWithCustomError(settler, "FeeVaultMismatch");

      const head = await ethers.provider.getBlockNumber();
      const futureCutoffDa = encodeBatchDA({
        version: 2,
        batchId: 1n,
        epochId: 1n,
        feeVault: TRUSTED_FEE_VAULT,
        depositCutoffBlockNumber: BigInt(head + 10),
        depositCutoffBlockHash: ethers.keccak256(Buffer.from("future")),
        markets: [],
        withdrawals: []
      });
      await expect(
        settler.connect(sequencer).settleBatch(1n, ethers.ZeroHash, ethers.keccak256(Buffer.from("s1")), ethers.ZeroHash, futureCutoffDa, validSig)
      ).to.be.revertedWithCustomError(settler, "InvalidDepositCutoff");
    });

    it("should reject challengeBatch on a valid batch with NoFraudDetected", async function () {
      const network = await ethers.provider.getNetwork();
      const amount = ethers.parseEther("1.0");
      const leaf = ethers.keccak256(
        ethers.AbiCoder.defaultAbiCoder().encode(
          ["uint256", "address", "uint256", "uint256", "address", "address", "uint256"],
          [network.chainId, await settler.getAddress(), 1n, 0n, recipient.address, ethers.ZeroAddress, amount]
        )
      );
      const daPayload = encodeBatchDA({
        version: 2,
        batchId: 1n,
        epochId: 1n,
        feeVault: TRUSTED_FEE_VAULT,
        postAccountCount: 2,
        markets: [
          {
            baseToken: ethers.ZeroAddress,
            quoteToken: await mockToken.getAddress(),
            clearingPrice: ethers.parseEther("2.0"),
            totalVolume: ethers.parseEther("10.0"),
            fills: [
              {
                orderNonce: 1n,
                trader: trader.address,
                orderId: "0x" + "11".repeat(16),
                side: "BUY",
                baseAmountFilled: ethers.parseEther("10.0"),
                quoteAmountFilled: ethers.parseEther("20.0"),
                feeAmount: 0n
              },
              {
                orderNonce: 2n,
                trader: recipient.address,
                orderId: "0x" + "22".repeat(16),
                side: "SELL",
                baseAmountFilled: ethers.parseEther("10.0"),
                quoteAmountFilled: ethers.parseEther("19.9"),
                feeAmount: ethers.parseEther("0.1")
              }
            ]
          }
        ],
        withdrawals: [{ index: 0, recipient: recipient.address, asset: ethers.ZeroAddress, amount }]
      });
      await settler.connect(sequencer).settleBatch(
        1n,
        ethers.ZeroHash,
        ethers.keccak256(Buffer.from("state-1")),
        leaf,
        daPayload,
        validSig
      );

      await expect(
        settler.connect(attacker).challengeBatch(1n, daPayload, 0n, "0x")
      ).to.be.revertedWithCustomError(settler, "NoFraudDetected");
    });

    it("should slash sequencer 50/50, halt permanently, and block withdrawals/settlement on malformed DA (reason 1)", async function () {
      const validEmpty = encodeBatchDA(createCanonicalEmptyBatchPayload(1n, 1n, { postAccountCount: 1 }));
      const badDa = new Uint8Array(validEmpty.length + 3);
      badDa.set(validEmpty, 0);
      badDa.set([0xde, 0xad, 0x01], validEmpty.length);
      await settler.connect(sequencer).settleBatch(
        1n,
        ethers.ZeroHash,
        ethers.keccak256(Buffer.from("state-1")),
        ethers.ZeroHash,
        badDa,
        validSig
      );

      const burnBefore = await ethers.provider.getBalance(await settler.BURN_ADDRESS());
      await expect(settler.connect(attacker).challengeBatch(1n, badDa, 0n, "0x"))
        .to.emit(settler, "BatchChallenged")
        .withArgs(1n, attacker.address, 1);

      const burnAfter = await ethers.provider.getBalance(await settler.BURN_ADDRESS());
      expect(burnAfter - burnBefore).to.equal(REQUIRED_BOND / 2n);
      expect(await settler.sequencerBond()).to.equal(0n);
      expect(await settler.sequencerStatus()).to.equal(4n); // HALTED
      expect(await settler.latestBatchId()).to.equal(0n);
      expect(await settler.batchChallenged(1n)).to.be.true;

      // Post-challenge settlement & withdrawal must both be blocked
      await expect(
        settler.connect(sequencer).settleBatch(1n, ethers.ZeroHash, ethers.ZeroHash, ethers.ZeroHash, validEmpty, validSig)
      ).to.be.revertedWithCustomError(settler, "SequencerNotActive");
      await expect(
        settler.executeWithdrawal(1n, 0n, recipient.address, ethers.ZeroAddress, 1n, [])
      ).to.be.revertedWithCustomError(settler, "InvalidBatchId");
    });

    it("should slash sequencer on conservation violation (reason 2)", async function () {
      const daBadConservation = encodeBatchDA({
        version: 2,
        batchId: 1n,
        epochId: 1n,
        feeVault: TRUSTED_FEE_VAULT,
        postAccountCount: 2,
        markets: [
          {
            baseToken: ethers.ZeroAddress,
            quoteToken: await mockToken.getAddress(),
            clearingPrice: ethers.parseEther("2.0"),
            totalVolume: ethers.parseEther("10.0"),
            fills: [
              {
                orderNonce: 1n,
                trader: trader.address,
                orderId: "0x" + "11".repeat(16),
                side: "BUY",
                baseAmountFilled: ethers.parseEther("10.0"),
                quoteAmountFilled: ethers.parseEther("20.0"),
                feeAmount: 0n
              },
              {
                orderNonce: 2n,
                trader: recipient.address,
                orderId: "0x" + "22".repeat(16),
                side: "SELL",
                baseAmountFilled: ethers.parseEther("10.0"),
                quoteAmountFilled: ethers.parseEther("25.0"),
                feeAmount: 0n
              }
            ]
          }
        ],
        withdrawals: []
      });
      await settler.connect(sequencer).settleBatch(
        1n,
        ethers.ZeroHash,
        ethers.keccak256(Buffer.from("state-1")),
        ethers.ZeroHash,
        daBadConservation,
        validSig
      );
      await expect(settler.connect(attacker).challengeBatch(1n, daBadConservation, 0n, "0x"))
        .to.emit(settler, "BatchChallenged")
        .withArgs(1n, attacker.address, 2);
    });

    it("should slash sequencer on intra-batch duplicate (trader, orderNonce) (reason 3)", async function () {
      const daDupNonce = encodeBatchDA({
        version: 2,
        batchId: 1n,
        epochId: 1n,
        feeVault: TRUSTED_FEE_VAULT,
        postAccountCount: 2,
        markets: [
          {
            baseToken: ethers.ZeroAddress,
            quoteToken: await mockToken.getAddress(),
            clearingPrice: ethers.parseEther("2.0"),
            totalVolume: ethers.parseEther("10.0"),
            fills: [
              {
                orderNonce: 42n,
                trader: trader.address,
                orderId: "0x" + "11".repeat(16),
                side: "BUY",
                baseAmountFilled: ethers.parseEther("5.0"),
                quoteAmountFilled: ethers.parseEther("10.0"),
                feeAmount: 0n
              },
              {
                orderNonce: 42n,
                trader: trader.address,
                orderId: "0x" + "12".repeat(16),
                side: "BUY",
                baseAmountFilled: ethers.parseEther("5.0"),
                quoteAmountFilled: ethers.parseEther("10.0"),
                feeAmount: 0n
              },
              {
                orderNonce: 99n,
                trader: recipient.address,
                orderId: "0x" + "22".repeat(16),
                side: "SELL",
                baseAmountFilled: ethers.parseEther("10.0"),
                quoteAmountFilled: ethers.parseEther("20.0"),
                feeAmount: 0n
              }
            ]
          }
        ],
        withdrawals: []
      });
      await settler.connect(sequencer).settleBatch(
        1n,
        ethers.ZeroHash,
        ethers.keccak256(Buffer.from("state-1")),
        ethers.ZeroHash,
        daDupNonce,
        validSig
      );
      await expect(settler.connect(attacker).challengeBatch(1n, daDupNonce, 0n, "0x"))
        .to.emit(settler, "BatchChallenged")
        .withArgs(1n, attacker.address, 3);
    });

    it("should slash sequencer on withdrawalRoot mismatch (reason 4)", async function () {
      const daPayload = encodeBatchDA({
        version: 2,
        batchId: 1n,
        epochId: 1n,
        feeVault: TRUSTED_FEE_VAULT,
        postAccountCount: 2,
        markets: [],
        withdrawals: [{ index: 0, recipient: recipient.address, asset: ethers.ZeroAddress, amount: ethers.parseEther("1.0") }]
      });
      const fakeRoot = ethers.keccak256(Buffer.from("fake-withdrawal-root"));
      await settler.connect(sequencer).settleBatch(
        1n,
        ethers.ZeroHash,
        ethers.keccak256(Buffer.from("state-1")),
        fakeRoot,
        daPayload,
        validSig
      );

      await expect(settler.connect(attacker).challengeBatch(1n, daPayload, 0n, "0x"))
        .to.emit(settler, "BatchChallenged")
        .withArgs(1n, attacker.address, 4);
    });

    it("should slash sequencer on cross-batch fill nonce replay after sequential window (reason 5)", async function () {
      const marketFill = {
        baseToken: ethers.ZeroAddress,
        quoteToken: await mockToken.getAddress(),
        clearingPrice: ethers.parseEther("2.0"),
        totalVolume: ethers.parseEther("5.0"),
        fills: [
          {
            orderNonce: 77n,
            trader: trader.address,
            orderId: "0x" + "aa".repeat(16),
            side: "BUY" as const,
            baseAmountFilled: ethers.parseEther("5.0"),
            quoteAmountFilled: ethers.parseEther("10.0"),
            feeAmount: 0n
          },
          {
            orderNonce: 88n,
            trader: recipient.address,
            orderId: "0x" + "bb".repeat(16),
            side: "SELL" as const,
            baseAmountFilled: ethers.parseEther("5.0"),
            quoteAmountFilled: ethers.parseEther("10.0"),
            feeAmount: 0n
          }
        ]
      };
      const da1 = encodeBatchDA({ version: 2, batchId: 1n, epochId: 1n, feeVault: TRUSTED_FEE_VAULT, postAccountCount: 2, markets: [marketFill], withdrawals: [] });
      const da2 = encodeBatchDA({ version: 2, batchId: 2n, epochId: 2n, feeVault: TRUSTED_FEE_VAULT, postAccountCount: 2, markets: [marketFill], withdrawals: [] });
      const s1 = ethers.keccak256(Buffer.from("s1"));
      const s2 = ethers.keccak256(Buffer.from("s2"));

      await settler.connect(sequencer).settleBatch(1n, ethers.ZeroHash, s1, ethers.ZeroHash, da1, validSig);
      await ethers.provider.send("evm_increaseTime", [60]);
      await ethers.provider.send("evm_mine", []);
      await settler.connect(sequencer).settleBatch(2n, s1, s2, ethers.ZeroHash, da2, validSig);

      await expect(settler.connect(attacker).challengeBatch(2n, da2, 1n, da1))
        .to.emit(settler, "BatchChallenged")
        .withArgs(2n, attacker.address, 5);
    });

    it("should reject challengeBatch after ChallengeWindowExpired and enforce haltOfflineSequencer liveness", async function () {
      const da1 = encodeBatchDA(createCanonicalEmptyBatchPayload(1n, 1n, { postAccountCount: 1 }));
      await settler.connect(sequencer).settleBatch(
        1n,
        ethers.ZeroHash,
        ethers.keccak256(Buffer.from("s1")),
        ethers.ZeroHash,
        da1,
        validSig
      );

      await ethers.provider.send("evm_increaseTime", [61]);
      await ethers.provider.send("evm_mine", []);

      await expect(
        settler.connect(attacker).challengeBatch(1n, da1, 0n, "0x")
      ).to.be.revertedWithCustomError(settler, "ChallengeWindowExpired");

      // Liveness timeout (3600s) not yet elapsed
      await expect(
        settler.connect(attacker).haltOfflineSequencer()
      ).to.be.revertedWithCustomError(settler, "LivenessTimeoutNotElapsed");

      // Heartbeat resets timer
      await settler.connect(sequencer).sequencerHeartbeat();
      await ethers.provider.send("evm_increaseTime", [3601]);
      await ethers.provider.send("evm_mine", []);

      await settler.connect(attacker).haltOfflineSequencer();
      expect(await settler.sequencerStatus()).to.equal(4n); // HALTED
    });
  });

  describe("8. Multi-Asset Accounting & Ingress Defenses", function () {
    beforeEach(async function () {
      await settler.connect(owner).setSupportedToken(await mockToken.getAddress(), true);
    });

    it("should strictly revert direct native transfers via receive() to protect accounting", async function () {
      await expect(
        owner.sendTransaction({
          to: await settler.getAddress(),
          value: ethers.parseEther("1.0")
        })
      ).to.be.revertedWithCustomError(settler, "DirectTransfersNotAllowed");
    });

    it("should strictly reject fee-on-transfer ERC-20 tokens during deposit", async function () {
      // Set 500 bps (5%) transfer fee on MockERC20
      await mockToken.setFeeBps(500);

      const requestedDeposit = ethers.parseUnits("100", 18);
      await mockToken.transfer(trader.address, requestedDeposit);
      await mockToken.connect(trader).approve(await settler.getAddress(), requestedDeposit);

      // Deposit 100 tokens with 5% fee must revert with FeeOnTransferTokensUnsupported
      await expect(
        settler.connect(trader).depositERC20(await mockToken.getAddress(), requestedDeposit)
      ).to.be.revertedWithCustomError(settler, "FeeOnTransferTokensUnsupported");
    });
  });

  describe("10. On-Chain Verifiable Account-State Transitions & Withdrawal Backing (challengeStateTransition)", function () {
    const TRUSTED_FEE_VAULT = "0x000000000000000000000000000000000000fee1";

    function computeAccountsRoot(accounts: Array<{ trader: string; asset: string; balance: bigint }>): string {
      const nonZero = accounts
        .filter((a) => a.balance > 0n)
        .sort((a, b) => {
          const ta = a.trader.toLowerCase();
          const tb = b.trader.toLowerCase();
          if (ta < tb) return -1;
          if (ta > tb) return 1;
          const aa = a.asset.toLowerCase();
          const ab = b.asset.toLowerCase();
          return aa < ab ? -1 : aa > ab ? 1 : 0;
        });
      if (nonZero.length === 0) return ethers.ZeroHash;
      let layer = nonZero.map((a) =>
        ethers.solidityPackedKeccak256(
          ["uint8", "string", "address", "address", "uint256"],
          [0x00, "OREVEIL_ACCT_V2", a.trader, a.asset, a.balance]
        )
      );
      while (layer.length > 1) {
        const next: string[] = [];
        for (let i = 0; i < layer.length; i += 2) {
          if (i + 1 < layer.length) {
            const [x, y] = BigInt(layer[i]) <= BigInt(layer[i + 1])
              ? [layer[i], layer[i + 1]]
              : [layer[i + 1], layer[i]];
            next.push(ethers.solidityPackedKeccak256(["uint8", "bytes32", "bytes32"], [0x01, x, y]));
          } else {
            next.push(layer[i]);
          }
        }
        layer = next;
      }
      return ethers.solidityPackedKeccak256(
        ["string", "uint256", "bytes32"],
        ["OREVEIL_STATE_ROOT_V2", BigInt(nonZero.length), layer[0]]
      );
    }

    beforeEach(async function () {
      await settler.connect(owner).setSupportedToken(await mockToken.getAddress(), true);
      await settler.connect(sequencer).registerSequencer(validPubKey, validKemHash, refundReceiver.address, {
        value: REQUIRED_BOND
      });
    });

    it("should verify valid deposit -> FBA fill + fee -> withdrawal transition (NoFraudDetected) and allow permissionless withdrawal", async function () {
      const tokenAddr = await mockToken.getAddress();
      const chainId = Number((await ethers.provider.getNetwork()).chainId);
      const settlerAddr = await settler.getAddress();

      // 1. Real on-chain deposits by buyer (100 token) and seller (10 QOR)
      const buyerDep = ethers.parseEther("100.0");
      const sellerDep = ethers.parseEther("10.0");
      await mockToken.transfer(trader.address, buyerDep);
      await mockToken.connect(trader).approve(settlerAddr, buyerDep);
      const txDep1 = await settler.connect(trader).depositERC20(tokenAddr, buyerDep);
      await txDep1.wait();
      const txDep2 = await settler.connect(attacker).depositNative({ value: sellerDep });
      const rcptDep2 = await txDep2.wait();
      const cutoffBlk = await ethers.provider.getBlock(rcptDep2!.blockNumber);

      // 2. Trade: buyer buys 2 QOR for 20 token; seller receives 19 token + 1 token fee to TRUSTED_FEE_VAULT; buyer withdraws 2 QOR
      const buyBase = ethers.parseEther("2.0");
      const buyQuote = ethers.parseEther("20.0");
      const feeAmt = ethers.parseEther("1.0");
      const sellerNetQuote = buyQuote - feeAmt;

      const withdrawalLeaf = ethers.keccak256(
        ethers.AbiCoder.defaultAbiCoder().encode(
          ["uint256", "address", "uint256", "uint256", "address", "address", "uint256"],
          [chainId, settlerAddr, 1, 0, trader.address, ethers.ZeroAddress, buyBase]
        )
      );

      const postAccounts = [
        { trader: trader.address, asset: tokenAddr, balance: buyerDep - buyQuote },
        { trader: attacker.address, asset: ethers.ZeroAddress, balance: sellerDep - buyBase },
        { trader: attacker.address, asset: tokenAddr, balance: sellerNetQuote },
        { trader: TRUSTED_FEE_VAULT, asset: tokenAddr, balance: feeAmt }
      ];
      const newRoot = computeAccountsRoot(postAccounts);

      const daPayload = encodeBatchDA({
        version: 2,
        batchId: 1n,
        epochId: 1n,
        feeVault: TRUSTED_FEE_VAULT,
        depositCutoffBlockNumber: BigInt(cutoffBlk!.number),
        depositCutoffBlockHash: cutoffBlk!.hash!,
        postAccountCount: 4,
        markets: [
          {
            baseToken: ethers.ZeroAddress,
            quoteToken: tokenAddr,
            clearingPrice: ethers.parseEther("10.0"),
            totalVolume: buyBase,
            fills: [
              {
                orderNonce: 1n,
                trader: trader.address,
                orderId: ethers.keccak256(Buffer.from("buy-1")),
                side: "BUY",
                baseAmountFilled: buyBase,
                quoteAmountFilled: buyQuote,
                feeAmount: 0n
              },
              {
                orderNonce: 2n,
                trader: attacker.address,
                orderId: ethers.keccak256(Buffer.from("sell-1")),
                side: "SELL",
                baseAmountFilled: buyBase,
                quoteAmountFilled: sellerNetQuote,
                feeAmount: feeAmt
              }
            ]
          }
        ],
        withdrawals: [{ index: 0, recipient: trader.address, asset: ethers.ZeroAddress, amount: buyBase }]
      });

      await settler.connect(sequencer).settleBatch(1n, ethers.ZeroHash, newRoot, withdrawalLeaf, daPayload, validSig);

      // Valid transition cannot be challenged
      await expect(
        settler.connect(attacker).challengeStateTransition(1n, daPayload, [], 0n, 2n)
      ).to.be.revertedWithCustomError(settler, "NoFraudDetected");

      // Advance past challengeWindow -> permissionless withdrawal without any Watchtower approval
      await ethers.provider.send("evm_increaseTime", [60]);
      await ethers.provider.send("evm_mine", []);
      const balBefore = await ethers.provider.getBalance(trader.address);
      await settler.connect(owner).executeWithdrawal(1n, 0n, trader.address, ethers.ZeroAddress, buyBase, []);
      const balAfter = await ethers.provider.getBalance(trader.address);
      expect(balAfter - balBefore).to.equal(buyBase);
    });

    it("should slash sequencer (reason 6) on tampered newStateRoot or missing deposit/fee credit", async function () {
      const txDep = await settler.connect(trader).depositNative({ value: ethers.parseEther("5.0") });
      const rcpt = await txDep.wait();
      const cutoffBlk = await ethers.provider.getBlock(rcpt!.blockNumber);

      const forgedRoot = ethers.keccak256(Buffer.from("forged-account-root"));
      const daPayload = encodeBatchDA({
        version: 2,
        batchId: 1n,
        epochId: 1n,
        feeVault: TRUSTED_FEE_VAULT,
        depositCutoffBlockNumber: BigInt(cutoffBlk!.number),
        depositCutoffBlockHash: cutoffBlk!.hash!,
        postAccountCount: 2,
        markets: [],
        withdrawals: []
      });

      await settler.connect(sequencer).settleBatch(1n, ethers.ZeroHash, forgedRoot, ethers.ZeroHash, daPayload, validSig);

      await expect(
        settler.connect(attacker).challengeStateTransition(1n, daPayload, [], 0n, 1n)
      )
        .to.emit(settler, "BatchChallenged")
        .withArgs(1n, attacker.address, 6);

      expect(await settler.batchChallenged(1n)).to.be.true;
      expect(await settler.sequencerStatus()).to.equal(4n); // HALTED
      expect(await settler.sequencerBond()).to.equal(0n);
    });

    it("should slash sequencer (reason 7) on unbacked withdrawal exceeding account balance", async function () {
      const chainId = Number((await ethers.provider.getNetwork()).chainId);
      const settlerAddr = await settler.getAddress();

      // Pool has 10 QOR from honest trader, but sequencer tries to withdraw 5 QOR to attacker who deposited 0
      await settler.connect(trader).depositNative({ value: ethers.parseEther("10.0") });
      const unbackedAmt = ethers.parseEther("5.0");
      const withdrawalLeaf = ethers.keccak256(
        ethers.AbiCoder.defaultAbiCoder().encode(
          ["uint256", "address", "uint256", "uint256", "address", "address", "uint256"],
          [chainId, settlerAddr, 1, 0, attacker.address, ethers.ZeroAddress, unbackedAmt]
        )
      );
      const daPayload = encodeBatchDA({
        version: 2,
        batchId: 1n,
        epochId: 1n,
        feeVault: TRUSTED_FEE_VAULT,
        depositCutoffBlockNumber: 0n,
        depositCutoffBlockHash: ethers.ZeroHash,
        markets: [],
        withdrawals: [{ index: 0, recipient: attacker.address, asset: ethers.ZeroAddress, amount: unbackedAmt }]
      });

      await settler.connect(sequencer).settleBatch(1n, ethers.ZeroHash, ethers.ZeroHash, withdrawalLeaf, daPayload, validSig);

      await expect(
        settler.connect(trader).challengeStateTransition(1n, daPayload, [], 0n, 0n)
      )
        .to.emit(settler, "BatchChallenged")
        .withArgs(1n, trader.address, 7);

      expect(await settler.batchChallenged(1n)).to.be.true;
      expect(await settler.sequencerStatus()).to.equal(4n); // HALTED
      await ethers.provider.send("evm_increaseTime", [60]);
      await ethers.provider.send("evm_mine", []);
      await expect(
        settler.executeWithdrawal(1n, 0n, attacker.address, ethers.ZeroAddress, unbackedAmt, [])
      ).to.be.revertedWithCustomError(settler, "InvalidBatchId");
    });

    it("should reject invalid prevAccounts proofs and invalid depositLog slices", async function () {
      const txDep = await settler.connect(trader).depositNative({ value: ethers.parseEther("2.0") });
      const rcpt = await txDep.wait();
      const cutoffBlk = await ethers.provider.getBlock(rcpt!.blockNumber);

      const expectedRoot = computeAccountsRoot([
        { trader: trader.address, asset: ethers.ZeroAddress, balance: ethers.parseEther("2.0") }
      ]);
      const daPayload = encodeBatchDA({
        version: 2,
        batchId: 1n,
        epochId: 1n,
        feeVault: TRUSTED_FEE_VAULT,
        depositCutoffBlockNumber: BigInt(cutoffBlk!.number),
        depositCutoffBlockHash: cutoffBlk!.hash!,
        postAccountCount: 1,
        markets: [],
        withdrawals: []
      });

      await settler.connect(sequencer).settleBatch(1n, ethers.ZeroHash, expectedRoot, ethers.ZeroHash, daPayload, validSig);

      // Wrong prevAccounts (does not match prevStateRoot = ZeroHash)
      await expect(
        settler.connect(attacker).challengeStateTransition(
          1n,
          daPayload,
          [{ trader: trader.address, asset: ethers.ZeroAddress, balance: 1n }],
          0n,
          1n
        )
      ).to.be.revertedWithCustomError(settler, "InvalidPrevStateProof");

      // Wrong deposit slice (omits the deposit at index 0)
      await expect(
        settler.connect(attacker).challengeStateTransition(1n, daPayload, [], 0n, 0n)
      ).to.be.revertedWithCustomError(settler, "InvalidDepositSlice");

      // Wrong daPayload hash
      const otherDa = encodeBatchDA(createCanonicalEmptyBatchPayload(1n, 99n));
      await expect(
        settler.connect(attacker).challengeStateTransition(1n, otherDa, [], 0n, 1n)
      ).to.be.revertedWithCustomError(settler, "DAPayloadHashMismatch");
    });

    it("should enforce exact depositLog slice across same-block multiple deposits and post-cutoff deposits", async function () {
      // Disable automine briefly to pack 2 deposits into the exact same block (cutoffBlock)
      await ethers.provider.send("evm_setAutomine", [false]);
      try {
        const txA = await settler.connect(trader).depositNative({ value: ethers.parseEther("1.0") });
        const txB = await settler.connect(attacker).depositNative({ value: ethers.parseEther("2.0") });
        await ethers.provider.send("evm_mine", []);
        await txA.wait();
        await txB.wait();
      } finally {
        await ethers.provider.send("evm_setAutomine", [true]);
      }
      const cutoffBlkNum = await ethers.provider.getBlockNumber();
      const cutoffBlk = await ethers.provider.getBlock(cutoffBlkNum);

      // Post-cutoff deposit in block cutoffBlkNum + 1 (must be excluded from Batch 1)
      await settler.connect(trader).depositNative({ value: ethers.parseEther("9.0") });

      const expectedRoot = computeAccountsRoot([
        { trader: trader.address, asset: ethers.ZeroAddress, balance: ethers.parseEther("1.0") },
        { trader: attacker.address, asset: ethers.ZeroAddress, balance: ethers.parseEther("2.0") }
      ]);
      const daPayload = encodeBatchDA({
        version: 2,
        batchId: 1n,
        epochId: 1n,
        feeVault: TRUSTED_FEE_VAULT,
        depositCutoffBlockNumber: BigInt(cutoffBlk!.number),
        depositCutoffBlockHash: cutoffBlk!.hash!,
        postAccountCount: 2,
        markets: [],
        withdrawals: []
      });
      await settler.connect(sequencer).settleBatch(1n, ethers.ZeroHash, expectedRoot, ethers.ZeroHash, daPayload, validSig);

      // Exact slice [0, 2) covers both same-block deposits and excludes index 2 (post-cutoff) -> valid transition
      await expect(
        settler.connect(attacker).challengeStateTransition(1n, daPayload, [], 0n, 2n)
      ).to.be.revertedWithCustomError(settler, "NoFraudDetected");

      // Skipping one same-block deposit [0, 1) or including post-cutoff [0, 3) -> InvalidDepositSlice
      await expect(
        settler.connect(attacker).challengeStateTransition(1n, daPayload, [], 0n, 1n)
      ).to.be.revertedWithCustomError(settler, "InvalidDepositSlice");
      await expect(
        settler.connect(attacker).challengeStateTransition(1n, daPayload, [], 0n, 3n)
      ).to.be.revertedWithCustomError(settler, "InvalidDepositSlice");
    });

    it("should reject duplicate, unsorted, or incomplete prevAccounts in Batch 2 and catch fee-vault omission (reason 6)", async function () {
      const tokenAddr = await mockToken.getAddress();
      const buyerDep = ethers.parseEther("50.0");
      const sellerDep = ethers.parseEther("5.0");
      await mockToken.transfer(trader.address, buyerDep);
      await mockToken.connect(trader).approve(await settler.getAddress(), buyerDep);
      await settler.connect(trader).depositERC20(tokenAddr, buyerDep);
      const txDep2 = await settler.connect(attacker).depositNative({ value: sellerDep });
      const rcpt2 = await txDep2.wait();
      const cutoff1 = await ethers.provider.getBlock(rcpt2!.blockNumber);

      const batch1Accounts = [
        { trader: trader.address, asset: tokenAddr, balance: buyerDep },
        { trader: attacker.address, asset: ethers.ZeroAddress, balance: sellerDep }
      ].sort((a, b) => (a.trader.toLowerCase() < b.trader.toLowerCase() ? -1 : 1));
      const root1 = computeAccountsRoot(batch1Accounts);

      const da1 = encodeBatchDA({
        version: 2,
        batchId: 1n,
        epochId: 1n,
        feeVault: TRUSTED_FEE_VAULT,
        depositCutoffBlockNumber: BigInt(cutoff1!.number),
        depositCutoffBlockHash: cutoff1!.hash!,
        postAccountCount: 2,
        markets: [],
        withdrawals: []
      });
      await settler.connect(sequencer).settleBatch(1n, ethers.ZeroHash, root1, ethers.ZeroHash, da1, validSig);

      await ethers.provider.send("evm_increaseTime", [60]);
      await ethers.provider.send("evm_mine", []);

      // Batch 2: trade 1 QOR for 10 token (fee 1 token -> TRUSTED_FEE_VAULT), but sequencer steals fee into attacker
      const buyBase = ethers.parseEther("1.0");
      const buyQuote = ethers.parseEther("10.0");
      const feeAmt = ethers.parseEther("1.0");
      const sellerNet = buyQuote - feeAmt;
      const forgedRoot2 = computeAccountsRoot([
        { trader: trader.address, asset: tokenAddr, balance: buyerDep - buyQuote },
        { trader: trader.address, asset: ethers.ZeroAddress, balance: buyBase },
        { trader: attacker.address, asset: ethers.ZeroAddress, balance: sellerDep - buyBase },
        { trader: attacker.address, asset: tokenAddr, balance: sellerNet + feeAmt } // fee stolen!
      ]);
      const da2 = encodeBatchDA({
        version: 2,
        batchId: 2n,
        epochId: 2n,
        feeVault: TRUSTED_FEE_VAULT,
        depositCutoffBlockNumber: BigInt(cutoff1!.number),
        depositCutoffBlockHash: cutoff1!.hash!,
        postAccountCount: 4,
        markets: [
          {
            baseToken: ethers.ZeroAddress,
            quoteToken: tokenAddr,
            clearingPrice: ethers.parseEther("10.0"),
            totalVolume: buyBase,
            fills: [
              {
                orderNonce: 1n,
                trader: trader.address,
                orderId: ethers.keccak256(Buffer.from("b2-buy")),
                side: "BUY",
                baseAmountFilled: buyBase,
                quoteAmountFilled: buyQuote,
                feeAmount: 0n
              },
              {
                orderNonce: 2n,
                trader: attacker.address,
                orderId: ethers.keccak256(Buffer.from("b2-sell")),
                side: "SELL",
                baseAmountFilled: buyBase,
                quoteAmountFilled: sellerNet,
                feeAmount: feeAmt
              }
            ]
          }
        ],
        withdrawals: []
      });
      await settler.connect(sequencer).settleBatch(2n, root1, forgedRoot2, ethers.ZeroHash, da2, validSig);

      // Duplicate entry rejected
      await expect(
        settler.connect(owner).challengeStateTransition(2n, da2, [batch1Accounts[0], batch1Accounts[0]], 2n, 2n)
      ).to.be.revertedWithCustomError(settler, "InvalidPrevStateProof");

      // Unsorted entry rejected
      await expect(
        settler.connect(owner).challengeStateTransition(2n, da2, [batch1Accounts[1], batch1Accounts[0]], 2n, 2n)
      ).to.be.revertedWithCustomError(settler, "InvalidPrevStateProof");

      // Incomplete subset rejected
      await expect(
        settler.connect(owner).challengeStateTransition(2n, da2, [batch1Accounts[0]], 2n, 2n)
      ).to.be.revertedWithCustomError(settler, "InvalidPrevStateProof");

      // Valid prevAccounts catches fee-vault omission with Reason 6
      await expect(
        settler.connect(owner).challengeStateTransition(2n, da2, batch1Accounts, 2n, 2n)
      )
        .to.emit(settler, "BatchChallenged")
        .withArgs(2n, owner.address, 6);
    });
  });
});
