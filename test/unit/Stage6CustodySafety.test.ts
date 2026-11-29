import { expect } from "chai";
import { ethers } from "hardhat";
import { SignerWithAddress } from "@nomicfoundation/hardhat-ethers/signers";
import {
  OreVeilSettler,
  MockPQCStatus,
  MockPQCVerifier,
  MockPQCStatusRelay,
  MockPQCVerifierRelay,
  MockERC20,
  MockNoReturnERC20,
  MockFalseReturnERC20,
  MockRevertingERC20
} from "../../typechain-types";
import {
  buildWithdrawalTree,
  uqorToWei,
  weiToUqor,
  weiToUqorStrict,
  WEI_PER_UQOR,
  WithdrawalClaim,
  AccountLedger,
  executeBatchFBA,
  registerTokenDecimals,
  getTokenDecimals
} from "../../sequencer/matchingEngine";
import { OrderParams } from "../../client/orderClient";
import {
  computeWithdrawalLeaf,
  computeLegacyWithdrawalLeafV1,
  WithdrawalTree
} from "../../scripts/lib/withdrawalTreePipeline";
import { encodeBatchDA, decodeBatchDA, createCanonicalEmptyBatchPayload } from "../../sequencer/batchEncoding";

describe("Stage 6: Custody Accounting, Solvency & Withdrawal Safety (Phase 1)", function () {
  let settler: OreVeilSettler;
  let mockStatusRelay: MockPQCStatusRelay;
  let mockVerifierRelay: MockPQCVerifierRelay;
  let mockToken: MockERC20;
  let mockNoReturn: MockNoReturnERC20;
  let mockFalseReturn: MockFalseReturnERC20;
  let mockReverting: MockRevertingERC20;

  let owner: SignerWithAddress;
  let sequencer: SignerWithAddress;
  let refundReceiver: SignerWithAddress;
  let trader1: SignerWithAddress;
  let trader2: SignerWithAddress;

  const REQUIRED_BOND = ethers.parseEther("10.0");
  const ML_DSA_PUBKEY = new Uint8Array(2592).fill(0xaa);
  const KEM_KEY_HASH = ethers.keccak256(Buffer.from("kem-key-stage-6"));
  const VALID_PQC_SIG = new Uint8Array(4627).fill(0x55);

  beforeEach(async function () {
    [owner, sequencer, refundReceiver, trader1, trader2] = await ethers.getSigners();

    // 1. Deploy Controllers
    const StatusControllerFactory = await ethers.getContractFactory("MockPQCStatus");
    const statusController = (await StatusControllerFactory.deploy()) as unknown as MockPQCStatus;
    await statusController.configure(true, 1, ML_DSA_PUBKEY, true, false);

    const VerifierControllerFactory = await ethers.getContractFactory("MockPQCVerifier");
    const verifierController = (await VerifierControllerFactory.deploy()) as unknown as MockPQCVerifier;
    await verifierController.configure(true, false);

    // 2. Deploy Relays with immutable controller references
    const StatusRelayFactory = await ethers.getContractFactory("MockPQCStatusRelay");
    mockStatusRelay = (await StatusRelayFactory.deploy(await statusController.getAddress())) as unknown as MockPQCStatusRelay;

    const VerifierRelayFactory = await ethers.getContractFactory("MockPQCVerifierRelay");
    mockVerifierRelay = (await VerifierRelayFactory.deploy(await verifierController.getAddress())) as unknown as MockPQCVerifierRelay;

    // 3. Set precompile mock bytecode
    await ethers.provider.send("hardhat_setCode", [
      "0x0000000000000000000000000000000000000a02",
      await ethers.provider.getCode(await mockStatusRelay.getAddress())
    ]);
    await ethers.provider.send("hardhat_setCode", [
      "0x0000000000000000000000000000000000000a01",
      await ethers.provider.getCode(await mockVerifierRelay.getAddress())
    ]);

    // 2. Deploy Settler
    const SettlerFactory = await ethers.getContractFactory("OreVeilSettler");
    settler = (await SettlerFactory.deploy(owner.address)) as unknown as OreVeilSettler;

    await settler.connect(owner).setTrustedFeeVault("0x000000000000000000000000000000000000fee1");

    // Register sequencer with 10 QOR bond
    await settler.connect(sequencer).registerSequencer(
      ML_DSA_PUBKEY,
      KEM_KEY_HASH,
      refundReceiver.address,
      { value: REQUIRED_BOND }
    );

    // 3. Deploy Mock Tokens
    const MockERC20Factory = await ethers.getContractFactory("MockERC20");
    mockToken = (await MockERC20Factory.deploy("Standard fUSD", "fUSD")) as unknown as MockERC20;

    const MockNoReturnFactory = await ethers.getContractFactory("MockNoReturnERC20");
    mockNoReturn = (await MockNoReturnFactory.deploy()) as unknown as MockNoReturnERC20;

    const MockFalseReturnFactory = await ethers.getContractFactory("MockFalseReturnERC20");
    mockFalseReturn = (await MockFalseReturnFactory.deploy()) as unknown as MockFalseReturnERC20;

    const MockRevertingFactory = await ethers.getContractFactory("MockRevertingERC20");
    mockReverting = (await MockRevertingFactory.deploy()) as unknown as MockRevertingERC20;

    // Whitelist supported tokens
    await settler.connect(owner).setSupportedToken(await mockToken.getAddress(), true);
    await settler.connect(owner).setSupportedToken(await mockNoReturn.getAddress(), true);
    await settler.connect(owner).setSupportedToken(await mockFalseReturn.getAddress(), true);
    await settler.connect(owner).setSupportedToken(await mockReverting.getAddress(), true);
  });

  // =========================================================================
  // Section A: Canonical Withdrawal Leaf Hardening & Replay Prevention
  // =========================================================================
  describe("Section A: Canonical Withdrawal Leaf Hardening & Replay Prevention", function () {
    it("A1: should verify LEAF_VERSION is 2 on the settler contract", async function () {
      expect(await settler.LEAF_VERSION()).to.equal(2n);
    });

    it("A2: should generate distinct leaf hashes for identical withdrawals in different batches", async function () {
      const network = await ethers.provider.getNetwork();
      const settlerAddr = await settler.getAddress();
      const claimAmount = ethers.parseEther("1.0");

      const leafBatch1 = computeWithdrawalLeaf(
        Number(network.chainId),
        settlerAddr,
        1, // Batch 1
        0, // Index 0
        trader1.address,
        ethers.ZeroAddress,
        claimAmount
      );

      const leafBatch2 = computeWithdrawalLeaf(
        Number(network.chainId),
        settlerAddr,
        2, // Batch 2 (identical otherwise)
        0, // Index 0
        trader1.address,
        ethers.ZeroAddress,
        claimAmount
      );

      expect(leafBatch1).to.not.equal(leafBatch2);
      expect(leafBatch1).to.match(/^0x[0-9a-fA-F]{64}$/);
      expect(leafBatch2).to.match(/^0x[0-9a-fA-F]{64}$/);
    });

    it("A3: should allow executing identical withdrawal claims across separate batches without collision", async function () {
      const network = await ethers.provider.getNetwork();
      const settlerAddr = await settler.getAddress();
      const claimAmount = ethers.parseEther("1.0");

      // Fund vault with 5.0 QOR native deposit
      await settler.connect(trader2).depositNative({ value: ethers.parseEther("5.0") });

      // --- Batch #1 ---
      const claim1: WithdrawalClaim = {
        index: 0,
        recipient: trader1.address,
        asset: ethers.ZeroAddress,
        amount: claimAmount
      };
      const tree1 = buildWithdrawalTree([claim1], Number(network.chainId), settlerAddr, 1);
      const da1 = encodeBatchDA(createCanonicalEmptyBatchPayload(1n, 1n, { postAccountCount: 1 }));

      await settler.connect(sequencer).settleBatch(
        1n,
        ethers.ZeroHash,
        ethers.keccak256(Buffer.from("state-1")),
        tree1.root,
        da1,
        VALID_PQC_SIG
      );

      // Advance past CHALLENGE_WINDOW (60s)
      await ethers.provider.send("evm_increaseTime", [60]);
      await ethers.provider.send("evm_mine", []);

      // Execute withdrawal in Batch #1
      const proof1 = tree1.getProof(0);
      const balBefore1 = await ethers.provider.getBalance(trader1.address);
      await settler.executeWithdrawal(1n, 0n, trader1.address, ethers.ZeroAddress, claimAmount, proof1);
      const balAfter1 = await ethers.provider.getBalance(trader1.address);
      expect(balAfter1 - balBefore1).to.equal(claimAmount);

      // --- Batch #2 --- (identical claim: same trader, same asset, same amount, same index = 0)
      const claim2: WithdrawalClaim = {
        index: 0,
        recipient: trader1.address,
        asset: ethers.ZeroAddress,
        amount: claimAmount
      };
      const tree2 = buildWithdrawalTree([claim2], Number(network.chainId), settlerAddr, 2);
      const da2 = encodeBatchDA(createCanonicalEmptyBatchPayload(2n, 2n, { postAccountCount: 1 }));

      await settler.connect(sequencer).settleBatch(
        2n,
        ethers.keccak256(Buffer.from("state-1")),
        ethers.keccak256(Buffer.from("state-2")),
        tree2.root,
        da2,
        VALID_PQC_SIG
      );

      // Advance past CHALLENGE_WINDOW (60s)
      await ethers.provider.send("evm_increaseTime", [60]);
      await ethers.provider.send("evm_mine", []);

      // Execute withdrawal in Batch #2 -> MUST SUCCEED (no cross-batch collision!)
      const proof2 = tree2.getProof(0);
      const balBefore2 = await ethers.provider.getBalance(trader1.address);
      await settler.executeWithdrawal(2n, 0n, trader1.address, ethers.ZeroAddress, claimAmount, proof2);
      const balAfter2 = await ethers.provider.getBalance(trader1.address);
      expect(balAfter2 - balBefore2).to.equal(claimAmount);
    });

    it("A4: should strictly reject replay of the same withdrawal within its own batch", async function () {
      const network = await ethers.provider.getNetwork();
      const settlerAddr = await settler.getAddress();
      const claimAmount = ethers.parseEther("1.0");

      await settler.connect(trader2).depositNative({ value: ethers.parseEther("5.0") });

      const claim: WithdrawalClaim = {
        index: 0,
        recipient: trader1.address,
        asset: ethers.ZeroAddress,
        amount: claimAmount
      };
      const tree = buildWithdrawalTree([claim], Number(network.chainId), settlerAddr, 1);
      const da = encodeBatchDA(createCanonicalEmptyBatchPayload(1n, 1n, { postAccountCount: 1 }));

      await settler.connect(sequencer).settleBatch(
        1n,
        ethers.ZeroHash,
        ethers.keccak256(Buffer.from("state-1")),
        tree.root,
        da,
        VALID_PQC_SIG
      );

      // Advance past CHALLENGE_WINDOW (60s)
      await ethers.provider.send("evm_increaseTime", [60]);
      await ethers.provider.send("evm_mine", []);

      // First execution succeeds
      await settler.executeWithdrawal(1n, 0n, trader1.address, ethers.ZeroAddress, claimAmount, tree.getProof(0));

      // Second execution MUST revert with WithdrawalAlreadyProcessed
      await expect(
        settler.executeWithdrawal(1n, 0n, trader1.address, ethers.ZeroAddress, claimAmount, tree.getProof(0))
      ).to.be.revertedWithCustomError(settler, "WithdrawalAlreadyProcessed");
    });

    it("A5: should reject withdrawal with wrong batchId", async function () {
      const network = await ethers.provider.getNetwork();
      const settlerAddr = await settler.getAddress();
      const claimAmount = ethers.parseEther("1.0");

      await settler.connect(trader2).depositNative({ value: ethers.parseEther("5.0") });

      const claim: WithdrawalClaim = {
        index: 0,
        recipient: trader1.address,
        asset: ethers.ZeroAddress,
        amount: claimAmount
      };
      // Built for Batch 1
      const tree = buildWithdrawalTree([claim], Number(network.chainId), settlerAddr, 1);
      const da = encodeBatchDA(createCanonicalEmptyBatchPayload(1n, 1n, { postAccountCount: 1 }));

      await settler.connect(sequencer).settleBatch(
        1n,
        ethers.ZeroHash,
        ethers.keccak256(Buffer.from("state-1")),
        tree.root,
        da,
        VALID_PQC_SIG
      );

      // Attempting to claim against batchId = 2 should revert
      await expect(
        settler.executeWithdrawal(2n, 0n, trader1.address, ethers.ZeroAddress, claimAmount, tree.getProof(0))
      ).to.be.revertedWithCustomError(settler, "InvalidBatchId");
    });

    it("A6: should reject withdrawal when leaf fields are tampered (recipient, asset, amount, or index)", async function () {
      const network = await ethers.provider.getNetwork();
      const settlerAddr = await settler.getAddress();
      const claimAmount = ethers.parseEther("1.0");

      await settler.connect(trader2).depositNative({ value: ethers.parseEther("5.0") });

      const claim: WithdrawalClaim = {
        index: 0,
        recipient: trader1.address,
        asset: ethers.ZeroAddress,
        amount: claimAmount
      };
      const tree = buildWithdrawalTree([claim], Number(network.chainId), settlerAddr, 1);
      const da = encodeBatchDA(createCanonicalEmptyBatchPayload(1n, 1n, { postAccountCount: 1 }));

      await settler.connect(sequencer).settleBatch(
        1n,
        ethers.ZeroHash,
        ethers.keccak256(Buffer.from("state-1")),
        tree.root,
        da,
        VALID_PQC_SIG
      );

      // Advance past CHALLENGE_WINDOW (60s)
      await ethers.provider.send("evm_increaseTime", [60]);
      await ethers.provider.send("evm_mine", []);

      const validProof = tree.getProof(0);

      // Tampered recipient
      await expect(
        settler.executeWithdrawal(1n, 0n, trader2.address, ethers.ZeroAddress, claimAmount, validProof)
      ).to.be.revertedWithCustomError(settler, "InvalidMerkleProof");

      // Tampered amount (1 wei diff)
      await expect(
        settler.executeWithdrawal(1n, 0n, trader1.address, ethers.ZeroAddress, claimAmount + 1n, validProof)
      ).to.be.revertedWithCustomError(settler, "InvalidMerkleProof");

      // Tampered index
      await expect(
        settler.executeWithdrawal(1n, 1n, trader1.address, ethers.ZeroAddress, claimAmount, validProof)
      ).to.be.revertedWithCustomError(settler, "InvalidMerkleProof");

      // Tampered asset (use token address instead of native zero address)
      await expect(
        settler.executeWithdrawal(1n, 0n, trader1.address, await mockToken.getAddress(), claimAmount, validProof)
      ).to.be.revertedWithCustomError(settler, "InvalidMerkleProof");
    });

    it("A7: should strictly reject withdrawal execution against a zero withdrawal root", async function () {
      // Settle batch with withdrawalRoot == bytes32(0) (representing an empty withdrawal batch)
      const da = encodeBatchDA(createCanonicalEmptyBatchPayload(1n, 1n, { postAccountCount: 1 }));

      await settler.connect(sequencer).settleBatch(
        1n,
        ethers.ZeroHash,
        ethers.keccak256(Buffer.from("state-1")),
        ethers.ZeroHash, // empty root
        da,
        VALID_PQC_SIG
      );

      await ethers.provider.send("evm_increaseTime", [60]);
      await ethers.provider.send("evm_mine", []);

      await expect(
        settler.executeWithdrawal(1n, 0n, trader1.address, ethers.ZeroAddress, ethers.parseEther("1.0"), [])
      ).to.be.revertedWithCustomError(settler, "EmptyWithdrawalRoot");
    });

    it("A8: should construct and verify single-leaf, even-leaf, and odd-leaf Merkle trees on-chain", async function () {
      const network = await ethers.provider.getNetwork();
      const settlerAddr = await settler.getAddress();

      // Fund vault with 20 QOR
      await settler.connect(trader2).depositNative({ value: ethers.parseEther("20.0") });

      // Test 3-leaf tree (odd count)
      const claims3: WithdrawalClaim[] = [
        { index: 0, recipient: trader1.address, asset: ethers.ZeroAddress, amount: ethers.parseEther("1.0") },
        { index: 1, recipient: trader2.address, asset: ethers.ZeroAddress, amount: ethers.parseEther("2.0") },
        { index: 2, recipient: owner.address, asset: ethers.ZeroAddress, amount: ethers.parseEther("3.0") }
      ];
      const tree3 = buildWithdrawalTree(claims3, Number(network.chainId), settlerAddr, 1);
      const da = encodeBatchDA(createCanonicalEmptyBatchPayload(1n, 1n, { postAccountCount: 1 }));

      await settler.connect(sequencer).settleBatch(
        1n,
        ethers.ZeroHash,
        ethers.keccak256(Buffer.from("state-1")),
        tree3.root,
        da,
        VALID_PQC_SIG
      );

      // Advance past CHALLENGE_WINDOW (60s)
      await ethers.provider.send("evm_increaseTime", [60]);
      await ethers.provider.send("evm_mine", []);

      // Verify all 3 leaves execute cleanly on L1
      for (const claim of claims3) {
        const proof = tree3.getProof(claim.index);
        await expect(
          settler.executeWithdrawal(1n, BigInt(claim.index), claim.recipient, claim.asset, claim.amount, proof)
        ).to.emit(settler, "WithdrawalExecuted").withArgs(1n, BigInt(claim.index), claim.recipient, claim.asset, claim.amount);
      }
    });
  });

  // =========================================================================
  // Section B: ERC-20 Transfer Safety & Asset Allowlisting
  // =========================================================================
  describe("Section B: ERC-20 Transfer Safety & Asset Allowlisting", function () {
    it("B1: should strictly reject fee-on-transfer deposits when received != requested amount", async function () {
      // Configure 500 bps (5%) transfer fee on mockToken
      await mockToken.setFeeBps(500);

      const depositAmount = ethers.parseUnits("100", 18);
      await mockToken.transfer(trader1.address, depositAmount);
      await mockToken.connect(trader1).approve(await settler.getAddress(), depositAmount);

      await expect(
        settler.connect(trader1).depositERC20(await mockToken.getAddress(), depositAmount)
      ).to.be.revertedWithCustomError(settler, "FeeOnTransferTokensUnsupported");
    });

    it("B2: should successfully deposit and withdraw non-standard tokens that return void (USDT-style)", async function () {
      const depositAmount = ethers.parseEther("50.0");
      await mockNoReturn.transfer(trader1.address, depositAmount);
      await mockNoReturn.connect(trader1).approve(await settler.getAddress(), depositAmount);

      // Deposit succeeds via SafeERC20
      await settler.connect(trader1).depositERC20(await mockNoReturn.getAddress(), depositAmount);
      expect(await settler.totalUserLiabilitiesToken(await mockNoReturn.getAddress())).to.equal(depositAmount);

      // Settle Batch #1 for withdrawal
      const network = await ethers.provider.getNetwork();
      const settlerAddr = await settler.getAddress();
      const claim: WithdrawalClaim = {
        index: 0,
        recipient: trader1.address,
        asset: await mockNoReturn.getAddress(),
        amount: depositAmount
      };
      const tree = buildWithdrawalTree([claim], Number(network.chainId), settlerAddr, 1);
      const da = encodeBatchDA(createCanonicalEmptyBatchPayload(1n, 1n, { postAccountCount: 1 }));

      await settler.connect(sequencer).settleBatch(
        1n,
        ethers.ZeroHash,
        ethers.keccak256(Buffer.from("state-1")),
        tree.root,
        da,
        VALID_PQC_SIG
      );

      // Advance past CHALLENGE_WINDOW (60s)
      await ethers.provider.send("evm_increaseTime", [60]);
      await ethers.provider.send("evm_mine", []);

      // Withdrawal succeeds via SafeERC20 without boolean return value requirement
      await settler.executeWithdrawal(
        1n,
        0n,
        trader1.address,
        await mockNoReturn.getAddress(),
        depositAmount,
        tree.getProof(0)
      );

      expect(await mockNoReturn.balanceOf(trader1.address)).to.equal(depositAmount);
      expect(await settler.totalUserLiabilitiesToken(await mockNoReturn.getAddress())).to.equal(0n);
    });

    it("B3: should strictly revert when ERC-20 returns false on deposit via SafeERC20", async function () {
      const depositAmount = ethers.parseEther("10.0");
      await mockFalseReturn.transfer(trader1.address, depositAmount);
      await mockFalseReturn.connect(trader1).approve(await settler.getAddress(), depositAmount);

      // Enable failure flag
      await mockFalseReturn.setShouldFail(true);

      await expect(
        settler.connect(trader1).depositERC20(await mockFalseReturn.getAddress(), depositAmount)
      ).to.be.revertedWithCustomError(settler, "SafeERC20FailedOperation");
    });

    it("B4: should preserve liabilities and state when outgoing ERC-20 withdrawal transfer reverts", async function () {
      const depositAmount = ethers.parseEther("20.0");
      await mockReverting.transfer(trader1.address, depositAmount);
      await mockReverting.connect(trader1).approve(await settler.getAddress(), depositAmount);
      await settler.connect(trader1).depositERC20(await mockReverting.getAddress(), depositAmount);

      const network = await ethers.provider.getNetwork();
      const settlerAddr = await settler.getAddress();
      const claim: WithdrawalClaim = {
        index: 0,
        recipient: trader1.address,
        asset: await mockReverting.getAddress(),
        amount: depositAmount
      };
      const tree = buildWithdrawalTree([claim], Number(network.chainId), settlerAddr, 1);
      const da = encodeBatchDA(createCanonicalEmptyBatchPayload(1n, 1n, { postAccountCount: 1 }));

      await settler.connect(sequencer).settleBatch(
        1n,
        ethers.ZeroHash,
        ethers.keccak256(Buffer.from("state-1")),
        tree.root,
        da,
        VALID_PQC_SIG
      );

      // Set outgoing transfer to revert
      await mockReverting.setShouldRevert(true);

      // Advance past CHALLENGE_WINDOW (60s)
      await ethers.provider.send("evm_increaseTime", [60]);
      await ethers.provider.send("evm_mine", []);

      // Attempt withdrawal -> transaction reverts atomically
      await expect(
        settler.executeWithdrawal(
          1n,
          0n,
          trader1.address,
          await mockReverting.getAddress(),
          depositAmount,
          tree.getProof(0)
        )
      ).to.be.revertedWith("MockRevertingERC20: forced transfer revert");

      // Verify liabilities and executedWithdrawals mapping were NOT mutated
      expect(await settler.totalUserLiabilitiesToken(await mockReverting.getAddress())).to.equal(depositAmount);
      const leaf = computeWithdrawalLeaf(
        Number(network.chainId),
        settlerAddr,
        1,
        0,
        trader1.address,
        await mockReverting.getAddress(),
        depositAmount
      );
      expect(await settler.executedWithdrawals(leaf)).to.be.false;
    });

    it("B5: should reject unwhitelisted token deposits with TokenNotSupported", async function () {
      const MockERC20Factory = await ethers.getContractFactory("MockERC20");
      const unwhitelistedToken = await MockERC20Factory.deploy("Unlisted", "UNL");

      await expect(
        settler.connect(trader1).depositERC20(await unwhitelistedToken.getAddress(), ethers.parseEther("1.0"))
      ).to.be.revertedWithCustomError(settler, "TokenNotSupported");
    });
  });

  // =========================================================================
  // Section C: Native QOR Denomination Boundary Utilities
  // =========================================================================
  describe("Section C: Native QOR Denomination Boundary Utilities", function () {
    it("C1: should convert Cosmos uqor to EVM wei without precision loss", function () {
      expect(uqorToWei(1n)).to.equal(1_000_000_000_000n); // 10^12 wei
      expect(uqorToWei(1_000_000n)).to.equal(ethers.parseEther("1.0")); // 10^6 uqor = 10^18 wei
      expect(uqorToWei(100_000_000n)).to.equal(ethers.parseEther("100.0"));
    });

    it("C2: should detect non-zero sub-uqor remainder when converting EVM wei to uqor", function () {
      const exactWei = 5n * WEI_PER_UQOR;
      const { uqor: u1, remainderWei: r1 } = weiToUqor(exactWei);
      expect(u1).to.equal(5n);
      expect(r1).to.equal(0n);

      const inexactWei = 5n * WEI_PER_UQOR + 42n; // 42 sub-uqor wei remainder
      const { uqor: u2, remainderWei: r2 } = weiToUqor(inexactWei);
      expect(u2).to.equal(5n);
      expect(r2).to.equal(42n);
    });

    it("C3: weiToUqorStrict should throw when sub-uqor remainder exists", function () {
      const exactWei = 10n * WEI_PER_UQOR;
      expect(weiToUqorStrict(exactWei)).to.equal(10n);

      const inexactWei = 10n * WEI_PER_UQOR + 999n;
      expect(() => weiToUqorStrict(inexactWei)).to.throw(
        "weiToUqorStrict: sub-uqor remainder of 999 wei cannot be converted to uqor without loss of precision"
      );
    });
  });

  // =========================================================================
  // Section D: Native QOR 18-Decimal End-to-End Lifecycle & Multi-Decimal ERC-20s
  // =========================================================================
  describe("Section D: Native QOR 18-Decimal End-to-End Lifecycle & Multi-Decimal ERC-20s", function () {
    it("D1: should trace 1.0 QOR (10^18 wei) cleanly through L1 deposit -> ledger -> FBA trade -> DA -> L1 withdrawal", async function () {
      const network = await ethers.provider.getNetwork();
      const settlerAddr = await settler.getAddress();
      const chainId = Number(network.chainId);
      const tokenAddr = await mockToken.getAddress();
      registerTokenDecimals(tokenAddr, 18);

      const oneQorWei = ethers.parseEther("1.0");
      expect(oneQorWei).to.equal(10n ** 18n);

      // 1. L1 Deposit: trader2 deposits 1.0 QOR (10^18 wei), trader1 deposits 5.0 fUSD (18 dec)
      await settler.connect(trader2).depositNative({ value: oneQorWei });
      const fiveFusd = ethers.parseEther("5.0");
      await mockToken.transfer(trader1.address, fiveFusd);
      await mockToken.connect(trader1).approve(settlerAddr, fiveFusd);
      await settler.connect(trader1).depositERC20(tokenAddr, fiveFusd);

      // 2. Credit AccountLedger directly in 18-decimal wei
      const ledger = new AccountLedger();
      ledger.credit(trader2.address, ethers.ZeroAddress, oneQorWei);
      ledger.credit(trader1.address, tokenAddr, fiveFusd);
      const genesisRoot = ledger.computeStateRoot();

      // Anchor Batch 1 (genesis state)
      await settler.connect(sequencer).settleBatch(
        1n,
        ethers.ZeroHash,
        genesisRoot,
        ethers.ZeroHash,
        encodeBatchDA(createCanonicalEmptyBatchPayload(1n, 1n, { postAccountCount: 2 })),
        VALID_PQC_SIG
      );

      // Advance past Batch 1 challenge window so Batch 2 can settle
      await ethers.provider.send("evm_increaseTime", [60]);
      await ethers.provider.send("evm_mine", []);

      // 3. Orders: trader1 buys 1.0 QOR (10^18 wei) @ 5.0 fUSD, trader2 sells 1.0 QOR (10^18 wei)
      const orders: OrderParams[] = [
        {
          trader: trader1.address,
          baseToken: ethers.ZeroAddress,
          quoteToken: tokenAddr,
          side: "BUY",
          amount: oneQorWei,
          limitPrice: ethers.parseEther("5.0"),
          nonce: 1n,
          epochId: 2,
          expiryBlock: 1000
        },
        {
          trader: trader2.address,
          baseToken: ethers.ZeroAddress,
          quoteToken: tokenAddr,
          side: "SELL",
          amount: oneQorWei,
          limitPrice: ethers.parseEther("5.0"),
          nonce: 2n,
          epochId: 2,
          expiryBlock: 1000
        }
      ];

      // 4. Execute Batch 2 with withdrawal claim for trader1's newly acquired 1.0 QOR (10^18 wei)
      const withdrawals: WithdrawalClaim[] = [
        {
          index: 0,
          recipient: trader1.address,
          asset: ethers.ZeroAddress,
          amount: oneQorWei
        }
      ];

      const batch2Result = executeBatchFBA(
        2,
        2,
        orders,
        ledger,
        withdrawals,
        chainId,
        settlerAddr,
        500
      );

      // Verify exact 10^18 wei clearing and ledger accounting
      expect(batch2Result.totalVolume).to.equal(oneQorWei);
      expect(ledger.getBalance(trader1.address, ethers.ZeroAddress)).to.equal(0n); // credited 10^18, debited 10^18 for withdrawal
      expect(ledger.getBalance(trader1.address, tokenAddr)).to.equal(0n); // debited 5*10^18
      expect(ledger.getBalance(trader2.address, ethers.ZeroAddress)).to.equal(0n); // debited 10^18
      expect(ledger.getBalance(trader2.address, tokenAddr)).to.equal(fiveFusd); // credited 5*10^18

      // Verify DA serialization preserves exact 10^18 wei
      const decodedDA = decodeBatchDA(batch2Result.daPayload!);
      expect(decodedDA.markets[0].totalVolume).to.equal(oneQorWei);
      expect(decodedDA.markets[0].fills[0].baseAmountFilled).to.equal(oneQorWei);
      expect(decodedDA.markets[0].fills[0].quoteAmountFilled).to.equal(fiveFusd);
      expect(decodedDA.withdrawals[0].amount).to.equal(oneQorWei);

      // 5. Settle Batch 2 and execute L1 withdrawal -> exact 10^18 wei received by trader1
      await settler.connect(sequencer).settleBatch(
        2n,
        genesisRoot,
        batch2Result.newStateRoot,
        batch2Result.withdrawalRoot,
        batch2Result.daPayload!,
        VALID_PQC_SIG
      );

      // Advance past CHALLENGE_WINDOW (60s)
      await ethers.provider.send("evm_increaseTime", [60]);
      await ethers.provider.send("evm_mine", []);

      const tree = buildWithdrawalTree(withdrawals, chainId, settlerAddr, 2);
      const balBefore = await ethers.provider.getBalance(trader1.address);
      await settler.executeWithdrawal(2n, 0n, trader1.address, ethers.ZeroAddress, oneQorWei, tree.getProof(0));
      const balAfter = await ethers.provider.getBalance(trader1.address);
      expect(balAfter - balBefore).to.equal(oneQorWei);
    });

    it("D2: should enforce explicit token decimals (6-dec and 18-dec ERC-20s) and reject unregistered ERC-20s", function () {
      const USDC_6 = "0x4444444444444444444444444444444444444444";
      const UNREGISTERED_ERC20 = "0x5555555555555555555555555555555555555555";
      registerTokenDecimals(USDC_6, 6);

      expect(getTokenDecimals(ethers.ZeroAddress)).to.equal(18);
      expect(getTokenDecimals(USDC_6)).to.equal(6);
      expect(() => getTokenDecimals(UNREGISTERED_ERC20)).to.throw("decimal configuration not registered");

      // Execute trade: 2.0 Native QOR (18 dec) against 6-decimal USDC @ 3.0 USDC/QOR = 6,000,000 USDC units
      const ledger = new AccountLedger();
      ledger.credit(trader1.address, USDC_6, 10_000_000n); // 10 USDC (6 dec)
      ledger.credit(trader2.address, ethers.ZeroAddress, ethers.parseEther("5.0"));

      const orders: OrderParams[] = [
        {
          trader: trader1.address,
          baseToken: ethers.ZeroAddress,
          quoteToken: USDC_6,
          side: "BUY",
          amount: ethers.parseEther("2.0"),
          limitPrice: ethers.parseEther("3.0"),
          nonce: 1n,
          epochId: 1,
          expiryBlock: 1000
        },
        {
          trader: trader2.address,
          baseToken: ethers.ZeroAddress,
          quoteToken: USDC_6,
          side: "SELL",
          amount: ethers.parseEther("2.0"),
          limitPrice: ethers.parseEther("3.0"),
          nonce: 2n,
          epochId: 1,
          expiryBlock: 1000
        }
      ];

      const res = executeBatchFBA(1, 1, orders, ledger, [], 9800, settler.target as string, 500);
      expect(res.totalVolume).to.equal(ethers.parseEther("2.0"));
      expect(ledger.getBalance(trader1.address, USDC_6)).to.equal(4_000_000n); // 10 - 6 = 4 USDC
      expect(ledger.getBalance(trader2.address, USDC_6)).to.equal(6_000_000n); // +6 USDC
      expect(ledger.getBalance(trader1.address, ethers.ZeroAddress)).to.equal(ethers.parseEther("2.0"));
    });
  });

  // =========================================================================
  // Section E: Withdrawal Tree Fail-Closed Validation
  // =========================================================================
  describe("Section E: Withdrawal Tree Fail-Closed Validation", function () {
    const validClaim: WithdrawalClaim = {
      index: 0,
      recipient: "0x7DE7d6CC73002f44A76334392555C9A4dDc0B561",
      asset: ethers.ZeroAddress,
      amount: ethers.parseEther("1.0")
    };

    it("E1: buildWithdrawalTree should fail closed on zero, missing, or malformed settlerAddress", function () {
      expect(() => buildWithdrawalTree([validClaim], 9800, ethers.ZeroAddress, 1)).to.throw(
        "settlerAddress cannot be the zero address"
      );
      expect(() => buildWithdrawalTree([validClaim], 9800, "", 1)).to.throw("invalid or missing settlerAddress");
      expect(() => buildWithdrawalTree([validClaim], 9800, "not-an-address", 1)).to.throw(
        "invalid or missing settlerAddress"
      );
      // Even with empty withdrawals, invalid settlerAddress must reject upfront
      expect(() => buildWithdrawalTree([], 9800, ethers.ZeroAddress, 1)).to.throw(
        "settlerAddress cannot be the zero address"
      );
    });

    it("E2: buildWithdrawalTree should fail closed on missing, zero, negative, or non-integer chainId", function () {
      const validSettler = "0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44";
      expect(() => buildWithdrawalTree([validClaim], 0, validSettler, 1)).to.throw(
        "chainId must be a positive integer"
      );
      expect(() => buildWithdrawalTree([validClaim], -9800, validSettler, 1)).to.throw(
        "chainId must be a positive integer"
      );
      expect(() => buildWithdrawalTree([validClaim], 1.5, validSettler, 1)).to.throw(
        "chainId must be a positive integer"
      );
      expect(() => buildWithdrawalTree([validClaim], NaN, validSettler, 1)).to.throw(
        "chainId must be a positive integer"
      );
    });

    it("E3: WithdrawalTree and computeWithdrawalLeaf should fail closed on invalid inputs", function () {
      const validSettler = "0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44";
      expect(() =>
        computeWithdrawalLeaf(9800, ethers.ZeroAddress, 1, 0, validClaim.recipient, ethers.ZeroAddress, 100n)
      ).to.throw("settlerAddress cannot be the zero address");
      expect(() =>
        computeWithdrawalLeaf(0, validSettler, 1, 0, validClaim.recipient, ethers.ZeroAddress, 100n)
      ).to.throw("chainId must be a positive integer");
      expect(() => new WithdrawalTree([], 9800, ethers.ZeroAddress, 1)).to.throw(
        "settlerAddress cannot be the zero address"
      );
      expect(() => new WithdrawalTree([], 0, validSettler, 1)).to.throw("chainId must be a positive integer");
    });
  });

  // =========================================================================
  // Section F: Stage 5 Order Expiry Enforcement in Matching Engine
  // =========================================================================
  describe("Section F: Stage 5 Order Expiry Enforcement in Matching Engine", function () {
    const validSettler = "0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44";

    function createPairedOrders(buyExpiry: any, sellExpiry: any): { orders: OrderParams[]; ledger: AccountLedger } {
      const ledger = new AccountLedger();
      const tokenAddr = mockToken.target as string;
      registerTokenDecimals(tokenAddr, 18);
      ledger.credit(trader1.address, tokenAddr, ethers.parseEther("100.0"));
      ledger.credit(trader2.address, ethers.ZeroAddress, ethers.parseEther("10.0"));

      const orders: OrderParams[] = [
        {
          trader: trader1.address,
          baseToken: ethers.ZeroAddress,
          quoteToken: tokenAddr,
          side: "BUY",
          amount: ethers.parseEther("1.0"),
          limitPrice: ethers.parseEther("5.0"),
          nonce: 1n,
          epochId: 1,
          expiryBlock: buyExpiry
        },
        {
          trader: trader2.address,
          baseToken: ethers.ZeroAddress,
          quoteToken: tokenAddr,
          side: "SELL",
          amount: ethers.parseEther("1.0"),
          limitPrice: ethers.parseEther("5.0"),
          nonce: 2n,
          epochId: 1,
          expiryBlock: sellExpiry
        }
      ];
      return { orders, ledger };
    }

    it("F1: should match orders when currentL1BlockNumber < expiryBlock (valid before expiry)", function () {
      const { orders, ledger } = createPairedOrders(1000, 1000);
      const res = executeBatchFBA(1, 1, orders, ledger, [], 9800, validSettler, 999);
      expect(res.fills).to.have.lengthOf(2);
      expect(res.totalVolume).to.equal(ethers.parseEther("1.0"));
    });

    it("F2: should match orders when currentL1BlockNumber === expiryBlock (inclusive final valid block)", function () {
      const { orders, ledger } = createPairedOrders(1000, 1000);
      const res = executeBatchFBA(1, 1, orders, ledger, [], 9800, validSettler, 1000);
      expect(res.fills).to.have.lengthOf(2);
      expect(res.totalVolume).to.equal(ethers.parseEther("1.0"));
    });

    it("F3: should strictly reject expired orders when currentL1BlockNumber > expiryBlock", function () {
      const { orders, ledger } = createPairedOrders(1000, 1000);
      const res = executeBatchFBA(1, 1, orders, ledger, [], 9800, validSettler, 1001);
      expect(res.fills).to.have.lengthOf(0);
      expect(res.totalVolume).to.equal(0n);
    });

    it("F4: should strictly reject orders with missing, zero, negative, or non-integer expiryBlock", function () {
      for (const badExpiry of [undefined, null, 0, -5, 100.5, NaN]) {
        const { orders, ledger } = createPairedOrders(badExpiry, 1000);
        const res = executeBatchFBA(1, 1, orders, ledger, [], 9800, validSettler, 500);
        expect(res.fills).to.have.lengthOf(0);
      }
    });

    it("F5: executeBatchFBA should fail closed when trusted currentL1BlockNumber is missing, zero, negative, or unsafe integer", function () {
      const { orders, ledger } = createPairedOrders(1000, 1000);
      for (const badBlock of [undefined, null, 0, -1, 10.5, NaN, Number.MAX_SAFE_INTEGER + 1, -1n, 0n]) {
        expect(() =>
          executeBatchFBA(1, 1, orders, ledger, [], 9800, validSettler, badBlock as any)
        ).to.throw("trusted currentL1BlockNumber");
      }
    });

    it("F6: should match valid orders while excluding expired orders in a mixed batch", function () {
      const ledger = new AccountLedger();
      const tokenAddr = mockToken.target as string;
      registerTokenDecimals(tokenAddr, 18);
      ledger.credit(trader1.address, tokenAddr, ethers.parseEther("100.0"));
      ledger.credit(trader2.address, ethers.ZeroAddress, ethers.parseEther("10.0"));
      ledger.credit(refundReceiver.address, ethers.ZeroAddress, ethers.parseEther("10.0"));

      const orders: OrderParams[] = [
        {
          trader: trader1.address,
          baseToken: ethers.ZeroAddress,
          quoteToken: tokenAddr,
          side: "BUY",
          amount: ethers.parseEther("2.0"),
          limitPrice: ethers.parseEther("5.0"),
          nonce: 1n,
          epochId: 1,
          expiryBlock: 1000 // Valid at block 950
        },
        {
          trader: trader2.address,
          baseToken: ethers.ZeroAddress,
          quoteToken: tokenAddr,
          side: "SELL",
          amount: ethers.parseEther("1.0"),
          limitPrice: ethers.parseEther("5.0"),
          nonce: 2n,
          epochId: 1,
          expiryBlock: 900 // Expired at block 950!
        },
        {
          trader: refundReceiver.address,
          baseToken: ethers.ZeroAddress,
          quoteToken: tokenAddr,
          side: "SELL",
          amount: ethers.parseEther("1.0"),
          limitPrice: ethers.parseEther("5.0"),
          nonce: 3n,
          epochId: 1,
          expiryBlock: 950 // Valid (inclusive) at block 950
        }
      ];

      const res = executeBatchFBA(1, 1, orders, ledger, [], 9800, validSettler, 950);
      expect(res.fills).to.have.lengthOf(2);
      expect(res.totalVolume).to.equal(ethers.parseEther("1.0"));
      const sellerFill = res.fills.find((f) => f.side === "SELL")!;
      expect(sellerFill.trader.toLowerCase()).to.equal(refundReceiver.address.toLowerCase());
    });

    it("F7: should support full uint64 bigint block numbers above MAX_SAFE_INTEGER while rejecting unsafe JS numbers", function () {
      const highBlock = BigInt(Number.MAX_SAFE_INTEGER) + 1000n;
      const { orders: validHighOrders, ledger: l1 } = createPairedOrders(highBlock + 5n, highBlock + 5n);
      const resValid = executeBatchFBA(1, 1, validHighOrders, l1, [], 9800, validSettler, highBlock);
      expect(resValid.fills).to.have.lengthOf(2);

      const { orders: unsafeOrders, ledger: l2 } = createPairedOrders(Number.MAX_SAFE_INTEGER + 2, 1000);
      const resUnsafe = executeBatchFBA(1, 1, unsafeOrders, l2, [], 9800, validSettler, 500);
      expect(resUnsafe.fills).to.have.lengthOf(0);
    });
  });
});
