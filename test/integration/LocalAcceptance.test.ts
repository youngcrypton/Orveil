import { expect } from "chai";
import { ethers } from "hardhat";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import * as crypto from "crypto";
import { time } from "@nomicfoundation/hardhat-network-helpers";
import {
  pqKeyFromSeed,
  pqSign,
  pqVerify,
  ML_DSA_87_PUBLIC_KEY_LENGTH,
  ML_DSA_87_SIGNATURE_LENGTH
} from "@qorechain/qoresign";
import {
  generateKemKeypair,
  sealOrder,
  unsealOrder,
  signOrderEIP712,
  validateQoreChainKemRecord,
  createVerifiedKemContext,
  ML_KEM_1024_PUBLIC_KEY_SIZE,
  ML_KEM_1024_CIPHERTEXT_SIZE,
  OrderParams
} from "../../client/orderClient";
import { KEM_ALGORITHM_ML_KEM_1024 } from "@qorechain/sdk";
import {
  AccountLedger,
  executeBatchFBA,
  registerTokenDecimals
} from "../../sequencer/matchingEngine";
import { BatchSequencer } from "../../sequencer/batchSequencer";
import {
  encodeBatchDA,
  computeCanonicalDataHash
} from "../../sequencer/batchEncoding";
import {
  OreVeilWatchtower,
  ChallengeLifecycleEvent
} from "../../watchtower/watcher";
import { computeWithdrawalRootFromDA } from "../../watchtower/autoChallenger";
import {
  EXPECTED_V2_CHALLENGE_WINDOW,
  EXPECTED_V2_LIVENESS_TIMEOUT,
  PQC_STATUS_PRECOMPILE,
  REQUIRED_BOND_WEI,
  verifyV2Deployment
} from "../../scripts/lib/deploymentGuards";
import { prepareConfigureSettlerV2 } from "../../scripts/lib/v2AdminActions";
import {
  OreVeilSettler,
  MockERC20,
  MockPQCStatus,
  MockPQCVerifier
} from "../../typechain-types";

const PQC_VERIFIER_PRECOMPILE = "0x0000000000000000000000000000000000000a01";
const LOCAL_CHAIN_ID = 31337;

async function setupLocalPqcPrecompiles(sequencerPubKey: Uint8Array): Promise<{
  statusCtrl: MockPQCStatus;
  verifierCtrl: MockPQCVerifier;
}> {
  const StatusCtrlFactory = await ethers.getContractFactory("MockPQCStatus");
  const statusCtrl = (await StatusCtrlFactory.deploy()) as unknown as MockPQCStatus;
  await statusCtrl.configure(true, 1, ethers.hexlify(sequencerPubKey), true, false);
  const StatusRelayFactory = await ethers.getContractFactory("MockPQCStatusRelay");
  const statusRelay = await StatusRelayFactory.deploy(await statusCtrl.getAddress());
  await ethers.provider.send("hardhat_setCode", [
    PQC_STATUS_PRECOMPILE,
    await ethers.provider.getCode(await statusRelay.getAddress())
  ]);

  const VerifierCtrlFactory = await ethers.getContractFactory("MockPQCVerifier");
  const verifierCtrl = (await VerifierCtrlFactory.deploy()) as unknown as MockPQCVerifier;
  await verifierCtrl.configure(true, false);
  const VerifierRelayFactory = await ethers.getContractFactory("MockPQCVerifierRelay");
  const verifierRelay = await VerifierRelayFactory.deploy(await verifierCtrl.getAddress());
  await ethers.provider.send("hardhat_setCode", [
    PQC_VERIFIER_PRECOMPILE,
    await ethers.provider.getCode(await verifierRelay.getAddress())
  ]);

  return { statusCtrl, verifierCtrl };
}

describe("OreVeil V2: Complete Local Pre-Deployment Acceptance Program", function () {
  this.timeout(90000);

  it("Stage 2 & Stage 8: deploys V2 locally, configures 600s/3600s pre-registration, registers sequencer, and passes verifier", async function () {
    const [owner, sequencer, feeVault, refundAddr] = await ethers.getSigners();
    const dsaKeypair = BatchSequencer.generateKeypair(crypto.randomBytes(32));
    const kemKeypair = generateKemKeypair();
    const kemKeyHash = ethers.keccak256(kemKeypair.publicKey);

    await setupLocalPqcPrecompiles(dsaKeypair.publicKey);

    const SettlerFactory = await ethers.getContractFactory("OreVeilSettler");
    const settler = (await SettlerFactory.deploy(owner.address)) as unknown as OreVeilSettler;
    await settler.waitForDeployment();
    const settlerAddr = await settler.getAddress();

    // Constructor defaults: 60s challengeWindow, 3600s livenessTimeout
    expect(await settler.owner()).to.equal(owner.address);
    expect(await settler.challengeWindow()).to.equal(60n);
    expect(await settler.livenessTimeout()).to.equal(3600n);

    // Production guard defaults to Diana chainId 9800 and refuses local chainId 31337
    await expect(
      prepareConfigureSettlerV2({
        provider: ethers.provider,
        contractAddress: settlerAddr,
        callerAddress: owner.address,
        feeVaultAddress: feeVault.address
      })
    ).to.be.rejectedWith(/Chain ID mismatch/);

    // Explicit pre-registration configuration: 600s / 3600s + trustedFeeVault
    await (await settler.connect(owner).setTimingParameters(EXPECTED_V2_CHALLENGE_WINDOW, EXPECTED_V2_LIVENESS_TIMEOUT)).wait();
    await (await settler.connect(owner).setTrustedFeeVault(feeVault.address)).wait();
    expect(await settler.challengeWindow()).to.equal(600n);
    expect(await settler.livenessTimeout()).to.equal(3600n);

    // Register sequencer with 10.0 QOR bond
    const regTx = await settler
      .connect(sequencer)
      .registerSequencer(dsaKeypair.publicKey, kemKeyHash, refundAddr.address, {
        value: REQUIRED_BOND_WEI
      });
    await regTx.wait();

    expect(Number(await settler.sequencerStatus())).to.equal(1); // ACTIVE
    expect(await settler.sequencerBond()).to.equal(REQUIRED_BOND_WEI);

    const report = await verifyV2Deployment({
      provider: ethers.provider,
      contractAddress: settlerAddr,
      expectedChainId: LOCAL_CHAIN_ID,
      expectedOwner: owner.address,
      expectedFeeVault: feeVault.address,
      expectedChallengeWindow: 600n,
      expectedLivenessTimeout: 3600n,
      expectedSequencerAddress: sequencer.address,
      expectedRefundAddress: refundAddr.address,
      expectedDsaKeyHash: ethers.keccak256(dsaKeypair.publicKey),
      expectedKemKeyHash: kemKeyHash,
      expectedBondWei: REQUIRED_BOND_WEI,
      requireActiveSequencer: true,
      checkPqcPrecompile: true
    });
    expect(report.status).to.equal("PASSED");
    console.log(`    [Acceptance Stage 2] Local Settler=${settlerAddr}, regTx=${regTx.hash}`);
  });

  it("Stage 3: verifies real ML-DSA-87 signatures, ML-KEM-1024 + AES-256-GCM sealing, and fail-closed controls", async function () {
    // 1. Real ML-DSA-87 (@qorechain/qoresign)
    const kp1 = pqKeyFromSeed(crypto.randomBytes(32));
    const kp2 = pqKeyFromSeed(crypto.randomBytes(32));
    expect(kp1.publicKey.length).to.equal(ML_DSA_87_PUBLIC_KEY_LENGTH);

    const msg = ethers.getBytes(ethers.keccak256(ethers.toUtf8Bytes("OREVEIL_ACCEPTANCE_V2")));
    const sig = pqSign(kp1.secretKey, msg);
    expect(sig.length).to.equal(ML_DSA_87_SIGNATURE_LENGTH);
    expect(pqVerify(kp1.publicKey, msg, sig)).to.be.true;

    // Tampered signature, wrong key, wrong message
    const badSig = new Uint8Array(sig);
    badSig[0] ^= 0xff;
    expect(pqVerify(kp1.publicKey, msg, badSig)).to.be.false;
    expect(pqVerify(kp2.publicKey, msg, sig)).to.be.false;
    const wrongMsg = ethers.getBytes(ethers.keccak256(ethers.toUtf8Bytes("WRONG_DOMAIN")));
    expect(pqVerify(kp1.publicKey, wrongMsg, sig)).to.be.false;

    // 2. Real ML-KEM-1024 + AES-256-GCM (client/orderClient.ts)
    const kem1 = generateKemKeypair();
    const kem2 = generateKemKeypair();
    expect(kem1.publicKey.length).to.equal(ML_KEM_1024_PUBLIC_KEY_SIZE);

    const [trader] = await ethers.getSigners();
    const settlerDummy = ethers.getAddress("0x0000000000000000000000000000000000001234");
    const kemCtx1 = createVerifiedKemContext({
      registryResponse: {
        found: true,
        key: {
          address: trader.address,
          algorithm_id: KEM_ALGORITHM_ML_KEM_1024,
          algorithm_name: "ML-KEM-1024",
          public_key: Buffer.from(kem1.publicKey).toString("hex")
        }
      },
      expectedSequencerAddress: trader.address,
      contractKemKeyHash: ethers.keccak256(kem1.publicKey)
    });

    const order: OrderParams = {
      trader: trader.address,
      baseToken: ethers.ZeroAddress,
      quoteToken: ethers.getAddress("0x000000000000000000000000000000000000aaaa"),
      side: "BUY",
      amount: ethers.parseEther("10"),
      limitPrice: ethers.parseEther("2"),
      orderNonce: 1n,
      expiryBlock: 1000n,
      epochId: 1
    };
    const signedOrder = await signOrderEIP712(order, trader, LOCAL_CHAIN_ID, settlerDummy);
    const env = sealOrder(signedOrder, kemCtx1, 1, LOCAL_CHAIN_ID, settlerDummy);
    expect(ethers.getBytes(env.kemCiphertext).length).to.equal(ML_KEM_1024_CIPHERTEXT_SIZE);

    const decrypted = unsealOrder(env, kem1.secretKey, { expectedSettlerAddress: settlerDummy });
    expect(decrypted.trader).to.equal(trader.address);
    expect(decrypted.amount).to.equal(order.amount);

    // Modified ciphertext / auth failure / wrong key / rotation mismatch
    const tamperedEnv = { ...env, encryptedPayload: "0x" + "aa".repeat(ethers.getBytes(env.encryptedPayload).length) };
    expect(() => unsealOrder(tamperedEnv, kem1.secretKey, { expectedSettlerAddress: settlerDummy })).to.throw();
    expect(() => unsealOrder(env, kem2.secretKey, { expectedSettlerAddress: settlerDummy })).to.throw();

    // Missing/unavailable KEM record fail-closed
    expect(() =>
      validateQoreChainKemRecord({ found: false }, trader.address)
    ).to.throw();
    expect(() =>
      createVerifiedKemContext({
        registryResponse: {
          found: true,
          key: {
            address: trader.address,
            algorithm_id: KEM_ALGORITHM_ML_KEM_1024,
            algorithm_name: "ML-KEM-1024",
            public_key: Buffer.from(kem1.publicKey).toString("hex")
          }
        },
        expectedSequencerAddress: trader.address,
        contractKemKeyHash: ethers.keccak256(kem2.publicKey) // Contract expects rotated key kem2!
      })
    ).to.throw();
  });

  it("Stage 4: executes complete normal settlement lifecycle (deposit -> ML-KEM -> FBA -> ML-DSA -> settleBatch -> withdrawal -> replay block)", async function () {
    const [owner, sequencer, feeVault, refundAddr, alice, bob] = await ethers.getSigners();
    const dsaKeypair = BatchSequencer.generateKeypair(crypto.randomBytes(32));
    const kemKeypair = generateKemKeypair();
    const kemKeyHash = ethers.keccak256(kemKeypair.publicKey);

    await setupLocalPqcPrecompiles(dsaKeypair.publicKey);

    const MockERC20Factory = await ethers.getContractFactory("MockERC20");
    const quoteToken = (await MockERC20Factory.deploy("Test USD", "fUSD")) as unknown as MockERC20;
    await quoteToken.waitForDeployment();
    const quoteAddr = await quoteToken.getAddress();
    registerTokenDecimals(quoteAddr, 18);

    const SettlerFactory = await ethers.getContractFactory("OreVeilSettler");
    const settler = (await SettlerFactory.deploy(owner.address)) as unknown as OreVeilSettler;
    await settler.waitForDeployment();
    const settlerAddr = await settler.getAddress();

    await (await settler.connect(owner).setTimingParameters(600n, 3600n)).wait();
    await (await settler.connect(owner).setTrustedFeeVault(feeVault.address)).wait();
    await (await settler.connect(owner).setSupportedToken(quoteAddr, true)).wait();
    await (await settler.connect(sequencer).registerSequencer(dsaKeypair.publicKey, kemKeyHash, refundAddr.address, { value: REQUIRED_BOND_WEI })).wait();

    // 1. Deposits on L1
    const aliceDeposit = ethers.parseEther("500");
    const bobDeposit = ethers.parseEther("50");
    await (await quoteToken.connect(owner).transfer(alice.address, aliceDeposit)).wait();
    await (await quoteToken.connect(alice).approve(settlerAddr, aliceDeposit)).wait();
    await (await settler.connect(alice).depositERC20(quoteAddr, aliceDeposit)).wait();
    const bobDepTx = await settler.connect(bob).depositNative({ value: bobDeposit });
    const bobDepRcpt = await bobDepTx.wait();
    const cutoffBlock = await ethers.provider.getBlock(bobDepRcpt!.blockNumber);

    // 2. Trader order creation, authentication, and ML-KEM-1024 sealing
    const buyOrder = await signOrderEIP712(
      {
        trader: alice.address,
        baseToken: ethers.ZeroAddress,
        quoteToken: quoteAddr,
        side: "BUY",
        amount: ethers.parseEther("10"),
        limitPrice: ethers.parseEther("20"),
        orderNonce: 1n,
        expiryBlock: BigInt(cutoffBlock!.number + 500),
        epochId: 1
      },
      alice,
      LOCAL_CHAIN_ID,
      settlerAddr
    );
    const sellOrder = await signOrderEIP712(
      {
        trader: bob.address,
        baseToken: ethers.ZeroAddress,
        quoteToken: quoteAddr,
        side: "SELL",
        amount: ethers.parseEther("10"),
        limitPrice: ethers.parseEther("20"),
        orderNonce: 1n,
        expiryBlock: BigInt(cutoffBlock!.number + 500),
        epochId: 1
      },
      bob,
      LOCAL_CHAIN_ID,
      settlerAddr
    );

    const seqKemCtx = createVerifiedKemContext({
      registryResponse: {
        found: true,
        key: {
          address: sequencer.address,
          algorithm_id: KEM_ALGORITHM_ML_KEM_1024,
          algorithm_name: "ML-KEM-1024",
          public_key: Buffer.from(kemKeypair.publicKey).toString("hex")
        }
      },
      expectedSequencerAddress: sequencer.address,
      contractKemKeyHash: kemKeyHash
    });
    const env1 = sealOrder(buyOrder, seqKemCtx, 1, LOCAL_CHAIN_ID, settlerAddr);
    const env2 = sealOrder(sellOrder, seqKemCtx, 1, LOCAL_CHAIN_ID, settlerAddr);
    const unsealedOrders = [
      unsealOrder(env1, kemKeypair.secretKey, { expectedSettlerAddress: settlerAddr }),
      unsealOrder(env2, kemKeypair.secretKey, { expectedSettlerAddress: settlerAddr })
    ];

    // 3. Production FBA Matching Engine & AccountLedger
    const ledger = new AccountLedger();
    ledger.credit(alice.address, quoteAddr, aliceDeposit);
    ledger.credit(bob.address, ethers.ZeroAddress, bobDeposit);

    const withdrawAmount = ethers.parseEther("10");
    const execResult = executeBatchFBA(
      1,
      1,
      unsealedOrders,
      ledger,
      [{ index: 0, recipient: alice.address, asset: ethers.ZeroAddress, amount: withdrawAmount }],
      LOCAL_CHAIN_ID,
      settlerAddr,
      cutoffBlock!.number,
      10n,
      feeVault.address,
      undefined,
      { blockNumber: cutoffBlock!.number, blockHash: cutoffBlock!.hash! }
    );
    expect(execResult.fills.length).to.equal(2);
    expect(ledger.getBalance(feeVault.address, quoteAddr)).to.be.greaterThan(0n);

    // 4. Sign batch commitment with real ML-DSA-87 (binding Batch #1 prevStateRoot=0x0 + cutoffBlock deposits) and settle on L1
    const batchSeq = new BatchSequencer(dsaKeypair, settlerAddr, LOCAL_CHAIN_ID);
    const commitmentHash = BatchSequencer.computeCommitmentHash(
      LOCAL_CHAIN_ID,
      settlerAddr,
      1,
      ethers.ZeroHash,
      execResult.newStateRoot,
      execResult.withdrawalRoot,
      execResult.dataHash,
      feeVault.address,
      cutoffBlock!.number,
      cutoffBlock!.hash!,
      execResult.postAccountCount ?? 0
    );
    const signature = batchSeq.signCommitment(commitmentHash);
    expect(ethers.getBytes(signature).length).to.equal(ML_DSA_87_SIGNATURE_LENGTH);

    const settleTx = await settler
      .connect(sequencer)
      .settleBatch(
        1n,
        ethers.ZeroHash,
        execResult.newStateRoot,
        execResult.withdrawalRoot,
        execResult.daPayload!,
        signature
      );
    const settleRcpt = await settleTx.wait();
    expect(settleRcpt!.status).to.equal(1);
    expect(await settler.latestBatchId()).to.equal(1n);
    expect(await settler.latestStateRoot()).to.equal(execResult.newStateRoot);

    // 5. Advance past 600s challengeWindow -> execute withdrawal -> verify replay protection
    await time.increase(601);
    const aliceBalBefore = await ethers.provider.getBalance(alice.address);
    const wdTx = await settler
      .connect(owner)
      .executeWithdrawal(1n, 0n, alice.address, ethers.ZeroAddress, withdrawAmount, []);
    await wdTx.wait();
    const aliceBalAfter = await ethers.provider.getBalance(alice.address);
    expect(aliceBalAfter - aliceBalBefore).to.equal(withdrawAmount);

    await expect(
      settler.connect(owner).executeWithdrawal(1n, 0n, alice.address, ethers.ZeroAddress, withdrawAmount, [])
    ).to.be.revertedWithCustomError(settler, "WithdrawalAlreadyProcessed");

    console.log(
      `    [Acceptance Stage 4] Normal Settler=${settlerAddr}, settleTx=${settleTx.hash}, wdTx=${wdTx.hash}`
    );
  });

  it("Stage 5, 6 & 7: Watchtower verifies honest batch, then auto-challenges challengeBatch() & challengeStateTransition() with crash recovery", async function () {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "oreveil-accept-wt-"));
    try {
      const [owner, sequencer, feeVault, refundAddr] = await ethers.getSigners();
      const challengerWallet = ethers.Wallet.createRandom(ethers.provider);
      await owner.sendTransaction({ to: challengerWallet.address, value: ethers.parseEther("5.0") });

      const dsaKeypair = BatchSequencer.generateKeypair(crypto.randomBytes(32));
      const kemKeypair = generateKemKeypair();
      await setupLocalPqcPrecompiles(dsaKeypair.publicKey);

      // --- Deployment A: Honest Batch #1 followed by Fraudulent Batch #2 (Reason 2 -> challengeBatch) ---
      const SettlerFactory = await ethers.getContractFactory("OreVeilSettler");
      const settlerA = (await SettlerFactory.deploy(owner.address)) as unknown as OreVeilSettler;
      await settlerA.waitForDeployment();
      const settlerAAddr = await settlerA.getAddress();
      await (await settlerA.connect(owner).setTimingParameters(600n, 3600n)).wait();
      await (await settlerA.connect(owner).setTrustedFeeVault(feeVault.address)).wait();
      await (await settlerA.connect(sequencer).registerSequencer(dsaKeypair.publicKey, ethers.keccak256(kemKeypair.publicKey), refundAddr.address, { value: REQUIRED_BOND_WEI })).wait();

      const daHonest = encodeBatchDA({
        version: 2,
        batchId: 1,
        epochId: 1,
        feeVault: feeVault.address,
        depositCutoffBlockNumber: 0,
        depositCutoffBlockHash: ethers.ZeroHash,
        postAccountCount: 0,
        markets: [],
        withdrawals: []
      });
      const batchSeqA = new BatchSequencer(dsaKeypair, settlerAAddr, LOCAL_CHAIN_ID);
      const sig1 = batchSeqA.signCommitment(
        BatchSequencer.computeCommitmentHash(
          LOCAL_CHAIN_ID,
          settlerAAddr,
          1,
          ethers.ZeroHash,
          ethers.ZeroHash,
          ethers.ZeroHash,
          computeCanonicalDataHash(daHonest),
          feeVault.address,
          0,
          ethers.ZeroHash,
          0
        )
      );
      const rcpt1 = await (await settlerA.connect(sequencer).settleBatch(1, ethers.ZeroHash, ethers.ZeroHash, ethers.ZeroHash, daHonest, sig1)).wait();

      const eventsA: ChallengeLifecycleEvent[] = [];
      const wtA = new OreVeilWatchtower({
        provider: ethers.provider,
        settlerAddress: settlerAAddr,
        contractVersion: "V2_ACTIVE",
        chainId: LOCAL_CHAIN_ID,
        feeVault: feeVault.address,
        dbPath: path.join(tmpDir, "wtA.db"),
        insecureTestOnlyDisableCometBft: true,
        requireCometBft: false,
        insecureTestOnlyDisableMpt: true,
        requireMptVerification: false,
        autoChallengeEnabled: true,
        challengerSigner: challengerWallet,
        expectedSettlerAddress: settlerAAddr,
        onChallengeEvent: (e) => eventsA.push(e)
      });

      const replayHonest = wtA.processBatchWithDeposits({
        batchEvent: {
          batchId: 1,
          prevStateRoot: ethers.ZeroHash,
          newStateRoot: ethers.ZeroHash,
          withdrawalRoot: ethers.ZeroHash,
          dataHash: computeCanonicalDataHash(daHonest),
          blockNumber: rcpt1!.blockNumber,
          transactionHash: rcpt1!.hash,
          logIndex: 0
        },
        daPayload: daHonest,
        prevCutoffBlock: 0,
        depositCutoffBlock: 0
      });
      expect(replayHonest.success).to.be.true;
      expect(wtA.integrityStatus).to.equal("HEALTHY_AND_VERIFIED");

      // Advance past Batch #1 window, submit fraudulent Batch #2 (Reason 2: market conservation violation)
      await time.increase(601);
      const daFraud2 = encodeBatchDA({
        version: 2,
        batchId: 2,
        epochId: 2,
        feeVault: feeVault.address,
        depositCutoffBlockNumber: 0,
        depositCutoffBlockHash: ethers.ZeroHash,
        postAccountCount: 0,
        markets: [
          {
            baseToken: ethers.ZeroAddress,
            quoteToken: ethers.getAddress("0x000000000000000000000000000000000000aaaa"),
            clearingPrice: ethers.parseEther("10"),
            totalVolume: 10n,
            fills: [
              { orderNonce: 1n, trader: owner.address, orderId: ethers.keccak256(ethers.toUtf8Bytes("b")), side: "BUY", baseAmountFilled: 10n, quoteAmountFilled: 100n, feeAmount: 0n },
              { orderNonce: 1n, trader: refundAddr.address, orderId: ethers.keccak256(ethers.toUtf8Bytes("s")), side: "SELL", baseAmountFilled: 10n, quoteAmountFilled: 80n, feeAmount: 1n }
            ]
          }
        ],
        withdrawals: []
      });
      const sig2 = batchSeqA.signCommitment(
        BatchSequencer.computeCommitmentHash(
          LOCAL_CHAIN_ID,
          settlerAAddr,
          2,
          ethers.ZeroHash,
          ethers.ZeroHash,
          ethers.ZeroHash,
          computeCanonicalDataHash(daFraud2),
          feeVault.address,
          0,
          ethers.ZeroHash,
          0
        )
      );
      const rcpt2 = await (await settlerA.connect(sequencer).settleBatch(2, ethers.ZeroHash, ethers.ZeroHash, ethers.ZeroHash, daFraud2, sig2)).wait();

      const replayFraud2 = wtA.processBatchWithDeposits({
        batchEvent: {
          batchId: 2,
          prevStateRoot: ethers.ZeroHash,
          newStateRoot: ethers.ZeroHash,
          withdrawalRoot: ethers.ZeroHash,
          dataHash: computeCanonicalDataHash(daFraud2),
          blockNumber: rcpt2!.blockNumber,
          transactionHash: rcpt2!.hash,
          logIndex: 0
        },
        daPayload: daFraud2,
        prevCutoffBlock: 0,
        depositCutoffBlock: 0
      });
      expect(replayFraud2.success).to.be.false;

      const chResA = await wtA.evaluateAndSubmitChallenges();
      expect(chResA).to.have.lengthOf(1);
      expect(chResA[0].status).to.equal("CONFIRMED");
      expect(chResA[0].method).to.equal("challengeBatch");
      expect(chResA[0].reasonCode).to.equal(2);
      expect(chResA[0].challengerRewardWei).to.equal(ethers.parseEther("5.0"));
      expect(chResA[0].burnedWei).to.equal(ethers.parseEther("5.0"));
      expect(Number(await settlerA.sequencerStatus())).to.equal(4); // HALTED
      expect(await settlerA.batchChallenged(2)).to.be.true;
      expect(eventsA.map((e) => e.stage)).to.include.members([
        "FRAUD_DETECTED",
        "PROOF_PREPARATION_STARTED",
        "PROOF_VALIDATION_PASSED",
        "CHALLENGE_TX_SIGNED_OUTBOX",
        "CHALLENGE_TX_BROADCAST_PENDING",
        "CHALLENGE_TX_CONFIRMED"
      ]);
      wtA.close();

      // --- Deployment B: Fraudulent Batch #1 (Reason 6 -> challengeStateTransition) + SIGNED_OUTBOX crash & deterministic recovery ---
      const settlerB = (await SettlerFactory.deploy(owner.address)) as unknown as OreVeilSettler;
      await settlerB.waitForDeployment();
      const settlerBAddr = await settlerB.getAddress();
      await (await settlerB.connect(owner).setTimingParameters(600n, 3600n)).wait();
      await (await settlerB.connect(owner).setTrustedFeeVault(feeVault.address)).wait();
      await (await settlerB.connect(sequencer).registerSequencer(dsaKeypair.publicKey, ethers.keccak256(kemKeypair.publicKey), refundAddr.address, { value: REQUIRED_BOND_WEI })).wait();

      const daFraudB = encodeBatchDA({
        version: 2,
        batchId: 1,
        epochId: 1,
        feeVault: feeVault.address,
        depositCutoffBlockNumber: 0,
        depositCutoffBlockHash: ethers.ZeroHash,
        postAccountCount: 1, // Mismatches 0 accounts -> Reason 6
        markets: [],
        withdrawals: []
      });
      const forgedRootB = ethers.keccak256(ethers.toUtf8Bytes("forged-accept-b"));
      const batchSeqB = new BatchSequencer(dsaKeypair, settlerBAddr, LOCAL_CHAIN_ID);
      const sigB = batchSeqB.signCommitment(
        BatchSequencer.computeCommitmentHash(
          LOCAL_CHAIN_ID,
          settlerBAddr,
          1,
          ethers.ZeroHash,
          forgedRootB,
          ethers.ZeroHash,
          computeCanonicalDataHash(daFraudB),
          feeVault.address,
          0,
          ethers.ZeroHash,
          1
        )
      );
      const rcptB = await (await settlerB.connect(sequencer).settleBatch(1, ethers.ZeroHash, forgedRootB, ethers.ZeroHash, daFraudB, sigB)).wait();

      const dbB = path.join(tmpDir, "wtB.db");
      const crashProv = new Proxy(ethers.provider, {
        get(target, prop, receiver) {
          if (prop === "broadcastTransaction") {
            return async () => {
              throw new Error("SIMULATED_CRASH_BEFORE_BROADCAST");
            };
          }
          const val = Reflect.get(target, prop, receiver);
          return typeof val === "function" ? val.bind(target) : val;
        }
      });

      const wtB1 = new OreVeilWatchtower({
        provider: crashProv,
        settlerAddress: settlerBAddr,
        contractVersion: "V2_ACTIVE",
        chainId: LOCAL_CHAIN_ID,
        feeVault: feeVault.address,
        dbPath: dbB,
        insecureTestOnlyDisableCometBft: true,
        requireCometBft: false,
        insecureTestOnlyDisableMpt: true,
        requireMptVerification: false,
        autoChallengeEnabled: true,
        challengeMaxRetries: 0,
        challengerSigner: challengerWallet.connect(crashProv)
      });
      wtB1.processBatchWithDeposits({
        batchEvent: {
          batchId: 1,
          prevStateRoot: ethers.ZeroHash,
          newStateRoot: forgedRootB,
          withdrawalRoot: ethers.ZeroHash,
          dataHash: computeCanonicalDataHash(daFraudB),
          blockNumber: rcptB!.blockNumber,
          transactionHash: rcptB!.hash,
          logIndex: 0
        },
        daPayload: daFraudB,
        prevCutoffBlock: 0,
        depositCutoffBlock: 0
      });
      const rB1 = await wtB1.evaluateAndSubmitChallenges();
      expect(rB1[0].status).to.equal("SIGNED_OUTBOX");
      const persistedHashB = wtB1.getChallengeSubmission(1)?.txHash;
      wtB1.close();

      // Restart Watchtower B: deterministically reconstructs identical txHash, broadcasts & confirms challengeStateTransition
      const wtB2 = new OreVeilWatchtower({
        provider: ethers.provider,
        settlerAddress: settlerBAddr,
        contractVersion: "V2_ACTIVE",
        chainId: LOCAL_CHAIN_ID,
        feeVault: feeVault.address,
        dbPath: dbB,
        insecureTestOnlyDisableCometBft: true,
        requireCometBft: false,
        insecureTestOnlyDisableMpt: true,
        requireMptVerification: false,
        autoChallengeEnabled: true,
        challengerSigner: challengerWallet
      });
      const rB2 = await wtB2.evaluateAndSubmitChallenges();
      expect(rB2).to.have.lengthOf(1);
      expect(rB2[0].status).to.equal("CONFIRMED");
      expect(rB2[0].method).to.equal("challengeStateTransition");
      expect(rB2[0].reasonCode).to.equal(6);
      expect(rB2[0].txHash).to.equal(persistedHashB);
      expect(Number(await settlerB.sequencerStatus())).to.equal(4); // HALTED
      wtB2.close();

      console.log(
        `    [Acceptance Stage 6/7] FraudA Settler=${settlerAAddr} challengeBatchTx=${chResA[0].txHash}; FraudB Settler=${settlerBAddr} challengeStateTx=${rB2[0].txHash}`
      );
    } finally {
      try {
        fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
      } catch {
        // Ignore transient Windows SQLite WAL handle release delay
      }
    }
  });
});
