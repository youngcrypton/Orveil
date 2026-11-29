import { expect } from "chai";
import { ethers } from "hardhat";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import * as crypto from "crypto";
import { time } from "@nomicfoundation/hardhat-network-helpers";
import { pqKeyFromSeed } from "@qorechain/qoresign";
import { generateKemKeypair, OrderSide } from "../../client/orderClient";
import { AccountLedger, registerTokenDecimals } from "../../sequencer/matchingEngine";
import { BatchSequencer } from "../../sequencer/batchSequencer";
import { OffchainRollupPipeline } from "../../scripts/lib/offchainPipeline";
import { WithdrawalTree } from "../../scripts/lib/withdrawalTreePipeline";
import { runV2CustodyLifecycle } from "../../scripts/live-v2-lifecycle";
import { OreVeilWatchtower } from "../../watchtower/watcher";
import { OreVeilSettler, MockERC20, MockPQCStatus, MockPQCVerifier } from "../../typechain-types";

const PQC_VERIFIER_PRECOMPILE = "0x0000000000000000000000000000000000000a01";
const PQC_STATUS_PRECOMPILE = "0x0000000000000000000000000000000000000a02";
const LOCAL_CHAIN_ID = 31337;

async function setupLocalPqcPrecompiles(sequencerPubKey: Uint8Array): Promise<void> {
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
}

describe("Stage 1 V2 End-to-End Integration (Local Hardhat)", function () {
  this.timeout(90000);

  it("executes Deposit -> OffchainRollupPipeline (feeVault + depositCutoff + ML-KEM-1024 + ML-DSA-87) -> 600s wait -> V2 Withdrawal -> Watchtower SQLite audit", async function () {
    const [owner, sequencer, feeVault, refundAddr, traderB, traderA] = await ethers.getSigners();
    const dsaKeypair = BatchSequencer.generateKeypair(crypto.randomBytes(32));
    const kemKeypair = generateKemKeypair();
    const kemKeyHash = ethers.keccak256(kemKeypair.publicKey);

    await setupLocalPqcPrecompiles(dsaKeypair.publicKey);

    const SettlerFactory = await ethers.getContractFactory("OreVeilSettler");
    const settler = (await SettlerFactory.deploy(owner.address)) as unknown as OreVeilSettler;
    await settler.waitForDeployment();
    const settlerAddress = await settler.getAddress();

    await settler.connect(owner).setTimingParameters(600, 3600);
    await settler.connect(owner).setTrustedFeeVault(feeVault.address);
    await settler.connect(sequencer).registerSequencer(
      dsaKeypair.publicKey,
      kemKeyHash,
      refundAddr.address,
      { value: ethers.parseEther("10.0") }
    );

    const deployBlock = await ethers.provider.getBlockNumber();

    // 1. Real L1 Deposits (Native QOR from traderB + MockERC20 from traderA)
    const depositAmount = ethers.parseEther("2.0");
    await (
      await settler.connect(traderB).depositNative({
        value: depositAmount
      })
    ).wait();

    const MockERC20Factory = await ethers.getContractFactory("MockERC20");
    const quoteErc20 = (await MockERC20Factory.deploy("Fake USD", "fUSD")) as unknown as MockERC20;
    await quoteErc20.waitForDeployment();
    const quoteToken = await quoteErc20.getAddress();
    await settler.connect(owner).setSupportedToken(quoteToken, true);
    const quoteDeposit = ethers.parseEther("10000");
    await quoteErc20.connect(owner).transfer(traderA.address, quoteDeposit);
    await quoteErc20.connect(traderA).approve(settlerAddress, quoteDeposit);
    await settler.connect(traderA).depositERC20(quoteToken, quoteDeposit);

    // 2. OffchainRollupPipeline with feeVault + depositCutoff + ML-DSA-87 trader auth
    const baseToken = ethers.ZeroAddress;
    registerTokenDecimals(baseToken, 18);
    registerTokenDecimals(quoteToken, 18);

    const ledger = new AccountLedger();

    const pipeline = new OffchainRollupPipeline({
      chainId: LOCAL_CHAIN_ID,
      settlerAddress,
      dsaKeypair,
      kemKeypair,
      initialLedger: ledger
    });

    const aliceDsa = pqKeyFromSeed(crypto.randomBytes(32));
    const bobDsa = pqKeyFromSeed(crypto.randomBytes(32));
    const traderDsaKeypairs = new Map([
      [traderA.address.toLowerCase(), aliceDsa],
      [traderB.address.toLowerCase(), bobDsa]
    ]);

    const cutoffBlkNum = await ethers.provider.getBlockNumber();
    const cutoffBlk = await ethers.provider.getBlock(cutoffBlkNum);
    const withdrawalAmount = ethers.parseEther("0.5");

    const batchRes = await pipeline.processBatch({
      batchId: 1,
      epochId: 1,
      chainId: LOCAL_CHAIN_ID,
      settlerAddress,
      provider: ethers.provider,
      feeVault: feeVault.address,
      depositCutoff: { blockNumber: cutoffBlkNum, blockHash: cutoffBlk!.hash! },
      orderAuthMode: "mldsa",
      traderDsaKeypairs,
      deposits: [
        { trader: traderB.address, asset: baseToken, amount: depositAmount },
        { trader: traderA.address, asset: quoteToken, amount: quoteDeposit }
      ],
      baseToken,
      quoteToken,
      orders: [
        {
          trader: traderA.address,
          baseToken,
          quoteToken,
          side: "BUY" as OrderSide,
          amount: ethers.parseEther("1.0"),
          limitPrice: 2_500_000_000n,
          nonce: 1,
          expiryBlock: cutoffBlkNum + 1000
        },
        {
          trader: traderB.address,
          baseToken,
          quoteToken,
          side: "SELL" as OrderSide,
          amount: ethers.parseEther("1.0"),
          limitPrice: 2_500_000_000n,
          nonce: 1,
          expiryBlock: cutoffBlkNum + 1000
        }
      ],
      withdrawals: [
        {
          index: 0,
          recipient: traderB.address,
          asset: baseToken,
          amount: withdrawalAmount
        }
      ],
      dryRun: false
    });

    expect(batchRes.verifiedLocally).to.be.true;
    expect(batchRes.commitmentPayload.daPayload).to.be.a("string");

    // 3. Settle Batch #1 on-chain
    await (
      await settler.connect(sequencer).settleBatch(
        1,
        batchRes.commitmentPayload.prevStateRoot,
        batchRes.commitmentPayload.newStateRoot,
        batchRes.commitmentPayload.withdrawalRoot,
        batchRes.commitmentPayload.daPayload!,
        batchRes.commitmentPayload.signature
      )
    ).wait();

    expect(await settler.latestBatchId()).to.equal(1n);
    expect(await settler.latestStateRoot()).to.equal(batchRes.commitmentPayload.newStateRoot);

    // 4. Verify ChallengeWindowActive revert before 600s, then advance +601s and execute V2 withdrawal
    const tree = new WithdrawalTree(
      [
        {
          withdrawalIndex: 0,
          recipient: traderB.address,
          asset: baseToken,
          amount: withdrawalAmount
        }
      ],
      LOCAL_CHAIN_ID,
      settlerAddress,
      1
    );
    const proof = tree.getProof(0);

    let earlyReverted = false;
    try {
      await settler.executeWithdrawal.staticCall(
        1,
        0,
        traderB.address,
        baseToken,
        withdrawalAmount,
        proof
      );
    } catch {
      earlyReverted = true;
    }
    expect(earlyReverted).to.be.true;

    await time.increase(601);

    const balBefore = await ethers.provider.getBalance(traderB.address);
    const wTx = await settler.connect(owner).executeWithdrawal(
      1,
      0,
      traderB.address,
      baseToken,
      withdrawalAmount,
      proof
    );
    const wReceipt = await wTx.wait();
    expect(wReceipt?.status).to.equal(1);
    const balAfter = await ethers.provider.getBalance(traderB.address);
    expect(balAfter - balBefore).to.equal(withdrawalAmount);

    // Replay protection check
    let replayReverted = false;
    try {
      await settler.executeWithdrawal.staticCall(
        1,
        0,
        traderB.address,
        baseToken,
        withdrawalAmount,
        proof
      );
    } catch {
      replayReverted = true;
    }
    expect(replayReverted).to.be.true;

    // 5. Watchtower Option-B independent SQLite audit
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "oreveil-v2-e2e-"));
    const dbPath = path.join(tmpDir, "watchtower.db");
    const watchtower = new OreVeilWatchtower({
      provider: ethers.provider,
      settlerAddress,
      contractVersion: "V2_ACTIVE",
      chainId: LOCAL_CHAIN_ID,
      startBlock: deployBlock,
      dbPath,
      feeVault: feeVault.address,
      sequencerBondWei: ethers.parseEther("10.0"),
      requireCometBft: false,
      insecureTestOnlyDisableCometBft: true,
      requireMptVerification: false,
      insecureTestOnlyDisableMpt: true
    });

    try {
      await watchtower.syncAndVerifyFromChain();
      const report = await watchtower.getWatchtowerReport();
      expect(report.totalBatchesProcessed).to.equal(1);
      expect(report.integrityStatus).to.equal("HEALTHY_AND_VERIFIED");
      expect(watchtower.verifyBatchContinuity().valid).to.be.true;
    } finally {
      watchtower.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("runV2CustodyLifecycle (deposit -> settle -> +601s -> withdraw) passes Watchtower HEALTHY_AND_VERIFIED", async function () {
    const [owner, sequencer, feeVault, refundAddr] = await ethers.getSigners();
    const dsaKeypair = BatchSequencer.generateKeypair(crypto.randomBytes(32));
    const kemKeypair = generateKemKeypair();
    const kemKeyHash = ethers.keccak256(kemKeypair.publicKey);

    await setupLocalPqcPrecompiles(dsaKeypair.publicKey);

    const SettlerFactory = await ethers.getContractFactory("OreVeilSettler");
    const settler = (await SettlerFactory.deploy(owner.address)) as unknown as OreVeilSettler;
    await settler.waitForDeployment();
    const settlerAddress = await settler.getAddress();

    await settler.connect(owner).setTimingParameters(600, 3600);
    await settler.connect(owner).setTrustedFeeVault(feeVault.address);
    await settler.connect(sequencer).registerSequencer(
      dsaKeypair.publicKey,
      kemKeyHash,
      refundAddr.address,
      { value: ethers.parseEther("10.0") }
    );
    const deployBlock = await ethers.provider.getBlockNumber();

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "oreveil-v2-lifecycle-"));
    const dsaPath = path.join(tmpDir, "dsa.json");
    const kemPath = path.join(tmpDir, "kem.json");
    const proofPath = path.join(tmpDir, "proof.json");
    const dbPath = path.join(tmpDir, "wt.db");

    fs.writeFileSync(
      dsaPath,
      JSON.stringify({
        publicKey: ethers.hexlify(dsaKeypair.publicKey),
        secretKey: ethers.hexlify(dsaKeypair.secretKey)
      })
    );
    fs.writeFileSync(
      kemPath,
      JSON.stringify({
        publicKey: ethers.hexlify(kemKeypair.publicKey),
        secretKey: ethers.hexlify(kemKeypair.secretKey)
      })
    );

    try {
      // Dry-run step works before deposit
      const dryRes = await runV2CustodyLifecycle({
        provider: ethers.provider,
        signer: sequencer,
        settlerAddress,
        chainId: LOCAL_CHAIN_ID,
        broadcast: false,
        step: "all",
        dsaKeyPath: dsaPath,
        kemKeyPath: kemPath,
        skipEvmWindowCheck: true,
        silent: true
      });
      expect(dryRes.mode).to.equal("DRY_RUN");

      // Step-by-step custody-backed execution (note: vaultIngress/merkleWithdrawalEgress check chainId 9800;
      // here we test runV2CustodyLifecycle directly on chainId 31337 with depositNative + settleBatch)
      await (await settler.connect(sequencer).depositNative({ value: ethers.parseEther("0.02") })).wait();
      await ethers.provider.send("evm_mine", []);

      const settleRes = await runV2CustodyLifecycle({
        provider: ethers.provider,
        signer: sequencer,
        settlerAddress,
        chainId: LOCAL_CHAIN_ID,
        broadcast: true,
        step: "settle",
        dsaKeyPath: dsaPath,
        kemKeyPath: kemPath,
        proofOutPath: proofPath,
        skipEvmWindowCheck: true,
        silent: true
      });
      expect(settleRes.settleTxHash).to.match(/^0x[0-9a-fA-F]{64}$/);
      expect(await settler.latestBatchId()).to.equal(1n);

      await time.increase(601);
      const art = settleRes.artifact!;
      await (
        await settler.connect(sequencer).executeWithdrawal(
          art.batchId,
          art.withdrawalIndex,
          art.recipient,
          art.asset,
          BigInt(art.amountWei),
          art.merkleProof
        )
      ).wait();

      const watchtower = new OreVeilWatchtower({
        provider: ethers.provider,
        settlerAddress,
        contractVersion: "V2_ACTIVE",
        chainId: LOCAL_CHAIN_ID,
        startBlock: deployBlock,
        dbPath,
        feeVault: feeVault.address,
        sequencerBondWei: ethers.parseEther("10.0"),
        requireCometBft: false,
        insecureTestOnlyDisableCometBft: true,
        requireMptVerification: false,
        insecureTestOnlyDisableMpt: true
      });
      await watchtower.syncAndVerifyFromChain();
      const report = await watchtower.getWatchtowerReport();
      expect(report.totalBatchesProcessed).to.equal(1);
      expect(report.integrityStatus).to.equal("HEALTHY_AND_VERIFIED");
      watchtower.close();
    } finally {
      try {
        fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
      } catch {
        // ignore Windows handle lag
      }
    }
  });
});
