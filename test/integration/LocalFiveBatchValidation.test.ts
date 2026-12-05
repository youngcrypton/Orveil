import { expect } from "chai";
import { ethers } from "hardhat";
import * as crypto from "crypto";
import { time } from "@nomicfoundation/hardhat-network-helpers";
import { pqKeyFromSeed } from "@qorechain/qoresign";
import { generateKemKeypair, OrderSide } from "../../client/orderClient";
import { BatchSequencer } from "../../sequencer/batchSequencer";
import { decodeBatchDA } from "../../sequencer/batchEncoding";
import { OffchainRollupPipeline } from "../../scripts/lib/offchainPipeline";
import { WithdrawalTree } from "../../scripts/lib/withdrawalTreePipeline";
import {
  PortableSettlementReceipt,
  verifySettlementReceiptOffline
} from "../../scripts/lib/settlementReceipt";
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

describe("Stage 7.7 Part A: Complete Local Five-Batch Validation (Batches 1-5)", function () {
  this.timeout(120000);

  it("executes Batches 1-5 sequentially on real OreVeilSettler with FBA trades, deposits, withdrawal proof, Watchtower replay, challenge window, and duplicate protection", async function () {
    const [owner, sequencer, feeVault, refundAddr, traderB, traderA] = await ethers.getSigners();
    const dsaKeypair = BatchSequencer.generateKeypair(crypto.randomBytes(32));
    const kemKeypair = generateKemKeypair();
    const kemKeyHash = ethers.keccak256(kemKeypair.publicKey);
    const pubKeyHash = ethers.keccak256(dsaKeypair.publicKey);

    await setupLocalPqcPrecompiles(dsaKeypair.publicKey);

    const SettlerFactory = await ethers.getContractFactory("OreVeilSettler");
    const settler = (await SettlerFactory.deploy(owner.address)) as unknown as OreVeilSettler;
    await settler.waitForDeployment();
    const settlerAddress = await settler.getAddress();

    const challengeWindowSec = 600;
    await settler.connect(owner).setTimingParameters(challengeWindowSec, 3600);
    await settler.connect(owner).setTrustedFeeVault(feeVault.address);
    await settler.connect(sequencer).registerSequencer(
      dsaKeypair.publicKey,
      kemKeyHash,
      refundAddr.address,
      { value: ethers.parseEther("10.0") }
    );
    const deployBlock = await ethers.provider.getBlockNumber();

    const MockERC20Factory = await ethers.getContractFactory("MockERC20");
    const quoteErc20 = (await MockERC20Factory.deploy("Fake USD", "fUSD")) as unknown as MockERC20;
    await quoteErc20.waitForDeployment();
    const quoteToken = await quoteErc20.getAddress();
    await settler.connect(owner).setSupportedToken(quoteToken, true);

    const baseToken = ethers.ZeroAddress;
    const tokenDecimals = new Map<string, number>([
      [baseToken.toLowerCase(), 18],
      [quoteToken.toLowerCase(), 18]
    ]);

    const traderBKey = pqKeyFromSeed(crypto.randomBytes(32));
    const traderAKey = pqKeyFromSeed(crypto.randomBytes(32));
    const traderDsaKeys = new Map<string, { publicKey: Uint8Array; secretKey: Uint8Array }>([
      [traderB.address.toLowerCase(), traderBKey],
      [traderA.address.toLowerCase(), traderAKey]
    ]);

    const pipeline = new OffchainRollupPipeline({
      chainId: LOCAL_CHAIN_ID,
      settlerAddress,
      dsaKeypair,
      kemKeypair
    });

    const wt = new OreVeilWatchtower({
      provider: ethers.provider as any,
      settlerAddress,
      contractVersion: "V2_ACTIVE",
      chainId: LOCAL_CHAIN_ID,
      startBlock: deployBlock,
      dbPath: ":memory:",
      feeVault: feeVault.address,
      requireCometBft: false,
      insecureTestOnlyDisableCometBft: true,
      requireMptVerification: false,
      insecureTestOnlyDisableMpt: true
    });

    const reportRows: Array<{
      batchId: number;
      prevStateRoot: string;
      newStateRoot: string;
      withdrawalRoot: string;
      dataHash: string;
      daBytes: number;
      settleTxHash: string;
      traderBNative: string;
      traderAFusd: string;
      receiptValid: boolean;
    }> = [];

    let totalDepositedNative = 0n;
    let totalDepositedQuote = 0n;
    let totalExecutedWdNative = 0n;
    let totalExecutedWdQuote = 0n;
    let pendingWdNative = 0n;
    let pendingWdQuote = 0n;

    const sumPipelineAsset = (assetAddr: string): bigint => {
      const targetSuffix = `:${assetAddr.toLowerCase()}`;
      let total = 0n;
      for (const [k, bal] of pipeline.ledger.getBalancesSnapshot().entries()) {
        if (k.endsWith(targetSuffix)) {
          total += bal;
        }
      }
      return total;
    };

    const assertMultiAssetAccountingInvariants = async (label: string): Promise<void> => {
      const settlerNativeBal = await ethers.provider.getBalance(settlerAddress);
      const settlerQuoteBal = await quoteErc20.balanceOf(settlerAddress);
      const contractNativeLiab = await settler.totalUserLiabilitiesNative();
      const contractQuoteLiab = await settler.totalUserLiabilitiesToken(quoteToken);
      const contractBond = await settler.sequencerBond();
      const expectedBond = await settler.REQUIRED_BOND();

      // 1-2. L1 contract liabilities track cumulative deposits minus executed L1 withdrawals
      expect(contractNativeLiab, `${label}: native liabilities != deposits - executed withdrawals`).to.equal(
        totalDepositedNative - totalExecutedWdNative
      );
      expect(contractQuoteLiab, `${label}: ERC20 liabilities != deposits - executed withdrawals`).to.equal(
        totalDepositedQuote - totalExecutedWdQuote
      );

      // 3-4. L1 physical balances reconcile exactly with sequencer bond + user liabilities
      expect(contractBond, `${label}: sequencerBond != REQUIRED_BOND`).to.equal(expectedBond);
      expect(settlerNativeBal, `${label}: native balance != liabilities + bond`).to.equal(
        contractNativeLiab + contractBond
      );
      expect(settlerQuoteBal, `${label}: ERC20 balance != ERC20 liabilities`).to.equal(contractQuoteLiab);

      // 5-6. Off-chain AccountLedger sums (with feeVault inside ledger, never double-counted) + pending withdrawals == L1 liabilities
      const ledgerNativeTotal = sumPipelineAsset(baseToken);
      const ledgerQuoteTotal = sumPipelineAsset(quoteToken);
      const explicitNativeSum =
        pipeline.ledger.getBalance(traderA.address, baseToken) +
        pipeline.ledger.getBalance(traderB.address, baseToken) +
        pipeline.ledger.getBalance(feeVault.address, baseToken);
      const explicitQuoteSum =
        pipeline.ledger.getBalance(traderA.address, quoteToken) +
        pipeline.ledger.getBalance(traderB.address, quoteToken) +
        pipeline.ledger.getBalance(feeVault.address, quoteToken);
      expect(ledgerNativeTotal, `${label}: unexpected extra native accounts`).to.equal(explicitNativeSum);
      expect(ledgerQuoteTotal, `${label}: unexpected extra ERC20 accounts`).to.equal(explicitQuoteSum);

      expect(ledgerNativeTotal + pendingWdNative, `${label}: off-chain native + pending != L1 liabilities`).to.equal(
        contractNativeLiab
      );
      expect(ledgerQuoteTotal + pendingWdQuote, `${label}: off-chain quote + pending != L1 liabilities`).to.equal(
        contractQuoteLiab
      );

      // 7. Watchtower independent SQLite ledger matches off-chain AccountLedger per account & asset
      for (const [kind, addr] of [
        ["TRADER", traderA.address],
        ["TRADER", traderB.address],
        ["FEE_VAULT", feeVault.address]
      ] as const) {
        for (const asset of [baseToken, quoteToken]) {
          expect(
            wt.getIndependentBalance(kind, addr, asset),
            `${label}: Watchtower mismatch for ${kind} ${addr} asset ${asset}`
          ).to.equal(pipeline.ledger.getBalance(addr, asset));
        }
      }
    };

    let prevCutoffBlock = deployBlock - 1;
    const settleAndVerify = async (params: {
      batchId: number;
      deposits: Array<{ trader: string; asset: string; amount: bigint }>;
      orders: any[];
      withdrawals: Array<{ index: number; recipient: string; asset: string; amount: bigint }>;
      skipPrematureRevertCheck?: boolean;
    }) => {
      if (params.batchId > 1 && !params.skipPrematureRevertCheck) {
        // Prove challenge window blocks premature settlement
        const bPrev = await pipeline.processBatch({
          batchId: params.batchId,
          epochId: params.batchId,
          chainId: LOCAL_CHAIN_ID,
          settlerAddress,
          currentL1BlockNumber: await ethers.provider.getBlockNumber(),
          tokenDecimals,
          feeVault: feeVault.address,
          depositCutoff: {
            blockNumber: await ethers.provider.getBlockNumber(),
            blockHash: (await ethers.provider.getBlock("latest"))!.hash!
          },
          orderAuthMode: "mldsa",
          requirePqOrderAuth: true,
          traderDsaKeypairs: traderDsaKeys,
          deposits: params.deposits,
          baseToken,
          quoteToken,
          orders: params.orders,
          withdrawals: params.withdrawals,
          dryRun: true
        });
        await expect(
          settler.connect(sequencer).settleBatch(
            params.batchId,
            bPrev.executionResult.prevStateRoot,
            bPrev.executionResult.newStateRoot,
            bPrev.executionResult.withdrawalRoot,
            bPrev.commitmentPayload.daPayload!,
            bPrev.commitmentPayload.signature
          )
        ).to.be.revertedWithCustomError(settler, "ChallengeWindowActive");
        await time.increase(challengeWindowSec + 1);
      }

      const cutoffBlock = await ethers.provider.getBlockNumber();
      const cutoffHash = (await ethers.provider.getBlock(cutoffBlock))!.hash!;
      const res = await pipeline.processBatch({
        batchId: params.batchId,
        epochId: params.batchId,
        chainId: LOCAL_CHAIN_ID,
        settlerAddress,
        currentL1BlockNumber: cutoffBlock,
        tokenDecimals,
        feeVault: feeVault.address,
        depositCutoff: { blockNumber: cutoffBlock, blockHash: cutoffHash },
        orderAuthMode: "mldsa",
        requirePqOrderAuth: true,
        traderDsaKeypairs: traderDsaKeys,
        deposits: params.deposits,
        baseToken,
        quoteToken,
        orders: params.orders,
        withdrawals: params.withdrawals
      });

      const exec = res.executionResult;
      const commit = res.commitmentPayload;
      expect(
        pipeline.sequencer.verifySignatureLocally(
          commit.commitmentHash,
          commit.signature,
          dsaKeypair.publicKey
        )
      ).to.be.true;

      const tx = await settler.connect(sequencer).settleBatch(
        params.batchId,
        exec.prevStateRoot,
        exec.newStateRoot,
        exec.withdrawalRoot,
        commit.daPayload!,
        commit.signature
      );
      const rcpt = await tx.wait();
      expect(rcpt!.status).to.equal(1);

      expect(Number(await settler.latestBatchId())).to.equal(params.batchId);
      expect((await settler.latestStateRoot()).toLowerCase()).to.equal(
        exec.newStateRoot.toLowerCase()
      );
      expect((await settler.batchStateRoots(params.batchId)).toLowerCase()).to.equal(
        exec.newStateRoot.toLowerCase()
      );
      expect((await settler.batchWithdrawalRoots(params.batchId)).toLowerCase()).to.equal(
        exec.withdrawalRoot.toLowerCase()
      );
      expect((await settler.batchDataHashes(params.batchId)).toLowerCase()).to.equal(
        exec.dataHash.toLowerCase()
      );

      const daBytes = ethers.getBytes(commit.daPayload!);
      const decodedDa = decodeBatchDA(daBytes);
      const receiptObj: PortableSettlementReceipt = {
        schemaVersion: "oreveil-settlement-receipt-v1",
        network: "hardhat-local",
        chainId: LOCAL_CHAIN_ID,
        settlerAddress,
        batchId: params.batchId,
        settleTxHash: rcpt!.hash,
        l1BlockNumber: rcpt!.blockNumber,
        l1BlockHash: rcpt!.blockHash,
        prevStateRoot: exec.prevStateRoot,
        newStateRoot: exec.newStateRoot,
        withdrawalRoot: exec.withdrawalRoot,
        dataHash: exec.dataHash,
        daPayload: commit.daPayload!,
        mlDsaSignature: commit.signature,
        sequencerAddress: sequencer.address,
        sequencerPublicKey: ethers.hexlify(dsaKeypair.publicKey),
        sequencerPublicKeyHash: pubKeyHash,
        feeVault: feeVault.address,
        depositCutoffBlockNumber: cutoffBlock,
        depositCutoffBlockHash: cutoffHash,
        postAccountCount: decodedDa.postAccountCount ?? 0,
        challengeWindowSeconds: challengeWindowSec,
        generatedAt: new Date().toISOString()
      };
      const receiptCheck = verifySettlementReceiptOffline(receiptObj);
      expect(receiptCheck.valid).to.be.true;

      await wt.syncAndVerifyFromChain(wt.getNextForwardScanBlock(), rcpt!.blockNumber);
      const wtReport = await wt.getWatchtowerReport();
      expect(wtReport.integrityStatus).to.equal("HEALTHY_AND_VERIFIED");
      expect(wtReport.totalBatchesProcessed).to.equal(params.batchId);
      expect(wtReport.latestVerifiedBatchId).to.equal(params.batchId);
      expect(wtReport.latestVerifiedStateRoot.toLowerCase()).to.equal(
        exec.newStateRoot.toLowerCase()
      );
      prevCutoffBlock = cutoffBlock;

      reportRows.push({
        batchId: params.batchId,
        prevStateRoot: exec.prevStateRoot,
        newStateRoot: exec.newStateRoot,
        withdrawalRoot: exec.withdrawalRoot,
        dataHash: exec.dataHash,
        daBytes: daBytes.length,
        settleTxHash: rcpt!.hash,
        traderBNative: ethers.formatEther(pipeline.ledger.getBalance(traderB.address, baseToken)),
        traderAFusd: ethers.formatEther(pipeline.ledger.getBalance(traderA.address, quoteToken)),
        receiptValid: receiptCheck.valid
      });

      return { res, rcpt };
    };

    try {
      // BATCH 1: Initial L1 deposits (2.0 QOR + 10,000 fUSD)
      const b1Native = ethers.parseEther("2.0");
      const b1Quote = ethers.parseEther("10000");
      await (await settler.connect(traderB).depositNative({ value: b1Native })).wait();
      totalDepositedNative += b1Native;
      await (await quoteErc20.connect(owner).transfer(traderA.address, b1Quote)).wait();
      await (await quoteErc20.connect(traderA).approve(settlerAddress, b1Quote)).wait();
      await (await settler.connect(traderA).depositERC20(quoteToken, b1Quote)).wait();
      totalDepositedQuote += b1Quote;

      await settleAndVerify({
        batchId: 1,
        deposits: [
          { trader: traderB.address, asset: baseToken, amount: b1Native },
          { trader: traderA.address, asset: quoteToken, amount: b1Quote }
        ],
        orders: [],
        withdrawals: []
      });
      await assertMultiAssetAccountingInvariants("After Batch 1");

      // BATCH 2: Sealed FBA trade (1.0 QOR @ 2000 fUSD)
      await settleAndVerify({
        batchId: 2,
        deposits: [],
        orders: [
          {
            trader: traderB.address,
            baseToken,
            quoteToken,
            side: "SELL" as OrderSide,
            limitPrice: 2_000_000_000n,
            amount: ethers.parseEther("1.0"),
            nonce: 1,
            expiryBlock: 100000,
            chainId: LOCAL_CHAIN_ID,
            settlerAddress
          },
          {
            trader: traderA.address,
            baseToken,
            quoteToken,
            side: "BUY" as OrderSide,
            limitPrice: 2_000_000_000n,
            amount: ethers.parseEther("1.0"),
            nonce: 1,
            expiryBlock: 100000,
            chainId: LOCAL_CHAIN_ID,
            settlerAddress
          }
        ],
        withdrawals: []
      });
      await assertMultiAssetAccountingInvariants("After Batch 2");

      // BATCH 3: New native deposit (0.5 QOR) + sealed FBA trade (0.5 QOR @ 2100 fUSD)
      const b3Native = ethers.parseEther("0.5");
      await (await settler.connect(traderB).depositNative({ value: b3Native })).wait();
      totalDepositedNative += b3Native;
      await settleAndVerify({
        batchId: 3,
        deposits: [{ trader: traderB.address, asset: baseToken, amount: b3Native }],
        orders: [
          {
            trader: traderB.address,
            baseToken,
            quoteToken,
            side: "SELL" as OrderSide,
            limitPrice: 2_100_000_000n,
            amount: ethers.parseEther("0.5"),
            nonce: 2,
            expiryBlock: 100000,
            chainId: LOCAL_CHAIN_ID,
            settlerAddress
          },
          {
            trader: traderA.address,
            baseToken,
            quoteToken,
            side: "BUY" as OrderSide,
            limitPrice: 2_100_000_000n,
            amount: ethers.parseEther("0.5"),
            nonce: 2,
            expiryBlock: 100000,
            chainId: LOCAL_CHAIN_ID,
            settlerAddress
          }
        ],
        withdrawals: []
      });
      await assertMultiAssetAccountingInvariants("After Batch 3");

      // BATCH 4: Withdrawal claim (traderB withdraws 1_000_000_000 quote units) + on-chain executeWithdrawal + replay rejection
      const b4WithdrawAmt = 1_000_000_000n;
      const b4 = await settleAndVerify({
        batchId: 4,
        deposits: [],
        orders: [],
        withdrawals: [
          { index: 0, recipient: traderB.address, asset: quoteToken, amount: b4WithdrawAmt }
        ]
      });
      pendingWdQuote += b4WithdrawAmt;
      await assertMultiAssetAccountingInvariants("After Batch 4 Settlement (Pending Withdrawal)");

      await time.increase(challengeWindowSec + 1);
      const wTree = new WithdrawalTree(
        [{ withdrawalIndex: 0, recipient: traderB.address, asset: quoteToken, amount: b4WithdrawAmt }],
        LOCAL_CHAIN_ID,
        settlerAddress,
        4
      );
      const proof = wTree.getProof(0);
      const wdRcpt = await (
        await settler
          .connect(traderB)
          .executeWithdrawal(4, 0, traderB.address, quoteToken, b4WithdrawAmt, proof)
      ).wait();
      pendingWdQuote -= b4WithdrawAmt;
      totalExecutedWdQuote += b4WithdrawAmt;
      expect(await quoteErc20.balanceOf(traderB.address)).to.equal(b4WithdrawAmt);
      await wt.syncAndVerifyFromChain(wt.getNextForwardScanBlock(), wdRcpt!.blockNumber);
      await assertMultiAssetAccountingInvariants("After Batch 4 executeWithdrawal");

      // Duplicate withdrawal execution MUST revert
      await expect(
        settler.connect(traderB).executeWithdrawal(4, 0, traderB.address, quoteToken, b4WithdrawAmt, proof)
      ).to.be.revertedWithCustomError(settler, "WithdrawalAlreadyProcessed");

      // Duplicate batch ID / stale root protection before Batch 5
      await expect(
        settler.connect(sequencer).settleBatch(
          4,
          b4.res.executionResult.prevStateRoot,
          b4.res.executionResult.newStateRoot,
          b4.res.executionResult.withdrawalRoot,
          b4.res.commitmentPayload.daPayload!,
          b4.res.commitmentPayload.signature
        )
      ).to.be.revertedWithCustomError(settler, "InvalidBatchId");

      // BATCH 5: Final native deposit (0.25 QOR) + custody conservation verification
      const b5Native = ethers.parseEther("0.25");
      await (await settler.connect(traderB).depositNative({ value: b5Native })).wait();
      totalDepositedNative += b5Native;
      await settleAndVerify({
        batchId: 5,
        deposits: [{ trader: traderB.address, asset: baseToken, amount: b5Native }],
        orders: [],
        withdrawals: [],
        skipPrematureRevertCheck: true
      });

      // Verify state root chain continuity across all 5 batches
      expect(reportRows).to.have.lengthOf(5);
      expect(reportRows[0].prevStateRoot).to.equal(ethers.ZeroHash);
      for (let i = 1; i < 5; i++) {
        expect(reportRows[i].prevStateRoot.toLowerCase()).to.equal(
          reportRows[i - 1].newStateRoot.toLowerCase()
        );
      }
      // Verify complete multi-asset custody, liability, bond, feeVault, pending/executed withdrawal, and Watchtower invariants
      await assertMultiAssetAccountingInvariants("After Batch 5");

      console.log("\n=== CONSOLIDATED LOCAL 5-BATCH VALIDATION REPORT (Batches 1-5) ===");
      console.table(
        reportRows.map((r) => ({
          batchId: r.batchId,
          prevRoot: r.prevStateRoot.slice(0, 12),
          newRoot: r.newStateRoot.slice(0, 12),
          daBytes: r.daBytes,
          receiptValid: r.receiptValid,
          traderBNative: r.traderBNative,
          traderAFusd: r.traderAFusd
        }))
      );
    } finally {
      wt.close();
    }
  });
});
