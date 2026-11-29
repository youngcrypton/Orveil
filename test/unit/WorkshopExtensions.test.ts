import { expect } from "chai";
import { ethers } from "hardhat";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import * as crypto from "crypto";
import {
  deriveL2AddressFromMLDSA44,
  generateL2AccountMLDSA44,
  generateKemKeypair,
  createVerifiedKemContext,
  signOrderMLDSA44,
  signOrderEIP712,
  verifyOrderSignature,
  sealOrder,
  unsealOrder,
  ML_DSA_44_PUBLIC_KEY_LENGTH,
  ML_DSA_44_SECRET_KEY_LENGTH,
  ML_DSA_44_SIGNATURE_LENGTH,
  OrderParams,
  QoreChainKemKeyResponse
} from "../../client/orderClient";
import { CanonicalOrderInbox } from "../../sequencer/orderInbox";
import { OffchainRollupPipeline } from "../../scripts/lib/offchainPipeline";
import { BatchSequencer } from "../../sequencer/batchSequencer";
import { AccountLedger, registerTokenDecimals } from "../../sequencer/matchingEngine";
import {
  buildPortableSettlementReceiptFromChain,
  verifySettlementReceiptOffline,
  verifySettlementReceiptOnChain,
  SETTLEMENT_RECEIPT_SCHEMA
} from "../../scripts/lib/settlementReceipt";
import { OreVeilSettler, MockPQCStatus, MockPQCVerifier } from "../../typechain-types";

const LOCAL_CHAIN_ID = 31337;
const SETTLER_ADDR = "0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0";
const PQC_VERIFIER_PRECOMPILE = "0x0000000000000000000000000000000000000a01";
const PQC_STATUS_PRECOMPILE = "0x0000000000000000000000000000000000000a02";

describe("Stage 4 Path B Workshop Extensions (ML-DSA-44, Canonical Order Inbox, Portable Receipts)", function () {
  this.timeout(90000);

  describe("1. ML-DSA-44 L2 Account Authorization (qledger-v1)", function () {
    it("generates ML-DSA-44 account with exact FIPS 204 dimensions, signs & verifies orders, and rejects tampering", async function () {
      const acc = generateL2AccountMLDSA44();
      expect(acc.publicKey.length).to.equal(ML_DSA_44_PUBLIC_KEY_LENGTH);
      expect(acc.secretKey.length).to.equal(ML_DSA_44_SECRET_KEY_LENGTH);
      expect(ethers.isAddress(acc.address)).to.be.true;

      const baseOrder: OrderParams = {
        trader: acc.address,
        baseToken: ethers.ZeroAddress,
        quoteToken: "0x6666666666666666666666666666666666666666",
        side: "BUY",
        amount: ethers.parseEther("1.5"),
        limitPrice: ethers.parseEther("2500"),
        orderNonce: 7n,
        expiryBlock: 12_000_000,
        epochId: 1
      };

      const signed = signOrderMLDSA44(baseOrder, acc.secretKey, 9800, SETTLER_ADDR);
      expect(signed.sigType).to.equal("MLDSA44");
      expect(ethers.getBytes(signed.signature).length).to.equal(ML_DSA_44_SIGNATURE_LENGTH);

      expect(verifyOrderSignature(signed, 9800, SETTLER_ADDR, acc.publicKey)).to.be.true;
      // Domain/chain mismatch must fail
      expect(verifyOrderSignature(signed, 1, SETTLER_ADDR, acc.publicKey)).to.be.false;
      // Tampered amount must fail
      expect(verifyOrderSignature({ ...signed, amount: signed.amount + 1n }, 9800, SETTLER_ADDR, acc.publicKey)).to.be.false;
      // Wrong key must fail
      const other = generateL2AccountMLDSA44();
      expect(verifyOrderSignature(signed, 9800, SETTLER_ADDR, other.publicKey)).to.be.false;
    });

    it("rejects pubkey-to-trader spoofing when ML-DSA-44 public key does not derive order.trader", async function () {
      const victim = generateL2AccountMLDSA44();
      const attacker = generateL2AccountMLDSA44();
      expect(deriveL2AddressFromMLDSA44(victim.publicKey)).to.equal(victim.address);
      expect(deriveL2AddressFromMLDSA44(attacker.publicKey)).to.equal(attacker.address);

      const spoofed = signOrderMLDSA44(
        {
          trader: victim.address,
          baseToken: ethers.ZeroAddress,
          quoteToken: "0x6666666666666666666666666666666666666666",
          side: "SELL",
          amount: ethers.parseEther("5"),
          limitPrice: ethers.parseEther("100"),
          orderNonce: 99n,
          expiryBlock: 12_000_000,
          epochId: 1
        },
        attacker.secretKey,
        9800,
        SETTLER_ADDR
      );

      // Even though attacker's key signed the digest, derived address != victim.address
      expect(verifyOrderSignature(spoofed, 9800, SETTLER_ADDR, attacker.publicKey)).to.be.false;
      expect(verifyOrderSignature(spoofed, 9800, SETTLER_ADDR, victim.publicKey)).to.be.false;
    });

    it("enforces requirePqOrderAuth in unsealOrder (accepts MLDSA44, rejects classical ECDSA)", async function () {
      const kemKp = generateKemKeypair();
      const kemHash = ethers.keccak256(kemKp.publicKey);
      const regResp: QoreChainKemKeyResponse = {
        found: true,
        key: {
          address: SETTLER_ADDR,
          algorithm_id: 2,
          algorithm_name: "ML-KEM-1024",
          public_key: Buffer.from(kemKp.publicKey).toString("base64")
        }
      };
      const ctx = createVerifiedKemContext({
        registryResponse: regResp,
        expectedSequencerAddress: SETTLER_ADDR,
        contractKemKeyHash: kemHash,
        isRotationPaused: false
      });

      const pqAcc = generateL2AccountMLDSA44();
      const pqOrder = signOrderMLDSA44(
        {
          trader: pqAcc.address,
          baseToken: ethers.ZeroAddress,
          quoteToken: "0x6666666666666666666666666666666666666666",
          side: "SELL",
          amount: ethers.parseEther("1.0"),
          limitPrice: ethers.parseEther("100"),
          orderNonce: 1n,
          expiryBlock: 15_000_000,
          epochId: 2
        },
        pqAcc.secretKey,
        9800,
        SETTLER_ADDR
      );
      const pqEnv = sealOrder(pqOrder, ctx, 2, 9800, SETTLER_ADDR);
      const unsealedPq = await unsealOrder(pqEnv, kemKp.secretKey, {
        traderMldsaPubKey: pqAcc.publicKey,
        requirePqOrderAuth: true
      });
      expect(unsealedPq.sigType).to.equal("MLDSA44");

      // Classical EIP-712 order must be rejected when requirePqOrderAuth=true
      const ecdsaWallet = ethers.Wallet.createRandom();
      const ecdsaOrder = await signOrderEIP712(
        {
          trader: ecdsaWallet.address,
          baseToken: ethers.ZeroAddress,
          quoteToken: "0x6666666666666666666666666666666666666666",
          side: "BUY",
          amount: ethers.parseEther("1.0"),
          limitPrice: ethers.parseEther("100"),
          orderNonce: 1n,
          expiryBlock: 15_000_000,
          epochId: 2
        },
        ecdsaWallet,
        9800,
        SETTLER_ADDR
      );
      const ecdsaEnv = sealOrder(ecdsaOrder, ctx, 2, 9800, SETTLER_ADDR);
      let rejected = false;
      try {
        await unsealOrder(ecdsaEnv, kemKp.secretKey, { requirePqOrderAuth: true });
      } catch (e: any) {
        rejected = String(e?.message || "").includes("requirePqOrderAuth");
      }
      expect(rejected).to.be.true;
    });

    it("executes OffchainRollupPipeline.processBatch end-to-end with orderAuthMode=mldsa44 + requirePqOrderAuth=true", async function () {
      const baseToken = ethers.ZeroAddress;
      const quoteToken = "0x6666666666666666666666666666666666666666";
      registerTokenDecimals(baseToken, 18);
      registerTokenDecimals(quoteToken, 18);

      const buyer = generateL2AccountMLDSA44();
      const seller = generateL2AccountMLDSA44();
      const dsaKp = BatchSequencer.generateKeypair(crypto.randomBytes(32));
      const kemKp = generateKemKeypair();

      const pipeline = new OffchainRollupPipeline({
        chainId: LOCAL_CHAIN_ID,
        settlerAddress: SETTLER_ADDR,
        dsaKeypair: dsaKp,
        kemKeypair: kemKp,
        initialLedger: new AccountLedger()
      });

      const res = await pipeline.processBatch({
        batchId: 1,
        epochId: 1,
        chainId: LOCAL_CHAIN_ID,
        settlerAddress: SETTLER_ADDR,
        currentL1BlockNumber: 100,
        orderAuthMode: "mldsa44",
        requirePqOrderAuth: true,
        traderDsaKeypairs: new Map([
          [buyer.address.toLowerCase(), buyer],
          [seller.address.toLowerCase(), seller]
        ]),
        deposits: [
          { trader: buyer.address, asset: quoteToken, amount: ethers.parseEther("5000") },
          { trader: seller.address, asset: baseToken, amount: ethers.parseEther("2") }
        ],
        baseToken,
        quoteToken,
        orders: [
          {
            trader: buyer.address,
            baseToken,
            quoteToken,
            side: "BUY",
            amount: ethers.parseEther("1"),
            limitPrice: ethers.parseEther("2000"),
            orderNonce: 1n,
            expiryBlock: 500
          },
          {
            trader: seller.address,
            baseToken,
            quoteToken,
            side: "SELL",
            amount: ethers.parseEther("1"),
            limitPrice: ethers.parseEther("2000"),
            orderNonce: 1n,
            expiryBlock: 500
          }
        ]
      });

      expect(res.verifiedLocally).to.be.true;
      expect(res.executionResult.totalVolume).to.equal(ethers.parseEther("1"));
    });
  });

  describe("2. Canonical Pre-Batch L2 Order Inbox (sequencer/orderInbox.ts)", function () {
    it("persists ML-DSA-44 orders monotonically, blocks duplicates & expired orders, computes inbox root, and marks batch commit", function () {
      const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "oreveil-inbox-"));
      const dbPath = path.join(tmpDir, "inbox.db");
      const inbox = new CanonicalOrderInbox({
        dbPath,
        chainId: 9800,
        settlerAddress: SETTLER_ADDR,
        requirePqOrderAuth: true
      });

      try {
        const trader = generateL2AccountMLDSA44();
        const o1 = signOrderMLDSA44(
          {
            trader: trader.address,
            baseToken: ethers.ZeroAddress,
            quoteToken: "0x6666666666666666666666666666666666666666",
            side: "BUY",
            amount: ethers.parseEther("1"),
            limitPrice: ethers.parseEther("100"),
            orderNonce: 1n,
            expiryBlock: 200,
            epochId: 1
          },
          trader.secretKey,
          9800,
          SETTLER_ADDR
        );
        const e1 = inbox.enqueueOrder(o1, { traderMldsaPubKey: trader.publicKey, currentL1BlockNumber: 150 });
        expect(e1.inboxSeq).to.equal(1);

        // Duplicate (trader, nonce) must reject
        expect(() =>
          inbox.enqueueOrder(o1, { traderMldsaPubKey: trader.publicKey, currentL1BlockNumber: 150 })
        ).to.throw(/duplicate/i);

        // Expired order must reject
        const oExpired = signOrderMLDSA44(
          {
            ...o1,
            orderNonce: 2n,
            expiryBlock: 100
          },
          trader.secretKey,
          9800,
          SETTLER_ADDR
        );
        expect(() =>
          inbox.enqueueOrder(oExpired, { traderMldsaPubKey: trader.publicKey, currentL1BlockNumber: 150 })
        ).to.throw(/expired/i);

        const root1 = inbox.computeInboxRoot(1);
        expect(root1).to.match(/^0x[0-9a-fA-F]{64}$/);
        expect(root1).to.not.equal(ethers.ZeroHash);

        const committed = inbox.markBatchCommitted(1, 1, ethers.keccak256(ethers.toUtf8Bytes("da")));
        expect(committed).to.equal(1);
        const entries = inbox.getEpochEntries(1);
        expect(entries[0].committedBatchId).to.equal(1);
      } finally {
        inbox.close();
        try {
          fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
        } catch {}
      }
    });
  });

  describe("3. Portable Settlement Receipts & Standalone Verifier", function () {
    it("builds a receipt from a settled local V2 batch, verifies offline & on-chain, and rejects tampered signatures/roots", async function () {
      const [owner, sequencer, feeVault, refundAddr] = await ethers.getSigners();
      const dsaKp = BatchSequencer.generateKeypair(crypto.randomBytes(32));
      const kemKp = generateKemKeypair();

      const StatusCtrlFactory = await ethers.getContractFactory("MockPQCStatus");
      const statusCtrl = (await StatusCtrlFactory.deploy()) as unknown as MockPQCStatus;
      await statusCtrl.configure(true, 1, ethers.hexlify(dsaKp.publicKey), true, false);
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

      const SettlerFactory = await ethers.getContractFactory("OreVeilSettler");
      const settler = (await SettlerFactory.deploy(owner.address)) as unknown as OreVeilSettler;
      await settler.waitForDeployment();
      const settlerAddr = await settler.getAddress();

      await settler.connect(owner).setTimingParameters(600, 3600);
      await settler.connect(owner).setTrustedFeeVault(feeVault.address);
      await settler.connect(sequencer).registerSequencer(
        dsaKp.publicKey,
        ethers.keccak256(kemKp.publicKey),
        refundAddr.address,
        { value: ethers.parseEther("10.0") }
      );

      await (await settler.connect(sequencer).depositNative({ value: ethers.parseEther("0.02") })).wait();
      await ethers.provider.send("evm_mine", []);
      const cutoffNum = (await ethers.provider.getBlockNumber()) - 1;
      const cutoffBlk = await ethers.provider.getBlock(cutoffNum);

      const pipeline = new OffchainRollupPipeline({
        chainId: LOCAL_CHAIN_ID,
        settlerAddress: settlerAddr,
        dsaKeypair: dsaKp,
        kemKeypair: kemKp,
        initialLedger: new AccountLedger()
      });

      const batchRes = await pipeline.processBatch({
        batchId: 1,
        epochId: 1,
        chainId: LOCAL_CHAIN_ID,
        settlerAddress: settlerAddr,
        provider: ethers.provider,
        feeVault: feeVault.address,
        depositCutoff: { blockNumber: cutoffNum, blockHash: cutoffBlk!.hash! },
        deposits: [{ trader: sequencer.address, asset: ethers.ZeroAddress, amount: ethers.parseEther("0.02") }],
        baseToken: ethers.ZeroAddress,
        quoteToken: "0x6666666666666666666666666666666666666666",
        orders: [],
        withdrawals: [{ index: 0, recipient: sequencer.address, asset: ethers.ZeroAddress, amount: ethers.parseEther("0.01") }]
      });

      const settleTx = await settler.connect(sequencer).settleBatch(
        1,
        batchRes.commitmentPayload.prevStateRoot,
        batchRes.commitmentPayload.newStateRoot,
        batchRes.commitmentPayload.withdrawalRoot,
        batchRes.commitmentPayload.daPayload!,
        batchRes.commitmentPayload.signature
      );
      await settleTx.wait();

      const receipt = await buildPortableSettlementReceiptFromChain({
        provider: ethers.provider,
        settlerAddress: settlerAddr,
        settleTxHash: settleTx.hash
      });
      expect(receipt.schemaVersion).to.equal(SETTLEMENT_RECEIPT_SCHEMA);

      const offlineReport = verifySettlementReceiptOffline(receipt);
      expect(offlineReport.valid).to.be.true;

      const onChainReport = await verifySettlementReceiptOnChain(receipt, ethers.provider);
      expect(onChainReport.valid).to.be.true;

      // Tampering with newStateRoot must fail offline pqVerify & on-chain root parity
      const tampered = { ...receipt, newStateRoot: ethers.keccak256(ethers.toUtf8Bytes("tampered")) };
      expect(verifySettlementReceiptOffline(tampered).valid).to.be.false;
    });

    it("rejects a receipt when withdrawalProof disagrees with the decoded DA withdrawal entry", async function () {
      const receiptPath = path.join(__dirname, "..", "..", "deployments", "receipt-v2-batch1.json");
      const liveReceipt = JSON.parse(fs.readFileSync(receiptPath, "utf8"));
      const baseline = verifySettlementReceiptOffline(liveReceipt);
      expect(baseline.valid).to.be.true;

      // Forge a self-consistent withdrawalProof + withdrawalRoot for a different amount while leaving DA unchanged
      const forgedAmount = (BigInt(liveReceipt.withdrawalProof.amountWei) + 1n).toString();
      const { computeWithdrawalLeaf } = await import("../../scripts/lib/withdrawalTreePipeline");
      const forgedLeaf = computeWithdrawalLeaf(
        liveReceipt.chainId,
        liveReceipt.settlerAddress,
        liveReceipt.batchId,
        liveReceipt.withdrawalProof.withdrawalIndex,
        liveReceipt.withdrawalProof.recipient,
        liveReceipt.withdrawalProof.asset,
        BigInt(forgedAmount)
      );
      const tampered = {
        ...liveReceipt,
        withdrawalRoot: forgedLeaf,
        withdrawalProof: {
          ...liveReceipt.withdrawalProof,
          amountWei: forgedAmount,
          leafHash: forgedLeaf,
          merkleProof: []
        }
      };

      const report = verifySettlementReceiptOffline(tampered);
      expect(report.valid).to.be.false;
      const wdCheck = report.checks.find((c) => c.name === "V2 Merkle Withdrawal Proof");
      expect(wdCheck).to.not.be.undefined;
      expect(wdCheck!.passed).to.be.false;
      expect(wdCheck!.details).to.include("daMatch=false");
    });
  });
});
