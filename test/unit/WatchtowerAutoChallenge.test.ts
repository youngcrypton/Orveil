import { expect } from "chai";
import { ethers } from "hardhat";
import type { Provider } from "ethers";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { time } from "@nomicfoundation/hardhat-network-helpers";
import {
  OreVeilWatchtower,
  ChallengeLifecycleEvent
} from "../../watchtower/watcher";
import {
  computeWithdrawalRootFromDA,
  validateChallengerAuthorization
} from "../../watchtower/autoChallenger";
import {
  encodeBatchDA,
  computeCanonicalDataHash,
  CanonicalBatchDAPayload
} from "../../sequencer/batchEncoding";
import {
  OreVeilSettler,
  MockPQCStatus,
  MockPQCVerifier
} from "../../typechain-types";
import {
  PQC_STATUS_PRECOMPILE
} from "../../scripts/lib/deploymentGuards";

const PQC_PRECOMPILE = "0x0000000000000000000000000000000000000a01";
const CHAIN_ID = 31337;

function buildBatchCommitmentHash(params: {
  chainId: number;
  settlerAddress: string;
  batchId: number;
  prevStateRoot: string;
  newStateRoot: string;
  withdrawalRoot: string;
  dataHash: string;
  feeVault: string;
  depositCutoffBlockNumber: number;
  depositCutoffBlockHash: string;
  postAccountCount: number;
}): string {
  return ethers.solidityPackedKeccak256(
    [
      "string",
      "uint8",
      "uint256",
      "address",
      "uint256",
      "bytes32",
      "bytes32",
      "bytes32",
      "bytes32",
      "address",
      "uint64",
      "bytes32",
      "uint32"
    ],
    [
      "OREVEIL_FBA_BATCH_V2",
      2,
      params.chainId,
      params.settlerAddress,
      params.batchId,
      params.prevStateRoot,
      params.newStateRoot,
      params.withdrawalRoot,
      params.dataHash,
      params.feeVault,
      params.depositCutoffBlockNumber,
      params.depositCutoffBlockHash,
      params.postAccountCount
    ]
  );
}

describe("OreVeil V2: Automated Watchtower Fraud-Challenge Submission (Local Hardhat)", function () {
  this.timeout(60000);

  let settler: OreVeilSettler;
  let settlerAddr: string;
  let owner: any;
  let sequencer: any;
  let feeVault: any;
  let refundAddr: any;
  let challenger: any;
  let dummySig: string;

  beforeEach(async function () {
    [owner, sequencer, feeVault, refundAddr, challenger] = await ethers.getSigners();
    const validPubKey = ethers.hexlify(ethers.randomBytes(2592));
    const kemKeyHash = ethers.keccak256(ethers.toUtf8Bytes("kem-key"));
    dummySig = ethers.hexlify(ethers.randomBytes(4627));

    const StatusCtrlFactory = await ethers.getContractFactory("MockPQCStatus");
    const statusCtrl = (await StatusCtrlFactory.deploy()) as unknown as MockPQCStatus;
    await statusCtrl.configure(true, 1, validPubKey, true, false);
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
      PQC_PRECOMPILE,
      await ethers.provider.getCode(await verifierRelay.getAddress())
    ]);

    const SettlerFactory = await ethers.getContractFactory("OreVeilSettler");
    settler = (await SettlerFactory.deploy(owner.address)) as unknown as OreVeilSettler;
    await settler.waitForDeployment();
    settlerAddr = await settler.getAddress();

    await settler.connect(owner).setTimingParameters(600n, 3600n);
    await settler.connect(owner).setTrustedFeeVault(feeVault.address);
    await settler.connect(sequencer).registerSequencer(validPubKey, kemKeyHash, refundAddr.address, {
      value: ethers.parseEther("10.0")
    });
  });

  function makeV2Payload(batchId: number, postAccountCount = 0): Uint8Array {
    const payload: CanonicalBatchDAPayload = {
      version: 2,
      batchId,
      epochId: batchId,
      feeVault: feeVault.address,
      depositCutoffBlockNumber: 0,
      depositCutoffBlockHash: ethers.ZeroHash,
      postAccountCount,
      markets: [],
      withdrawals: []
    };
    return encodeBatchDA(payload);
  }

  it("1. keeps automatic submission disabled by default without explicit configuration", async function () {
    const daBytes = makeV2Payload(1, 1);
    const dataHash = computeCanonicalDataHash(daBytes);
    const forgedRoot = ethers.keccak256(ethers.toUtf8Bytes("forged-root"));

    await settler
      .connect(sequencer)
      .settleBatch(1, ethers.ZeroHash, forgedRoot, ethers.ZeroHash, daBytes, dummySig);

    const events: ChallengeLifecycleEvent[] = [];
    const wt = new OreVeilWatchtower({
      provider: ethers.provider,
      settlerAddress: settlerAddr,
      contractVersion: "V2_ACTIVE",
      chainId: CHAIN_ID,
      feeVault: feeVault.address,
      dbPath: ":memory:",
      insecureTestOnlyDisableCometBft: true,
      requireCometBft: false,
      insecureTestOnlyDisableMpt: true,
      requireMptVerification: false,
      onChallengeEvent: (e) => events.push(e)
    });

    const replay = wt.processBatchWithDeposits({
      batchEvent: {
        batchId: 1,
        prevStateRoot: ethers.ZeroHash,
        newStateRoot: forgedRoot,
        withdrawalRoot: ethers.ZeroHash,
        dataHash,
        blockNumber: await ethers.provider.getBlockNumber(),
        transactionHash: ethers.ZeroHash,
        logIndex: 0
      },
      daPayload: daBytes,
      prevCutoffBlock: 0,
      depositCutoffBlock: 0
    });
    expect(replay.success).to.be.false;

    const results = await wt.evaluateAndSubmitChallenges();
    expect(results).to.have.lengthOf(1);
    expect(results[0].submitted).to.be.false;
    expect(results[0].error).to.equal("AUTO_CHALLENGE_DISABLED");
    expect(events.some((e) => e.stage === "AUTO_CHALLENGE_DISABLED")).to.be.true;
    expect(await settler.batchChallenged(1)).to.be.false;
    wt.close();
  });

  it("2. valid state-transition fraud triggers challengeStateTransition(), confirms, and prevents duplicates", async function () {
    const daBytes = makeV2Payload(1, 1);
    const dataHash = computeCanonicalDataHash(daBytes);
    const forgedRoot = ethers.keccak256(ethers.toUtf8Bytes("forged-state-root"));

    const tx = await settler
      .connect(sequencer)
      .settleBatch(1, ethers.ZeroHash, forgedRoot, ethers.ZeroHash, daBytes, dummySig);
    const rcpt = await tx.wait();

    const events: ChallengeLifecycleEvent[] = [];
    const wt = new OreVeilWatchtower({
      provider: ethers.provider,
      settlerAddress: settlerAddr,
      contractVersion: "V2_ACTIVE",
      chainId: CHAIN_ID,
      feeVault: feeVault.address,
      dbPath: ":memory:",
      insecureTestOnlyDisableCometBft: true,
      requireCometBft: false,
      insecureTestOnlyDisableMpt: true,
      requireMptVerification: false,
      autoChallengeEnabled: true,
      challengerSigner: challenger,
      insecureTestOnlyAllowSendTransactionFallback: true,
      expectedSettlerAddress: settlerAddr,
      onChallengeEvent: (e) => events.push(e)
    });

    wt.processBatchWithDeposits({
      batchEvent: {
        batchId: 1,
        prevStateRoot: ethers.ZeroHash,
        newStateRoot: forgedRoot,
        withdrawalRoot: ethers.ZeroHash,
        dataHash,
        blockNumber: rcpt!.blockNumber,
        transactionHash: rcpt!.hash,
        logIndex: 0
      },
      daPayload: daBytes,
      prevCutoffBlock: 0,
      depositCutoffBlock: 0
    });

    const results = await wt.evaluateAndSubmitChallenges();
    expect(results).to.have.lengthOf(1);
    expect(results[0].submitted).to.be.true;
    expect(results[0].status).to.equal("CONFIRMED");
    expect(results[0].method).to.equal("challengeStateTransition");
    expect(results[0].reasonCode).to.equal(6);
    expect(results[0].challengerRewardWei).to.equal(ethers.parseEther("5.0"));
    expect(results[0].burnedWei).to.equal(ethers.parseEther("5.0"));

    expect(await settler.batchChallenged(1)).to.be.true;
    expect(Number(await settler.sequencerStatus())).to.equal(4); // HALTED
    expect(wt.getChallengeSubmission(1)?.status).to.equal("CONFIRMED");
    expect(events.map((e) => e.stage)).to.include.members([
      "FRAUD_DETECTED",
      "PROOF_PREPARATION_STARTED",
      "PROOF_VALIDATION_PASSED",
      "CHALLENGE_SUBMISSION_ATTEMPTED",
      "CHALLENGE_TX_CONFIRMED"
    ]);

    // Duplicate call must NOT submit a second tx
    const dupResults = await wt.evaluateAndSubmitChallenges();
    expect(dupResults).to.have.lengthOf(0);
    expect(wt.challengeTxCount).to.equal(1);
    wt.close();
  });

  it("3. valid DA structural fraud triggers challengeBatch() and confirms", async function () {
    // Non-empty withdrawal root with 0 withdrawals in DA triggers Reason 4 on-chain
    const daBytes = makeV2Payload(1, 0);
    const dataHash = computeCanonicalDataHash(daBytes);
    const forgedWithdrawalRoot = ethers.keccak256(ethers.toUtf8Bytes("forged-withdrawal-root"));

    const tx = await settler
      .connect(sequencer)
      .settleBatch(1, ethers.ZeroHash, ethers.ZeroHash, forgedWithdrawalRoot, daBytes, dummySig);
    const rcpt = await tx.wait();

    const wt = new OreVeilWatchtower({
      provider: ethers.provider,
      settlerAddress: settlerAddr,
      contractVersion: "V2_ACTIVE",
      chainId: CHAIN_ID,
      feeVault: feeVault.address,
      dbPath: ":memory:",
      insecureTestOnlyDisableCometBft: true,
      requireCometBft: false,
      insecureTestOnlyDisableMpt: true,
      requireMptVerification: false,
      autoChallengeEnabled: true,
      challengerSigner: challenger,
      insecureTestOnlyAllowSendTransactionFallback: true
    });

    // Inject actionable WITHDRAWAL_ROOT_MISMATCH candidate directly
    wt.pendingChallengeCandidates.set(1, {
      batchId: 1,
      blockNumber: rcpt!.blockNumber,
      transactionHash: rcpt!.hash,
      reason: "WITHDRAWAL_ROOT_MISMATCH",
      daPayload: daBytes,
      prevAccounts: []
    });

    const results = await wt.evaluateAndSubmitChallenges();
    expect(results).to.have.lengthOf(1);
    expect(results[0].status).to.equal("CONFIRMED");
    expect(results[0].method).to.equal("challengeBatch");
    expect(results[0].reasonCode).to.equal(4);
    expect(await settler.batchChallenged(1)).to.be.true;
    wt.close();
  });

  it("4. unprovable finding (MISSING_DA_PAYLOAD / DataHashMismatch) never triggers a transaction", async function () {
    const wt = new OreVeilWatchtower({
      provider: ethers.provider,
      settlerAddress: settlerAddr,
      contractVersion: "V2_ACTIVE",
      chainId: CHAIN_ID,
      feeVault: feeVault.address,
      dbPath: ":memory:",
      insecureTestOnlyDisableCometBft: true,
      requireCometBft: false,
      insecureTestOnlyDisableMpt: true,
      requireMptVerification: false,
      autoChallengeEnabled: true,
      challengerSigner: challenger,
      insecureTestOnlyAllowSendTransactionFallback: true
    });

    wt.pendingChallengeCandidates.set(1, {
      batchId: 1,
      blockNumber: 100,
      transactionHash: ethers.ZeroHash,
      reason: "MISSING_DA_PAYLOAD",
      daPayload: new Uint8Array(0),
      prevAccounts: []
    });

    const results = await wt.evaluateAndSubmitChallenges();
    expect(results).to.have.lengthOf(1);
    expect(results[0].submitted).to.be.false;
    expect(results[0].status).to.equal("SKIPPED_UNPROVABLE");
    expect(wt.challengeTxCount).to.equal(0);
    wt.close();
  });

  it("5. expired challenge window prevents submission and records EXPIRED", async function () {
    const daBytes = makeV2Payload(1, 1);
    const dataHash = computeCanonicalDataHash(daBytes);
    const forgedRoot = ethers.keccak256(ethers.toUtf8Bytes("forged-root-exp"));

    const tx = await settler
      .connect(sequencer)
      .settleBatch(1, ethers.ZeroHash, forgedRoot, ethers.ZeroHash, daBytes, dummySig);
    const rcpt = await tx.wait();

    // Advance past 600s challengeWindow
    await time.increase(605);

    const events: ChallengeLifecycleEvent[] = [];
    const wt = new OreVeilWatchtower({
      provider: ethers.provider,
      settlerAddress: settlerAddr,
      contractVersion: "V2_ACTIVE",
      chainId: CHAIN_ID,
      feeVault: feeVault.address,
      dbPath: ":memory:",
      insecureTestOnlyDisableCometBft: true,
      requireCometBft: false,
      insecureTestOnlyDisableMpt: true,
      requireMptVerification: false,
      autoChallengeEnabled: true,
      challengerSigner: challenger,
      insecureTestOnlyAllowSendTransactionFallback: true,
      onChallengeEvent: (e) => events.push(e)
    });

    wt.processBatchWithDeposits({
      batchEvent: {
        batchId: 1,
        prevStateRoot: ethers.ZeroHash,
        newStateRoot: forgedRoot,
        withdrawalRoot: ethers.ZeroHash,
        dataHash,
        blockNumber: rcpt!.blockNumber,
        transactionHash: rcpt!.hash,
        logIndex: 0
      },
      daPayload: daBytes,
      prevCutoffBlock: 0,
      depositCutoffBlock: 0
    });

    const results = await wt.evaluateAndSubmitChallenges();
    expect(results).to.have.lengthOf(1);
    expect(results[0].submitted).to.be.false;
    expect(results[0].status).to.equal("EXPIRED");
    expect(wt.challengeTxCount).to.equal(0);
    expect(events.some((e) => e.stage === "CHALLENGE_WINDOW_EXPIRED")).to.be.true;
    wt.close();
  });

  it("6. false/reverted challenge (honest batch) is blocked by staticCall, recorded as REVERTED, and monitoring continues", async function () {
    // Settle a VALID empty batch #1 (newStateRoot = ZeroHash)
    const daBytes = makeV2Payload(1, 0);
    const dataHash = computeCanonicalDataHash(daBytes);

    const tx = await settler
      .connect(sequencer)
      .settleBatch(1, ethers.ZeroHash, ethers.ZeroHash, ethers.ZeroHash, daBytes, dummySig);
    const rcpt = await tx.wait();

    const wt = new OreVeilWatchtower({
      provider: ethers.provider,
      settlerAddress: settlerAddr,
      contractVersion: "V2_ACTIVE",
      chainId: CHAIN_ID,
      feeVault: feeVault.address,
      dbPath: ":memory:",
      insecureTestOnlyDisableCometBft: true,
      requireCometBft: false,
      insecureTestOnlyDisableMpt: true,
      requireMptVerification: false,
      autoChallengeEnabled: true,
      challengerSigner: challenger,
      insecureTestOnlyAllowSendTransactionFallback: true
    });

    // Inject a false divergence candidate for the valid batch
    wt.pendingChallengeCandidates.set(1, {
      batchId: 1,
      blockNumber: rcpt!.blockNumber,
      transactionHash: rcpt!.hash,
      reason: "StateTransitionMismatch: simulated false positive",
      daPayload: daBytes,
      prevAccounts: []
    });

    const results = await wt.evaluateAndSubmitChallenges();
    expect(results).to.have.lengthOf(1);
    expect(results[0].submitted).to.be.false;
    expect(results[0].status).to.equal("REVERTED");
    expect(results[0].error).to.include("NoFraudDetected");
    expect(wt.challengeTxCount).to.equal(0);
    expect(wt.getChallengeSubmission(1)?.status).to.equal("REVERTED");
    wt.close();
  });

  it("7. refuses using sequencer signer as challengerSigner and preserves monitoring on failure", async function () {
    const daBytes = makeV2Payload(1, 1);
    const dataHash = computeCanonicalDataHash(daBytes);
    const forgedRoot = ethers.keccak256(ethers.toUtf8Bytes("forged-seq-signer"));

    const tx = await settler
      .connect(sequencer)
      .settleBatch(1, ethers.ZeroHash, forgedRoot, ethers.ZeroHash, daBytes, dummySig);
    const rcpt = await tx.wait();

    const wt = new OreVeilWatchtower({
      provider: ethers.provider,
      settlerAddress: settlerAddr,
      contractVersion: "V2_ACTIVE",
      chainId: CHAIN_ID,
      feeVault: feeVault.address,
      dbPath: ":memory:",
      insecureTestOnlyDisableCometBft: true,
      requireCometBft: false,
      insecureTestOnlyDisableMpt: true,
      requireMptVerification: false,
      autoChallengeEnabled: true,
      challengerSigner: sequencer // Same as sequencer -> must refuse!
    });

    wt.processBatchWithDeposits({
      batchEvent: {
        batchId: 1,
        prevStateRoot: ethers.ZeroHash,
        newStateRoot: forgedRoot,
        withdrawalRoot: ethers.ZeroHash,
        dataHash,
        blockNumber: rcpt!.blockNumber,
        transactionHash: rcpt!.hash,
        logIndex: 0
      },
      daPayload: daBytes,
      prevCutoffBlock: 0,
      depositCutoffBlock: 0
    });

    const results = await wt.evaluateAndSubmitChallenges();
    expect(results).to.have.lengthOf(1);
    expect(results[0].submitted).to.be.false;
    expect(results[0].status).to.equal("FAILED");
    expect(results[0].error).to.include("separate challenger role required");
    expect(wt.challengeTxCount).to.equal(0);
    wt.close();
  });

  it("8. RPC failure during sync does not create a false fraud challenge", async function () {
    const failingProvider = {
      getBlockNumber: async () => {
        throw new Error("ETIMEDOUT: RPC unavailable");
      },
      getBlock: async () => {
        throw new Error("ETIMEDOUT: RPC unavailable");
      },
      getNetwork: async () => ({ chainId: BigInt(CHAIN_ID) })
    } as unknown as Provider;

    const wt = new OreVeilWatchtower({
      provider: failingProvider,
      settlerAddress: settlerAddr,
      contractVersion: "V2_ACTIVE",
      chainId: CHAIN_ID,
      feeVault: feeVault.address,
      dbPath: ":memory:",
      insecureTestOnlyDisableCometBft: true,
      requireCometBft: false,
      insecureTestOnlyDisableMpt: true,
      requireMptVerification: false,
      autoChallengeEnabled: true,
      challengerSigner: challenger,
      insecureTestOnlyAllowSendTransactionFallback: true
    });

    await expect(wt.syncAndVerifyFromChain(1, 10)).to.be.rejectedWith(/ETIMEDOUT/);
    expect(wt.pendingChallengeCandidates.size).to.equal(0);
    expect(wt.divergentBatches).to.have.lengthOf(0);
    expect(wt.challengeTxCount).to.equal(0);
    wt.close();
  });

  it("9. end-to-end syncAndVerifyFromChain() automatically detects fraud and submits challenge without manual call", async function () {
    const daBytes = makeV2Payload(1, 1);
    const forgedRoot = ethers.keccak256(ethers.toUtf8Bytes("forged-e2e-sync"));

    const tx = await settler
      .connect(sequencer)
      .settleBatch(1, ethers.ZeroHash, forgedRoot, ethers.ZeroHash, daBytes, dummySig);
    const rcpt = await tx.wait();

    const events: ChallengeLifecycleEvent[] = [];
    const wt = new OreVeilWatchtower({
      provider: ethers.provider,
      settlerAddress: settlerAddr,
      contractVersion: "V2_ACTIVE",
      chainId: CHAIN_ID,
      startBlock: rcpt!.blockNumber,
      feeVault: feeVault.address,
      dbPath: ":memory:",
      insecureTestOnlyDisableCometBft: true,
      requireCometBft: false,
      insecureTestOnlyDisableMpt: true,
      requireMptVerification: false,
      autoChallengeEnabled: true,
      challengerSigner: challenger,
      insecureTestOnlyAllowSendTransactionFallback: true,
      onChallengeEvent: (e) => events.push(e)
    });

    await wt.syncAndVerifyFromChain(rcpt!.blockNumber, rcpt!.blockNumber);

    expect(await settler.batchChallenged(1)).to.be.true;
    expect(Number(await settler.sequencerStatus())).to.equal(4); // HALTED
    expect(wt.getChallengeSubmission(1)?.status).to.equal("CONFIRMED");
    expect(events.some((e) => e.stage === "CHALLENGE_TX_CONFIRMED")).to.be.true;
    wt.close();
  });

  it("10. crash after broadcast & restart recovery polls BROADCAST_PENDING receipt without duplicate broadcast", async function () {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "oreveil-wt-recover-"));
    const dbPath = path.join(tmpDir, "watchtower.sqlite");
    try {
      const daBytes = makeV2Payload(1, 1);
      const forgedRoot = ethers.keccak256(ethers.toUtf8Bytes("forged-crash-recover"));
      await settler
        .connect(sequencer)
        .settleBatch(1, ethers.ZeroHash, forgedRoot, ethers.ZeroHash, daBytes, dummySig);

      // Submit challenge directly to simulate a tx that was broadcast before crash
      const chTx = await settler
        .connect(challenger)
        .challengeStateTransition(1, daBytes, [], 0, 0);
      await chTx.wait();

      // Instance 1 crashes while DB only has BROADCAST_PENDING
      const wt1 = new OreVeilWatchtower({
        provider: ethers.provider,
        settlerAddress: settlerAddr,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        dbPath,
        insecureTestOnlyDisableCometBft: true,
        requireCometBft: false,
        insecureTestOnlyDisableMpt: true,
        requireMptVerification: false,
        autoChallengeEnabled: true,
        challengerSigner: challenger,
      insecureTestOnlyAllowSendTransactionFallback: true
      });
      (wt1 as any).recordChallengeSubmission({
        batchId: 1,
        status: "BROADCAST_PENDING",
        method: "challengeStateTransition",
        txHash: chTx.hash,
        nonce: chTx.nonce,
        attempts: 1
      });
      wt1.close();

      // Restarted Instance 2 recovers BROADCAST_PENDING -> CONFIRMED without broadcasting a duplicate tx
      const events2: ChallengeLifecycleEvent[] = [];
      const wt2 = new OreVeilWatchtower({
        provider: ethers.provider,
        settlerAddress: settlerAddr,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        dbPath,
        insecureTestOnlyDisableCometBft: true,
        requireCometBft: false,
        insecureTestOnlyDisableMpt: true,
        requireMptVerification: false,
        autoChallengeEnabled: true,
        challengerSigner: challenger,
      insecureTestOnlyAllowSendTransactionFallback: true,
        onChallengeEvent: (e) => events2.push(e)
      });

      const recovered = await wt2.evaluateAndSubmitChallenges();
      expect(recovered).to.have.lengthOf(1);
      expect(recovered[0].submitted).to.be.false;
      expect(recovered[0].status).to.equal("CONFIRMED");
      expect(recovered[0].txHash).to.equal(chTx.hash);
      expect(recovered[0].reasonCode).to.equal(6);
      expect(wt2.challengeTxCount).to.equal(0);
      expect(events2.map((e) => e.stage)).to.include.members([
        "CHALLENGE_RECOVERY_RESUMED",
        "CHALLENGE_TX_CONFIRMED"
      ]);
      wt2.close();
    } finally {
      try {
        fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
      } catch {
        // Ignore transient Windows SQLite WAL handle release delay in temp cleanup
      }
    }
  });

  it("11. two concurrent workers sharing SQLite DB do not submit duplicate challenges", async function () {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "oreveil-wt-concurrent-"));
    const dbPath = path.join(tmpDir, "watchtower.sqlite");
    try {
      const daBytes = makeV2Payload(1, 1);
      const forgedRoot = ethers.keccak256(ethers.toUtf8Bytes("forged-concurrent"));
      const tx = await settler
        .connect(sequencer)
        .settleBatch(1, ethers.ZeroHash, forgedRoot, ethers.ZeroHash, daBytes, dummySig);
      const rcpt = await tx.wait();

      const commonOpts = {
        provider: ethers.provider,
        settlerAddress: settlerAddr,
        contractVersion: "V2_ACTIVE" as const,
        chainId: CHAIN_ID,
        feeVault: feeVault.address,
        dbPath,
        insecureTestOnlyDisableCometBft: true,
        requireCometBft: false,
        insecureTestOnlyDisableMpt: true,
        requireMptVerification: false,
        autoChallengeEnabled: true,
        challengerSigner: challenger,
      insecureTestOnlyAllowSendTransactionFallback: true
      };

      const wt1 = new OreVeilWatchtower(commonOpts);
      const wt2 = new OreVeilWatchtower(commonOpts);

      const candidate = {
        batchId: 1,
        blockNumber: rcpt!.blockNumber,
        transactionHash: rcpt!.hash,
        reason: "StateTransitionMismatch: concurrent test",
        daPayload: daBytes,
        prevAccounts: []
      };
      wt1.pendingChallengeCandidates.set(1, candidate);
      wt2.pendingChallengeCandidates.set(1, candidate);

      const [r1, r2] = await Promise.all([
        wt1.evaluateAndSubmitChallenges(),
        wt2.evaluateAndSubmitChallenges()
      ]);

      const totalSubmitted =
        r1.filter((r) => r.submitted).length + r2.filter((r) => r.submitted).length;
      expect(totalSubmitted).to.equal(1);
      expect(wt1.challengeTxCount + wt2.challengeTxCount).to.equal(1);
      expect(await settler.batchChallenged(1)).to.be.true;
      wt1.close();
      wt2.close();
    } finally {
      try {
        fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
      } catch {
        // Ignore transient Windows SQLite WAL handle release delay in temp cleanup
      }
    }
  });

  it("12. transient RPC / nonce replacement errors retry with backoff and succeed", async function () {
    const daBytes = makeV2Payload(1, 1);
    const forgedRoot = ethers.keccak256(ethers.toUtf8Bytes("forged-retry"));
    const tx = await settler
      .connect(sequencer)
      .settleBatch(1, ethers.ZeroHash, forgedRoot, ethers.ZeroHash, daBytes, dummySig);
    const rcpt = await tx.wait();

    // Wrap provider.getBlock("latest") to throw a transient error on the first call, then succeed
    let blockLatestCalls = 0;
    const flakyProvider = new Proxy(ethers.provider, {
      get(target, prop, receiver) {
        if (prop === "getBlock") {
          return async (tag: any) => {
            if (tag === "latest") {
              blockLatestCalls++;
              if (blockLatestCalls === 1) {
                throw new Error("ETIMEDOUT: transient RPC timeout");
              }
            }
            return target.getBlock(tag);
          };
        }
        const val = Reflect.get(target, prop, receiver);
        return typeof val === "function" ? val.bind(target) : val;
      }
    });

    const wt = new OreVeilWatchtower({
      provider: flakyProvider,
      settlerAddress: settlerAddr,
      contractVersion: "V2_ACTIVE",
      chainId: CHAIN_ID,
      feeVault: feeVault.address,
      dbPath: ":memory:",
      insecureTestOnlyDisableCometBft: true,
      requireCometBft: false,
      insecureTestOnlyDisableMpt: true,
      requireMptVerification: false,
      autoChallengeEnabled: true,
      challengerSigner: challenger,
      insecureTestOnlyAllowSendTransactionFallback: true,
      challengeMaxRetries: 2,
      challengeRetryBackoffMs: 10
    });

    wt.pendingChallengeCandidates.set(1, {
      batchId: 1,
      blockNumber: rcpt!.blockNumber,
      transactionHash: rcpt!.hash,
      reason: "StateTransitionMismatch: transient retry test",
      daPayload: daBytes,
      prevAccounts: []
    });

    const results = await wt.evaluateAndSubmitChallenges();
    expect(results).to.have.lengthOf(1);
    expect(results[0].submitted).to.be.true;
    expect(results[0].status).to.equal("CONFIRMED");
    expect(results[0].attempts).to.equal(2);
    expect(await settler.batchChallenged(1)).to.be.true;
    wt.close();
  });

  it("13. rejects underfunded challengerSigner (< 1.0 QOR default) without broadcasting", async function () {
    const lowBalanceWallet = ethers.Wallet.createRandom(ethers.provider);
    const daBytes = makeV2Payload(1, 1);
    const forgedRoot = ethers.keccak256(ethers.toUtf8Bytes("forged-low-bal"));
    const tx = await settler
      .connect(sequencer)
      .settleBatch(1, ethers.ZeroHash, forgedRoot, ethers.ZeroHash, daBytes, dummySig);
    const rcpt = await tx.wait();

    const wt = new OreVeilWatchtower({
      provider: ethers.provider,
      settlerAddress: settlerAddr,
      contractVersion: "V2_ACTIVE",
      chainId: CHAIN_ID,
      feeVault: feeVault.address,
      dbPath: ":memory:",
      insecureTestOnlyDisableCometBft: true,
      requireCometBft: false,
      insecureTestOnlyDisableMpt: true,
      requireMptVerification: false,
      autoChallengeEnabled: true,
      challengerSigner: lowBalanceWallet
    });

    wt.pendingChallengeCandidates.set(1, {
      batchId: 1,
      blockNumber: rcpt!.blockNumber,
      transactionHash: rcpt!.hash,
      reason: "StateTransitionMismatch: low balance test",
      daPayload: daBytes,
      prevAccounts: []
    });

    const results = await wt.evaluateAndSubmitChallenges();
    expect(results).to.have.lengthOf(1);
    expect(results[0].submitted).to.be.false;
    expect(results[0].status).to.equal("FAILED");
    expect(results[0].error).to.include("below required 1.0 QOR");
    expect(wt.challengeTxCount).to.equal(0);
    wt.close();
  });

  it("14. durable pre-broadcast outbox (Wallet): tests crash before signing, after signing, after persist, after RPC accept, and after broadcast", async function () {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "oreveil-wt-outbox-"));
    const dbPath = path.join(tmpDir, "watchtower.sqlite");
    try {
      const fundedWallet = ethers.Wallet.createRandom(ethers.provider);
      await owner.sendTransaction({ to: fundedWallet.address, value: ethers.parseEther("5.0") });

      const daBytes = makeV2Payload(1, 1);
      const forgedRoot = ethers.keccak256(ethers.toUtf8Bytes("forged-outbox"));
      const tx = await settler
        .connect(sequencer)
        .settleBatch(1, ethers.ZeroHash, forgedRoot, ethers.ZeroHash, daBytes, dummySig);
      const rcpt = await tx.wait();

      const baseOpts = {
        provider: ethers.provider,
        settlerAddress: settlerAddr,
        contractVersion: "V2_ACTIVE" as const,
        chainId: CHAIN_ID,
        feeVault: feeVault.address,
        dbPath,
        insecureTestOnlyDisableCometBft: true,
        requireCometBft: false,
        insecureTestOnlyDisableMpt: true,
        requireMptVerification: false,
        autoChallengeEnabled: true,
        challengeMaxRetries: 0
      };
      const candidate = {
        batchId: 1,
        blockNumber: rcpt!.blockNumber,
        transactionHash: rcpt!.hash,
        reason: "StateTransitionMismatch: outbox crash test",
        daPayload: daBytes,
        prevAccounts: []
      };

      // Crash 1: Before signing
      {
        const crashBeforeSign = new Proxy(fundedWallet, {
          get(target, prop, receiver) {
            if (prop === "signTransaction") {
              return async () => {
                throw new Error("CRASH_BEFORE_SIGN");
              };
            }
            const val = Reflect.get(target, prop, receiver);
            return typeof val === "function" ? val.bind(target) : val;
          }
        });
        const wt = new OreVeilWatchtower({ ...baseOpts, challengerSigner: crashBeforeSign });
        wt.pendingChallengeCandidates.set(1, candidate);
        const r = await wt.evaluateAndSubmitChallenges();
        expect(r[0].status).to.equal("REVERTED");
        expect(r[0].error).to.include("CRASH_BEFORE_SIGN");
        expect(await settler.batchChallenged(1)).to.be.false;
        wt.close();
      }

      // Crash 2: After signing, before persistence (no broadcast occurs)
      {
        let signedOnce = false;
        const wt = new OreVeilWatchtower({ ...baseOpts, challengerSigner: fundedWallet });
        const origRecord = (wt as any).recordChallengeSubmission.bind(wt);
        (wt as any).recordChallengeSubmission = (p: any) => {
          if (p.status === "SIGNED_OUTBOX") {
            signedOnce = true;
            throw new Error("CRASH_BEFORE_PERSIST");
          }
          return origRecord(p);
        };
        wt.pendingChallengeCandidates.set(1, candidate);
        const r = await wt.evaluateAndSubmitChallenges();
        expect(signedOnce).to.be.true;
        expect(r[0].status).to.equal("REVERTED");
        expect(await settler.batchChallenged(1)).to.be.false;
        wt.close();
      }

      // Crash 3: After SIGNED_OUTBOX persistence, before broadcastTransaction
      {
        const crashBeforeBroadcastProv = new Proxy(ethers.provider, {
          get(target, prop, receiver) {
            if (prop === "broadcastTransaction") {
              return async () => {
                throw new Error("CRASH_AFTER_OUTBOX_PERSIST");
              };
            }
            const val = Reflect.get(target, prop, receiver);
            return typeof val === "function" ? val.bind(target) : val;
          }
        });
        const walletOnCrashProv = fundedWallet.connect(crashBeforeBroadcastProv);
        const wt = new OreVeilWatchtower({
          ...baseOpts,
          provider: crashBeforeBroadcastProv,
          challengerSigner: walletOnCrashProv
        });
        wt.pendingChallengeCandidates.set(1, candidate);
        const r = await wt.evaluateAndSubmitChallenges();
        expect(r[0].status).to.equal("SIGNED_OUTBOX");
        const outboxHash = wt.getChallengeSubmission(1)?.txHash;
        expect(wt.getChallengeSubmission(1)?.status).to.equal("SIGNED_OUTBOX");
        expect(outboxHash).to.match(/^0x[0-9a-fA-F]{64}$/);
        expect(await settler.batchChallenged(1)).to.be.false;
        wt.close();

        // Restart recovery sees SIGNED_OUTBOX with unconsumed nonce, deterministically reconstructs the EXACT same txHash, broadcasts & confirms it!
        const wtRecover = new OreVeilWatchtower({ ...baseOpts, challengerSigner: fundedWallet });
        const rec = await wtRecover.evaluateAndSubmitChallenges();
        expect(rec).to.have.lengthOf(1);
        expect(rec[0].status).to.equal("CONFIRMED");
        expect(rec[0].txHash).to.equal(outboxHash);
        expect(rec[0].reasonCode).to.equal(6);
        expect(await settler.batchChallenged(1)).to.be.true;
        wtRecover.close();
      }

      // Crash 4: After RPC acceptance (broadcastTransaction mines on-chain) but before response reaches Watchtower
      {
        const SettlerFactory4 = await ethers.getContractFactory("OreVeilSettler");
        const settler4 = (await SettlerFactory4.deploy(owner.address)) as unknown as OreVeilSettler;
        await settler4.waitForDeployment();
        const settler4Addr = await settler4.getAddress();
        await settler4.connect(owner).setTimingParameters(600, 3600);
        await settler4.connect(owner).setTrustedFeeVault(feeVault.address);
        const validPubKey4 = await settler.sequencerPublicKey();
        const kemKeyHash4 = ethers.keccak256(ethers.toUtf8Bytes("kem-key-4"));
        await settler4.connect(sequencer).registerSequencer(validPubKey4, kemKeyHash4, refundAddr.address, {
          value: ethers.parseEther("10.0")
        });
        const daBytes4 = makeV2Payload(1, 1);
        const forgedRoot4 = ethers.keccak256(ethers.toUtf8Bytes("forged-outbox-4"));
        const tx4 = await settler4
          .connect(sequencer)
          .settleBatch(1, ethers.ZeroHash, forgedRoot4, ethers.ZeroHash, daBytes4, dummySig);
        const rcpt4 = await tx4.wait();
        const dbPath4 = path.join(tmpDir, "outbox-crash4.db");
        const candidate4 = {
          batchId: 1,
          blockNumber: rcpt4!.blockNumber,
          transactionHash: rcpt4!.hash,
          reason: "StateTransitionMismatch: outbox crash 4 test",
          daPayload: daBytes4,
          prevAccounts: []
        };
        const crashAfterRpcAcceptProv = new Proxy(ethers.provider, {
          get(target, prop, receiver) {
            if (prop === "broadcastTransaction") {
              return async (signedHex: string) => {
                const realResp = await target.broadcastTransaction(signedHex);
                await realResp.wait(); // Mined on-chain!
                throw new Error("CRASH_AFTER_RPC_ACCEPT_BEFORE_RESPONSE");
              };
            }
            const val = Reflect.get(target, prop, receiver);
            return typeof val === "function" ? val.bind(target) : val;
          }
        });
        const walletOnAcceptCrash = fundedWallet.connect(crashAfterRpcAcceptProv);
        const wt = new OreVeilWatchtower({
          ...baseOpts,
          settlerAddress: settler4Addr,
          dbPath: dbPath4,
          provider: crashAfterRpcAcceptProv,
          challengerSigner: walletOnAcceptCrash
        });
        wt.pendingChallengeCandidates.set(1, candidate4);
        const r = await wt.evaluateAndSubmitChallenges();
        // Pre-broadcast SIGNED_OUTBOX already persisted txHash!
        expect(r[0].status).to.equal("SIGNED_OUTBOX");
        expect(wt.getChallengeSubmission(1)?.status).to.equal("SIGNED_OUTBOX");
        expect(await settler4.batchChallenged(1)).to.be.true;
        wt.close();

        // Restarted Watchtower recovers SIGNED_OUTBOX -> CONFIRMED with full event attribution, zero duplicate broadcast!
        const wtRestart = new OreVeilWatchtower({
          ...baseOpts,
          settlerAddress: settler4Addr,
          dbPath: dbPath4,
          challengerSigner: fundedWallet
        });
        const rec = await wtRestart.evaluateAndSubmitChallenges();
        expect(rec).to.have.lengthOf(1);
        expect(rec[0].status).to.equal("CONFIRMED");
        expect(rec[0].reasonCode).to.equal(6);
        expect(wtRestart.challengeTxCount).to.equal(0);
        wtRestart.close();
      }
    } finally {
      try {
        fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
      } catch {
        // Ignore transient Windows SQLite WAL handle release delay in temp cleanup
      }
    }
  });

  it("15. validates challenger EVM authorization window & PQC key (rejects expired/under-budget/nativeOnly/wrong-target)", async function () {
    const daBytes = makeV2Payload(1, 1);
    const forgedRoot = ethers.keccak256(ethers.toUtf8Bytes("forged-win-check"));
    const tx = await settler
      .connect(sequencer)
      .settleBatch(1, ethers.ZeroHash, forgedRoot, ethers.ZeroHash, daBytes, dummySig);
    const rcpt = await tx.wait();

    const makeWin = (overrides: Partial<any> = {}) => ({
      found: true,
      live: true,
      openedHeight: 100n,
      expiryHeight: 200n,
      maxTxs: 10n,
      usedTxs: 0n,
      maxValue: 10_000_000n, // 10 QOR in uqor
      usedValue: 0n,
      remainingBlocks: 50n,
      remainingTxs: 10n,
      remainingValue: 10_000_000n,
      nativeOnly: false,
      allowedTargets: [],
      ...overrides
    });

    const cases: Array<{ name: string; win: any; errRe: RegExp }> = [
      { name: "not live", win: makeWin({ live: false }), errRe: /not live/ },
      { name: "insufficient blocks", win: makeWin({ remainingBlocks: 2n }), errRe: /remainingBlocks/ },
      { name: "insufficient txs", win: makeWin({ remainingTxs: 0n }), errRe: /remainingTxs/ },
      { name: "insufficient maxValue", win: makeWin({ remainingValue: 100n }), errRe: /remainingValue/ },
      { name: "nativeOnly=true", win: makeWin({ nativeOnly: true }), errRe: /nativeOnly=true/ },
      {
        name: "allowedTargets excludes settler",
        win: makeWin({ allowedTargets: ["0x000000000000000000000000000000000000dead"] }),
        errRe: /allowedTargets/
      }
    ];

    for (const c of cases) {
      const wt = new OreVeilWatchtower({
        provider: ethers.provider,
        settlerAddress: settlerAddr,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        feeVault: feeVault.address,
        dbPath: ":memory:",
        insecureTestOnlyDisableCometBft: true,
        requireCometBft: false,
        insecureTestOnlyDisableMpt: true,
        requireMptVerification: false,
        autoChallengeEnabled: true,
        challengerSigner: challenger,
      insecureTestOnlyAllowSendTransactionFallback: true,
        requireEvmWindowCheck: true,
        windowFetcher: async () => c.win
      });
      wt.pendingChallengeCandidates.set(1, {
        batchId: 1,
        blockNumber: rcpt!.blockNumber,
        transactionHash: rcpt!.hash,
        reason: "StateTransitionMismatch: window check",
        daPayload: daBytes,
        prevAccounts: []
      });
      const res = await wt.evaluateAndSubmitChallenges();
      expect(res[0].status, c.name).to.equal("FAILED");
      expect(res[0].error, c.name).to.match(c.errRe);
      expect(wt.challengeTxCount, c.name).to.equal(0);
      wt.close();
    }

    // Valid window passes and submits!
    const wtOk = new OreVeilWatchtower({
      provider: ethers.provider,
      settlerAddress: settlerAddr,
      contractVersion: "V2_ACTIVE",
      chainId: CHAIN_ID,
      feeVault: feeVault.address,
      dbPath: ":memory:",
      insecureTestOnlyDisableCometBft: true,
      requireCometBft: false,
      insecureTestOnlyDisableMpt: true,
      requireMptVerification: false,
      autoChallengeEnabled: true,
      challengerSigner: challenger,
      insecureTestOnlyAllowSendTransactionFallback: true,
      requireEvmWindowCheck: true,
      windowFetcher: async () => makeWin({ allowedTargets: [settlerAddr] })
    });
    wtOk.pendingChallengeCandidates.set(1, {
      batchId: 1,
      blockNumber: rcpt!.blockNumber,
      transactionHash: rcpt!.hash,
      reason: "StateTransitionMismatch: valid window",
      daPayload: daBytes,
      prevAccounts: []
    });
    const okRes = await wtOk.evaluateAndSubmitChallenges();
    expect(okRes[0].status).to.equal("CONFIRMED");
    wtOk.close();
  });

  it("16. tight attribution: externally challenged batch is recorded as EXTERNALLY_CHALLENGED, never CONFIRMED for Watchtower", async function () {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "oreveil-wt-ext-"));
    const dbPath = path.join(tmpDir, "watchtower.sqlite");
    try {
      const daBytes = makeV2Payload(1, 1);
      const forgedRoot = ethers.keccak256(ethers.toUtf8Bytes("forged-ext"));
      await settler
        .connect(sequencer)
        .settleBatch(1, ethers.ZeroHash, forgedRoot, ethers.ZeroHash, daBytes, dummySig);

      // An EXTERNAL account (owner) challenges the batch first!
      const extTx = await settler
        .connect(owner)
        .challengeStateTransition(1, daBytes, [], 0, 0);
      await extTx.wait();

      const wt = new OreVeilWatchtower({
        provider: ethers.provider,
        settlerAddress: settlerAddr,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        dbPath,
        insecureTestOnlyDisableCometBft: true,
        requireCometBft: false,
        insecureTestOnlyDisableMpt: true,
        requireMptVerification: false,
        autoChallengeEnabled: true,
        challengerSigner: challenger,
      insecureTestOnlyAllowSendTransactionFallback: true
      });
      // Simulate Watchtower having a BROADCAST_PENDING tx that wasn't the winning tx
      (wt as any).recordChallengeSubmission({
        batchId: 1,
        status: "BROADCAST_PENDING",
        method: "challengeStateTransition",
        txHash: "0x" + "99".repeat(32),
        nonce: 0,
        attempts: 1
      });

      const events: ChallengeLifecycleEvent[] = [];
      wt.onChallengeEvent = (e) => events.push(e);
      const rec = await wt.evaluateAndSubmitChallenges();
      expect(rec).to.have.lengthOf(1);
      expect(rec[0].status).to.equal("EXTERNALLY_CHALLENGED");
      expect(wt.getChallengeSubmission(1)?.status).to.equal("EXTERNALLY_CHALLENGED");
      expect(events.some((e) => e.stage === "CHALLENGE_EXTERNALLY_CHALLENGED")).to.be.true;
      wt.close();
    } finally {
      try {
        fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
      } catch {
        // Ignore transient Windows SQLite WAL handle release delay in temp cleanup
      }
    }
  });

  it("17. verifies fraud classification & execution for Reasons 1, 2, 3, 5, and 7 + benchmarks challengeBatch() gas", async function () {
    // Reason 2 (MARKET_CONSERVATION_VIOLATION) & benchmark with 40 fills + 10 withdrawals
    const tokenA = "0x0000000000000000000000000000000000000000";
    const tokenB = "0x000000000000000000000000000000000000aaaa";
    const fills: any[] = [];
    for (let i = 0; i < 20; i++) {
      const buyer = ethers.getAddress("0x" + (i + 10).toString(16).padStart(40, "0"));
      const seller = ethers.getAddress("0x" + (i + 100).toString(16).padStart(40, "0"));
      fills.push({
        orderNonce: BigInt(i + 1),
        trader: buyer,
        orderId: ethers.keccak256(ethers.toUtf8Bytes(`b-${i}`)).slice(0, 34),
        side: "BUY",
        baseAmountFilled: 10n,
        quoteAmountFilled: 100n,
        feeAmount: 0n
      });
      fills.push({
        orderNonce: BigInt(i + 1),
        trader: seller,
        orderId: ethers.keccak256(ethers.toUtf8Bytes(`s-${i}`)).slice(0, 34),
        side: "SELL",
        baseAmountFilled: 10n,
        quoteAmountFilled: i === 0 ? 90n : 99n, // i===0 violates conservation (90 + 1 != 100)!
        feeAmount: 1n
      });
    }
    const withdrawals = Array.from({ length: 10 }, (_, idx) => ({
      index: idx,
      recipient: ethers.getAddress("0x" + (idx + 200).toString(16).padStart(40, "0")),
      asset: tokenA,
      amount: 1n
    }));
    const daLarge = encodeBatchDA({
      version: 2,
      batchId: 1,
      epochId: 1,
      feeVault: feeVault.address,
      depositCutoffBlockNumber: 0,
      depositCutoffBlockHash: ethers.ZeroHash,
      postAccountCount: 0,
      markets: [{ baseToken: tokenA, quoteToken: tokenB, clearingPrice: 10n ** 18n, totalVolume: 200n, fills }],
      withdrawals
    });
    const dataHash = computeCanonicalDataHash(daLarge);
    const tx = await settler
      .connect(sequencer)
      .settleBatch(1, ethers.ZeroHash, ethers.ZeroHash, ethers.ZeroHash, daLarge, dummySig);
    const rcpt = await tx.wait();

    const wt = new OreVeilWatchtower({
      provider: ethers.provider,
      settlerAddress: settlerAddr,
      contractVersion: "V2_ACTIVE",
      chainId: CHAIN_ID,
      feeVault: feeVault.address,
      dbPath: ":memory:",
      insecureTestOnlyDisableCometBft: true,
      requireCometBft: false,
      insecureTestOnlyDisableMpt: true,
      requireMptVerification: false,
      autoChallengeEnabled: true,
      challengerSigner: challenger,
      insecureTestOnlyAllowSendTransactionFallback: true
    });
    const replay = wt.processBatchWithDeposits({
      batchEvent: {
        batchId: 1,
        prevStateRoot: ethers.ZeroHash,
        newStateRoot: ethers.ZeroHash,
        withdrawalRoot: ethers.ZeroHash,
        dataHash,
        blockNumber: rcpt!.blockNumber,
        transactionHash: rcpt!.hash,
        logIndex: 0
      },
      daPayload: daLarge,
      prevCutoffBlock: 0,
      depositCutoffBlock: 0
    });
    expect(replay.success).to.be.false;
    expect(replay.divergenceReason).to.include("MARKET_CONSERVATION_VIOLATION");

    const res = await wt.evaluateAndSubmitChallenges();
    expect(res[0].status).to.equal("CONFIRMED");
    expect(res[0].method).to.equal("challengeBatch");
    expect(res[0].reasonCode).to.equal(2);
    const chReceipt = await ethers.provider.getTransactionReceipt(res[0].txHash!);
    console.log(`    [Benchmark] challengeBatch (40 fills, 10 withdrawals, ${daLarge.length}B DA): gasUsed=${chReceipt!.gasUsed}`);
    expect(chReceipt!.gasUsed).to.be.lessThan(2_000_000n);
    wt.close();
  });

  it("18. Reason 1: malformed DA (marketCount=1 with truncated body) triggers challengeBatch() with reasonCode=1", async function () {
    const baseDa = encodeBatchDA({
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
    const daMalformed = new Uint8Array(baseDa);
    daMalformed[81] = 0;
    daMalformed[82] = 1; // Claim 1 market in 85-byte payload -> truncated market table (Reason 1)
    const dataHash = computeCanonicalDataHash(daMalformed);
    const tx = await settler
      .connect(sequencer)
      .settleBatch(1, ethers.ZeroHash, ethers.ZeroHash, ethers.ZeroHash, daMalformed, dummySig);
    const rcpt = await tx.wait();

    const wt = new OreVeilWatchtower({
      provider: ethers.provider,
      settlerAddress: settlerAddr,
      contractVersion: "V2_ACTIVE",
      chainId: CHAIN_ID,
      feeVault: feeVault.address,
      dbPath: ":memory:",
      insecureTestOnlyDisableCometBft: true,
      requireCometBft: false,
      insecureTestOnlyDisableMpt: true,
      requireMptVerification: false,
      autoChallengeEnabled: true,
      challengerSigner: challenger,
      insecureTestOnlyAllowSendTransactionFallback: true
    });
    const replay = wt.processBatchWithDeposits({
      batchEvent: {
        batchId: 1,
        prevStateRoot: ethers.ZeroHash,
        newStateRoot: ethers.ZeroHash,
        withdrawalRoot: ethers.ZeroHash,
        dataHash,
        blockNumber: rcpt!.blockNumber,
        transactionHash: rcpt!.hash,
        logIndex: 0
      },
      daPayload: daMalformed,
      prevCutoffBlock: 0,
      depositCutoffBlock: 0
    });
    expect(replay.success).to.be.false;

    const res = await wt.evaluateAndSubmitChallenges();
    expect(res).to.have.lengthOf(1);
    expect(res[0].status).to.equal("CONFIRMED");
    expect(res[0].method).to.equal("challengeBatch");
    expect(res[0].reasonCode).to.equal(1);
    wt.close();
  });

  it("19. Reason 3: intra-batch duplicate orderNonce triggers challengeBatch() with reasonCode=3", async function () {
    const tokenA = "0x0000000000000000000000000000000000000000";
    const tokenB = "0x000000000000000000000000000000000000aaaa";
    const buyer = ethers.getAddress("0x0000000000000000000000000000000000000b01");
    const seller1 = ethers.getAddress("0x0000000000000000000000000000000000000b02");
    const seller2 = ethers.getAddress("0x0000000000000000000000000000000000000b03");
    const block1 = await ethers.provider.getBlock(1);
    const daDupNonce = encodeBatchDA({
      version: 2,
      batchId: 1,
      epochId: 1,
      feeVault: feeVault.address,
      depositCutoffBlockNumber: 1,
      depositCutoffBlockHash: block1!.hash!,
      postAccountCount: 0,
      markets: [
        {
          baseToken: tokenA,
          quoteToken: tokenB,
          clearingPrice: 10n ** 18n,
          totalVolume: 20n,
          fills: [
            {
              orderNonce: 1n,
              trader: buyer,
              orderId: ethers.keccak256(ethers.toUtf8Bytes("dup-b1")).slice(0, 34),
              side: "BUY",
              baseAmountFilled: 10n,
              quoteAmountFilled: 100n,
              feeAmount: 0n
            },
            {
              orderNonce: 1n, // Duplicate nonce for same trader in same batch!
              trader: buyer,
              orderId: ethers.keccak256(ethers.toUtf8Bytes("dup-b2")).slice(0, 34),
              side: "BUY",
              baseAmountFilled: 10n,
              quoteAmountFilled: 100n,
              feeAmount: 0n
            },
            {
              orderNonce: 1n,
              trader: seller1,
              orderId: ethers.keccak256(ethers.toUtf8Bytes("dup-s1")).slice(0, 34),
              side: "SELL",
              baseAmountFilled: 10n,
              quoteAmountFilled: 99n,
              feeAmount: 1n
            },
            {
              orderNonce: 2n,
              trader: seller2,
              orderId: ethers.keccak256(ethers.toUtf8Bytes("dup-s2")).slice(0, 34),
              side: "SELL",
              baseAmountFilled: 10n,
              quoteAmountFilled: 99n,
              feeAmount: 1n
            }
          ]
        }
      ],
      withdrawals: []
    });
    const dataHash = computeCanonicalDataHash(daDupNonce);
    const tx = await settler
      .connect(sequencer)
      .settleBatch(1, ethers.ZeroHash, ethers.ZeroHash, ethers.ZeroHash, daDupNonce, dummySig);
    const rcpt = await tx.wait();

    const wt = new OreVeilWatchtower({
      provider: ethers.provider,
      settlerAddress: settlerAddr,
      contractVersion: "V2_ACTIVE",
      chainId: CHAIN_ID,
      feeVault: feeVault.address,
      dbPath: ":memory:",
      insecureTestOnlyDisableCometBft: true,
      requireCometBft: false,
      insecureTestOnlyDisableMpt: true,
      requireMptVerification: false,
      autoChallengeEnabled: true,
      challengerSigner: challenger,
      insecureTestOnlyAllowSendTransactionFallback: true
    });
    (wt as any).wtDb
      .prepare("INSERT OR IGNORE INTO wt_verified_blocks (chain_id, settler_address, block_number, block_hash, parent_hash) VALUES (?, ?, ?, ?, ?)")
      .run(CHAIN_ID, settlerAddr.toLowerCase(), 1, block1!.hash!, ethers.ZeroHash);
    wt.ingestFinalizedDeposits([
      { userAddress: buyer, assetAddress: tokenB, amountWei: 1000n, blockNumber: 1, blockHash: block1!.hash!, txHash: ethers.keccak256(ethers.toUtf8Bytes("d1")), logIndex: 0 },
      { userAddress: seller1, assetAddress: tokenA, amountWei: 100n, blockNumber: 1, blockHash: block1!.hash!, txHash: ethers.keccak256(ethers.toUtf8Bytes("d2")), logIndex: 1 },
      { userAddress: seller2, assetAddress: tokenA, amountWei: 100n, blockNumber: 1, blockHash: block1!.hash!, txHash: ethers.keccak256(ethers.toUtf8Bytes("d3")), logIndex: 2 }
    ]);
    const replay = wt.processBatchWithDeposits({
      batchEvent: {
        batchId: 1,
        prevStateRoot: ethers.ZeroHash,
        newStateRoot: ethers.ZeroHash,
        withdrawalRoot: ethers.ZeroHash,
        dataHash,
        blockNumber: rcpt!.blockNumber,
        transactionHash: rcpt!.hash,
        logIndex: 0
      },
      daPayload: daDupNonce,
      prevCutoffBlock: 0,
      depositCutoffBlock: 1
    });
    expect(replay.success).to.be.false;
    expect(replay.divergenceReason).to.include("REPLAYED_FILL_NONCE");

    const res = await wt.evaluateAndSubmitChallenges();
    expect(res).to.have.lengthOf(1);
    expect(res[0].status).to.equal("CONFIRMED");
    expect(res[0].method).to.equal("challengeBatch");
    expect(res[0].reasonCode).to.equal(3);
    wt.close();
  });

  it("20. Reason 5: cross-batch replayed orderNonce triggers challengeBatch() with reasonCode=5", async function () {
    const tokenA = "0x0000000000000000000000000000000000000000";
    const tokenB = "0x000000000000000000000000000000000000aaaa";
    const buyer = challenger.address;
    const seller = refundAddr.address;
    const block1 = await ethers.provider.getBlock(1);

    const makeFillBatch = (batchId: number, cutoffBlock: number, cutoffHash: string) =>
      encodeBatchDA({
        version: 2,
        batchId,
        epochId: batchId,
        feeVault: feeVault.address,
        depositCutoffBlockNumber: cutoffBlock,
        depositCutoffBlockHash: cutoffHash,
        postAccountCount: 0,
        markets: [
          {
            baseToken: tokenA,
            quoteToken: tokenB,
            clearingPrice: 10n ** 18n,
            totalVolume: 10n,
            fills: [
              {
                orderNonce: 7n,
                trader: buyer,
                orderId: ethers.keccak256(ethers.toUtf8Bytes(`cb-b-${batchId}`)).slice(0, 34),
                side: "BUY",
                baseAmountFilled: 10n,
                quoteAmountFilled: 100n,
                feeAmount: 0n
              },
              {
                orderNonce: 7n,
                trader: seller,
                orderId: ethers.keccak256(ethers.toUtf8Bytes(`cb-s-${batchId}`)).slice(0, 34),
                side: "SELL",
                baseAmountFilled: 10n,
                quoteAmountFilled: 99n,
                feeAmount: 1n
              }
            ]
          }
        ],
        withdrawals: []
      });

    // Batch 1 settles honestly with orderNonce=7n for buyer & seller
    const da1 = encodeBatchDA({
      version: 2,
      batchId: 1,
      epochId: 1,
      feeVault: feeVault.address,
      depositCutoffBlockNumber: 1,
      depositCutoffBlockHash: block1!.hash!,
      postAccountCount: 5,
      markets: [
        {
          baseToken: tokenA,
          quoteToken: tokenB,
          clearingPrice: 10n ** 18n,
          totalVolume: 10n,
          fills: [
            {
              orderNonce: 7n,
              trader: buyer,
              orderId: ethers.keccak256(ethers.toUtf8Bytes("cb-b-1")).slice(0, 34),
              side: "BUY",
              baseAmountFilled: 10n,
              quoteAmountFilled: 100n,
              feeAmount: 0n
            },
            {
              orderNonce: 7n,
              trader: seller,
              orderId: ethers.keccak256(ethers.toUtf8Bytes("cb-s-1")).slice(0, 34),
              side: "SELL",
              baseAmountFilled: 10n,
              quoteAmountFilled: 99n,
              feeAmount: 1n
            }
          ]
        }
      ],
      withdrawals: []
    });
    const dataHash1 = computeCanonicalDataHash(da1);

    // Compute exact post-Batch-1 state root using an isolated Watchtower helper
    const wtHelper = new OreVeilWatchtower({
      provider: ethers.provider,
      settlerAddress: settlerAddr,
      contractVersion: "V2_ACTIVE",
      chainId: CHAIN_ID,
      feeVault: feeVault.address,
      dbPath: ":memory:",
      insecureTestOnlyDisableCometBft: true,
      requireCometBft: false,
      insecureTestOnlyDisableMpt: true,
      requireMptVerification: false
    });
    (wtHelper as any).wtDb
      .prepare("INSERT OR IGNORE INTO wt_verified_blocks (chain_id, settler_address, block_number, block_hash, parent_hash) VALUES (?, ?, ?, ?, ?)")
      .run(CHAIN_ID, settlerAddr.toLowerCase(), 1, block1!.hash!, ethers.ZeroHash);
    wtHelper.ingestFinalizedDeposits([
      { userAddress: buyer, assetAddress: tokenB, amountWei: 1000n, blockNumber: 1, blockHash: block1!.hash!, txHash: ethers.keccak256(ethers.toUtf8Bytes("cb-d1")), logIndex: 0 },
      { userAddress: seller, assetAddress: tokenA, amountWei: 100n, blockNumber: 1, blockHash: block1!.hash!, txHash: ethers.keccak256(ethers.toUtf8Bytes("cb-d2")), logIndex: 1 }
    ]);
    const helperRes = wtHelper.processBatchWithDeposits({
      batchEvent: {
        batchId: 1,
        prevStateRoot: ethers.ZeroHash,
        newStateRoot: ethers.ZeroHash,
        withdrawalRoot: ethers.ZeroHash,
        dataHash: dataHash1,
        blockNumber: 2,
        transactionHash: ethers.ZeroHash,
        logIndex: 0
      },
      daPayload: da1,
      prevCutoffBlock: 0,
      depositCutoffBlock: 1
    });
    wtHelper.close();
    const rootMatch = helperRes.divergenceReason?.match(/diverges from Watchtower root (0x[0-9a-fA-F]{64})/);
    const validStateRoot1 = rootMatch ? rootMatch[1] : helperRes.computedStateRoot;
    if (validStateRoot1 === ethers.ZeroHash) {
      throw new Error(`helperRes did not compute state root: ${JSON.stringify(helperRes)}`);
    }

    const tx1 = await settler
      .connect(sequencer)
      .settleBatch(1, ethers.ZeroHash, validStateRoot1, ethers.ZeroHash, da1, dummySig);
    const rcpt1 = await tx1.wait();

    // Advance past Batch 1's 600s challenge window before settling Batch 2
    await time.increase(601);

    // Batch 2 replays orderNonce=7n for buyer & seller
    const da2 = makeFillBatch(2, 1, block1!.hash!);
    const dataHash2 = computeCanonicalDataHash(da2);
    const tx2 = await settler
      .connect(sequencer)
      .settleBatch(2, validStateRoot1, ethers.ZeroHash, ethers.ZeroHash, da2, dummySig);
    const rcpt2 = await tx2.wait();

    const wt = new OreVeilWatchtower({
      provider: ethers.provider,
      settlerAddress: settlerAddr,
      contractVersion: "V2_ACTIVE",
      chainId: CHAIN_ID,
      feeVault: feeVault.address,
      dbPath: ":memory:",
      insecureTestOnlyDisableCometBft: true,
      requireCometBft: false,
      insecureTestOnlyDisableMpt: true,
      requireMptVerification: false,
      autoChallengeEnabled: true,
      challengerSigner: challenger,
      insecureTestOnlyAllowSendTransactionFallback: true
    });
    (wt as any).wtDb
      .prepare("INSERT OR IGNORE INTO wt_verified_blocks (chain_id, settler_address, block_number, block_hash, parent_hash) VALUES (?, ?, ?, ?, ?)")
      .run(CHAIN_ID, settlerAddr.toLowerCase(), 1, block1!.hash!, ethers.ZeroHash);
    wt.ingestFinalizedDeposits([
      { userAddress: buyer, assetAddress: tokenB, amountWei: 1000n, blockNumber: 1, blockHash: block1!.hash!, txHash: ethers.keccak256(ethers.toUtf8Bytes("cb-d1")), logIndex: 0 },
      { userAddress: seller, assetAddress: tokenA, amountWei: 100n, blockNumber: 1, blockHash: block1!.hash!, txHash: ethers.keccak256(ethers.toUtf8Bytes("cb-d2")), logIndex: 1 }
    ]);

    const replay1 = wt.processBatchWithDeposits({
      batchEvent: {
        batchId: 1,
        prevStateRoot: ethers.ZeroHash,
        newStateRoot: validStateRoot1,
        withdrawalRoot: ethers.ZeroHash,
        dataHash: dataHash1,
        blockNumber: rcpt1!.blockNumber,
        transactionHash: rcpt1!.hash,
        logIndex: 0
      },
      daPayload: da1,
      prevCutoffBlock: 0,
      depositCutoffBlock: 1
    });
    expect(replay1.success).to.be.true;

    const replay2 = wt.processBatchWithDeposits({
      batchEvent: {
        batchId: 2,
        prevStateRoot: validStateRoot1,
        newStateRoot: ethers.ZeroHash,
        withdrawalRoot: ethers.ZeroHash,
        dataHash: dataHash2,
        blockNumber: rcpt2!.blockNumber,
        transactionHash: rcpt2!.hash,
        logIndex: 0
      },
      daPayload: da2,
      prevCutoffBlock: 1,
      depositCutoffBlock: 1
    });
    expect(replay2.success).to.be.false;
    expect(replay2.divergenceReason).to.include("REPLAYED_FILL_NONCE");

    const res = await wt.evaluateAndSubmitChallenges();
    expect(res).to.have.lengthOf(1);
    expect(res[0].batchId).to.equal(2);
    expect(res[0].status).to.equal("CONFIRMED");
    expect(res[0].method).to.equal("challengeBatch");
    expect(res[0].reasonCode).to.equal(5);
    wt.close();
  });

  it("21. Reason 7: unbacked withdrawal triggers challengeStateTransition() with reasonCode=7", async function () {
    const tokenA = "0x0000000000000000000000000000000000000000";
    const withdrawals = [
      {
        index: 0,
        recipient: challenger.address,
        asset: tokenA,
        amount: 500n // recipient has 0 balance!
      }
    ];
    const daUnbacked = encodeBatchDA({
      version: 2,
      batchId: 1,
      epochId: 1,
      feeVault: feeVault.address,
      depositCutoffBlockNumber: 0,
      depositCutoffBlockHash: ethers.ZeroHash,
      postAccountCount: 0,
      markets: [],
      withdrawals
    });
    const dataHash = computeCanonicalDataHash(daUnbacked);
    const withdrawalRoot = computeWithdrawalRootFromDA({
      chainId: CHAIN_ID,
      settlerAddress: settlerAddr,
      batchId: 1,
      withdrawals
    });
    const tx = await settler
      .connect(sequencer)
      .settleBatch(1, ethers.ZeroHash, ethers.ZeroHash, withdrawalRoot, daUnbacked, dummySig);
    const rcpt = await tx.wait();

    const wt = new OreVeilWatchtower({
      provider: ethers.provider,
      settlerAddress: settlerAddr,
      contractVersion: "V2_ACTIVE",
      chainId: CHAIN_ID,
      feeVault: feeVault.address,
      dbPath: ":memory:",
      insecureTestOnlyDisableCometBft: true,
      requireCometBft: false,
      insecureTestOnlyDisableMpt: true,
      requireMptVerification: false,
      autoChallengeEnabled: true,
      challengerSigner: challenger,
      insecureTestOnlyAllowSendTransactionFallback: true
    });
    const replay = wt.processBatchWithDeposits({
      batchEvent: {
        batchId: 1,
        prevStateRoot: ethers.ZeroHash,
        newStateRoot: ethers.ZeroHash,
        withdrawalRoot,
        dataHash,
        blockNumber: rcpt!.blockNumber,
        transactionHash: rcpt!.hash,
        logIndex: 0
      },
      daPayload: daUnbacked,
      prevCutoffBlock: 0,
      depositCutoffBlock: 0
    });
    expect(replay.success).to.be.false;
    expect(replay.divergenceReason).to.include("insufficient balance");

    const res = await wt.evaluateAndSubmitChallenges();
    expect(res).to.have.lengthOf(1);
    expect(res[0].status).to.equal("CONFIRMED");
    expect(res[0].method).to.equal("challengeStateTransition");
    expect(res[0].reasonCode).to.equal(7);
    wt.close();
  });

  it("22. SQLite BEGIN IMMEDIATE reservation prevents concurrent duplicate challenges across two Watchtower connections", async function () {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "oreveil-db-lock-"));
    const dbPath = path.join(tmpDir, "shared-wt.db");
    try {
      const daBytes = makeV2Payload(1, 1);
      const dataHash = computeCanonicalDataHash(daBytes);
      const forgedRoot = ethers.keccak256(ethers.toUtf8Bytes("forged-lock"));
      const tx = await settler
        .connect(sequencer)
        .settleBatch(1, ethers.ZeroHash, forgedRoot, ethers.ZeroHash, daBytes, dummySig);
      const rcpt = await tx.wait();

      const wtA = new OreVeilWatchtower({
        provider: ethers.provider,
        settlerAddress: settlerAddr,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        feeVault: feeVault.address,
        dbPath,
        insecureTestOnlyDisableCometBft: true,
        requireCometBft: false,
        insecureTestOnlyDisableMpt: true,
        requireMptVerification: false,
        autoChallengeEnabled: true,
        challengerSigner: challenger,
      insecureTestOnlyAllowSendTransactionFallback: true
      });
      const wtB = new OreVeilWatchtower({
        provider: ethers.provider,
        settlerAddress: settlerAddr,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        feeVault: feeVault.address,
        dbPath,
        insecureTestOnlyDisableCometBft: true,
        requireCometBft: false,
        insecureTestOnlyDisableMpt: true,
        requireMptVerification: false,
        autoChallengeEnabled: true,
        challengerSigner: challenger,
      insecureTestOnlyAllowSendTransactionFallback: true
      });

      const batchInput = {
        batchEvent: {
          batchId: 1,
          prevStateRoot: ethers.ZeroHash,
          newStateRoot: forgedRoot,
          withdrawalRoot: ethers.ZeroHash,
          dataHash,
          blockNumber: rcpt!.blockNumber,
          transactionHash: rcpt!.hash,
          logIndex: 0
        },
        daPayload: daBytes,
        prevCutoffBlock: 0,
        depositCutoffBlock: 0
      };
      wtA.processBatchWithDeposits(batchInput);
      wtB.processBatchWithDeposits(batchInput);

      // Run both concurrently against the same SQLite file
      const [resA, resB] = await Promise.all([
        wtA.evaluateAndSubmitChallenges(),
        wtB.evaluateAndSubmitChallenges()
      ]);

      const allSubmitted = [...resA, ...resB].filter((r) => r.submitted);
      expect(allSubmitted).to.have.lengthOf(1);
      expect(allSubmitted[0].status).to.equal("CONFIRMED");
      wtA.close();
      wtB.close();
    } finally {
      try {
        fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
      } catch {
        // Ignore transient Windows SQLite WAL handle release delay in temp cleanup
      }
    }
  });

  it("23. rejects sendTransaction() fallback in production mode when signTransaction() is unsupported", async function () {
    const daBytes = makeV2Payload(1, 1);
    const forgedRoot = ethers.keccak256(ethers.toUtf8Bytes("forged-no-fallback"));
    const tx = await settler
      .connect(sequencer)
      .settleBatch(1, ethers.ZeroHash, forgedRoot, ethers.ZeroHash, daBytes, dummySig);
    const rcpt = await tx.wait();

    // Production mode (no insecureTestOnlyAllowSendTransactionFallback) with HardhatEthersSigner (no signTransaction)
    const wt = new OreVeilWatchtower({
      provider: ethers.provider,
      settlerAddress: settlerAddr,
      contractVersion: "V2_ACTIVE",
      chainId: CHAIN_ID,
      feeVault: feeVault.address,
      dbPath: ":memory:",
      insecureTestOnlyDisableCometBft: true,
      requireCometBft: false,
      insecureTestOnlyDisableMpt: true,
      requireMptVerification: false,
      autoChallengeEnabled: true,
      challengerSigner: challenger
    });

    wt.processBatchWithDeposits({
      batchEvent: {
        batchId: 1,
        prevStateRoot: ethers.ZeroHash,
        newStateRoot: forgedRoot,
        withdrawalRoot: ethers.ZeroHash,
        dataHash: computeCanonicalDataHash(daBytes),
        blockNumber: rcpt!.blockNumber,
        transactionHash: rcpt!.hash,
        logIndex: 0
      },
      daPayload: daBytes,
      prevCutoffBlock: 0,
      depositCutoffBlock: 0
    });

    const res = await wt.evaluateAndSubmitChallenges();
    expect(res).to.have.lengthOf(1);
    expect(res[0].status).to.equal("REVERTED");
    expect(res[0].error).to.include("sendTransaction() fallback is disabled in production automatic-challenge mode");
    expect(wt.challengeTxCount).to.equal(0);
    expect(await settler.batchChallenged(1)).to.be.false;
    wt.close();
  });

  it("24. lost broadcast response with pending nonce preserves BROADCAST_PENDING without creating a new nonce", async function () {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "oreveil-pending-nonce-"));
    const dbPath = path.join(tmpDir, "pending-nonce.db");
    try {
      const fundedWallet = ethers.Wallet.createRandom(ethers.provider);
      await owner.sendTransaction({ to: fundedWallet.address, value: ethers.parseEther("5.0") });

      const daBytes = makeV2Payload(1, 1);
      const forgedRoot = ethers.keccak256(ethers.toUtf8Bytes("forged-pending-nonce"));
      const tx = await settler
        .connect(sequencer)
        .settleBatch(1, ethers.ZeroHash, forgedRoot, ethers.ZeroHash, daBytes, dummySig);
      const rcpt = await tx.wait();

      // Simulate crash after SIGNED_OUTBOX persist
      const dropBroadcastProv = new Proxy(ethers.provider, {
        get(target, prop, receiver) {
          if (prop === "broadcastTransaction") {
            return async () => {
              throw new Error("RPC_TIMEOUT_LOST_RESPONSE");
            };
          }
          const val = Reflect.get(target, prop, receiver);
          return typeof val === "function" ? val.bind(target) : val;
        }
      });
      const wt1 = new OreVeilWatchtower({
        provider: dropBroadcastProv,
        settlerAddress: settlerAddr,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        feeVault: feeVault.address,
        dbPath,
        insecureTestOnlyDisableCometBft: true,
        requireCometBft: false,
        insecureTestOnlyDisableMpt: true,
        requireMptVerification: false,
        autoChallengeEnabled: true,
        challengeMaxRetries: 0,
        challengerSigner: fundedWallet.connect(dropBroadcastProv)
      });
      wt1.pendingChallengeCandidates.set(1, {
        batchId: 1,
        blockNumber: rcpt!.blockNumber,
        transactionHash: rcpt!.hash,
        reason: "StateTransitionMismatch: pending nonce test",
        daPayload: daBytes,
        prevAccounts: []
      });
      const r1 = await wt1.evaluateAndSubmitChallenges();
      expect(r1[0].status).to.equal("SIGNED_OUTBOX");
      const savedHash = wt1.getChallengeSubmission(1)?.txHash;
      wt1.close();

      // On restart: getTransaction(savedHash) returns null, latestNonce=0, BUT pendingNonce=1 (> persistedNonce=0)!
      const pendingMempoolProv = new Proxy(ethers.provider, {
        get(target, prop, receiver) {
          if (prop === "getTransaction") {
            return async () => null;
          }
          if (prop === "getTransactionCount") {
            return async (addr: string, blockTag?: string) => {
              if (addr.toLowerCase() === fundedWallet.address.toLowerCase() && blockTag === "pending") {
                return 1;
              }
              return target.getTransactionCount(addr, blockTag);
            };
          }
          const val = Reflect.get(target, prop, receiver);
          return typeof val === "function" ? val.bind(target) : val;
        }
      });
      const wt2 = new OreVeilWatchtower({
        provider: pendingMempoolProv,
        settlerAddress: settlerAddr,
        contractVersion: "V2_ACTIVE",
        chainId: CHAIN_ID,
        feeVault: feeVault.address,
        dbPath,
        insecureTestOnlyDisableCometBft: true,
        requireCometBft: false,
        insecureTestOnlyDisableMpt: true,
        requireMptVerification: false,
        autoChallengeEnabled: true,
        challengerSigner: fundedWallet.connect(pendingMempoolProv)
      });
      const rec = await wt2.recoverPendingChallengeTransactions();
      expect(rec).to.have.lengthOf(1);
      expect(rec[0].status).to.equal("BROADCAST_PENDING");
      expect(rec[0].txHash).to.equal(savedHash);
      expect(wt2.challengeTxCount).to.equal(0);
      expect(wt2.getChallengeSubmission(1)?.status).to.equal("BROADCAST_PENDING");
      wt2.close();
    } finally {
      try {
        fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
      } catch {
        // Ignore transient Windows SQLite WAL handle release delay
      }
    }
  });

  it("25. fee-cap consistency: authorization window and dynamic balance (+20% margin) use exact tx gasLimit and gasPrice", async function () {
    const gasLimit = 5_500_000n;
    const gasPriceWei = 135_000_000_000n; // 135 gwei
    const txMaxCostWei = gasLimit * gasPriceWei; // 0.7425 QOR
    const expectedRequiredBalance = (txMaxCostWei * 120n) / 100n; // 0.891 QOR
    const expectedRequiredUqor = (txMaxCostWei + 999_999_999_999n) / 1_000_000_000_000n; // 742,500 uqor

    const pqcCtrlFactory = await ethers.getContractFactory("MockPQCStatus");
    const pqcCtrl = (await pqcCtrlFactory.deploy()) as unknown as MockPQCStatus;
    await pqcCtrl.configure(true, 1, ethers.hexlify(ethers.randomBytes(2592)), true, false);
    const pqcRelayFactory = await ethers.getContractFactory("MockPQCStatusRelay");
    const pqcRelay = await pqcRelayFactory.deploy(await pqcCtrl.getAddress());
    await ethers.provider.send("hardhat_setCode", [
      PQC_STATUS_PRECOMPILE,
      await ethers.provider.getCode(await pqcRelay.getAddress())
    ]);

    const auth = await validateChallengerAuthorization({
      provider: ethers.provider,
      settlerContract: settler as any,
      settlerAddress: settlerAddr,
      chainId: CHAIN_ID,
      challengerSigner: challenger,
      minChallengerBalanceWei: 0n, // Force dynamic calculation
      allowSameSignerAsSequencer: false,
      maxTxCount: 5,
      currentTxCount: 0,
      requireEvmWindowCheck: true,
      estimatedGasLimit: gasLimit,
      gasPriceWei,
      windowFetcher: async () => ({
        found: true,
        live: true,
        remainingBlocks: 100n,
        remainingTxs: 5n,
        remainingValue: expectedRequiredUqor, // Exact boundary!
        nativeOnly: false,
        allowedTargets: [settlerAddr]
      } as any)
    });

    expect(auth.gasLimit).to.equal(gasLimit);
    expect(auth.gasPriceWei).to.equal(gasPriceWei);
    expect(auth.txMaxCostWei).to.equal(txMaxCostWei);
    expect(auth.requiredBalanceWei).to.equal(expectedRequiredBalance);
    expect(auth.requiredUqor).to.equal(expectedRequiredUqor);

    // 1 uqor below exact txMaxCostWei must fail
    await expect(
      validateChallengerAuthorization({
        provider: ethers.provider,
        settlerContract: settler as any,
        settlerAddress: settlerAddr,
        chainId: CHAIN_ID,
        challengerSigner: challenger,
        minChallengerBalanceWei: 0n,
        allowSameSignerAsSequencer: false,
        maxTxCount: 5,
        currentTxCount: 0,
        requireEvmWindowCheck: true,
        estimatedGasLimit: gasLimit,
        gasPriceWei,
        windowFetcher: async () => ({
          found: true,
          live: true,
          remainingBlocks: 100n,
          remainingTxs: 5n,
          remainingValue: expectedRequiredUqor - 1n,
          nativeOnly: false,
          allowedTargets: [settlerAddr]
        } as any)
      })
    ).to.be.rejectedWith(/remainingValue=.*below required 742500 uqor/);
  });
});
