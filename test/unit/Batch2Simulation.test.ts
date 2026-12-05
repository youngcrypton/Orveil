import { expect } from "chai";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { ethers } from "ethers";
import { pqKeyFromSeed } from "@qorechain/qoresign";
import { AccountLedger } from "../../sequencer/matchingEngine";
import { DIANA_CHAIN_ID } from "../../sequencer/batchSequencer";
import {
  BATCH_1_VERIFIED_STATE,
  hydratePostBatch1Ledger,
  resolveAndVerifyV2SigningKey,
  runIsolatedBatch2Simulation
} from "../../scripts/lib/batch2Simulation";
import { runLiveBatch2DryRun } from "../../scripts/live-batch2-run";
import { verifySettlementReceiptOffline } from "../../scripts/lib/settlementReceipt";
import { OreVeilWatchtower } from "../../watchtower/watcher";
import { OreVeilSettler__factory } from "../../typechain-types/factories/contracts/OreVeilSettler__factory";
import {
  assertProviderRejectsBroadcast,
  createReadOnlyGuardProvider,
  installReadOnlyEnvGuard
} from "../helpers/readOnlyOperatorGuard";

describe("Batch 2 Readiness Resolution & Isolated Simulation", function () {
  installReadOnlyEnvGuard();
  function makeTempDir(): string {
    return fs.mkdtempSync(path.join(os.tmpdir(), "oreveil-batch2-sim-"));
  }

  it("1. resolves and cryptographically verifies V2 ML-DSA-87 signing key (account-pqc-key.json)", function () {
    const keyInfo = resolveAndVerifyV2SigningKey();
    expect(keyInfo.publicKey.length).to.equal(2592);
    expect(keyInfo.secretKey.length).to.equal(4896);
    expect(keyInfo.publicKeyHash.toLowerCase()).to.equal(
      BATCH_1_VERIFIED_STATE.registeredV2PubKeyHash.toLowerCase()
    );
    expect(keyInfo.sourceLabel).to.equal("account-pqc-key.json");
  });

  it("2. rejects missing key, V1 sequencer-key.json, ML-KEM key, and mismatched pubkey hash", function () {
    const tmpDir = makeTempDir();
    try {
      expect(() =>
        resolveAndVerifyV2SigningKey({ dsaKeyPath: path.join(tmpDir, "missing.json") })
      ).to.throw(/V2_KEY_MISSING/);

      expect(() =>
        resolveAndVerifyV2SigningKey({
          dsaKeyPath: path.join(process.cwd(), "deployments", "sequencer-key.json")
        })
      ).to.throw(/V2_KEY_REJECTED_V1/);

      expect(() =>
        resolveAndVerifyV2SigningKey({
          dsaKeyPath: path.join(process.cwd(), "deployments", "sequencer-kem-key.json")
        })
      ).to.throw(/V2_KEY_REJECTED_KEM/);

      const wrongKp = pqKeyFromSeed(ethers.getBytes(ethers.keccak256(ethers.toUtf8Bytes("wrong-v2-key"))));
      const wrongPath = path.join(tmpDir, "wrong-dsa.json");
      fs.writeFileSync(
        wrongPath,
        JSON.stringify({
          publicKey: Buffer.from(wrongKp.publicKey).toString("hex"),
          secretKey: Buffer.from(wrongKp.secretKey).toString("hex")
        })
      );
      expect(() => resolveAndVerifyV2SigningKey({ dsaKeyPath: wrongPath })).to.throw(
        /V2_KEY_HASH_MISMATCH/
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("3. hydrates exact post-Batch-1 ledger state root and rejects mismatched balances", function () {
    const ledger = hydratePostBatch1Ledger();
    expect(ledger.computeStateRoot("V2_ACTIVE").toLowerCase()).to.equal(
      BATCH_1_VERIFIED_STATE.stateRoot.toLowerCase()
    );
    expect(
      ledger.getBalance(BATCH_1_VERIFIED_STATE.ownerAddress, ethers.ZeroAddress)
    ).to.equal(ethers.parseEther("0.01"));

    expect(() =>
      hydratePostBatch1Ledger({ ownerNativeBalanceWei: ethers.parseEther("0.02") })
    ).to.throw(/BATCH1_HYDRATION_MISMATCH/);
  });

  it("4. runs complete isolated Batch 2 simulation with deterministic root, V2 DA, ML-DSA-87 sig, offline receipt, and Watchtower replay", async function () {
    const res1 = await runIsolatedBatch2Simulation();
    const res2 = await runIsolatedBatch2Simulation();

    expect(res1.simulationMode).to.equal("ISOLATED_SIMULATION");
    expect(res1.signingKeyVerified).to.be.true;
    expect(res1.batchId).to.equal(2);
    expect(res1.prevStateRoot.toLowerCase()).to.equal(
      BATCH_1_VERIFIED_STATE.stateRoot.toLowerCase()
    );
    expect(res1.newStateRoot).to.equal(res2.newStateRoot);
    expect(res1.dataHash).to.equal(res2.dataHash);
    expect(res1.withdrawalRoot).to.equal(res2.withdrawalRoot);
    expect(res1.daPayloadLengthBytes).to.equal(403);
    expect(res1.signatureLengthBytes).to.equal(4627);
    expect(res1.signatureVerifiedLocally).to.be.true;
    expect(res1.offlineReceiptValid).to.be.true;
    expect(res1.clearedVolumeWei).to.equal(ethers.parseEther("0.004").toString());
    expect(res1.postBatch2OwnerNativeWei).to.equal(ethers.parseEther("0.004").toString());
    expect(res1.postBatch2CounterpartyNativeWei).to.equal(ethers.parseEther("0.004").toString());
    expect(res1.watchtowerVerified).to.be.true;
    expect(res1.watchtowerIntegrityStatus).to.equal("HEALTHY_AND_VERIFIED");
    expect(res1.watchtowerLatestBatchId).to.equal(2);
    expect(res1.watchtowerStateRoot.toLowerCase()).to.equal(res1.newStateRoot.toLowerCase());
    expect(res1.watchtowerFraudAlerts).to.equal(0);
  });

  it("5. rejects incorrect batchId, incorrect prevStateRoot, invalid signature, invalid DA hash, invalid transition, and empty FBA activity", async function () {
    // Incorrect batchId
    let threwId = false;
    try {
      await runIsolatedBatch2Simulation({ batchId: 3 });
    } catch (err: any) {
      threwId = /BATCH2_SIMULATION_INVALID_ID/.test(err?.message ?? "");
    }
    expect(threwId).to.be.true;

    // Incorrect prevStateRoot
    let threwPrev = false;
    try {
      await runIsolatedBatch2Simulation({ expectedPrevStateRoot: ethers.ZeroHash });
    } catch (err: any) {
      threwPrev = /BATCH2_PREV_ROOT_MISMATCH/.test(err?.message ?? "");
    }
    expect(threwPrev).to.be.true;

    // Empty orders -> 0 cleared FBA volume
    const emptyRes = await runIsolatedBatch2Simulation({ emptyOrders: true });
    expect(emptyRes.clearedVolumeWei).to.equal("0");

    // Tampered ML-DSA-87 signature & tampered DA hash fail offline receipt verifier
    const validRes = await runIsolatedBatch2Simulation();
    const badSigReceipt = {
      ...validRes.receipt,
      mlDsaSignature: "0x" + "aa".repeat(4627)
    };
    expect(verifySettlementReceiptOffline(badSigReceipt).valid).to.be.false;

    const badHashReceipt = {
      ...validRes.receipt,
      dataHash: ethers.keccak256(ethers.toUtf8Bytes("tampered-da-hash"))
    };
    expect(verifySettlementReceiptOffline(badHashReceipt).valid).to.be.false;

    // Invalid state transition (corrupted newStateRoot) triggers Watchtower DIVERGENT alert
    const wt = new OreVeilWatchtower({
      provider: new ethers.JsonRpcProvider("http://127.0.0.1:1"),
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
          withdrawalRoot: validRes.withdrawalRoot,
          dataHash: validRes.dataHash,
          blockNumber: 10863510,
          transactionHash: validRes.receipt.settleTxHash,
          logIndex: 0
        },
        daPayload: ethers.getBytes(validRes.receipt.daPayload),
        prevCutoffBlock: BATCH_1_VERIFIED_STATE.depositCutoffBlockNumber,
        depositCutoffBlock: 10863500,
        feeVault: BATCH_1_VERIFIED_STATE.ownerAddress
      });
      expect(forgedRes.success).to.be.false;
      expect(wt.integrityStatus).to.equal("DIVERGENT");
      expect(wt.divergentBatches.length).to.be.greaterThan(0);
    } finally {
      wt.close();
    }
  });

  it("6. live-batch2-run.ts fails closed on missing activity, inactive sequencer, wrong batchId/root, expired EVM window, invalid DA/sig, and staticCall rejection", async function () {
    const iface = OreVeilSettler__factory.createInterface();
    const makeMockProvider = (overrides?: {
      latestBatchId?: bigint;
      latestStateRoot?: string;
      sequencerStatus?: bigint;
      depositLogLen?: bigint;
      staticCallRevert?: boolean;
    }) => {
      const state = {
        latestBatchId: overrides?.latestBatchId ?? 1n,
        latestStateRoot: overrides?.latestStateRoot ?? BATCH_1_VERIFIED_STATE.stateRoot,
        lastDepositCutoffBlock: BigInt(BATCH_1_VERIFIED_STATE.depositCutoffBlockNumber),
        sequencerStatus: overrides?.sequencerStatus ?? 1n,
        sequencerAddress: BATCH_1_VERIFIED_STATE.ownerAddress,
        trustedFeeVault: BATCH_1_VERIFIED_STATE.ownerAddress,
        depositLogLen: overrides?.depositLogLen ?? 1n,
        challengeWindow: 600n,
        batch1Ts: 1000n,
        batch1Challenged: false,
        staticCallRevert: overrides?.staticCallRevert ?? false
      };

      const provider = createReadOnlyGuardProvider({
        getNetwork: async () => ({ chainId: BigInt(DIANA_CHAIN_ID) }),
        getBlockNumber: async () => 10863510,
        getBlock: async (bn: number | string) => ({
          number: typeof bn === "number" ? bn : 10863510,
          hash: ethers.keccak256(ethers.toUtf8Bytes(`blk-${bn}`)),
          timestamp: 2000
        }),
        call: async (tx: { data?: string }) => {
          const data = tx.data ?? "0x";
          const selector = data.slice(0, 10).toLowerCase();
          const fn = iface.getFunction(selector as any);
          if (!fn) throw new Error(`Unexpected selector ${selector}`);
          switch (fn.name) {
            case "latestBatchId":
              return iface.encodeFunctionResult("latestBatchId", [state.latestBatchId]);
            case "latestStateRoot":
              return iface.encodeFunctionResult("latestStateRoot", [state.latestStateRoot]);
            case "lastDepositCutoffBlock":
              return iface.encodeFunctionResult("lastDepositCutoffBlock", [state.lastDepositCutoffBlock]);
            case "sequencerStatus":
              return iface.encodeFunctionResult("sequencerStatus", [state.sequencerStatus]);
            case "sequencerAddress":
              return iface.encodeFunctionResult("sequencerAddress", [state.sequencerAddress]);
            case "trustedFeeVault":
              return iface.encodeFunctionResult("trustedFeeVault", [state.trustedFeeVault]);
            case "getDepositLogLength":
              return iface.encodeFunctionResult("getDepositLogLength", [state.depositLogLen]);
            case "challengeWindow":
              return iface.encodeFunctionResult("challengeWindow", [state.challengeWindow]);
            case "batchTimestamps":
              return iface.encodeFunctionResult("batchTimestamps", [state.batch1Ts]);
            case "batchChallenged":
              return iface.encodeFunctionResult("batchChallenged", [state.batch1Challenged]);
            case "settleBatch":
              if (state.staticCallRevert) {
                throw new Error("execution reverted: InvalidMLDSASignature");
              }
              return "0x";
            default:
              throw new Error(`Unhandled function ${fn.name}`);
          }
        }
      } as unknown as ethers.Provider);
      return provider;
    };
    await assertProviderRejectsBroadcast(makeMockProvider());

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

    // 1. Missing genuine activity
    const rNoAct = await runLiveBatch2DryRun({
      provider: makeMockProvider(),
      windowReport: validWindow,
      silent: true
    });
    expect(rNoAct.status).to.equal("BLOCKED_NO_GENUINE_ACTIVITY");

    // 2. Inactive sequencer
    const rInactive = await runLiveBatch2DryRun({
      provider: makeMockProvider({ sequencerStatus: 4n }),
      windowReport: validWindow,
      silent: true
    });
    expect(rInactive.status).to.equal("BLOCKED_CONTRACT_NOT_READY");

    // 3. Incorrect batchId on-chain
    const rWrongId = await runLiveBatch2DryRun({
      provider: makeMockProvider({ latestBatchId: 2n }),
      windowReport: validWindow,
      silent: true
    });
    expect(rWrongId.status).to.equal("BLOCKED_CONTRACT_NOT_READY");

    // 4. Incorrect previous state root on-chain
    const rWrongRoot = await runLiveBatch2DryRun({
      provider: makeMockProvider({ latestStateRoot: ethers.ZeroHash }),
      windowReport: validWindow,
      silent: true
    });
    expect(rWrongRoot.status).to.equal("BLOCKED_CONTRACT_NOT_READY");

    // 5. Expired scoped EVM window
    const rWin = await runLiveBatch2DryRun({
      provider: makeMockProvider(),
      windowReport: expiredWindow,
      silent: true
    });
    expect(rWin.status).to.equal("BLOCKED_EVM_WINDOW");

    // 6. Invalid signature
    const rBadSig = await runLiveBatch2DryRun({
      provider: makeMockProvider(),
      windowReport: validWindow,
      withdrawalWei: ethers.parseEther("0.002"),
      overrideSignatureHex: "0x" + "11".repeat(4627),
      silent: true
    });
    expect(rBadSig.status).to.equal("FAILED");
    expect(rBadSig.signatureVerifiedLocally).to.be.false;

    // 7. Invalid DA payload
    const rBadDa = await runLiveBatch2DryRun({
      provider: makeMockProvider(),
      windowReport: validWindow,
      withdrawalWei: ethers.parseEther("0.002"),
      overrideDaPayloadHex: "0x02" + "00".repeat(84),
      silent: true
    });
    expect(rBadDa.status).to.equal("FAILED");

    // 8. Contract staticCall rejection
    const rStaticFail = await runLiveBatch2DryRun({
      provider: makeMockProvider({ staticCallRevert: true }),
      windowReport: validWindow,
      withdrawalWei: ethers.parseEther("0.002"),
      silent: true
    });
    expect(rStaticFail.status).to.equal("FAILED");
    expect(rStaticFail.staticCallPassed).to.be.false;

    // 9. Successful dry-run when genuine activity + valid window + staticCall pass
    const rPass = await runLiveBatch2DryRun({
      provider: makeMockProvider(),
      windowReport: validWindow,
      withdrawalWei: ethers.parseEther("0.002"),
      silent: true
    });
    expect(rPass.status).to.equal("DRY_RUN_PASSED");
    expect(rPass.targetBatchId).to.equal(2);
    expect(rPass.signatureVerifiedLocally).to.be.true;
    expect(rPass.offlineReceiptValid).to.be.true;
    expect(rPass.staticCallPassed).to.be.true;
  });
});
