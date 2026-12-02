import { expect } from "chai";
import { ethers } from "hardhat";
import type { Provider } from "ethers";
import * as crypto from "crypto";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { spawn } from "child_process";
import {
  CustodyStore,
  CustodyInvariantError,
  DepositConflictError,
  DepositRecordInput
} from "../../sequencer/custodyStore";
import {
  AccountLedger,
  AccountStateRootVersion,
  computeAccountStateRootForVersion,
  computeAccountStateRootV1,
  computeAccountStateRootV2,
  executeBatchFBA,
  buildWithdrawalTree,
  registerTokenDecimals,
  WithdrawalClaim
} from "../../sequencer/matchingEngine";
import { encodeBatchDA } from "../../sequencer/batchEncoding";
import {
  CometBftClient,
  CometBftHeader,
  CometSignedCommitResponse,
  CometValidatorEntry,
  computeCometBftHeaderHash,
  encodeCanonicalVoteSignBytes,
  authenticateCometValidatorSet
} from "../../sequencer/depositIngestor";
import {
  OreVeilWatchtower,
  WatchtowerIndependentLedger
} from "../../watchtower/watcher";
import { OreVeilSettler } from "../../typechain-types";
import { OrderParams } from "../../client/orderClient";

const SETTLER_EVENT_IFACE = new ethers.Interface([
  "event Deposited(address indexed user, address indexed asset, uint256 amount)",
  "event BatchSettled(uint256 indexed batchId, bytes32 prevStateRoot, bytes32 newStateRoot, bytes32 withdrawalRoot, bytes32 dataHash)",
  "event WithdrawalExecuted(uint256 indexed batchId, uint256 indexed withdrawalIndex, address indexed recipient, address asset, uint256 amount)",
  "function settleBatch(uint256 batchId, bytes32 prevStateRoot, bytes32 newStateRoot, bytes32 withdrawalRoot, bytes calldata daPayload, bytes calldata signature)"
]);

function encodeWithdrawalLog(
  batchId: number,
  withdrawalIndex: number,
  recipient: string,
  asset: string,
  amount: bigint
): { topics: string[]; data: string } {
  return SETTLER_EVENT_IFACE.encodeEventLog("WithdrawalExecuted", [
    batchId,
    withdrawalIndex,
    recipient,
    asset,
    amount
  ]);
}

function encodeDepositedLog(
  user: string,
  asset: string,
  amount: bigint
): { topics: string[]; data: string } {
  return SETTLER_EVENT_IFACE.encodeEventLog("Deposited", [user, asset, amount]);
}

function encodeBatchSettledLog(
  batchId: number,
  prevStateRoot: string,
  newStateRoot: string,
  withdrawalRoot: string,
  dataHash: string
): { topics: string[]; data: string } {
  return SETTLER_EVENT_IFACE.encodeEventLog("BatchSettled", [
    batchId,
    prevStateRoot,
    newStateRoot,
    withdrawalRoot,
    dataHash
  ]);
}

function createCometFixture(cosmosChainId: string, baseTimeMs = Date.now() - 120_000) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const spkiDer = publicKey.export({ type: "spki", format: "der" }) as Buffer;
  const rawPub = spkiDer.subarray(spkiDer.length - 32);
  const valAddress = crypto.createHash("sha256").update(rawPub).digest().subarray(0, 20).toString("hex").toUpperCase();
  const validators: CometValidatorEntry[] = [
    {
      address: valAddress,
      pub_key: { type: "tendermint/PubKeyEd25519", value: rawPub.toString("base64") },
      voting_power: "100"
    }
  ];
  const validatorsHashHex = authenticateCometValidatorSet(validators)
    .validatorsHash0x.replace(/^0x/, "")
    .toUpperCase();

  const makeHeader = (height: number, nextValsHashHex = validatorsHashHex): CometBftHeader => {
    const timeIso = new Date(baseTimeMs + height * 500).toISOString();
    const prevHashNo0x = crypto.createHash("sha256").update(`prev-${height - 1}`).digest("hex").toUpperCase();
    const prevPartsHash = crypto.createHash("sha256").update(`pp-${height - 1}`).digest("hex").toUpperCase();
    return {
      version: { block: "11", app: "0" },
      chain_id: cosmosChainId,
      height: String(height),
      time: timeIso,
      last_block_id: { hash: prevHashNo0x, parts: { total: 1, hash: prevPartsHash } },
      last_commit_hash: crypto.createHash("sha256").update(`lc-${height}`).digest("hex").toUpperCase(),
      data_hash: crypto.createHash("sha256").update(`data-${height}`).digest("hex").toUpperCase(),
      validators_hash: validatorsHashHex,
      next_validators_hash: nextValsHashHex,
      consensus_hash: crypto.createHash("sha256").update(`cons-${cosmosChainId}`).digest("hex").toUpperCase(),
      app_hash: "AA".repeat(32),
      last_results_hash: crypto.createHash("sha256").update(`res-${height}`).digest("hex").toUpperCase(),
      evidence_hash: crypto.createHash("sha256").digest("hex").toUpperCase(),
      proposer_address: valAddress
    };
  };

  function blockHash(height: number, nextValsHashHex = validatorsHashHex): string {
    return computeCometBftHeaderHash(makeHeader(height, nextValsHashHex));
  }

  function buildCommit(height: number, blockHash0x?: string, nextValsHashHex = validatorsHashHex): CometSignedCommitResponse {
    const header = makeHeader(height, nextValsHashHex);
    const timeIso = header.time;
    const blockHashHex = (blockHash0x ?? computeCometBftHeaderHash(header)).replace(/^0x/, "").toUpperCase();
    const signBytes = encodeCanonicalVoteSignBytes({
      chainId: cosmosChainId,
      height,
      round: 0,
      blockIdHashHex: blockHashHex,
      partsTotal: 1,
      partsHashHex: "BB".repeat(32),
      timestampIso: timeIso
    });
    const sig = crypto.sign(null, signBytes, privateKey).toString("base64");
    return {
      signed_header: {
        header,
        commit: {
          height: String(height),
          round: 0,
          block_id: { hash: blockHashHex, parts: { total: 1, hash: "BB".repeat(32) } },
          signatures: [
            {
              block_id_flag: 2,
              validator_address: valAddress,
              timestamp: timeIso,
              signature: sig
            }
          ]
        }
      }
    };
  }

  return { validators, validatorsHashHex, blockHash, buildCommit };
}

function h32(label: string): string {
  return ethers.keccak256(ethers.toUtf8Bytes(label));
}

function addr(label: string): string {
  return ethers.getAddress("0x" + ethers.keccak256(ethers.toUtf8Bytes(label)).slice(26));
}

describe("Stage 6.2B: Custody Accounting, Solvency & Independent Watchtower", function () {
  const CHAIN_ID = 9800;
  const SETTLER = addr("oreveil-settler-v2");
  const FEE_VAULT = addr("approved-fee-vault");
  const TRADER_A = addr("trader-a");
  const TRADER_B = addr("trader-b");
  const NATIVE_QOR = ethers.ZeroAddress;
  const USDC_TOKEN = addr("usdc-token");

  let tempDirs: string[] = [];

  function makeTempDbPath(name: string): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), `oreveil-s62b-${name}-`));
    tempDirs.push(dir);
    return path.join(dir, `${name}.sqlite`);
  }

  afterEach(function () {
    for (const dir of tempDirs) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
    tempDirs = [];
  });

  function setupStoreWithBlocks(
    store: CustodyStore,
    fromBlock: number,
    toBlock: number,
    deploymentBlock = 100
  ): void {
    store.initializeScope({
      chainId: CHAIN_ID,
      settlerAddress: SETTLER,
      contractVersion: "V2_ACTIVE",
      deploymentBlock,
      deploymentBlockHash: h32(`blk-${deploymentBlock}`),
      approvedFeeVault: FEE_VAULT
    });

    const blocks = [];
    for (let bn = fromBlock; bn <= toBlock; bn++) {
      blocks.push({
        blockNumber: bn,
        blockHash: h32(`blk-${bn}`),
        parentHash: h32(`blk-${bn - 1}`),
        blockTimestamp: 1700000000 + bn * 2,
        cometHeight: bn,
        cometBlockHash: h32(`comet-${bn}`),
        cometAppHash: h32(`app-${bn}`),
        verifiedVotingPower: "100",
        totalVotingPower: "100"
      });
    }

    store.commitFinalizedSyncBatch({
      chainId: CHAIN_ID,
      settlerAddress: SETTLER,
      blocks,
      deposits: [],
      targetLastFinalizedBlock: toBlock,
      targetLastFinalizedHash: h32(`blk-${toBlock}`)
    });
  }

  function createAndFinalizeBatch(
    store: CustodyStore,
    params: {
      batchId: number;
      epochId: number;
      prevCutoffBlock: number;
      cutoffBlock: number;
      prevStateRoot: string;
      newStateRoot: string;
      withdrawalRoot: string;
      daPayloadHex: string;
      minedBlock: number;
    }
  ): void {
    const dataHash = ethers.keccak256(params.daPayloadHex);
    const commitmentHash = ethers.keccak256(
      ethers.AbiCoder.defaultAbiCoder().encode(
        ["uint256", "bytes32", "bytes32", "bytes32", "bytes32"],
        [
          params.batchId,
          params.prevStateRoot,
          params.newStateRoot,
          params.withdrawalRoot,
          dataHash
        ]
      )
    );

    store.prepareBatchSubmission({
      chainId: CHAIN_ID,
      settlerAddress: SETTLER,
      batchId: params.batchId,
      epochId: params.epochId,
      prevBatchCutoffBlock: params.prevCutoffBlock,
      depositCutoffBlock: params.cutoffBlock,
      depositCutoffHash: h32(`blk-${params.cutoffBlock}`),
      feeVault: FEE_VAULT,
      prevStateRoot: params.prevStateRoot,
      newStateRoot: params.newStateRoot,
      withdrawalRoot: params.withdrawalRoot,
      dataHash,
      daPayloadHex: params.daPayloadHex,
      commitmentHash,
      signatureHex: "0x" + "11".repeat(64),
      sequencerSender: addr("sequencer-sender"),
      txNonce: params.batchId - 1,
      signedRawTx: "0x" + params.batchId.toString(16).padStart(64, "0")
    });

    store.markBatchBroadcast(CHAIN_ID, SETTLER, params.batchId);
    store.markBatchMined(
      CHAIN_ID,
      SETTLER,
      params.batchId,
      params.minedBlock,
      h32(`blk-${params.minedBlock}`)
    );
    store.markBatchFinalized(CHAIN_ID, SETTLER, params.batchId, dataHash);
  }

  describe("1. Deposit-to-Batch Binding & Cutoff Boundaries", function () {
    it("credits unassigned deposits in (prevCutoff, cutoff] only after batch is FINALIZED", function () {
      const store = new CustodyStore(":memory:");
      try {
        setupStoreWithBlocks(store, 100, 110);

        const dep1: DepositRecordInput = {
          chainId: CHAIN_ID,
          settlerAddress: SETTLER,
          txHash: h32("dep-tx-1"),
          logIndex: 0,
          blockNumber: 101,
          blockHash: h32("blk-101"),
          userAddress: TRADER_A,
          assetAddress: NATIVE_QOR,
          amountWei: ethers.parseEther("50")
        };
        const dep2: DepositRecordInput = {
          chainId: CHAIN_ID,
          settlerAddress: SETTLER,
          txHash: h32("dep-tx-2"),
          logIndex: 1,
          blockNumber: 102,
          blockHash: h32("blk-102"),
          userAddress: TRADER_B,
          assetAddress: USDC_TOKEN,
          amountWei: 100_000_000n
        };
        const depAfterCutoff: DepositRecordInput = {
          chainId: CHAIN_ID,
          settlerAddress: SETTLER,
          txHash: h32("dep-tx-3"),
          logIndex: 0,
          blockNumber: 106,
          blockHash: h32("blk-106"),
          userAddress: TRADER_A,
          assetAddress: NATIVE_QOR,
          amountWei: ethers.parseEther("25")
        };

        store.commitFinalizedSyncBatch({
          chainId: CHAIN_ID,
          settlerAddress: SETTLER,
          blocks: [],
          deposits: [dep1, dep2, depAfterCutoff],
          targetLastFinalizedBlock: 110,
          targetLastFinalizedHash: h32("blk-110")
        });

        expect(store.getLedgerBalance(CHAIN_ID, SETTLER, "TRADER", TRADER_A, NATIVE_QOR)).to.equal(0n);

        const emptyDa = "0x" + "aa".repeat(32);
        const emptyDataHash = ethers.keccak256(emptyDa);
        store.prepareBatchSubmission({
          chainId: CHAIN_ID,
          settlerAddress: SETTLER,
          batchId: 1,
          epochId: 1,
          prevBatchCutoffBlock: 100,
          depositCutoffBlock: 105,
          depositCutoffHash: h32("blk-105"),
          feeVault: FEE_VAULT,
          prevStateRoot: ethers.ZeroHash,
          newStateRoot: ethers.ZeroHash,
          withdrawalRoot: ethers.ZeroHash,
          dataHash: emptyDataHash,
          daPayloadHex: emptyDa,
          commitmentHash: h32("commit-1"),
          signatureHex: "0x" + "11".repeat(64),
          sequencerSender: addr("sequencer-sender"),
          txNonce: 0,
          signedRawTx: "0x" + "01".repeat(32)
        });

        expect(() => store.creditDepositsForBatch(CHAIN_ID, SETTLER, 1)).to.throw(
          CustodyInvariantError,
          /must be FINALIZED/
        );

        store.markBatchBroadcast(CHAIN_ID, SETTLER, 1);
        store.markBatchMined(CHAIN_ID, SETTLER, 1, 108, h32("blk-108"));
        store.markBatchFinalized(CHAIN_ID, SETTLER, 1, emptyDataHash);

        const res = store.creditDepositsForBatch(CHAIN_ID, SETTLER, 1);
        expect(res.creditedDeposits.length).to.equal(2);
        expect(store.getLedgerBalance(CHAIN_ID, SETTLER, "TRADER", TRADER_A, NATIVE_QOR)).to.equal(
          ethers.parseEther("50")
        );
        expect(store.getLedgerBalance(CHAIN_ID, SETTLER, "TRADER", TRADER_B, USDC_TOKEN)).to.equal(
          100_000_000n
        );

        const unassigned = store.getDeposits(CHAIN_ID, SETTLER, { unassignedOnly: true });
        expect(unassigned.length).to.equal(1);
        expect(unassigned[0].blockNumber).to.equal(106);

        // Idempotent repeat does not double-credit
        const resAgain = store.creditDepositsForBatch(CHAIN_ID, SETTLER, 1);
        expect(resAgain.creditedDeposits.length).to.equal(0);
        expect(store.getLedgerBalance(CHAIN_ID, SETTLER, "TRADER", TRADER_A, NATIVE_QOR)).to.equal(
          ethers.parseEther("50")
        );
      } finally {
        store.close();
      }
    });

    it("rejects deposit replay / cross-batch reassignment", function () {
      const store = new CustodyStore(":memory:");
      try {
        setupStoreWithBlocks(store, 100, 110);
        store.commitFinalizedSyncBatch({
          chainId: CHAIN_ID,
          settlerAddress: SETTLER,
          blocks: [],
          deposits: [
            {
              chainId: CHAIN_ID,
              settlerAddress: SETTLER,
              txHash: h32("dep-1"),
              logIndex: 0,
              blockNumber: 102,
              blockHash: h32("blk-102"),
              userAddress: TRADER_A,
              assetAddress: NATIVE_QOR,
              amountWei: ethers.parseEther("10")
            }
          ],
          targetLastFinalizedBlock: 110,
          targetLastFinalizedHash: h32("blk-110")
        });

        createAndFinalizeBatch(store, {
          batchId: 1,
          epochId: 1,
          prevCutoffBlock: 100,
          cutoffBlock: 105,
          prevStateRoot: ethers.ZeroHash,
          newStateRoot: ethers.ZeroHash,
          withdrawalRoot: ethers.ZeroHash,
          daPayloadHex: "0x" + "aa".repeat(32),
          minedBlock: 106
        });
        store.creditDepositsForBatch(CHAIN_ID, SETTLER, 1);

        createAndFinalizeBatch(store, {
          batchId: 2,
          epochId: 2,
          prevCutoffBlock: 101,
          cutoffBlock: 106,
          prevStateRoot: ethers.ZeroHash,
          newStateRoot: ethers.ZeroHash,
          withdrawalRoot: ethers.ZeroHash,
          daPayloadHex: "0x" + "bb".repeat(32),
          minedBlock: 108
        });

        expect(() => store.creditDepositsForBatch(CHAIN_ID, SETTLER, 2)).to.throw(
          CustodyInvariantError,
          /already assigned to batch #1/
        );
      } finally {
        store.close();
      }
    });
  });

  describe("2. Complete Atomic Batch Accounting & Crash Recovery", function () {
    beforeEach(function () {
      registerTokenDecimals(USDC_TOKEN, 6);
    });

    it("applies deposits, fills, fees, withdrawals, and state root in ONE atomic transaction", function () {
      const store = new CustodyStore(":memory:");
      try {
        setupStoreWithBlocks(store, 100, 110);
        const qorDeposit = ethers.parseEther("250"); // > 2^64 wei
        const usdcDeposit = 500_000_000n;

        store.commitFinalizedSyncBatch({
          chainId: CHAIN_ID,
          settlerAddress: SETTLER,
          blocks: [],
          deposits: [
            {
              chainId: CHAIN_ID,
              settlerAddress: SETTLER,
              txHash: h32("dep-qor"),
              logIndex: 0,
              blockNumber: 101,
              blockHash: h32("blk-101"),
              userAddress: TRADER_A,
              assetAddress: NATIVE_QOR,
              amountWei: qorDeposit
            },
            {
              chainId: CHAIN_ID,
              settlerAddress: SETTLER,
              txHash: h32("dep-usdc"),
              logIndex: 0,
              blockNumber: 102,
              blockHash: h32("blk-102"),
              userAddress: TRADER_B,
              assetAddress: USDC_TOKEN,
              amountWei: usdcDeposit
            }
          ],
          targetLastFinalizedBlock: 110,
          targetLastFinalizedHash: h32("blk-110")
        });

        const ledger = new AccountLedger();
        ledger.credit(TRADER_A, NATIVE_QOR, qorDeposit);
        ledger.credit(TRADER_B, USDC_TOKEN, usdcDeposit);
        const price = ethers.parseEther("2.0");
        const orders: OrderParams[] = [
          {
            trader: TRADER_B,
            side: "BUY",
            baseToken: NATIVE_QOR,
            quoteToken: USDC_TOKEN,
            amount: ethers.parseEther("100"),
            limitPrice: price,
            nonce: 1n,
            expiryBlock: 200
          },
          {
            trader: TRADER_A,
            side: "SELL",
            baseToken: NATIVE_QOR,
            quoteToken: USDC_TOKEN,
            amount: ethers.parseEther("100"),
            limitPrice: price,
            nonce: 1n,
            expiryBlock: 200
          }
        ];
        const wAmount = ethers.parseEther("20");
        const withdrawals: WithdrawalClaim[] = [
          { index: 0, recipient: TRADER_B, asset: NATIVE_QOR, amount: wAmount }
        ];
        const execResult = executeBatchFBA(
          1,
          1,
          orders,
          ledger,
          withdrawals,
          CHAIN_ID,
          SETTLER,
          105,
          50n,
          FEE_VAULT
        );
        const { tree: wTree } = buildWithdrawalTree(withdrawals, CHAIN_ID, SETTLER, 1);

        createAndFinalizeBatch(store, {
          batchId: 1,
          epochId: 1,
          prevCutoffBlock: 100,
          cutoffBlock: 105,
          prevStateRoot: execResult.prevStateRoot,
          newStateRoot: execResult.newStateRoot,
          withdrawalRoot: execResult.withdrawalRoot,
          daPayloadHex: ethers.hexlify(execResult.daPayload!),
          minedBlock: 108
        });

        const res = store.applyFinalizedBatchAccounting({
          chainId: CHAIN_ID,
          settlerAddress: SETTLER,
          batchId: 1,
          fills: execResult.fills,
          withdrawals: [
            {
              index: 0,
              recipient: TRADER_B,
              asset: NATIVE_QOR,
              amount: wAmount,
              leafHash: wTree.leaves[0]
            }
          ],
          feeVault: FEE_VAULT
        });

        expect(res.creditedDepositsCount).to.equal(2);
        expect(res.fillsApplied).to.equal(2);
        expect(res.withdrawalsApplied).to.equal(1);
        expect(res.computedStateRoot).to.equal(execResult.newStateRoot);
        expect(store.isBatchAccountingApplied(CHAIN_ID, SETTLER, 1)).to.be.true;

        // Re-applying same batch must fail
        expect(() =>
          store.applyFinalizedBatchAccounting({
            chainId: CHAIN_ID,
            settlerAddress: SETTLER,
            batchId: 1,
            fills: execResult.fills,
            feeVault: FEE_VAULT
          })
        ).to.throw(CustodyInvariantError, /Accounting already applied/);
      } finally {
        store.close();
      }
    });

    it("rolls back completely on simulated failure between deposits, fills, withdrawals, and commit", function () {
      const stages: Array<"AFTER_DEPOSITS" | "AFTER_FILLS" | "AFTER_WITHDRAWALS" | "BEFORE_COMMIT"> = [
        "AFTER_DEPOSITS",
        "AFTER_FILLS",
        "AFTER_WITHDRAWALS",
        "BEFORE_COMMIT"
      ];

      for (const stage of stages) {
        const store = new CustodyStore(":memory:");
        try {
          setupStoreWithBlocks(store, 100, 110);
          const qorDeposit = ethers.parseEther("100");
          const usdcDeposit = 200_000_000n;
          store.commitFinalizedSyncBatch({
            chainId: CHAIN_ID,
            settlerAddress: SETTLER,
            blocks: [],
            deposits: [
              {
                chainId: CHAIN_ID,
                settlerAddress: SETTLER,
                txHash: h32("dep-qor"),
                logIndex: 0,
                blockNumber: 101,
                blockHash: h32("blk-101"),
                userAddress: TRADER_A,
                assetAddress: NATIVE_QOR,
                amountWei: qorDeposit
              },
              {
                chainId: CHAIN_ID,
                settlerAddress: SETTLER,
                txHash: h32("dep-usdc"),
                logIndex: 0,
                blockNumber: 102,
                blockHash: h32("blk-102"),
                userAddress: TRADER_B,
                assetAddress: USDC_TOKEN,
                amountWei: usdcDeposit
              }
            ],
            targetLastFinalizedBlock: 110,
            targetLastFinalizedHash: h32("blk-110")
          });

          const ledger = new AccountLedger();
          ledger.credit(TRADER_A, NATIVE_QOR, qorDeposit);
          ledger.credit(TRADER_B, USDC_TOKEN, usdcDeposit);
          const price = ethers.parseEther("2.0");
          const orders: OrderParams[] = [
            {
              trader: TRADER_B,
              side: "BUY",
              baseToken: NATIVE_QOR,
              quoteToken: USDC_TOKEN,
              amount: ethers.parseEther("50"),
              limitPrice: price,
              nonce: 1n,
              expiryBlock: 200
            },
            {
              trader: TRADER_A,
              side: "SELL",
              baseToken: NATIVE_QOR,
              quoteToken: USDC_TOKEN,
              amount: ethers.parseEther("50"),
              limitPrice: price,
              nonce: 1n,
              expiryBlock: 200
            }
          ];
          const wAmount = ethers.parseEther("10");
          const withdrawals: WithdrawalClaim[] = [
            { index: 0, recipient: TRADER_B, asset: NATIVE_QOR, amount: wAmount }
          ];
          const execResult = executeBatchFBA(
            1,
            1,
            orders,
            ledger,
            withdrawals,
            CHAIN_ID,
            SETTLER,
            105,
            50n,
            FEE_VAULT
          );
          const { tree: wTree } = buildWithdrawalTree(withdrawals, CHAIN_ID, SETTLER, 1);

          createAndFinalizeBatch(store, {
            batchId: 1,
            epochId: 1,
            prevCutoffBlock: 100,
            cutoffBlock: 105,
            prevStateRoot: execResult.prevStateRoot,
            newStateRoot: execResult.newStateRoot,
            withdrawalRoot: execResult.withdrawalRoot,
            daPayloadHex: ethers.hexlify(execResult.daPayload!),
            minedBlock: 108
          });

          expect(() =>
            store.applyFinalizedBatchAccounting({
              chainId: CHAIN_ID,
              settlerAddress: SETTLER,
              batchId: 1,
              fills: execResult.fills,
              withdrawals: [
                {
                  index: 0,
                  recipient: TRADER_B,
                  asset: NATIVE_QOR,
                  amount: wAmount,
                  leafHash: wTree.leaves[0]
                }
              ],
              feeVault: FEE_VAULT,
              testCrashHook: (s) => {
                if (s === stage) throw new Error(`INJECTED_CRASH_AT_${stage}`);
              }
            })
          ).to.throw(`INJECTED_CRASH_AT_${stage}`);

          // Zero partial state allowed!
          expect(store.isBatchAccountingApplied(CHAIN_ID, SETTLER, 1)).to.be.false;
          expect(store.getDeposits(CHAIN_ID, SETTLER, { unassignedOnly: true }).length).to.equal(2);
          expect(store.getLedgerBalance(CHAIN_ID, SETTLER, "TRADER", TRADER_A, NATIVE_QOR)).to.equal(0n);
          expect(store.getLedgerBalance(CHAIN_ID, SETTLER, "TRADER", TRADER_B, NATIVE_QOR)).to.equal(0n);
          expect(store.getLedgerBalance(CHAIN_ID, SETTLER, "PROTOCOL_FEE_VAULT", FEE_VAULT, USDC_TOKEN)).to.equal(0n);
          expect(store.isNonceConsumed(CHAIN_ID, SETTLER, TRADER_A, 1n)).to.be.false;
          expect(store.getUnclaimedWithdrawals(CHAIN_ID, SETTLER).length).to.equal(0);

          // Recovery succeeds cleanly on retry without duplicate credits or missing fills
          const recovered = store.applyFinalizedBatchAccounting({
            chainId: CHAIN_ID,
            settlerAddress: SETTLER,
            batchId: 1,
            fills: execResult.fills,
            withdrawals: [
              {
                index: 0,
                recipient: TRADER_B,
                asset: NATIVE_QOR,
                amount: wAmount,
                leafHash: wTree.leaves[0]
              }
            ],
            feeVault: FEE_VAULT
          });
          expect(recovered.computedStateRoot).to.equal(execResult.newStateRoot);
          expect(store.isBatchAccountingApplied(CHAIN_ID, SETTLER, 1)).to.be.true;
        } finally {
          store.close();
        }
      }
    });

    it("recovers cleanly after OS SIGKILL during uncommitted batch accounting", async function () {
      const dbPath = makeTempDbPath("sigkill-batch");
      const qorDeposit = ethers.parseEther("100");
      const usdcDeposit = 200_000_000n;

      const ledger = new AccountLedger();
      ledger.credit(TRADER_A, NATIVE_QOR, qorDeposit);
      ledger.credit(TRADER_B, USDC_TOKEN, usdcDeposit);
      const price = ethers.parseEther("2.0");
      const orders: OrderParams[] = [
        {
          trader: TRADER_B,
          side: "BUY",
          baseToken: NATIVE_QOR,
          quoteToken: USDC_TOKEN,
          amount: ethers.parseEther("50"),
          limitPrice: price,
          nonce: 1n,
          expiryBlock: 200
        },
        {
          trader: TRADER_A,
          side: "SELL",
          baseToken: NATIVE_QOR,
          quoteToken: USDC_TOKEN,
          amount: ethers.parseEther("50"),
          limitPrice: price,
          nonce: 1n,
          expiryBlock: 200
        }
      ];
      const execResult = executeBatchFBA(
        1,
        1,
        orders,
        ledger,
        [],
        CHAIN_ID,
        SETTLER,
        105,
        50n,
        FEE_VAULT
      );

      const store = new CustodyStore(dbPath);
      try {
        setupStoreWithBlocks(store, 100, 110);
        store.commitFinalizedSyncBatch({
          chainId: CHAIN_ID,
          settlerAddress: SETTLER,
          blocks: [],
          deposits: [
            {
              chainId: CHAIN_ID,
              settlerAddress: SETTLER,
              txHash: h32("dep-qor"),
              logIndex: 0,
              blockNumber: 101,
              blockHash: h32("blk-101"),
              userAddress: TRADER_A,
              assetAddress: NATIVE_QOR,
              amountWei: qorDeposit
            },
            {
              chainId: CHAIN_ID,
              settlerAddress: SETTLER,
              txHash: h32("dep-usdc"),
              logIndex: 0,
              blockNumber: 102,
              blockHash: h32("blk-102"),
              userAddress: TRADER_B,
              assetAddress: USDC_TOKEN,
              amountWei: usdcDeposit
            }
          ],
          targetLastFinalizedBlock: 110,
          targetLastFinalizedHash: h32("blk-110")
        });
        createAndFinalizeBatch(store, {
          batchId: 1,
          epochId: 1,
          prevCutoffBlock: 100,
          cutoffBlock: 105,
          prevStateRoot: execResult.prevStateRoot,
          newStateRoot: execResult.newStateRoot,
          withdrawalRoot: execResult.withdrawalRoot,
          daPayloadHex: ethers.hexlify(execResult.daPayload!),
          minedBlock: 108
        });
      } finally {
        store.close();
      }

      // Spawn child process that opens uncommitted batch accounting transaction and signals readiness
      const fillsJson = JSON.stringify(
        execResult.fills.map((f) => ({
          trader: f.trader,
          side: f.side,
          baseToken: f.baseToken,
          quoteToken: f.quoteToken,
          baseAmountFilled: f.baseAmountFilled.toString(),
          quoteAmountFilled: f.quoteAmountFilled.toString(),
          feeAmount: f.feeAmount.toString(),
          orderNonce: f.orderNonce.toString()
        }))
      );
      const childScript = `
        const { CustodyStore } = require("./sequencer/custodyStore");
        const s = new CustodyStore(${JSON.stringify(dbPath)});
        const fills = ${fillsJson}.map(f => ({
          ...f,
          baseAmountFilled: BigInt(f.baseAmountFilled),
          quoteAmountFilled: BigInt(f.quoteAmountFilled),
          feeAmount: BigInt(f.feeAmount),
          orderNonce: BigInt(f.orderNonce)
        }));
        s.beginUncommittedBatchAccountingForCrashTest({
          chainId: ${CHAIN_ID},
          settlerAddress: ${JSON.stringify(SETTLER)},
          batchId: 1,
          fills,
          feeVault: ${JSON.stringify(FEE_VAULT)}
        });
        process.stdout.write("READY_FOR_KILL\\n");
        setInterval(() => {}, 1000);
      `;

      await new Promise<void>((resolve, reject) => {
        const child = spawn(process.execPath, ["-r", "ts-node/register/transpile-only", "-e", childScript], {
          cwd: process.cwd(),
          stdio: ["ignore", "pipe", "pipe"]
        });
        let out = "";
        child.stdout.on("data", (d) => {
          out += d.toString();
          if (out.includes("READY_FOR_KILL")) {
            child.kill("SIGKILL");
          }
        });
        child.on("exit", () => resolve());
        child.on("error", reject);
      });

      // Reopen DB after SIGKILL -> zero partial state, clean recovery
      const reopened = new CustodyStore(dbPath);
      try {
        expect(reopened.isBatchAccountingApplied(CHAIN_ID, SETTLER, 1)).to.be.false;
        expect(reopened.getDeposits(CHAIN_ID, SETTLER, { unassignedOnly: true }).length).to.equal(2);
        expect(reopened.getLedgerBalance(CHAIN_ID, SETTLER, "TRADER", TRADER_A, NATIVE_QOR)).to.equal(0n);

        const recovered = reopened.applyFinalizedBatchAccounting({
          chainId: CHAIN_ID,
          settlerAddress: SETTLER,
          batchId: 1,
          fills: execResult.fills,
          feeVault: FEE_VAULT
        });
        expect(recovered.computedStateRoot).to.equal(execResult.newStateRoot);
        expect(reopened.isBatchAccountingApplied(CHAIN_ID, SETTLER, 1)).to.be.true;
      } finally {
        reopened.close();
      }
    });
  });

  describe("3. Authoritative Finalized Solvency & Withdrawal Finality", function () {
    it("rejects unfinalized withdrawal executions, unfinalized vault blocks, and wrong vault/decimals", async function () {
      const store = new CustodyStore(":memory:");
      try {
        setupStoreWithBlocks(store, 100, 106);

        const qorBal = ethers.parseEther("100");
        const usdcBal = 500_000_000n;
        store.setScopedLedgerBalance({
          chainId: CHAIN_ID,
          settlerAddress: SETTLER,
          accountKind: "TRADER",
          accountAddress: TRADER_A,
          assetAddress: NATIVE_QOR,
          balanceWei: qorBal
        });
        store.setScopedLedgerBalance({
          chainId: CHAIN_ID,
          settlerAddress: SETTLER,
          accountKind: "TRADER",
          accountAddress: TRADER_A,
          assetAddress: USDC_TOKEN,
          balanceWei: usdcBal
        });

        const wAmount = ethers.parseEther("40");
        const { tree } = buildWithdrawalTree(
          [{ index: 0, recipient: TRADER_A, asset: NATIVE_QOR, amount: wAmount }],
          CHAIN_ID,
          SETTLER,
          1
        );

        store.applyWithdrawals({
          chainId: CHAIN_ID,
          settlerAddress: SETTLER,
          batchId: 1,
          withdrawals: [
            {
              index: 0,
              recipient: TRADER_A,
              asset: NATIVE_QOR,
              amount: wAmount,
              leafHash: tree.leaves[0]
            }
          ]
        });

        const validWLog = encodeWithdrawalLog(1, 0, TRADER_A, NATIVE_QOR, wAmount);

        // Unfinalized block #107 -> rejected for withdrawal execution
        expect(() =>
          store.markWithdrawalExecuted({
            chainId: CHAIN_ID,
            settlerAddress: SETTLER,
            batchId: 1,
            withdrawalIndex: 0,
            executedTxHash: h32("w-exec-1"),
            executedBlock: 107,
            executedBlockHash: h32("blk-107"),
            logIndex: 0,
            receiptStatus: 1,
            logAddress: SETTLER,
            logTopics: validWLog.topics,
            logData: validWLog.data
          })
        ).to.throw(DepositConflictError, /not confirmed in finalized_blocks/);

        // Negative withdrawal receipt checks: failed tx, wrong contract, unrelated event, wrong amount
        expect(() =>
          store.markWithdrawalExecuted({
            chainId: CHAIN_ID,
            settlerAddress: SETTLER,
            batchId: 1,
            withdrawalIndex: 0,
            executedTxHash: h32("w-exec-1"),
            executedBlock: 106,
            executedBlockHash: h32("blk-106"),
            logIndex: 0,
            receiptStatus: 0,
            logAddress: SETTLER,
            logTopics: validWLog.topics,
            logData: validWLog.data
          })
        ).to.throw(CustodyInvariantError, /receipt status=0 != 1/);

        expect(() =>
          store.markWithdrawalExecuted({
            chainId: CHAIN_ID,
            settlerAddress: SETTLER,
            batchId: 1,
            withdrawalIndex: 0,
            executedTxHash: h32("w-exec-1"),
            executedBlock: 106,
            executedBlockHash: h32("blk-106"),
            logIndex: 0,
            receiptStatus: 1,
            logAddress: addr("unrelated-contract"),
            logTopics: validWLog.topics,
            logData: validWLog.data
          })
        ).to.throw(CustodyInvariantError, /log contract mismatch/);

        const unrelatedLog = encodeDepositedLog(TRADER_A, NATIVE_QOR, wAmount);
        expect(() =>
          store.markWithdrawalExecuted({
            chainId: CHAIN_ID,
            settlerAddress: SETTLER,
            batchId: 1,
            withdrawalIndex: 0,
            executedTxHash: h32("w-exec-1"),
            executedBlock: 106,
            executedBlockHash: h32("blk-106"),
            logIndex: 0,
            receiptStatus: 1,
            logAddress: SETTLER,
            logTopics: unrelatedLog.topics,
            logData: unrelatedLog.data
          })
        ).to.throw(CustodyInvariantError, /Invalid WithdrawalExecuted event log/);

        const wrongAmountLog = encodeWithdrawalLog(1, 0, TRADER_A, NATIVE_QOR, wAmount - 1n);
        expect(() =>
          store.markWithdrawalExecuted({
            chainId: CHAIN_ID,
            settlerAddress: SETTLER,
            batchId: 1,
            withdrawalIndex: 0,
            executedTxHash: h32("w-exec-1"),
            executedBlock: 106,
            executedBlockHash: h32("blk-106"),
            logIndex: 0,
            receiptStatus: 1,
            logAddress: SETTLER,
            logTopics: wrongAmountLog.topics,
            logData: wrongAmountLog.data
          })
        ).to.throw(CustodyInvariantError, /attributes mismatch/);

        // Pending withdrawal remains counted in W_a
        const solvencyBefore = store.checkAssetSolvency({
          chainId: CHAIN_ID,
          settlerAddress: SETTLER,
          assetAddress: NATIVE_QOR,
          tokenDecimals: 18,
          vaultBalanceWei: qorBal,
          atBatchId: 1,
          atBlockNumber: 105,
          atBlockHash: h32("blk-105")
        });
        expect(solvencyBefore.passed).to.be.true;
        expect(solvencyBefore.pendingWithdrawals).to.equal(wAmount);

        // Wrong vault address, wrong decimals, or unfinalized block rejected
        expect(() =>
          store.checkAssetSolvency({
            chainId: CHAIN_ID,
            settlerAddress: SETTLER,
            vaultAddress: addr("wrong-vault"),
            assetAddress: NATIVE_QOR,
            tokenDecimals: 18,
            vaultBalanceWei: qorBal,
            atBatchId: 1,
            atBlockNumber: 105,
            atBlockHash: h32("blk-105")
          })
        ).to.throw(CustodyInvariantError, /Vault address mismatch/);

        expect(() =>
          store.checkAssetSolvency({
            chainId: CHAIN_ID,
            settlerAddress: SETTLER,
            assetAddress: NATIVE_QOR,
            tokenDecimals: 6,
            vaultBalanceWei: qorBal,
            atBatchId: 1,
            atBlockNumber: 105,
            atBlockHash: h32("blk-105")
          })
        ).to.throw(CustodyInvariantError, /Native QOR must use 18 decimals/);

        expect(() =>
          store.checkAssetSolvency({
            chainId: CHAIN_ID,
            settlerAddress: SETTLER,
            assetAddress: NATIVE_QOR,
            tokenDecimals: 18,
            vaultBalanceWei: qorBal,
            atBatchId: 1,
            atBlockNumber: 105,
            atBlockHash: h32("wrong-blk-hash")
          })
        ).to.throw(DepositConflictError, /not confirmed in finalized_blocks/);

        // Finalized withdrawal execution at #106 -> succeeds and reduces W_a
        store.markWithdrawalExecuted({
          chainId: CHAIN_ID,
          settlerAddress: SETTLER,
          batchId: 1,
          withdrawalIndex: 0,
          executedTxHash: h32("w-exec-1"),
          executedBlock: 106,
          executedBlockHash: h32("blk-106"),
          logIndex: 0,
          receiptStatus: 1,
          logAddress: SETTLER,
          logTopics: validWLog.topics,
          logData: validWLog.data
        });

        const solvencyAfter = store.checkAssetSolvency({
          chainId: CHAIN_ID,
          settlerAddress: SETTLER,
          assetAddress: NATIVE_QOR,
          tokenDecimals: 18,
          vaultBalanceWei: qorBal - wAmount,
          atBatchId: 1,
          atBlockNumber: 106,
          atBlockHash: h32("blk-106")
        });
        expect(solvencyAfter.passed).to.be.true;
        expect(solvencyAfter.pendingWithdrawals).to.equal(0n);

        // Cross-asset isolation: QOR surplus never masks USDC deficit
        const usdcDeficit = store.checkAssetSolvency({
          chainId: CHAIN_ID,
          settlerAddress: SETTLER,
          assetAddress: USDC_TOKEN,
          tokenDecimals: 6,
          vaultBalanceWei: 499_000_000n,
          atBatchId: 1,
          atBlockNumber: 106,
          atBlockHash: h32("blk-106")
        });
        expect(usdcDeficit.passed).to.be.false;
        expect(usdcDeficit.surplus).to.equal(-1_000_000n);
      } finally {
        store.close();
      }
    });

    it("queries authoritative finalized vault balance from provider and rejects mismatched block hashes", async function () {
      const store = new CustodyStore(":memory:");
      try {
        setupStoreWithBlocks(store, 100, 105);

        const mockProvider = {
          getBlock: async (bn: number) => ({
            number: bn,
            hash: bn === 105 ? h32("blk-105") : h32("wrong-hash")
          }),
          getBalance: async (_addr: string, _bn: number) => ethers.parseEther("123")
        } as unknown as Provider;

        const authBal = await store.queryFinalizedVaultBalance({
          provider: mockProvider,
          chainId: CHAIN_ID,
          settlerAddress: SETTLER,
          assetAddress: NATIVE_QOR,
          tokenDecimals: 18,
          finalizedBlockNumber: 105
        });
        expect(authBal.vaultBalanceWei).to.equal(ethers.parseEther("123"));
        expect(authBal.atBlockHash).to.equal(h32("blk-105"));

        let threw = false;
        try {
          await store.queryFinalizedVaultBalance({
            provider: mockProvider,
            chainId: CHAIN_ID,
            settlerAddress: SETTLER,
            assetAddress: NATIVE_QOR,
            tokenDecimals: 18,
            finalizedBlockNumber: 104
          });
        } catch (err: any) {
          threw = true;
          expect(err.message).to.match(/RPC block hash mismatch/);
        }
        expect(threw).to.be.true;
      } finally {
        store.close();
      }
    });
  });

  describe("4. Independent Persistent Watchtower Reconstruction & Divergence Detection", function () {
    beforeEach(function () {
      registerTokenDecimals(USDC_TOKEN, 6);
    });

    it("reconstructs custody state independently in OreVeilWatchtower across restarts and detects divergence", function () {
      const wtDbPath = makeTempDbPath("watchtower-indep");
      const qorDeposit = ethers.parseEther("120");
      const usdcDeposit = 300_000_000n;

      const ledger = new AccountLedger();
      ledger.credit(TRADER_A, NATIVE_QOR, qorDeposit);
      ledger.credit(TRADER_B, USDC_TOKEN, usdcDeposit);
      const price = ethers.parseEther("3.0");
      const orders: OrderParams[] = [
        {
          trader: TRADER_B,
          side: "BUY",
          baseToken: NATIVE_QOR,
          quoteToken: USDC_TOKEN,
          amount: ethers.parseEther("50"),
          limitPrice: price,
          nonce: 10n,
          expiryBlock: 200
        },
        {
          trader: TRADER_A,
          side: "SELL",
          baseToken: NATIVE_QOR,
          quoteToken: USDC_TOKEN,
          amount: ethers.parseEther("50"),
          limitPrice: price,
          nonce: 10n,
          expiryBlock: 200
        }
      ];
      const wAmount = ethers.parseEther("10");
      const withdrawals: WithdrawalClaim[] = [
        { index: 0, recipient: TRADER_B, asset: NATIVE_QOR, amount: wAmount }
      ];
      const execResult = executeBatchFBA(
        1,
        1,
        orders,
        ledger,
        withdrawals,
        CHAIN_ID,
        SETTLER,
        105,
        25n,
        FEE_VAULT
      );

      // Watchtower instance #1 ingests finalized deposits & processes batch #1
      const wt1 = new OreVeilWatchtower({
        settlerAddress: SETTLER,
        chainId: CHAIN_ID,
        startBlock: 101,
        dbPath: wtDbPath,
        feeVault: FEE_VAULT
      });
      try {
        wt1.ingestFinalizedDeposits([
          {
            txHash: h32("dep-a"),
            logIndex: 0,
            blockNumber: 101,
            blockHash: h32("blk-101"),
            userAddress: TRADER_A,
            assetAddress: NATIVE_QOR,
            amountWei: qorDeposit
          },
          {
            txHash: h32("dep-b"),
            logIndex: 0,
            blockNumber: 102,
            blockHash: h32("blk-102"),
            userAddress: TRADER_B,
            assetAddress: USDC_TOKEN,
            amountWei: usdcDeposit
          }
        ]);

        const res = wt1.processBatchWithDeposits({
          batchEvent: {
            batchId: 1,
            prevStateRoot: ethers.ZeroHash,
            newStateRoot: execResult.newStateRoot,
            withdrawalRoot: execResult.withdrawalRoot,
            dataHash: execResult.dataHash,
            blockNumber: 108,
            transactionHash: h32("batch-1-tx"),
            logIndex: 0
          },
          daPayload: execResult.daPayload!,
          prevCutoffBlock: 100,
          depositCutoffBlock: 105
        });
        expect(res.success).to.be.true;
        expect(res.computedStateRoot).to.equal(execResult.newStateRoot);
        expect(wt1.integrityStatus).to.equal("HEALTHY_AND_VERIFIED");
      } finally {
        wt1.close();
      }

      // Watchtower instance #2 reopens from disk and verifies persisted state + solvency + fraud detection
      const wt2 = new OreVeilWatchtower({
        settlerAddress: SETTLER,
        chainId: CHAIN_ID,
        startBlock: 101,
        dbPath: wtDbPath,
        feeVault: FEE_VAULT
      });
      try {
        expect(wt2.latestVerifiedBatchId).to.equal(1);
        expect(wt2.latestVerifiedStateRoot).to.equal(execResult.newStateRoot);
        expect(wt2.getIndependentBalance("TRADER", TRADER_B, NATIVE_QOR)).to.equal(
          ethers.parseEther("40") // 50 bought - 10 withdrawn
        );
        expect(wt2.isFillNonceConsumed(TRADER_A, 10n)).to.be.true;

        // Solvency check before withdrawal execution includes 10 QOR pending withdrawal
        const sol1 = wt2.verifyIndependentAssetSolvency({
          assetAddress: NATIVE_QOR,
          tokenDecimals: 18,
          vaultBalanceWei: qorDeposit,
          atBlockNumber: 108,
          atBlockHash: h32("blk-108")
        });
        expect(sol1.passed).to.be.true;
        expect(sol1.pendingWithdrawalsWei).to.equal(wAmount);

        // Finalized withdrawal execution reduces W_a (requires exact receipt & log proof)
        const wtWLog = encodeWithdrawalLog(1, 0, TRADER_B, NATIVE_QOR, wAmount);
        expect(() =>
          wt2.recordFinalizedWithdrawalExecution({
            batchId: 1,
            withdrawalIndex: 0,
            executedTxHash: h32("w-exec"),
            executedBlock: 109,
            executedBlockHash: h32("blk-109"),
            logIndex: 0,
            receiptStatus: 0,
            logAddress: SETTLER,
            logTopics: wtWLog.topics,
            logData: wtWLog.data
          })
        ).to.throw(/receipt status=0 != 1/);

        wt2.recordFinalizedWithdrawalExecution({
          batchId: 1,
          withdrawalIndex: 0,
          executedTxHash: h32("w-exec"),
          executedBlock: 109,
          executedBlockHash: h32("blk-109"),
          logIndex: 0,
          receiptStatus: 1,
          logAddress: SETTLER,
          logTopics: wtWLog.topics,
          logData: wtWLog.data
        });
        const sol2 = wt2.verifyIndependentAssetSolvency({
          assetAddress: NATIVE_QOR,
          tokenDecimals: 18,
          vaultBalanceWei: qorDeposit - wAmount,
          atBlockNumber: 109,
          atBlockHash: h32("blk-109")
        });
        expect(sol2.passed).to.be.true;
        expect(sol2.pendingWithdrawalsWei).to.equal(0n);

        // Fraudulent batch #2 with wrong newStateRoot -> Watchtower detects divergence and halts
        const wtAcctCount = (wt2 as any).ledger.getNonZeroSortedAccounts().length;
        const fraudDaPayload = encodeBatchDA({
          version: 2,
          batchId: 2n,
          epochId: 2n,
          feeVault: FEE_VAULT,
          depositCutoffBlockNumber: 0n,
          depositCutoffBlockHash: ethers.ZeroHash,
          postAccountCount: wtAcctCount,
          markets: [],
          withdrawals: []
        });
        const fraudRes = wt2.processBatchWithDeposits({
          batchEvent: {
            batchId: 2,
            prevStateRoot: execResult.newStateRoot,
            newStateRoot: h32("fraudulent-state-root"),
            withdrawalRoot: ethers.ZeroHash,
            dataHash: ethers.keccak256(fraudDaPayload),
            blockNumber: 112,
            transactionHash: h32("batch-2-tx"),
            logIndex: 0
          },
          daPayload: fraudDaPayload,
          prevCutoffBlock: 105,
          depositCutoffBlock: 105
        });
        expect(fraudRes.success).to.be.false;
        expect(fraudRes.divergenceReason).to.match(/StateTransitionMismatch/);
        expect(wt2.integrityStatus).to.equal("DIVERGENT");
        expect(wt2.divergentBatches.length).to.equal(1);
      } finally {
        wt2.close();
      }
    });

    it("detects missing or corrupt DA payload in Watchtower", function () {
      const wt = new OreVeilWatchtower({
        settlerAddress: SETTLER,
        chainId: CHAIN_ID,
        startBlock: 101
      });
      try {
        const res = wt.processBatchWithDeposits({
          batchEvent: {
            batchId: 1,
            prevStateRoot: ethers.ZeroHash,
            newStateRoot: ethers.ZeroHash,
            withdrawalRoot: ethers.ZeroHash,
            dataHash: h32("expected-da-hash"),
            blockNumber: 105,
            transactionHash: h32("tx-1"),
            logIndex: 0
          },
          daPayload: new Uint8Array([1, 2, 3, 4]),
          prevCutoffBlock: 100,
          depositCutoffBlock: 105
        });
        expect(res.success).to.be.false;
        expect(res.divergenceReason).to.match(/DataHashMismatch/);
        expect(wt.integrityStatus).to.equal("DIVERGENT");
      } finally {
        wt.close();
      }
    });
    it("runs startDaemon() over mocked RPC + CometBFT, reconstructs state, persists across restart, and alerts on divergence", async function () {
      const wtDbPath = makeTempDbPath("daemon-e2e");
      const COSMOS_CHAIN_ID = "qorechain-diana";
      const comet = createCometFixture(COSMOS_CHAIN_ID);

      const qorDeposit = ethers.parseEther("120");
      const usdcDeposit = 300_000_000n;
      const ledger = new AccountLedger();
      ledger.credit(TRADER_A, NATIVE_QOR, qorDeposit);
      ledger.credit(TRADER_B, USDC_TOKEN, usdcDeposit);

      const price = ethers.parseEther("3.0");
      const orders: OrderParams[] = [
        {
          trader: TRADER_B,
          side: "BUY",
          baseToken: NATIVE_QOR,
          quoteToken: USDC_TOKEN,
          amount: ethers.parseEther("50"),
          limitPrice: price,
          nonce: 10n,
          expiryBlock: 200
        },
        {
          trader: TRADER_A,
          side: "SELL",
          baseToken: NATIVE_QOR,
          quoteToken: USDC_TOKEN,
          amount: ethers.parseEther("50"),
          limitPrice: price,
          nonce: 10n,
          expiryBlock: 200
        }
      ];
      const wAmount = ethers.parseEther("10");
      const execResult = executeBatchFBA(
        1,
        1,
        orders,
        ledger,
        [{ index: 0, recipient: TRADER_B, asset: NATIVE_QOR, amount: wAmount }],
        CHAIN_ID,
        SETTLER,
        105,
        25n,
        FEE_VAULT,
        undefined,
        { blockNumber: 102n, blockHash: comet.blockHash(102) }
      );

      const dep1Log = encodeDepositedLog(TRADER_A, NATIVE_QOR, qorDeposit);
      const dep2Log = encodeDepositedLog(TRADER_B, USDC_TOKEN, usdcDeposit);
      const batch1Log = encodeBatchSettledLog(
        1,
        ethers.ZeroHash,
        execResult.newStateRoot,
        execResult.withdrawalRoot,
        execResult.dataHash
      );
      const w1Log = encodeWithdrawalLog(1, 0, TRADER_B, NATIVE_QOR, wAmount);

      const batch1Calldata = SETTLER_EVENT_IFACE.encodeFunctionData("settleBatch", [
        1,
        ethers.ZeroHash,
        execResult.newStateRoot,
        execResult.withdrawalRoot,
        execResult.daPayload!,
        "0x" + "11".repeat(64)
      ]);

      // Fraudulent batch #2 for second daemon phase
      const emptyBatch2 = executeBatchFBA(
        2,
        2,
        [],
        new AccountLedger(),
        [],
        CHAIN_ID,
        SETTLER,
        112,
        0n,
        FEE_VAULT,
        undefined,
        { blockNumber: 105n, blockHash: comet.blockHash(105) }
      );
      const fraudRoot = h32("fraud-root-2");
      const batch2Log = encodeBatchSettledLog(
        2,
        execResult.newStateRoot,
        fraudRoot,
        emptyBatch2.withdrawalRoot,
        emptyBatch2.dataHash
      );
      const batch2Calldata = SETTLER_EVENT_IFACE.encodeFunctionData("settleBatch", [
        2,
        execResult.newStateRoot,
        fraudRoot,
        emptyBatch2.withdrawalRoot,
        emptyBatch2.daPayload!,
        "0x" + "11".repeat(64)
      ]);

      let chainHead = 109;
      const blocks = new Map<
        number,
        { number: number; hash: string; parentHash: string; timestamp: number; stateRoot: string }
      >();
      for (let bn = 100; bn <= 115; bn++) {
        blocks.set(bn, {
          number: bn,
          hash: comet.blockHash(bn),
          parentHash: comet.blockHash(bn - 1),
          timestamp: 1700000000 + bn * 2,
          stateRoot: "0x" + "aa".repeat(32)
        });
      }

      const allLogs = [
        {
          address: SETTLER,
          topics: dep1Log.topics,
          data: dep1Log.data,
          blockNumber: 101,
          blockHash: comet.blockHash(101),
          transactionHash: h32("tx-dep-1"),
          index: 0
        },
        {
          address: SETTLER,
          topics: dep2Log.topics,
          data: dep2Log.data,
          blockNumber: 102,
          blockHash: comet.blockHash(102),
          transactionHash: h32("tx-dep-2"),
          index: 0
        },
        {
          address: SETTLER,
          topics: batch1Log.topics,
          data: batch1Log.data,
          blockNumber: 105,
          blockHash: comet.blockHash(105),
          transactionHash: h32("tx-batch-1"),
          index: 0
        },
        {
          address: SETTLER,
          topics: w1Log.topics,
          data: w1Log.data,
          blockNumber: 108,
          blockHash: comet.blockHash(108),
          transactionHash: h32("tx-w-1"),
          index: 0
        },
        {
          address: SETTLER,
          topics: batch2Log.topics,
          data: batch2Log.data,
          blockNumber: 112,
          blockHash: comet.blockHash(112),
          transactionHash: h32("tx-batch-2"),
          index: 0
        }
      ];

      const mockProvider: Record<string, any> = {
        getBlockNumber: async () => chainHead,
        getBlock: async (bn: number) => blocks.get(bn) ?? null,
        getLogs: async (filter: { fromBlock?: number; toBlock?: number; topics?: string[] }) => {
          const from = Number(filter.fromBlock ?? 0);
          const to = Number(filter.toBlock ?? chainHead);
          const topic0 = filter.topics?.[0];
          return allLogs.filter(
            (l) =>
              l.blockNumber >= from &&
              l.blockNumber <= to &&
              (!topic0 || l.topics[0].toLowerCase() === String(topic0).toLowerCase())
          );
        },
        getTransaction: async (txHash: string) => {
          if (txHash === h32("tx-batch-1")) return { hash: txHash, data: batch1Calldata };
          if (txHash === h32("tx-batch-2")) return { hash: txHash, data: batch2Calldata };
          return null;
        },
        getTransactionReceipt: async (txHash: string) => {
          if (txHash === h32("tx-w-1")) {
            return { transactionHash: txHash, blockNumber: 108, blockHash: comet.blockHash(108), status: 1 };
          }
          return null;
        }
      };
      mockProvider.provider = mockProvider;
      const typedMockProvider = mockProvider as unknown as Provider;

      const cometClient: CometBftClient = {
        getCommit: async (height: number) => {
          const blk = blocks.get(height);
          return blk ? comet.buildCommit(height, blk.hash) : null;
        },
        getValidators: async () => comet.validators
      };

      const trustedCheckpoint100 = {
        cosmosChainId: COSMOS_CHAIN_ID,
        trustedHeight: 100,
        trustedBlockHash: comet.blockHash(100),
        trustedValidatorsHash: "0x" + comet.validatorsHashHex.toLowerCase(),
        signedHeader: comet.buildCommit(100),
        validators: comet.validators
      };

      // Phase 1: Run real startDaemon() for initial sync + polling, then abort cleanly
      const wt1 = new OreVeilWatchtower({
        provider: typedMockProvider,
        settlerAddress: SETTLER,
        chainId: CHAIN_ID,
        startBlock: 101,
        dbPath: wtDbPath,
        feeVault: FEE_VAULT,
        cometClient,
        cosmosChainId: COSMOS_CHAIN_ID,
        requireMptVerification: false,
        insecureTestOnlyDisableMpt: true,
        trustedCheckpoint: trustedCheckpoint100
      });
      try {
        const ac1 = new AbortController();
        setTimeout(() => ac1.abort(), 50);
        await wt1.startDaemon(15, ac1.signal);

        expect(wt1.latestVerifiedBatchId).to.equal(1);
        expect(wt1.latestVerifiedStateRoot).to.equal(execResult.newStateRoot);
        expect(wt1.getIndependentBalance("TRADER", TRADER_B, NATIVE_QOR)).to.equal(
          ethers.parseEther("40")
        );
        expect(wt1.integrityStatus).to.equal("HEALTHY_AND_VERIFIED");
        expect(wt1.getTrustedCheckpoint()?.trustedHeight).to.equal(109);
      } finally {
        wt1.close();
      }

      // Phase 2: Restart daemon (loads persisted checkpoint #109 from wtDb), advance chainHead to 112 (fraudulent batch #2), detect & persist alert
      chainHead = 112;
      const wt2 = new OreVeilWatchtower({
        provider: typedMockProvider,
        settlerAddress: SETTLER,
        chainId: CHAIN_ID,
        startBlock: 101,
        dbPath: wtDbPath,
        feeVault: FEE_VAULT,
        cometClient,
        cosmosChainId: COSMOS_CHAIN_ID,
        requireMptVerification: false,
        insecureTestOnlyDisableMpt: true
      });
      try {
        expect(wt2.latestVerifiedBatchId).to.equal(1);
        expect(wt2.syncedBlock).to.equal(109);
        expect(wt2.getTrustedCheckpoint()?.trustedHeight).to.equal(109);

        const ac2 = new AbortController();
        setTimeout(() => ac2.abort(), 60);
        await wt2.startDaemon(15, ac2.signal);

        expect(wt2.integrityStatus).to.equal("DIVERGENT");
        expect(wt2.divergentBatches.length).to.equal(1);
        expect(wt2.divergentBatches[0].batchId).to.equal(2);
        expect(wt2.getTrustedCheckpoint()?.trustedHeight).to.equal(112);
      } finally {
        wt2.close();
      }

      // Phase 3: Reopen after divergence -> DIVERGENT status & FraudAlert persisted across restart
      const wt3 = new OreVeilWatchtower({
        provider: typedMockProvider,
        settlerAddress: SETTLER,
        chainId: CHAIN_ID,
        startBlock: 101,
        dbPath: wtDbPath,
        feeVault: FEE_VAULT,
        cometClient,
        cosmosChainId: COSMOS_CHAIN_ID,
        requireMptVerification: false,
        insecureTestOnlyDisableMpt: true
      });
      try {
        expect(wt3.integrityStatus).to.equal("DIVERGENT");
        expect(wt3.divergentBatches.length).to.equal(1);
        expect(wt3.divergentBatches[0].onChainStateRoot).to.equal(fraudRoot);
      } finally {
        wt3.close();
      }
    });

    it("enforces pinned trusted checkpoint, trusting period, validator overlap/bisection, and parentHash chain", async function () {
      const COSMOS_CHAIN_ID = "qorechain-diana";
      const baseMs = Date.now() - 120_000;
      const cometA = createCometFixture(COSMOS_CHAIN_ID, baseMs);
      const cometB = createCometFixture(COSMOS_CHAIN_ID, baseMs);

      const blocks = new Map<
        number,
        { number: number; hash: string; parentHash: string; timestamp: number; stateRoot: string }
      >();
      for (let bn = 100; bn <= 106; bn++) {
        blocks.set(bn, {
          number: bn,
          hash: cometA.blockHash(bn),
          parentHash: cometA.blockHash(bn - 1),
          timestamp: 1700000000 + bn * 2,
          stateRoot: "0x" + "aa".repeat(32)
        });
      }

      const makeProvider = (overrideBlocks = blocks) => {
        const p: Record<string, any> = {
          getBlockNumber: async () => 104,
          getBlock: async (bn: number) => overrideBlocks.get(bn) ?? null,
          getLogs: async () => [],
          getTransaction: async () => null,
          getTransactionReceipt: async () => null
        };
        p.provider = p;
        return p as unknown as Provider;
      };

      // 1. Missing cometClient -> fails closed
      const wtNoComet = new OreVeilWatchtower({
        provider: makeProvider(),
        settlerAddress: SETTLER,
        chainId: CHAIN_ID,
        startBlock: 101
      });
      let threwMissing = false;
      try {
        await wtNoComet.syncAndVerifyFromChain(101, 104);
      } catch (err: any) {
        threwMissing = true;
        expect(err.message).to.match(/cometClient is required/);
      } finally {
        wtNoComet.close();
      }
      expect(threwMissing).to.be.true;

      // 2. Missing pinned trusted checkpoint (even with internally consistent cometB!) -> fails closed
      const wtUnanchored = new OreVeilWatchtower({
        provider: makeProvider(),
        settlerAddress: SETTLER,
        chainId: CHAIN_ID,
        startBlock: 101,
        cometClient: {
          getCommit: async (h: number) => cometB.buildCommit(h),
          getValidators: async () => cometB.validators
        },
        cosmosChainId: COSMOS_CHAIN_ID
      });
      let threwUnanchored = false;
      try {
        await wtUnanchored.syncAndVerifyFromChain(101, 104);
      } catch (err: any) {
        threwUnanchored = true;
        expect(err.message).to.match(/no pinned trusted CometBFT checkpoint/);
      } finally {
        wtUnanchored.close();
      }
      expect(threwUnanchored).to.be.true;

      // 3. Pinned at cometA (#100), RPC serves internally consistent fabricated validator set cometB -> rejected!
      const wrongValsBlocks = new Map(blocks);
      wrongValsBlocks.set(104, {
        number: 104,
        hash: cometB.blockHash(104),
        parentHash: blocks.get(103)!.hash,
        timestamp: 1700000000 + 104 * 2,
        stateRoot: "0x" + "aa".repeat(32)
      });
      const wtWrongVals = new OreVeilWatchtower({
        provider: makeProvider(wrongValsBlocks),
        settlerAddress: SETTLER,
        chainId: CHAIN_ID,
        startBlock: 101,
        cometClient: {
          getCommit: async (h: number) => cometB.buildCommit(h),
          getValidators: async () => cometB.validators
        },
        cosmosChainId: COSMOS_CHAIN_ID,
        requireMptVerification: false,
        insecureTestOnlyDisableMpt: true,
        trustedCheckpoint: {
          cosmosChainId: COSMOS_CHAIN_ID,
          trustedHeight: 100,
          trustedBlockHash: cometA.blockHash(100),
          trustedValidatorsHash: "0x" + cometA.validatorsHashHex.toLowerCase(),
          signedHeader: cometA.buildCommit(100),
          validators: cometA.validators
        }
      });
      let threwWrongVals = false;
      try {
        await wtWrongVals.syncAndVerifyFromChain(101, 104);
      } catch (err: any) {
        threwWrongVals = true;
        expect(err.message).to.match(/Insufficient trusted-validator overlap|next_validators_hash mismatch/);
      } finally {
        wtWrongVals.close();
      }
      expect(threwWrongVals).to.be.true;

      // 4. Expired trustingPeriodMs -> rejected!
      const wtExpired = new OreVeilWatchtower({
        provider: makeProvider(),
        settlerAddress: SETTLER,
        chainId: CHAIN_ID,
        startBlock: 101,
        cometClient: {
          getCommit: async (h: number) => cometA.buildCommit(h),
          getValidators: async () => cometA.validators
        },
        cosmosChainId: COSMOS_CHAIN_ID,
        nowMs: () => baseMs + 100 * 500 + 5000,
        trustedCheckpoint: {
          cosmosChainId: COSMOS_CHAIN_ID,
          trustedHeight: 100,
          trustedBlockHash: cometA.blockHash(100),
          trustedValidatorsHash: "0x" + cometA.validatorsHashHex.toLowerCase(),
          signedHeader: cometA.buildCommit(100),
          validators: cometA.validators,
          trustingPeriodMs: 10000
        }
      });
      // Advance clock past trustingPeriodMs after pinning
      wtExpired.nowMs = () => baseMs + 100 * 500 + 20000;
      let threwExpired = false;
      try {
        await wtExpired.syncAndVerifyFromChain(101, 104);
      } catch (err: any) {
        threwExpired = true;
        expect(err.message).to.match(/expired/);
      } finally {
        wtExpired.close();
      }
      expect(threwExpired).to.be.true;

      // 5. Bisection across smooth rotation (100 [A] -> 101 [A, next=B] -> 102 [B]) + parentHash tamper check
      const bisectBlocks = new Map<
        number,
        { number: number; hash: string; parentHash: string; timestamp: number; stateRoot: string }
      >();
      const b100Hash = cometA.blockHash(100);
      const b101Hash = cometA.blockHash(101, cometB.validatorsHashHex);
      const b102Hash = cometB.blockHash(102);
      const b103Hash = cometB.blockHash(103);
      const b104Hash = cometB.blockHash(104);
      bisectBlocks.set(100, { number: 100, hash: b100Hash, parentHash: cometA.blockHash(99), timestamp: 1700000200, stateRoot: "0x" + "aa".repeat(32) });
      bisectBlocks.set(101, { number: 101, hash: b101Hash, parentHash: b100Hash, timestamp: 1700000202, stateRoot: "0x" + "aa".repeat(32) });
      bisectBlocks.set(102, { number: 102, hash: b102Hash, parentHash: b101Hash, timestamp: 1700000204, stateRoot: "0x" + "aa".repeat(32) });
      bisectBlocks.set(103, { number: 103, hash: b103Hash, parentHash: b102Hash, timestamp: 1700000206, stateRoot: "0x" + "aa".repeat(32) });
      bisectBlocks.set(104, { number: 104, hash: b104Hash, parentHash: b103Hash, timestamp: 1700000208, stateRoot: "0x" + "aa".repeat(32) });

      const wtBisect = new OreVeilWatchtower({
        provider: makeProvider(bisectBlocks),
        settlerAddress: SETTLER,
        chainId: CHAIN_ID,
        startBlock: 101,
        cometClient: {
          getCommit: async (h: number) => {
            if (h === 100) return cometA.buildCommit(100);
            if (h === 101) return cometA.buildCommit(101, undefined, cometB.validatorsHashHex);
            return cometB.buildCommit(h);
          },
          getValidators: async (h: number) => (h <= 101 ? cometA.validators : cometB.validators)
        },
        cosmosChainId: COSMOS_CHAIN_ID,
        requireMptVerification: false,
        insecureTestOnlyDisableMpt: true,
        trustedCheckpoint: {
          cosmosChainId: COSMOS_CHAIN_ID,
          trustedHeight: 100,
          trustedBlockHash: b100Hash,
          trustedValidatorsHash: "0x" + cometA.validatorsHashHex.toLowerCase(),
          signedHeader: cometA.buildCommit(100),
          validators: cometA.validators
        }
      });
      try {
        await wtBisect.syncAndVerifyFromChain(101, 104);
        expect(wtBisect.getTrustedCheckpoint()?.trustedHeight).to.equal(104);
        expect(wtBisect.getTrustedCheckpoint()?.trustedValidatorsHash).to.equal(
          "0x" + cometB.validatorsHashHex.toLowerCase()
        );
      } finally {
        wtBisect.close();
      }

      // 6. Intermediate parentHash chain tamper -> rejected!
      const badBlocks = new Map(blocks);
      badBlocks.set(102, {
        number: 102,
        hash: h32("tampered-102"),
        parentHash: cometA.blockHash(101),
        timestamp: 1700000204,
        stateRoot: "0x" + "aa".repeat(32)
      });
      const wtBadParent = new OreVeilWatchtower({
        provider: makeProvider(badBlocks),
        settlerAddress: SETTLER,
        chainId: CHAIN_ID,
        startBlock: 101,
        cometClient: {
          getCommit: async (h: number) => cometA.buildCommit(h),
          getValidators: async () => cometA.validators
        },
        cosmosChainId: COSMOS_CHAIN_ID,
        requireMptVerification: false,
        insecureTestOnlyDisableMpt: true,
        trustedCheckpoint: {
          cosmosChainId: COSMOS_CHAIN_ID,
          trustedHeight: 100,
          trustedBlockHash: cometA.blockHash(100),
          trustedValidatorsHash: "0x" + cometA.validatorsHashHex.toLowerCase(),
          signedHeader: cometA.buildCommit(100),
          validators: cometA.validators
        }
      });
      let threwParent = false;
      try {
        await wtBadParent.syncAndVerifyFromChain(101, 104);
      } catch (err: any) {
        threwParent = true;
        expect(err.message).to.match(/parentHash chain break/);
      } finally {
        wtBadParent.close();
      }
      expect(threwParent).to.be.true;
    });

    it("enforces EVM transactionsRoot & receiptsRoot MPT verification and submits on-chain challengeBatch", async function () {
      const { computeEthereumMptRoot, encodeRpcTxBytes, encodeRpcReceiptBytes, uintToMinimalBeBytes } = await import(
        "../../watchtower/watcher"
      );
      const { encodeBatchDA, computeCanonicalDataHash } = await import("../../sequencer/batchEncoding");
      const rlp = await import("rlp");

      const COSMOS_CHAIN_ID = "qorechain-diana";
      const comet = createCometFixture(COSMOS_CHAIN_ID);
      const wallet = ethers.Wallet.createRandom();

      const emptyDa1 = encodeBatchDA({
        version: 2,
        batchId: 1n,
        epochId: 1n,
        depositCutoffBlockNumber: 100n,
        depositCutoffBlockHash: comet.blockHash(100),
        markets: [],
        withdrawals: []
      });
      const batch1Calldata = SETTLER_EVENT_IFACE.encodeFunctionData("settleBatch", [
        1,
        ethers.ZeroHash,
        ethers.ZeroHash,
        ethers.ZeroHash,
        emptyDa1,
        "0x" + "11".repeat(64)
      ]);
      const signedTxHex = await wallet.signTransaction({
        type: 2,
        chainId: CHAIN_ID,
        nonce: 0,
        to: SETTLER,
        value: 0n,
        gasLimit: 200_000n,
        maxFeePerGas: 100_000_000_000n,
        maxPriorityFeePerGas: 100_000_000_000n,
        data: batch1Calldata
      });
      const parsedTx = ethers.Transaction.from(signedTxHex);
      const rpcTx = {
        type: "0x2",
        hash: parsedTx.hash!,
        to: SETTLER,
        nonce: "0x0",
        gas: "0x30d40",
        maxFeePerGas: "0x174876e800",
        maxPriorityFeePerGas: "0x174876e800",
        input: batch1Calldata,
        value: "0x0",
        chainId: "0x" + CHAIN_ID.toString(16),
        r: parsedTx.signature!.r,
        s: parsedTx.signature!.s,
        yParity: "0x" + parsedTx.signature!.yParity.toString(16)
      };
      const batch1Log = encodeBatchSettledLog(
        1,
        ethers.ZeroHash,
        ethers.ZeroHash,
        ethers.ZeroHash,
        computeCanonicalDataHash(emptyDa1)
      );
      const rpcRcpt = {
        type: "0x2",
        transactionHash: parsedTx.hash!,
        blockNumber: "0x65",
        blockHash: comet.blockHash(101),
        status: "0x1",
        cumulativeGasUsed: "0x186a0",
        logsBloom: "0x" + "00".repeat(256),
        logs: [
          {
            address: SETTLER,
            topics: batch1Log.topics,
            data: batch1Log.data,
            logIndex: "0x0"
          }
        ]
      };

      const encTx = encodeRpcTxBytes(rpcTx);
      const txRoot101 = computeEthereumMptRoot([{ key: rlp.encode(uintToMinimalBeBytes(0)), val: encTx.serialized }]);
      const rcptRoot101 = computeEthereumMptRoot([
        { key: rlp.encode(uintToMinimalBeBytes(0)), val: encodeRpcReceiptBytes(rpcRcpt) }
      ]);
      const emptyMpt = computeEthereumMptRoot([]);

      const mptBlocks = new Map<number, any>([
        [
          100,
          {
            number: 100,
            hash: comet.blockHash(100),
            parentHash: comet.blockHash(99),
            timestamp: 1700000200,
            stateRoot: "0x" + "aa".repeat(32),
            transactionsRoot: emptyMpt,
            receiptsRoot: emptyMpt,
            transactions: [],
            receipts: []
          }
        ],
        [
          101,
          {
            number: 101,
            hash: comet.blockHash(101),
            parentHash: comet.blockHash(100),
            timestamp: 1700000202,
            stateRoot: "0x" + "aa".repeat(32),
            transactionsRoot: txRoot101,
            receiptsRoot: rcptRoot101,
            transactions: [rpcTx],
            receipts: [rpcRcpt]
          }
        ]
      ]);

      const makeMptProvider = (overrideBlocks = mptBlocks, extraLogs: any[] = []) => {
        const p: Record<string, any> = {
          getBlockNumber: async () => 101,
          getBlock: async (bn: number) => overrideBlocks.get(bn) ?? null,
          send: async (method: string, params: any[]) => {
            if (method === "eth_getBlockByNumber") {
              const bn = parseInt(params[0], 16);
              return overrideBlocks.get(bn) ?? null;
            }
            if (method === "eth_getBlockReceipts") {
              const bn = parseInt(params[0], 16);
              return overrideBlocks.get(bn)?.receipts ?? [];
            }
            return null;
          },
          getLogs: async (filter: any) => {
            const topic0 = filter.topics?.[0]?.toLowerCase();
            const logs = [
              {
                address: SETTLER,
                topics: batch1Log.topics,
                data: batch1Log.data,
                blockNumber: 101,
                blockHash: comet.blockHash(101),
                transactionHash: parsedTx.hash!,
                index: 0
              },
              ...extraLogs
            ];
            return logs.filter((l) => !topic0 || l.topics[0].toLowerCase() === topic0);
          },
          getTransactionReceipt: async () => null
        };
        p.provider = p;
        return p as unknown as Provider;
      };

      // 1. Valid MPT roots -> sync succeeds
      const wtMpt = new OreVeilWatchtower({
        provider: makeMptProvider(),
        settlerAddress: SETTLER,
        chainId: CHAIN_ID,
        startBlock: 101,
        cometClient: {
          getCommit: async (h: number) => comet.buildCommit(h),
          getValidators: async () => comet.validators
        },
        cosmosChainId: COSMOS_CHAIN_ID,
        trustedCheckpoint: {
          cosmosChainId: COSMOS_CHAIN_ID,
          trustedHeight: 100,
          trustedBlockHash: comet.blockHash(100),
          trustedValidatorsHash: "0x" + comet.validatorsHashHex.toLowerCase(),
          signedHeader: comet.buildCommit(100),
          validators: comet.validators
        }
      });
      try {
        const res = await wtMpt.syncAndVerifyFromChain(101, 101);
        expect(wtMpt.divergentBatches, JSON.stringify(wtMpt.divergentBatches)).to.have.lengthOf(0);
        expect(res.batchesVerified).to.equal(1);
      } finally {
        wtMpt.close();
      }

      // 2. Tampered receiptsRoot -> fails closed with MPT_VERIFICATION_FAILED
      const tamperedBlocks = new Map(mptBlocks);
      tamperedBlocks.set(101, { ...mptBlocks.get(101), receiptsRoot: h32("tampered-rcpt-root") });
      const wtTampered = new OreVeilWatchtower({
        provider: makeMptProvider(tamperedBlocks),
        settlerAddress: SETTLER,
        chainId: CHAIN_ID,
        startBlock: 101,
        cometClient: {
          getCommit: async (h: number) => comet.buildCommit(h),
          getValidators: async () => comet.validators
        },
        cosmosChainId: COSMOS_CHAIN_ID,
        trustedCheckpoint: {
          cosmosChainId: COSMOS_CHAIN_ID,
          trustedHeight: 100,
          trustedBlockHash: comet.blockHash(100),
          trustedValidatorsHash: "0x" + comet.validatorsHashHex.toLowerCase(),
          signedHeader: comet.buildCommit(100),
          validators: comet.validators
        }
      });
      let threwMpt = false;
      try {
        await wtTampered.syncAndVerifyFromChain(101, 101);
      } catch (err: any) {
        threwMpt = true;
        expect(err.message).to.match(/MPT_VERIFICATION_FAILED/);
      } finally {
        wtTampered.close();
      }
      expect(threwMpt).to.be.true;
    });

    it("V2 Watchtower fails closed on FEE_VAULT_MISMATCH, INVALID_CUTOFF_BLOCK, CUTOFF_HISTORY_UNAVAILABLE, and CUTOFF_BLOCK_HASH_MISMATCH", async function () {
      const makeWt = () =>
        new OreVeilWatchtower({
          provider: {
            getBlockNumber: async () => 105,
            getBlock: async () => null,
            getLogs: async () => [],
            getTransaction: async () => null,
            getTransactionReceipt: async () => null
          } as unknown as Provider,
          settlerAddress: SETTLER,
          chainId: CHAIN_ID,
          startBlock: 100,
          feeVault: FEE_VAULT,
          requireMptVerification: false,
          insecureTestOnlyDisableMpt: true
        });

      const baseEmpty = (opts?: { feeVault?: string; cutoffNum?: bigint; cutoffHash?: string }) => {
        const res = executeBatchFBA(
          1,
          1,
          [],
          new AccountLedger(),
          [],
          CHAIN_ID,
          SETTLER,
          105,
          0n,
          opts?.feeVault ?? FEE_VAULT,
          undefined,
          opts?.cutoffNum !== undefined
            ? { blockNumber: opts.cutoffNum, blockHash: opts.cutoffHash ?? h32(`blk-${opts.cutoffNum}`) }
            : undefined
        );
        return res;
      };

      // 1. FEE_VAULT_MISMATCH
      {
        const wt = makeWt();
        try {
          const r = baseEmpty({ feeVault: "0x000000000000000000000000000000000000dead" });
          const out = wt.processBatchWithDeposits({
            batchEvent: {
              batchId: 1,
              prevStateRoot: ethers.ZeroHash,
              newStateRoot: r.newStateRoot,
              withdrawalRoot: r.withdrawalRoot,
              dataHash: r.dataHash,
              blockNumber: 105,
              transactionHash: h32("tx-1"),
              logIndex: 0
            },
            daPayload: r.daPayload!,
            prevCutoffBlock: 0,
            depositCutoffBlock: 0
          });
          expect(out.success).to.be.false;
          expect(out.divergenceReason).to.include("FEE_VAULT_MISMATCH");
        } finally {
          wt.close();
        }
      }

      // 2. INVALID_CUTOFF_BLOCK (cutoff >= batch.blockNumber)
      {
        const wt = makeWt();
        try {
          const r = baseEmpty({ cutoffNum: 105n, cutoffHash: h32("blk-105") });
          const out = wt.processBatchWithDeposits({
            batchEvent: {
              batchId: 1,
              prevStateRoot: ethers.ZeroHash,
              newStateRoot: r.newStateRoot,
              withdrawalRoot: r.withdrawalRoot,
              dataHash: r.dataHash,
              blockNumber: 105,
              transactionHash: h32("tx-2"),
              logIndex: 0
            },
            daPayload: r.daPayload!,
            prevCutoffBlock: 0,
            depositCutoffBlock: 105
          });
          expect(out.success).to.be.false;
          expect(out.divergenceReason).to.include("INVALID_CUTOFF_BLOCK");
        } finally {
          wt.close();
        }
      }

      // 3. CUTOFF_HISTORY_UNAVAILABLE (cutoff > 0 not in wt_verified_blocks)
      {
        const wt = makeWt();
        try {
          const r = baseEmpty({ cutoffNum: 95n, cutoffHash: h32("blk-95") });
          const out = wt.processBatchWithDeposits({
            batchEvent: {
              batchId: 1,
              prevStateRoot: ethers.ZeroHash,
              newStateRoot: r.newStateRoot,
              withdrawalRoot: r.withdrawalRoot,
              dataHash: r.dataHash,
              blockNumber: 105,
              transactionHash: h32("tx-3"),
              logIndex: 0
            },
            daPayload: r.daPayload!,
            prevCutoffBlock: 0,
            depositCutoffBlock: 95
          });
          expect(out.success).to.be.false;
          expect(out.divergenceReason).to.include("CUTOFF_HISTORY_UNAVAILABLE");
        } finally {
          wt.close();
        }
      }

      // 4. CUTOFF_BLOCK_HASH_MISMATCH (verified block 100 in wt_verified_blocks, wrong hash in DA)
      {
        const COSMOS_CHAIN_ID = "qorechain-diana";
        const comet = createCometFixture(COSMOS_CHAIN_ID, Date.now() - 60_000);
        const blocks = new Map<number, any>();
        for (let bn = 100; bn <= 105; bn++) {
          blocks.set(bn, {
            number: bn,
            hash: comet.blockHash(bn),
            parentHash: comet.blockHash(bn - 1),
            timestamp: 1700000000 + bn * 2,
            stateRoot: "0x" + "aa".repeat(32)
          });
        }
        const r = baseEmpty({ cutoffNum: 101n, cutoffHash: h32("forged-blk-101") });
        const batchLog = encodeBatchSettledLog(1, ethers.ZeroHash, r.newStateRoot, r.withdrawalRoot, r.dataHash);
        const batchCalldata = SETTLER_EVENT_IFACE.encodeFunctionData("settleBatch", [
          1,
          ethers.ZeroHash,
          r.newStateRoot,
          r.withdrawalRoot,
          r.daPayload!,
          "0x" + "11".repeat(64)
        ]);
        const mockProvider4: Record<string, any> = {
          getBlockNumber: async () => 105,
          getBlock: async (bn: number) => blocks.get(bn) ?? null,
          getLogs: async (filter: any) => {
            if (!filter.topics?.[0] || filter.topics[0].toLowerCase() === batchLog.topics[0].toLowerCase()) {
              return [
                {
                  address: SETTLER,
                  topics: batchLog.topics,
                  data: batchLog.data,
                  blockNumber: 105,
                  blockHash: comet.blockHash(105),
                  transactionHash: h32("tx-4"),
                  index: 0
                }
              ];
            }
            return [];
          },
          getTransaction: async () => ({ hash: h32("tx-4"), data: batchCalldata }),
          getTransactionReceipt: async () => null
        };
        mockProvider4.provider = mockProvider4;
        const wt = new OreVeilWatchtower({
          provider: mockProvider4 as unknown as Provider,
          settlerAddress: SETTLER,
          chainId: CHAIN_ID,
          startBlock: 101,
          feeVault: FEE_VAULT,
          cometClient: {
            getCommit: async (h: number) => comet.buildCommit(h),
            getValidators: async () => comet.validators
          },
          cosmosChainId: COSMOS_CHAIN_ID,
          requireMptVerification: false,
          insecureTestOnlyDisableMpt: true,
          trustedCheckpoint: {
            cosmosChainId: COSMOS_CHAIN_ID,
            trustedHeight: 100,
            trustedBlockHash: comet.blockHash(100),
            trustedValidatorsHash: "0x" + comet.validatorsHashHex.toLowerCase(),
            signedHeader: comet.buildCommit(100),
            validators: comet.validators
          }
        });
        try {
          const syncRes = await wt.syncAndVerifyFromChain(101, 105);
          expect(syncRes.batchesVerified).to.equal(0);
          expect(wt.divergentBatches).to.have.lengthOf(1);
          expect(wt.divergentBatches[0].reason).to.include("CUTOFF_BLOCK_HASH_MISMATCH");
        } finally {
          wt.close();
        }
      }
    });

    it("enforces explicit V1 vs V2 account-state roots across MatchingEngine, Watchtower, and CustodyStore with cleanroom parity and fail-closed version checks", async function () {
      function cleanroomRootV1(
        entries: Array<{ trader: string; asset: string; balance: bigint }>
      ): string {
        const sorted = entries
          .filter((e) => e.balance > 0n)
          .sort((a, b) => {
            const ta = a.trader.toLowerCase();
            const tb = b.trader.toLowerCase();
            if (ta !== tb) return ta < tb ? -1 : 1;
            const aa = a.asset.toLowerCase();
            const ab = b.asset.toLowerCase();
            return aa < ab ? -1 : aa > ab ? 1 : 0;
          });
        if (sorted.length === 0) return ethers.ZeroHash;
        let nodes = sorted.map((e) =>
          ethers.solidityPackedKeccak256(["address", "address", "uint256"], [e.trader, e.asset, e.balance])
        );
        while (nodes.length > 1) {
          const next: string[] = [];
          for (let i = 0; i < nodes.length; i += 2) {
            if (i + 1 < nodes.length) {
              const [l, r] = BigInt(nodes[i]) <= BigInt(nodes[i + 1]) ? [nodes[i], nodes[i + 1]] : [nodes[i + 1], nodes[i]];
              next.push(ethers.solidityPackedKeccak256(["bytes32", "bytes32"], [l, r]));
            } else {
              next.push(nodes[i]);
            }
          }
          nodes = next;
        }
        return nodes[0];
      }

      function cleanroomRootV2(
        entries: Array<{ trader: string; asset: string; balance: bigint }>
      ): string {
        const sorted = entries
          .filter((e) => e.balance > 0n)
          .sort((a, b) => {
            const ta = BigInt(ethers.getAddress(a.trader));
            const tb = BigInt(ethers.getAddress(b.trader));
            if (ta !== tb) return ta < tb ? -1 : 1;
            const aa = BigInt(ethers.getAddress(a.asset));
            const ab = BigInt(ethers.getAddress(b.asset));
            return aa < ab ? -1 : aa > ab ? 1 : 0;
          });
        if (sorted.length === 0) return ethers.ZeroHash;
        let nodes = sorted.map((e) =>
          ethers.solidityPackedKeccak256(
            ["uint8", "string", "address", "address", "uint256"],
            [0x00, "OREVEIL_ACCT_V2", e.trader, e.asset, e.balance]
          )
        );
        while (nodes.length > 1) {
          const next: string[] = [];
          for (let i = 0; i < nodes.length; i += 2) {
            if (i + 1 < nodes.length) {
              const [l, r] = BigInt(nodes[i]) <= BigInt(nodes[i + 1]) ? [nodes[i], nodes[i + 1]] : [nodes[i + 1], nodes[i]];
              next.push(ethers.solidityPackedKeccak256(["uint8", "bytes32", "bytes32"], [0x01, l, r]));
            } else {
              next.push(nodes[i]);
            }
          }
          nodes = next;
        }
        return ethers.solidityPackedKeccak256(
          ["string", "uint256", "bytes32"],
          ["OREVEIL_STATE_ROOT_V2", BigInt(sorted.length), nodes[0]]
        );
      }

      const MIN_ADDR = "0x0000000000000000000000000000000000000000";
      const MAX_ADDR = "0xFFfFfFffFFfffFFfFFfFFFFFffFFFffffFfFFFfF";
      const U256_MAX = (1n << 256n) - 1n;

      const vectors: Array<{
        label: string;
        traderEntries: Array<{ trader: string; asset: string; balance: bigint }>;
        feeEntries: Array<{ trader: string; asset: string; balance: bigint }>;
      }> = [
        { label: "empty", traderEntries: [], feeEntries: [] },
        {
          label: "1-account",
          traderEntries: [{ trader: TRADER_A, asset: NATIVE_QOR, balance: 42n }],
          feeEntries: []
        },
        {
          label: "2-accounts",
          traderEntries: [
            { trader: TRADER_A, asset: NATIVE_QOR, balance: 100n },
            { trader: TRADER_B, asset: USDC_TOKEN, balance: 200n }
          ],
          feeEntries: []
        },
        {
          label: "3-odd-with-fee-aggregation",
          traderEntries: [
            { trader: TRADER_A, asset: NATIVE_QOR, balance: 500n },
            { trader: TRADER_A, asset: USDC_TOKEN, balance: 750n },
            { trader: FEE_VAULT, asset: USDC_TOKEN, balance: 250n },
            { trader: TRADER_B, asset: NATIVE_QOR, balance: 0n }
          ],
          feeEntries: [{ trader: FEE_VAULT, asset: USDC_TOKEN, balance: 150n }]
        },
        {
          label: "5-odd-min-max-u256-boundary",
          traderEntries: [
            { trader: MIN_ADDR, asset: MIN_ADDR, balance: 1n },
            { trader: MAX_ADDR, asset: MAX_ADDR, balance: U256_MAX },
            { trader: TRADER_A, asset: USDC_TOKEN, balance: 999n },
            { trader: TRADER_B, asset: NATIVE_QOR, balance: 777n }
          ],
          feeEntries: [{ trader: FEE_VAULT, asset: MAX_ADDR, balance: 12345678901234567890n }]
        }
      ];

      for (const vec of vectors) {
        const mergedMap = new Map<string, { trader: string; asset: string; balance: bigint }>();
        const engineLedger = new AccountLedger();
        const wtLedger = new WatchtowerIndependentLedger();

        for (const e of vec.traderEntries) {
          engineLedger.credit(e.trader, e.asset, e.balance);
          wtLedger.credit(e.trader, e.asset, e.balance);
          const k = `${e.trader.toLowerCase()}:${e.asset.toLowerCase()}`;
          const prev = mergedMap.get(k);
          mergedMap.set(k, { trader: e.trader, asset: e.asset, balance: (prev?.balance ?? 0n) + e.balance });
        }
        for (const f of vec.feeEntries) {
          engineLedger.credit(f.trader, f.asset, f.balance);
          wtLedger.credit(f.trader, f.asset, f.balance);
          const k = `${f.trader.toLowerCase()}:${f.asset.toLowerCase()}`;
          const prev = mergedMap.get(k);
          mergedMap.set(k, { trader: f.trader, asset: f.asset, balance: (prev?.balance ?? 0n) + f.balance });
        }
        const mergedList = [...mergedMap.values()];

        const expectedV1 = cleanroomRootV1(mergedList);
        const expectedV2 = cleanroomRootV2(mergedList);
        const expectedCount = mergedList.filter((e) => e.balance > 0n).length;

        expect(computeAccountStateRootV1(mergedList), `${vec.label} V1 fn`).to.equal(expectedV1);
        expect(computeAccountStateRootV2(mergedList), `${vec.label} V2 fn`).to.equal(expectedV2);
        expect(computeAccountStateRootForVersion(mergedList, "V1_READONLY"), `${vec.label} dispatch V1`).to.equal(expectedV1);
        expect(computeAccountStateRootForVersion(mergedList, "V2_ACTIVE"), `${vec.label} dispatch V2`).to.equal(expectedV2);

        expect(engineLedger.computeStateRoot("V1_READONLY"), `${vec.label} engine V1`).to.equal(expectedV1);
        expect(engineLedger.computeStateRoot("V2_ACTIVE"), `${vec.label} engine V2`).to.equal(expectedV2);
        expect(engineLedger.getNonZeroAccountCount(), `${vec.label} count`).to.equal(expectedCount);

        expect(wtLedger.computeStateRootV1(), `${vec.label} wt V1 fn`).to.equal(expectedV1);
        expect(wtLedger.computeStateRootV2(), `${vec.label} wt V2 fn`).to.equal(expectedV2);
        expect(wtLedger.computeStateRoot("V1_READONLY"), `${vec.label} wt dispatch V1`).to.equal(expectedV1);
        expect(wtLedger.computeStateRoot("V2_ACTIVE"), `${vec.label} wt dispatch V2`).to.equal(expectedV2);
        expect(wtLedger.getNonZeroSortedAccounts().length, `${vec.label} wt count`).to.equal(expectedCount);

        if (expectedCount > 0) {
          expect(expectedV1, `${vec.label} V1 != V2`).to.not.equal(expectedV2);
        }

        // Verify CustodyStore selects V1 vs V2 root strictly from persisted scope contract_version
        for (const mode of ["V1_READONLY", "V2_ACTIVE"] as const) {
          const store = new CustodyStore(makeTempDbPath(`root-${vec.label}-${mode}`));
          try {
            store.initializeScope({
              chainId: CHAIN_ID,
              settlerAddress: SETTLER,
              contractVersion: mode,
              deploymentBlock: 100,
              deploymentBlockHash: h32("blk-100"),
              approvedFeeVault: FEE_VAULT
            });
            const nowIso = new Date().toISOString();
            for (const item of vec.traderEntries) {
              if (item.balance > 0n) {
                (store as any).db
                  .prepare(
                    `INSERT INTO ledger_balances (chain_id, settler_address, account_kind, account_address, asset_address, balance_wei, updated_at)
                     VALUES (?, ?, 'TRADER', ?, ?, ?, ?)
                     ON CONFLICT (chain_id, settler_address, account_kind, account_address, asset_address)
                     DO UPDATE SET balance_wei = excluded.balance_wei, updated_at = excluded.updated_at`
                  )
                  .run(CHAIN_ID, SETTLER, ethers.getAddress(item.trader), ethers.getAddress(item.asset), item.balance.toString(), nowIso);
              }
            }
            for (const item of vec.feeEntries) {
              if (item.balance > 0n) {
                (store as any).db
                  .prepare(
                    `INSERT INTO ledger_balances (chain_id, settler_address, account_kind, account_address, asset_address, balance_wei, updated_at)
                     VALUES (?, ?, 'PROTOCOL_FEE_VAULT', ?, ?, ?, ?)
                     ON CONFLICT (chain_id, settler_address, account_kind, account_address, asset_address)
                     DO UPDATE SET balance_wei = excluded.balance_wei, updated_at = excluded.updated_at`
                  )
                  .run(CHAIN_ID, SETTLER, ethers.getAddress(item.trader), ethers.getAddress(item.asset), item.balance.toString(), nowIso);
              }
            }
            const storeRoot = store.computePersistentStateRoot(CHAIN_ID, SETTLER);
            expect(storeRoot, `${vec.label} CustodyStore ${mode}`).to.equal(
              mode === "V1_READONLY" ? expectedV1 : expectedV2
            );
          } finally {
            store.close();
          }
        }
      }

      // Fail-closed unknown version checks across all modules
      expect(() => computeAccountStateRootForVersion([], "V3_UNKNOWN" as AccountStateRootVersion)).to.throw();
      const wt = new WatchtowerIndependentLedger();
      expect(() => wt.computeStateRoot("V3_UNKNOWN" as AccountStateRootVersion)).to.throw();
      const uninitStore = new CustodyStore(makeTempDbPath("uninit-version"));
      try {
        expect(() => uninitStore.computePersistentStateRoot(CHAIN_ID, SETTLER)).to.throw();
        expect(() =>
          uninitStore.initializeScope({
            chainId: CHAIN_ID,
            settlerAddress: SETTLER,
            contractVersion: "V3_UNKNOWN" as any,
            deploymentBlock: 100,
            deploymentBlockHash: h32("blk-100")
          })
        ).to.throw();
      } finally {
        uninitStore.close();
      }
    });

    it("migrates legacy pre-upgrade V2 SQLite schema and quarantines V2_ACTIVE PREPARED/BROADCAST rows", async function () {
      const { DatabaseSync } = await import("node:sqlite");
      const refPath = makeTempDbPath("schema-ref");
      const refStore = new CustodyStore(refPath);
      const refDb = (refStore as any).db as InstanceType<typeof DatabaseSync>;
      const tblRows = refDb
        .prepare(`SELECT name, sql FROM sqlite_master WHERE type = 'table' AND name IN ('protocol_config', 'batch_submissions')`)
        .all() as Array<{ name: string; sql: string }>;
      refStore.close();

      const legacyPath = makeTempDbPath("legacy-v2-upgrade");
      const rawLegacy = new DatabaseSync(legacyPath);
      const now = new Date().toISOString();
      try {
        for (const tbl of tblRows) {
          let ddl = tbl.sql;
          if (tbl.name === "batch_submissions") {
            ddl = ddl
              .replace(/\r?\n\s*state_root_format_version[^\n]*/i, "")
              .replace(/\r?\n\s*quarantined[^\n]*/i, "");
          }
          rawLegacy.exec(ddl);
        }
        rawLegacy
          .prepare(
            `INSERT INTO protocol_config (
               chain_id, settler_address, contract_version, deployment_block, approved_fee_vault, updated_at
             ) VALUES (?, ?, 'V2_ACTIVE', 100, ?, ?)`
          )
          .run(CHAIN_ID, SETTLER, FEE_VAULT, now);
        rawLegacy
          .prepare(
            `INSERT INTO batch_submissions (
               chain_id, settler_address, batch_id, epoch_id, prev_batch_cutoff_block,
               deposit_cutoff_block, deposit_cutoff_hash, fee_vault, prev_state_root,
               new_state_root, withdrawal_root, data_hash, commitment_hash,
               da_payload_hex, signature_hex, lifecycle_state, sequencer_sender, tx_nonce, signed_raw_tx,
               tx_hash, created_at, updated_at
             ) VALUES (?, ?, 1, 1, 100, 101, ?, ?, ?, ?, ?, ?, ?, '0x', '0x', 'PREPARED', ?, 0, '0x', ?, ?, ?)`
          )
          .run(
            CHAIN_ID,
            SETTLER,
            h32("blk-101"),
            FEE_VAULT,
            ethers.ZeroHash,
            h32("old-v1-formatted-v2-root"),
            ethers.ZeroHash,
            h32("da1"),
            h32("comm1"),
            TRADER_A,
            h32("tx1"),
            now,
            now
          );
      } finally {
        rawLegacy.close();
      }

      // Re-open with upgraded CustodyStore: migration must add columns and quarantine V2_ACTIVE PREPARED batch
      const migratedStore = new CustodyStore(legacyPath);
      try {
        const sub = migratedStore.getBatchSubmission(CHAIN_ID, SETTLER, 1);
        expect(sub).to.not.be.null;
        expect(sub!.lifecycleState).to.equal("FAILED_REVERTED");
        expect(sub!.stateRootFormatVersion).to.equal(1);
        expect(sub!.quarantined).to.equal(true);
        expect(() =>
          migratedStore.markBatchBroadcast(CHAIN_ID, SETTLER, 1, h32("tx1"))
        ).to.throw(CustodyInvariantError);
      } finally {
        migratedStore.close();
      }
    });

    it("executes end-to-end OreVeilWatchtower.submitStateTransitionChallenge() against local OreVeilSettler and slashes fraudulent sequencer", async function () {
      const [owner, sequencer, alice, challenger] = await ethers.getSigners();
      await ethers.provider.send("hardhat_setCode", [
        "0x0000000000000000000000000000000000000a01",
        "0x600160005260206000f3"
      ]);
      const pubKey = ethers.hexlify(crypto.randomBytes(2592));
      const statusCtrl = await (await ethers.getContractFactory("MockPQCStatus")).deploy();
      await statusCtrl.configure(true, 1, pubKey, true, false);
      const statusRelay = await (
        await ethers.getContractFactory("MockPQCStatusRelay")
      ).deploy(await statusCtrl.getAddress());
      await ethers.provider.send("hardhat_setCode", [
        "0x0000000000000000000000000000000000000a02",
        await ethers.provider.getCode(await statusRelay.getAddress())
      ]);

      const settler = (await (
        await ethers.getContractFactory("OreVeilSettler")
      ).deploy(owner.address)) as unknown as OreVeilSettler;
      const settlerAddr = await settler.getAddress();
      await settler.connect(owner).setTrustedFeeVault(FEE_VAULT);
      await settler
        .connect(sequencer)
        .registerSequencer(pubKey, ethers.keccak256(crypto.randomBytes(1568)), owner.address, {
          value: ethers.parseEther("10.0")
        });

      const depTx = await settler.connect(alice).depositNative({ value: ethers.parseEther("2.0") });
      const depRcpt = await depTx.wait();
      const da1 = encodeBatchDA({
        version: 2,
        batchId: 1n,
        epochId: 1n,
        feeVault: FEE_VAULT,
        depositCutoffBlockNumber: BigInt(depRcpt!.blockNumber),
        depositCutoffBlockHash: depRcpt!.blockHash,
        postAccountCount: 1,
        markets: [],
        withdrawals: []
      });
      const forgedStateRoot = h32("forged-state-root-batch-1");
      await settler
        .connect(sequencer)
        .settleBatch(1n, ethers.ZeroHash, forgedStateRoot, ethers.ZeroHash, da1, ethers.hexlify(crypto.randomBytes(4627)));

      const burnAddr = "0x000000000000000000000000000000000000dEaD";
      const burnBefore = await ethers.provider.getBalance(burnAddr);
      const chainId = Number((await ethers.provider.getNetwork()).chainId);

      const wt = new OreVeilWatchtower({
        provider: ethers.provider,
        settlerAddress: settlerAddr,
        chainId,
        contractVersion: "V2_ACTIVE",
        dbPath: makeTempDbPath("wt-e2e-challenge")
      });
      try {
        const receipt = await wt.submitStateTransitionChallenge(challenger, 1, da1, []);
        expect(receipt.status).to.equal(1);
        expect(await settler.batchChallenged(1n)).to.equal(true);
        expect(await settler.sequencerStatus()).to.equal(4n); // HALTED (enum index 4)
        expect(await settler.sequencerBond()).to.equal(0n);
        const burnAfter = await ethers.provider.getBalance(burnAddr);
        expect(burnAfter - burnBefore).to.equal(ethers.parseEther("5.0"));
      } finally {
        wt.close();
      }
    });
  });
});
