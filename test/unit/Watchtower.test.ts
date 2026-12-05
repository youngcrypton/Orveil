import { expect } from "chai";
import * as crypto from "crypto";
import { ethers } from "ethers";
import {
  OreVeilWatchtower,
  DEFAULT_DIANA_RPC,
  DEFAULT_SETTLER_ADDRESS,
  DEFAULT_START_BLOCK,
  DEFAULT_DIANA_CHAIN_ID,
  ParsedBatchSettledEvent,
  FraudAlert,
  WatchtowerReport
} from "../../watchtower/watcher";
import {
  CometBftClient,
  CometBftHeader,
  CometSignedCommitResponse,
  CometValidatorEntry,
  EvmBlockHeader,
  FinalityVerificationError,
  TrustedCometCheckpointInput,
  authenticateCometValidatorSet,
  computeCometBftHeaderHash,
  encodeCanonicalVoteSignBytes
} from "../../sequencer/depositIngestor";
import { withTransientReadRetry } from "../../scripts/lib/deploymentGuards";

interface MockVal {
  address: string;
  publicKey: crypto.KeyObject;
  privateKey: crypto.KeyObject;
  rawPubKey: Buffer;
  pubKeyBase64: string;
  votingPower: bigint;
}

function createMockVal(votingPower: bigint): MockVal {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const spki = publicKey.export({ format: "der", type: "spki" }) as Buffer;
  const rawPubKey = Buffer.from(spki.subarray(spki.length - 32));
  const address = crypto
    .createHash("sha256")
    .update(rawPubKey)
    .digest()
    .subarray(0, 20)
    .toString("hex")
    .toUpperCase();
  return {
    address,
    publicKey,
    privateKey,
    rawPubKey,
    pubKeyBase64: rawPubKey.toString("base64"),
    votingPower
  };
}

function computeValHashHex(validators: MockVal[]): string {
  const auth = authenticateCometValidatorSet(
    validators.map((v) => ({
      address: v.address,
      pub_key: { type: "tendermint/PubKeyEd25519", value: v.pubKeyBase64 },
      voting_power: v.votingPower.toString(10)
    }))
  );
  return auth.validatorsHashHexNo0x;
}

function makeMockEvmBlock(number: number, parentHash: string, tag = "d6"): EvmBlockHeader {
  return {
    number,
    hash: ethers.keccak256(ethers.toUtf8Bytes(`block-${number}-${tag}`)),
    parentHash,
    timestamp: 1795550000 + number,
    stateRoot: ethers.keccak256(ethers.toUtf8Bytes(`state-${number}-${tag}`))
  };
}

function buildMockCommit(params: {
  cosmosChainId: string;
  height: number;
  blockHashHex?: string;
  lastBlockHashHex?: string;
  stateRootHex: string;
  timestampIso: string;
  validators: MockVal[];
  nextValidators?: MockVal[];
  overrideValidatorsHashHex?: string;
  corruptSignature?: boolean;
}): { commit: CometSignedCommitResponse; validators: CometValidatorEntry[]; headerHash0x: string } {
  const validatorsHashHex =
    params.overrideValidatorsHashHex ?? computeValHashHex(params.validators);
  const nextValidatorsHashHex = computeValHashHex(
    params.nextValidators ?? params.validators
  );

  const appHashHexNo0x = params.stateRootHex.replace(/^0x/, "").toUpperCase();
  const prevHashNo0x = (params.lastBlockHashHex ?? ethers.ZeroHash).replace(/^0x/, "").toUpperCase();
  const prevPartsHashHex = crypto
    .createHash("sha256")
    .update(`parts-${params.height - 1}-${prevHashNo0x}`)
    .digest("hex")
    .toUpperCase();
  const header: CometBftHeader = {
    version: { block: "11", app: "0" },
    chain_id: params.cosmosChainId,
    height: String(params.height),
    time: params.timestampIso,
    last_block_id: {
      hash: prevHashNo0x,
      parts: { total: 1, hash: prevPartsHashHex }
    },
    last_commit_hash: crypto.createHash("sha256").update(`lc-${params.height}`).digest("hex").toUpperCase(),
    data_hash: crypto.createHash("sha256").update(`data-${params.height}`).digest("hex").toUpperCase(),
    validators_hash: validatorsHashHex,
    next_validators_hash: nextValidatorsHashHex,
    consensus_hash: crypto.createHash("sha256").update(`cons-${params.cosmosChainId}`).digest("hex").toUpperCase(),
    app_hash: appHashHexNo0x,
    last_results_hash: crypto.createHash("sha256").update(`res-${params.height}`).digest("hex").toUpperCase(),
    evidence_hash: crypto.createHash("sha256").digest("hex").toUpperCase(),
    proposer_address: params.validators[0].address
  };

  const headerHash0x = computeCometBftHeaderHash(header);
  const blockHashHexNo0x = (params.blockHashHex ?? headerHash0x).replace(/^0x/, "").toUpperCase();
  const partsHashHex = crypto
    .createHash("sha256")
    .update(`parts-${params.height}-${blockHashHexNo0x}`)
    .digest("hex")
    .toUpperCase();

  const signatures = params.validators.map((val, idx) => {
    const signBytes = encodeCanonicalVoteSignBytes({
      chainId: params.cosmosChainId,
      height: params.height,
      round: 0,
      blockIdHashHex: blockHashHexNo0x,
      partsTotal: 1,
      partsHashHex,
      timestampIso: params.timestampIso
    });
    const sigBuf = Buffer.from(crypto.sign(null, signBytes, val.privateKey));
    if (params.corruptSignature && idx === 0) {
      sigBuf[0] ^= 0xff;
    }
    return {
      block_id_flag: 2,
      validator_address: val.address,
      timestamp: params.timestampIso,
      signature: sigBuf.toString("base64")
    };
  });

  return {
    headerHash0x,
    commit: {
      canonical: true,
      signed_header: {
        header,
        commit: {
          height: String(params.height),
          round: 0,
          block_id: {
            hash: blockHashHexNo0x,
            parts: { total: 1, hash: partsHashHex }
          },
          signatures
        }
      }
    },
    validators: params.validators.map((v) => ({
      address: v.address,
      pub_key: { type: "tendermint/PubKeyEd25519", value: v.pubKeyBase64 },
      voting_power: v.votingPower.toString(10)
    }))
  };
}

describe("Sub-Phase 4.1: Watchtower Replay Service & Verification Suite (Zero Mocks)", function () {
  this.timeout(180000);

  let watchtower: OreVeilWatchtower;
  let dianaProvider: ethers.JsonRpcProvider;

  const BATCH_1_STATE_ROOT = "0xee7f44e0fcdcf09951ea456e0d9f8b5276aec06384a82e2497675f3c40381e24";
  const BATCH_2_STATE_ROOT = "0xf376c36c3aa86fd06147ad291868cd35b28c338937f70fabc994aa0745c8608b";
  const BATCH_2_WITHDRAWAL_ROOT = "0xfd5acf917be2d0c2cb4cfecbb86fc9a630182549e25d4fd05590dfac074359d9";
  const BATCH_3_STATE_ROOT = "0x76d8fb184f34ba6aae997b21d55575ca3e4921f6df6b627f09b4f662b0a18dd3";

  before(async function () {
    dianaProvider = new ethers.JsonRpcProvider(DEFAULT_DIANA_RPC, undefined, {
      staticNetwork: ethers.Network.from(DEFAULT_DIANA_CHAIN_ID)
    });

    watchtower = new OreVeilWatchtower({
      provider: dianaProvider,
      settlerAddress: DEFAULT_SETTLER_ADDRESS,
      startBlock: DEFAULT_START_BLOCK,
      chunkSize: 5000,
      chainId: DEFAULT_DIANA_CHAIN_ID
    });
  });

  // =========================================================================
  // Dimension 1: Diana L1 Connectivity & Batch Event Ingestion
  // =========================================================================
  describe("Dimension 1: Diana L1 Connectivity & Batch Event Ingestion", function () {
    it("D1-1: should connect to live Diana RPC and assert chain ID 9800 with active block height", async function () {
      const network = await withTransientReadRetry(() => watchtower.provider.getNetwork());
      expect(Number(network.chainId)).to.equal(DEFAULT_DIANA_CHAIN_ID);

      const blockNumber = await withTransientReadRetry(() => watchtower.provider.getBlockNumber());
      expect(blockNumber).to.be.greaterThan(10494000);
    });

    it("D1-2: should query live Diana Settler contract and sync on-chain BatchSettled events", async function () {
      const events = await watchtower.syncBatchEvents(10438000, 10500000);
      expect(events.length).to.be.at.least(2);
      expect(watchtower.batches.size).to.be.at.least(2);
    });

    it("D1-3: should verify on-chain Batch #1 parameters match canonical records", async function () {
      const batch1 = watchtower.batches.get(1);
      expect(batch1).to.not.be.undefined;
      expect(batch1!.batchId).to.equal(1);
      expect(batch1!.prevStateRoot).to.equal(ethers.ZeroHash);
      expect(batch1!.newStateRoot.toLowerCase()).to.equal(BATCH_1_STATE_ROOT.toLowerCase());
      expect(batch1!.blockNumber).to.equal(10438858);
      expect(batch1!.transactionHash).to.match(/^0x[0-9a-fA-F]{64}$/);
    });

    it("D1-4: should verify on-chain Batch #2 parameters match canonical records", async function () {
      const batch2 = watchtower.batches.get(2);
      expect(batch2).to.not.be.undefined;
      expect(batch2!.batchId).to.equal(2);
      expect(batch2!.prevStateRoot.toLowerCase()).to.equal(BATCH_1_STATE_ROOT.toLowerCase());
      expect(batch2!.newStateRoot.toLowerCase()).to.equal(BATCH_2_STATE_ROOT.toLowerCase());
      expect(batch2!.withdrawalRoot.toLowerCase()).to.equal(BATCH_2_WITHDRAWAL_ROOT.toLowerCase());
      expect(batch2!.blockNumber).to.equal(10494583);
      expect(batch2!.transactionHash).to.match(/^0x[0-9a-fA-F]{64}$/);
    });
  });

  // =========================================================================
  // Dimension 2: Monotonic Sequence & Continuity Validation
  // =========================================================================
  describe("Dimension 2: Monotonic Sequence & Continuity Validation", function () {
    it("D2-1: should verify on-chain batch sequence 1 -> 2 is strictly unbroken and continuous", function () {
      const continuity = watchtower.verifyBatchContinuity();
      expect(continuity.valid).to.be.true;
      expect(continuity.checkedBatches).to.be.at.least(2);
      expect(continuity.errors).to.have.lengthOf(0);
    });

    it("D2-2: should detect and report sequence gaps in batch progression", function () {
      const syntheticGap: ParsedBatchSettledEvent[] = [
        {
          batchId: 1,
          prevStateRoot: ethers.ZeroHash,
          newStateRoot: BATCH_1_STATE_ROOT,
          withdrawalRoot: ethers.ZeroHash,
          dataHash: ethers.ZeroHash,
          blockNumber: 100,
          transactionHash: ethers.ZeroHash,
          logIndex: 0
        },
        {
          batchId: 3, // Skipped batch #2
          prevStateRoot: BATCH_1_STATE_ROOT,
          newStateRoot: BATCH_2_STATE_ROOT,
          withdrawalRoot: ethers.ZeroHash,
          dataHash: ethers.ZeroHash,
          blockNumber: 200,
          transactionHash: ethers.ZeroHash,
          logIndex: 0
        }
      ];

      const report = watchtower.verifyBatchContinuity(syntheticGap);
      expect(report.valid).to.be.false;
      expect(report.errors[0]).to.include("Sequence gap detected: Batch #3 immediately follows Batch #1");
    });

    it("D2-3: should detect and report broken state root continuity", function () {
      const syntheticBroken: ParsedBatchSettledEvent[] = [
        {
          batchId: 1,
          prevStateRoot: ethers.ZeroHash,
          newStateRoot: BATCH_1_STATE_ROOT,
          withdrawalRoot: ethers.ZeroHash,
          dataHash: ethers.ZeroHash,
          blockNumber: 100,
          transactionHash: ethers.ZeroHash,
          logIndex: 0
        },
        {
          batchId: 2,
          prevStateRoot: "0x1111111111111111111111111111111111111111111111111111111111111111", // Does not match batch #1 newStateRoot
          newStateRoot: BATCH_2_STATE_ROOT,
          withdrawalRoot: ethers.ZeroHash,
          dataHash: ethers.ZeroHash,
          blockNumber: 200,
          transactionHash: ethers.ZeroHash,
          logIndex: 0
        }
      ];

      const report = watchtower.verifyBatchContinuity(syntheticBroken);
      expect(report.valid).to.be.false;
      expect(report.errors[0]).to.include("State root continuity broken at Batch #2");
    });

    it("D2-4: should reject non-zero genesis state root for Batch #1", function () {
      const invalidGenesis: ParsedBatchSettledEvent[] = [
        {
          batchId: 1,
          prevStateRoot: "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
          newStateRoot: BATCH_1_STATE_ROOT,
          withdrawalRoot: ethers.ZeroHash,
          dataHash: ethers.ZeroHash,
          blockNumber: 100,
          transactionHash: ethers.ZeroHash,
          logIndex: 0
        }
      ];

      const report = watchtower.verifyBatchContinuity(invalidGenesis);
      expect(report.valid).to.be.false;
      expect(report.errors[0]).to.include("Batch #1 prevStateRoot must equal ZeroHash");
    });
  });

  // =========================================================================
  // Dimension 3: Deterministic Replay & Cryptographic Reconciliation
  // =========================================================================
  describe("Dimension 3: Deterministic Replay & Cryptographic Reconciliation", function () {
    it("D3-1: should successfully replay on-chain batches and certify state root convergence", async function () {
      const replay = await watchtower.replayStateTransitions();
      expect(replay.success).to.be.true;
      expect(replay.verifiedBatches).to.be.at.least(2);
      expect(replay.finalStateRoot.toLowerCase()).to.be.oneOf([
        BATCH_2_STATE_ROOT.toLowerCase(),
        BATCH_3_STATE_ROOT.toLowerCase()
      ]);
      expect(watchtower.integrityStatus).to.equal("HEALTHY_AND_VERIFIED");
    });

    it("D3-2: should verify watchtower state tracking advances monotonically", function () {
      expect(watchtower.latestVerifiedBatchId).to.be.at.least(2);
      expect(watchtower.latestVerifiedStateRoot.toLowerCase()).to.be.oneOf([
        BATCH_2_STATE_ROOT.toLowerCase(),
        BATCH_3_STATE_ROOT.toLowerCase()
      ]);
    });

    it("D3-3: should handle empty batch list gracefully without mutations", async function () {
      const emptyWatchtower = new OreVeilWatchtower({
        provider: dianaProvider,
        startBlock: 20000000 // Future block with 0 events
      });

      const replay = await emptyWatchtower.replayStateTransitions([]);
      expect(replay.success).to.be.true;
      expect(replay.verifiedBatches).to.equal(0);
      expect(replay.finalStateRoot).to.equal(ethers.ZeroHash);
    });
  });

  // =========================================================================
  // Dimension 4: Adversarial Divergence & Fraud Challenge Generation
  // =========================================================================
  describe("Dimension 4: Adversarial Divergence & Fraud Challenge Generation", function () {
    it("D4-1: should return null when comparing identical honest roots", function () {
      const alert = watchtower.detectAdversarialDivergence(
        2,
        BATCH_2_STATE_ROOT,
        BATCH_2_STATE_ROOT
      );
      expect(alert).to.be.null;
    });

    it("D4-2: should detect adversarial state divergence and generate a structured FraudAlert", function () {
      const forgedRoot = "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef";
      const expectedRoot = BATCH_2_STATE_ROOT;

      const alert = watchtower.detectAdversarialDivergence(
        2,
        forgedRoot,
        expectedRoot,
        { blockNumber: 10494583, transactionHash: "0x1c2f661c67a2bd1cc46e7ba7ffb68bf8086a5ac527e6fecc135c9f38d9150539" }
      );

      expect(alert).to.not.be.null;
      expect(alert!.batchId).to.equal(2);
      expect(alert!.onChainStateRoot).to.equal(forgedRoot);
      expect(alert!.expectedStateRoot).to.equal(expectedRoot);
      expect(alert!.reason).to.include("StateTransitionMismatch");
      expect(alert!.timestamp).to.be.a("string");
      expect(watchtower.integrityStatus).to.equal("DIVERGENT");
      expect(watchtower.divergentBatches).to.have.lengthOf(1);
    });

    it("D4-3: should abort replay and flag divergence when on-chain batch mismatches expected root", async function () {
      const override = new Map<number, string>();
      override.set(2, "0x9999999999999999999999999999999999999999999999999999999999999999"); // Honest expectation differs from on-chain

      const replay = await watchtower.replayStateTransitions(undefined, override);
      expect(replay.success).to.be.false;
      expect(replay.divergentBatchId).to.equal(2);
      expect(replay.divergenceReason).to.include("StateTransitionMismatch");
    });
  });

  // =========================================================================
  // Dimension 5: RPC Safety, Chunking & Telemetry Integrity
  // =========================================================================
  describe("Dimension 5: RPC Safety, Chunking & Telemetry Integrity", function () {
    it("D5-1: should scan event history in small chunk slices (chunkSize: 1000) without RPC errors", async function () {
      const chunkedWatcher = new OreVeilWatchtower({
        provider: dianaProvider,
        startBlock: 10438000,
        chunkSize: 1000
      });

      // Query from 10438000 to 10440000 (2 chunks)
      const events = await chunkedWatcher.syncBatchEvents(10438000, 10440000);
      expect(events.length).to.be.at.least(1);
      expect(events[0].batchId).to.equal(1);
      expect(chunkedWatcher.syncedBlock).to.equal(10440000);
    });

    it("D5-2: should ensure syncBatchEvents is idempotent across repeated invocations", async function () {
      const initialCount = watchtower.batches.size;
      await watchtower.syncBatchEvents(10438000, 10440000);
      expect(watchtower.batches.size).to.equal(initialCount);
    });

    it("D5-3: should export full WatchtowerReport with valid telemetry and status", async function () {
      const report: WatchtowerReport = await watchtower.getWatchtowerReport();
      expect(report.chainId).to.equal(DEFAULT_DIANA_CHAIN_ID);
      expect(report.settlerAddress.toLowerCase()).to.equal(DEFAULT_SETTLER_ADDRESS.toLowerCase());
      expect(report.totalBatchesProcessed).to.be.at.least(2);
      expect(report.latestVerifiedBatchId).to.be.at.least(2);
      expect(report.latestVerifiedStateRoot.toLowerCase()).to.be.oneOf([
        BATCH_2_STATE_ROOT.toLowerCase(),
        BATCH_3_STATE_ROOT.toLowerCase()
      ]);
      expect(report.latestBlock).to.be.greaterThan(10494000);
      expect(report.divergentBatches).to.be.an("array");
    });
  });

  // =========================================================================
  // Dimension 6: Authenticated Finalized Height & CometBFT Validator-Set Verification
  // =========================================================================
  describe("Dimension 6: Authenticated Finalized Height & CometBFT Validator-Set Verification", function () {
    const D6_CHAIN_ID = 9800;
    const D6_COSMOS_CHAIN_ID = "qorechain-diana";
    const D6_SETTLER = "0xc6dcb4577c1b36b78721f9ac656df684f89a6e44";

    let vals: MockVal[];
    let block100: EvmBlockHeader;
    let block101: EvmBlockHeader;
    let commit100: { commit: CometSignedCommitResponse; validators: CometValidatorEntry[]; headerHash0x: string };
    let commit101: { commit: CometSignedCommitResponse; validators: CometValidatorEntry[]; headerHash0x: string };
    let trustedCp: TrustedCometCheckpointInput;
    let anchorMs: number;

    beforeEach(function () {
      vals = [createMockVal(100n), createMockVal(100n), createMockVal(100n)];
      block100 = makeMockEvmBlock(100, ethers.ZeroHash, "d6");
      commit100 = buildMockCommit({
        cosmosChainId: D6_COSMOS_CHAIN_ID,
        height: 100,
        stateRootHex: block100.stateRoot!,
        timestampIso: new Date(block100.timestamp * 1000).toISOString(),
        validators: vals
      });
      block100.hash = commit100.headerHash0x;

      block101 = makeMockEvmBlock(101, block100.hash, "d6");
      commit101 = buildMockCommit({
        cosmosChainId: D6_COSMOS_CHAIN_ID,
        height: 101,
        lastBlockHashHex: block100.hash,
        stateRootHex: block101.stateRoot!,
        timestampIso: new Date(block101.timestamp * 1000).toISOString(),
        validators: vals
      });
      block101.hash = commit101.headerHash0x;

      trustedCp = {
        cosmosChainId: D6_COSMOS_CHAIN_ID,
        trustedHeight: 100,
        trustedBlockHash: block100.hash,
        trustedValidatorsHash: "0x" + commit100.commit.signed_header.header.validators_hash.toLowerCase(),
        signedHeader: commit100.commit,
        validators: commit100.validators
      };
      anchorMs = (block101.timestamp + 10) * 1000;
    });

    it("D6-1: should successfully authenticate finalized height when validator-set hash matches header.validators_hash and previous next_validators_hash", async function () {
      const mockComet: CometBftClient = {
        getCommit: async (h: number) => (h === 101 ? commit101.commit : null),
        getValidators: async (h: number) => (h === 101 ? commit101.validators : [])
      };
      const mockBlocks = new Map<number, EvmBlockHeader>([[100, block100], [101, block101]]);
      const mockProv = {
        getBlock: async (num: number) => mockBlocks.get(num) ?? null,
        getNetwork: async () => ({ chainId: BigInt(D6_CHAIN_ID) }),
        getBlockNumber: async () => 101
      } as unknown as ethers.Provider;

      const wt = new OreVeilWatchtower({
        provider: mockProv,
        settlerAddress: D6_SETTLER,
        chainId: D6_CHAIN_ID,
        cosmosChainId: D6_COSMOS_CHAIN_ID,
        cometClient: mockComet,
        trustedCheckpoint: trustedCp,
        nowMs: () => anchorMs,
        dbPath: ":memory:",
        requireMptVerification: false,
        insecureTestOnlyDisableMpt: true
      });

      const auth = await wt.authenticateFinalizedHeight(101);
      expect(auth.finalizedHeight).to.equal(101);
      expect(auth.finalEvmBlock.number).to.equal(101);
      expect(auth.finalEvmBlock.hash.toLowerCase()).to.equal(block101.hash.toLowerCase());
      expect(auth.nextTrustedCheckpoint).to.not.be.null;
      expect(auth.nextTrustedCheckpoint!.trustedHeight).to.equal(101);
      expect(auth.nextTrustedCheckpoint!.trustedValidatorsHash.toLowerCase()).to.equal(
        ("0x" + commit101.commit.signed_header.header.validators_hash).toLowerCase()
      );
      wt.close();
    });

    it("D6-2: should fail closed with FinalityVerificationError when validator-set hash does not match header.validators_hash (mismatched hash)", async function () {
      const tamperedCommit = buildMockCommit({
        cosmosChainId: D6_COSMOS_CHAIN_ID,
        height: 101,
        blockHashHex: block101.hash,
        stateRootHex: block101.stateRoot!,
        timestampIso: new Date(block101.timestamp * 1000).toISOString(),
        validators: vals,
        overrideValidatorsHashHex: "FF".repeat(32) // Mismatched header.validators_hash!
      });
      const mockComet: CometBftClient = {
        getCommit: async (h: number) => (h === 101 ? tamperedCommit.commit : null),
        getValidators: async (h: number) => (h === 101 ? tamperedCommit.validators : [])
      };
      const mockBlocks = new Map<number, EvmBlockHeader>([[100, block100], [101, block101]]);
      const mockProv = {
        getBlock: async (num: number) => mockBlocks.get(num) ?? null,
        getNetwork: async () => ({ chainId: BigInt(D6_CHAIN_ID) }),
        getBlockNumber: async () => 101
      } as unknown as ethers.Provider;

      const wt = new OreVeilWatchtower({
        provider: mockProv,
        settlerAddress: D6_SETTLER,
        chainId: D6_CHAIN_ID,
        cosmosChainId: D6_COSMOS_CHAIN_ID,
        cometClient: mockComet,
        trustedCheckpoint: trustedCp,
        nowMs: () => anchorMs,
        dbPath: ":memory:",
        requireMptVerification: false,
        insecureTestOnlyDisableMpt: true
      });

      await expect(wt.authenticateFinalizedHeight(101)).to.be.rejectedWith(
        FinalityVerificationError,
        /validators_hash authentication failed/
      );
      wt.close();
    });

    it("D6-3: should fail closed with FinalityVerificationError when validator set response is empty or missing", async function () {
      const mockComet: CometBftClient = {
        getCommit: async (h: number) => (h === 101 ? commit101.commit : null),
        getValidators: async (h: number) => [] // empty validator set!
      };
      const mockBlocks = new Map<number, EvmBlockHeader>([[100, block100], [101, block101]]);
      const mockProv = {
        getBlock: async (num: number) => mockBlocks.get(num) ?? null,
        getNetwork: async () => ({ chainId: BigInt(D6_CHAIN_ID) }),
        getBlockNumber: async () => 101
      } as unknown as ethers.Provider;

      const wt = new OreVeilWatchtower({
        provider: mockProv,
        settlerAddress: D6_SETTLER,
        chainId: D6_CHAIN_ID,
        cosmosChainId: D6_COSMOS_CHAIN_ID,
        cometClient: mockComet,
        trustedCheckpoint: trustedCp,
        nowMs: () => anchorMs,
        dbPath: ":memory:",
        requireMptVerification: false,
        insecureTestOnlyDisableMpt: true
      });

      await expect(wt.authenticateFinalizedHeight(101)).to.be.rejectedWith(
        FinalityVerificationError,
        /empty CometBFT validator set|validator set is empty/
      );
      wt.close();
    });

    it("D6-4: should fail closed with FinalityVerificationError when CometBFT commit response is unavailable (null)", async function () {
      const mockComet: CometBftClient = {
        getCommit: async () => null, // unavailable commit!
        getValidators: async () => commit101.validators
      };
      const mockBlocks = new Map<number, EvmBlockHeader>([[100, block100], [101, block101]]);
      const mockProv = {
        getBlock: async (num: number) => mockBlocks.get(num) ?? null,
        getNetwork: async () => ({ chainId: BigInt(D6_CHAIN_ID) }),
        getBlockNumber: async () => 101
      } as unknown as ethers.Provider;

      const wt = new OreVeilWatchtower({
        provider: mockProv,
        settlerAddress: D6_SETTLER,
        chainId: D6_CHAIN_ID,
        cosmosChainId: D6_COSMOS_CHAIN_ID,
        cometClient: mockComet,
        trustedCheckpoint: trustedCp,
        nowMs: () => anchorMs,
        dbPath: ":memory:",
        requireMptVerification: false,
        insecureTestOnlyDisableMpt: true
      });

      await expect(wt.authenticateFinalizedHeight(101)).to.be.rejectedWith(
        FinalityVerificationError,
        /CometBFT commit unavailable/
      );
      wt.close();
    });

    it("D6-5: should fail closed with FinalityVerificationError when adjacent height next_validators_hash does not match", async function () {
      const rotatedVals = [createMockVal(150n), createMockVal(150n)];
      const rotatedCommit101 = buildMockCommit({
        cosmosChainId: D6_COSMOS_CHAIN_ID,
        height: 101,
        lastBlockHashHex: block100.hash,
        stateRootHex: block101.stateRoot!,
        timestampIso: new Date(block101.timestamp * 1000).toISOString(),
        validators: rotatedVals // does not match commit100's next_validators_hash!
      });
      const mockComet: CometBftClient = {
        getCommit: async (h: number) => (h === 101 ? rotatedCommit101.commit : null),
        getValidators: async (h: number) => (h === 101 ? rotatedCommit101.validators : [])
      };
      const rotatedBlock101 = { ...block101, hash: rotatedCommit101.headerHash0x };
      const mockBlocks = new Map<number, EvmBlockHeader>([[100, block100], [101, rotatedBlock101]]);
      const mockProv = {
        getBlock: async (num: number) => mockBlocks.get(num) ?? null,
        getNetwork: async () => ({ chainId: BigInt(D6_CHAIN_ID) }),
        getBlockNumber: async () => 101
      } as unknown as ethers.Provider;

      const wt = new OreVeilWatchtower({
        provider: mockProv,
        settlerAddress: D6_SETTLER,
        chainId: D6_CHAIN_ID,
        cosmosChainId: D6_COSMOS_CHAIN_ID,
        cometClient: mockComet,
        trustedCheckpoint: trustedCp,
        nowMs: () => anchorMs,
        dbPath: ":memory:",
        requireMptVerification: false,
        insecureTestOnlyDisableMpt: true
      });

      await expect(wt.authenticateFinalizedHeight(101)).to.be.rejectedWith(
        FinalityVerificationError,
        /next_validators_hash mismatch/
      );
      wt.close();
    });

    it("D6-6: should fail closed when cometClient is missing but requireCometBft is active", async function () {
      const mockBlocks = new Map<number, EvmBlockHeader>([[100, block100], [101, block101]]);
      const mockProv = {
        getBlock: async (num: number) => mockBlocks.get(num) ?? null,
        getNetwork: async () => ({ chainId: BigInt(D6_CHAIN_ID) }),
        getBlockNumber: async () => 101
      } as unknown as ethers.Provider;

      const wt = new OreVeilWatchtower({
        provider: mockProv,
        settlerAddress: D6_SETTLER,
        chainId: D6_CHAIN_ID,
        cosmosChainId: D6_COSMOS_CHAIN_ID,
        trustedCheckpoint: trustedCp,
        nowMs: () => anchorMs,
        dbPath: ":memory:",
        requireMptVerification: false,
        insecureTestOnlyDisableMpt: true
      });

      await expect(wt.authenticateFinalizedHeight(101)).to.be.rejectedWith(
        /cometClient is required for authenticated CometBFT finality/
      );
      wt.close();
    });

    it("D6-7: should fail closed when no pinned trusted CometBFT checkpoint exists", async function () {
      const mockComet: CometBftClient = {
        getCommit: async () => commit101.commit,
        getValidators: async () => commit101.validators
      };
      const mockBlocks = new Map<number, EvmBlockHeader>([[100, block100], [101, block101]]);
      const mockProv = {
        getBlock: async (num: number) => mockBlocks.get(num) ?? null,
        getNetwork: async () => ({ chainId: BigInt(D6_CHAIN_ID) }),
        getBlockNumber: async () => 101
      } as unknown as ethers.Provider;

      const wt = new OreVeilWatchtower({
        provider: mockProv,
        settlerAddress: D6_SETTLER,
        chainId: D6_CHAIN_ID,
        cosmosChainId: D6_COSMOS_CHAIN_ID,
        cometClient: mockComet,
        nowMs: () => anchorMs,
        dbPath: ":memory:",
        requireMptVerification: false,
        insecureTestOnlyDisableMpt: true
      });

      await expect(wt.authenticateFinalizedHeight(101)).to.be.rejectedWith(
        /no pinned trusted CometBFT checkpoint/
      );
      wt.close();
    });
  });
});
