import { expect } from "chai";
import { spawn } from "child_process";
import * as crypto from "crypto";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { ethers } from "hardhat";
import { DatabaseSync } from "node:sqlite";
import {
  CustodyInvariantError,
  CustodyStore,
  DepositConflictError
} from "../../sequencer/custodyStore";
import {
  CometBftClient,
  CometBftHeader,
  CometSignedCommitResponse,
  CometValidatorEntry,
  CosmosRestCometBftClient,
  DEFAULT_MAX_CLOCK_DRIFT_MS,
  DepositIngestor,
  EvmBlockHeader,
  EvmRawLog,
  EvmRpcClient,
  EvmTxReceipt,
  FinalityVerificationError,
  HttpCometBftClient,
  IngestorHaltedError,
  MAX_DIANA_LOG_RANGE,
  TrustedCometCheckpointInput,
  authenticateCometValidatorSet,
  computeCometBftHeaderHash,
  encodeCanonicalVoteSignBytes,
  encodeSimpleValidator,
  parseCometTimestampMs,
  simpleHashFromByteSlices,
  verifyCometBftCommitQuorum
} from "../../sequencer/depositIngestor";

const DEPOSITED_IFACE = new ethers.Interface([
  "event Deposited(address indexed user, address indexed asset, uint256 amount)"
]);
const DEPOSITED_TOPIC = DEPOSITED_IFACE.getEvent("Deposited")!.topicHash;

interface MockValidatorKeys {
  address: string;
  publicKey: crypto.KeyObject;
  privateKey: crypto.KeyObject;
  rawPubKey: Buffer;
  pubKeyBase64: string;
  votingPower: bigint;
}

function makeValidator(votingPower: bigint): MockValidatorKeys {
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

function computeValidatorsHashHex(validators: MockValidatorKeys[]): string {
  const auth = authenticateCometValidatorSet(
    validators.map((v) => ({
      address: v.address,
      pub_key: { type: "tendermint/PubKeyEd25519", value: v.pubKeyBase64 },
      voting_power: v.votingPower.toString(10)
    }))
  );
  return auth.validatorsHashHexNo0x;
}

function buildCometCommit(params: {
  cosmosChainId: string;
  block: EvmBlockHeader;
  validators: MockValidatorKeys[];
  nextValidators?: MockValidatorKeys[];
  signerValidators?: MockValidatorKeys[];
  signerIndices?: number[];
  overrideBlockIdHashHex?: string;
  overrideAppHashHex?: string;
  overrideValidatorsHashHex?: string;
  overrideNextValidatorsHashHex?: string;
  corruptSignatureAt?: number;
}): { commit: CometSignedCommitResponse; validators: CometValidatorEntry[]; headerHash0x: string } {
  const appHashHexNo0x = (
    params.overrideAppHashHex ??
    (params.block.stateRoot ?? ethers.ZeroHash).slice(2)
  ).toUpperCase();
  const validatorsHashHex =
    params.overrideValidatorsHashHex ?? computeValidatorsHashHex(params.validators);
  const nextValidatorsHashHex =
    params.overrideNextValidatorsHashHex ??
    computeValidatorsHashHex(params.nextValidators ?? params.validators);

  // Strictly monotonic RFC3339Nano timestamp derived from block timestamp
  const tsIso = new Date(params.block.timestamp * 1000).toISOString();
  const headerTimeIso = tsIso.replace(/\.\d+Z$/, ".123456789Z");

  const prevHashNo0x = params.block.parentHash.replace(/^0x/, "").toUpperCase();
  const prevPartsHashHex = crypto
    .createHash("sha256")
    .update(`parts-${params.block.number - 1}-${prevHashNo0x}`)
    .digest("hex")
    .toUpperCase();
  const header: CometBftHeader = {
    version: { block: "11", app: "0" },
    chain_id: params.cosmosChainId,
    height: String(params.block.number),
    time: headerTimeIso,
    last_block_id: {
      hash: prevHashNo0x,
      parts: { total: 1, hash: prevPartsHashHex }
    },
    last_commit_hash: crypto.createHash("sha256").update(`lc-${params.block.number}`).digest("hex").toUpperCase(),
    data_hash: crypto.createHash("sha256").update(`data-${params.block.number}`).digest("hex").toUpperCase(),
    validators_hash: validatorsHashHex,
    next_validators_hash: nextValidatorsHashHex,
    consensus_hash: crypto.createHash("sha256").update(`cons-${params.cosmosChainId}`).digest("hex").toUpperCase(),
    app_hash: appHashHexNo0x,
    last_results_hash: crypto.createHash("sha256").update(`res-${params.block.number}`).digest("hex").toUpperCase(),
    evidence_hash: crypto.createHash("sha256").digest("hex").toUpperCase(),
    proposer_address: params.validators[0].address
  };

  const headerHash0x = computeCometBftHeaderHash(header);
  const blockHashHexNo0x = (
    params.overrideBlockIdHashHex ?? headerHash0x.slice(2)
  ).toUpperCase();

  const partsHashHex = crypto
    .createHash("sha256")
    .update(`parts-${params.block.number}-${blockHashHexNo0x}`)
    .digest("hex")
    .toUpperCase();

  const signersSource = params.signerValidators ?? params.validators;
  const activeIndices =
    params.signerIndices ?? signersSource.map((_, idx) => idx);

  const signatures = signersSource.map((val, idx) => {
    if (!activeIndices.includes(idx)) {
      return {
        block_id_flag: 1,
        validator_address: val.address,
        timestamp: "0001-01-01T00:00:00Z",
        signature: null
      };
    }
    const signBytes = encodeCanonicalVoteSignBytes({
      chainId: params.cosmosChainId,
      height: params.block.number,
      round: 0,
      blockIdHashHex: blockHashHexNo0x,
      partsTotal: 1,
      partsHashHex,
      timestampIso: headerTimeIso
    });
    const sigBuf = Buffer.from(crypto.sign(null, signBytes, val.privateKey));
    if (params.corruptSignatureAt === idx) {
      sigBuf[0] ^= 0xff;
    }
    return {
      block_id_flag: 2,
      validator_address: val.address,
      timestamp: headerTimeIso,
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
          height: String(params.block.number),
          round: 0,
          block_id: {
            hash: blockHashHexNo0x,
            parts: {
              total: 1,
              hash: partsHashHex
            }
          },
          signatures
        }
      }
    },
    validators: params.validators.map((v) => ({
      address: v.address,
      pub_key: {
        type: "tendermint/PubKeyEd25519",
        value: v.pubKeyBase64
      },
      voting_power: v.votingPower.toString(10)
    }))
  };
}

function makeBlock(number: number, parentHash: string, tag = "v1"): EvmBlockHeader {
  return {
    number,
    hash: ethers.keccak256(ethers.toUtf8Bytes(`block-${number}-${tag}`)),
    parentHash,
    timestamp: 1795550000 + number,
    stateRoot: ethers.keccak256(ethers.toUtf8Bytes(`state-${number}-${tag}`))
  };
}

function makeDepositLog(params: {
  settlerAddress: string;
  user: string;
  asset: string;
  amount: bigint;
  block: EvmBlockHeader;
  txHash: string;
  logIndex: number;
  removed?: boolean;
}): EvmRawLog {
  const encoded = DEPOSITED_IFACE.encodeEventLog(
    DEPOSITED_IFACE.getEvent("Deposited")!,
    [params.user, params.asset, params.amount]
  );
  return {
    address: params.settlerAddress,
    topics: encoded.topics,
    data: encoded.data,
    blockNumber: params.block.number,
    blockHash: params.block.hash,
    transactionHash: params.txHash,
    index: params.logIndex,
    removed: params.removed ?? false
  };
}

class MockEvmRpc implements EvmRpcClient {
  public chainId: number;
  public finalizedBlockNumber: number;
  public blocks = new Map<number, EvmBlockHeader>();
  public logs: EvmRawLog[] = [];
  public receipts = new Map<string, EvmTxReceipt | null>();
  public failNextWithError: string | null = null;
  public omitLogsAtBlocks = new Set<number>();
  public recordedLogRanges: Array<{ fromBlock: number; toBlock: number }> = [];

  constructor(chainId = 9800, finalizedBlockNumber = 0) {
    this.chainId = chainId;
    this.finalizedBlockNumber = finalizedBlockNumber;
  }

  public addDeposit(log: EvmRawLog, status = 1): void {
    this.logs.push(log);
    const existing = this.receipts.get(log.transactionHash);
    if (existing) {
      existing.logs.push(log);
    } else {
      this.receipts.set(log.transactionHash, {
        transactionHash: log.transactionHash,
        blockNumber: log.blockNumber,
        blockHash: log.blockHash,
        status,
        logs: [log]
      });
    }
  }

  async getChainId(): Promise<number> {
    if (this.failNextWithError) throw new Error(this.failNextWithError);
    return this.chainId;
  }

  async getBlock(tagOrNum: "finalized" | "latest" | number): Promise<EvmBlockHeader | null> {
    if (this.failNextWithError) throw new Error(this.failNextWithError);
    const num = typeof tagOrNum === "number" ? tagOrNum : this.finalizedBlockNumber;
    return this.blocks.get(num) ?? null;
  }

  async getLogs(filter: {
    address: string;
    fromBlock: number;
    toBlock: number;
    topics: string[];
  }): Promise<EvmRawLog[]> {
    if (this.failNextWithError) throw new Error(this.failNextWithError);
    if (filter.toBlock - filter.fromBlock + 1 > 10000) {
      throw new Error("maximum [from, to] blocks distance: 10000");
    }
    this.recordedLogRanges.push({ fromBlock: filter.fromBlock, toBlock: filter.toBlock });
    const addr = ethers.getAddress(filter.address);
    return this.logs.filter(
      (l) =>
        !this.omitLogsAtBlocks.has(l.blockNumber) &&
        ethers.getAddress(l.address) === addr &&
        l.blockNumber >= filter.fromBlock &&
        l.blockNumber <= filter.toBlock &&
        filter.topics.includes(l.topics[0])
    );
  }

  async getTransactionReceipt(txHash: string): Promise<EvmTxReceipt | null> {
    if (this.failNextWithError) throw new Error(this.failNextWithError);
    const key = txHash.toLowerCase();
    for (const [k, v] of this.receipts.entries()) {
      if (k.toLowerCase() === key) return v;
    }
    return null;
  }
}

class MockCometClient implements CometBftClient {
  public commits = new Map<number, CometSignedCommitResponse | null>();
  public validators = new Map<number, CometValidatorEntry[]>();

  async getCommit(height: number): Promise<CometSignedCommitResponse | null> {
    return this.commits.get(height) ?? null;
  }

  async getValidators(height: number): Promise<CometValidatorEntry[]> {
    return this.validators.get(height) ?? [];
  }
}

describe("Stage 6.2A Hardened: Validator Authentication, Light Client, Complete History Audit & SIGKILL Recovery", function () {
  this.timeout(60000);

  const CHAIN_ID = 9800;
  const SETTLER = "0x1111111111111111111111111111111111111111";
  const SETTLER_ALT = "0x2222222222222222222222222222222222222222";
  const FEE_VAULT = "0x3333333333333333333333333333333333333333";
  const TRADER_A = "0x4444444444444444444444444444444444444444";
  const TRADER_B = "0x5555555555555555555555555555555555555555";

  let tempDirs: string[] = [];

  function makeTempDir(): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "oreveil-62a-"));
    tempDirs.push(dir);
    return dir;
  }

  function makeTempDbPath(): string {
    return path.join(makeTempDir(), "custody.sqlite");
  }

  afterEach(() => {
    for (const dir of tempDirs) {
      fs.rmSync(dir, { recursive: true, force: true });
    }
    tempDirs = [];
  });

  function setupLinearChain(
    start: number,
    end: number,
    validators: MockValidatorKeys[],
    signerIndices: number[]
  ): {
    primary: MockEvmRpc;
    secondary: MockEvmRpc;
    comet: MockCometClient;
    blocks: Map<number, EvmBlockHeader>;
    trustedCheckpoint: TrustedCometCheckpointInput;
    anchorNowMs: number;
  } {
    const primary = new MockEvmRpc(CHAIN_ID, end);
    const secondary = new MockEvmRpc(CHAIN_ID, end);
    const comet = new MockCometClient();
    const blocks = new Map<number, EvmBlockHeader>();

    let parentHash = ethers.keccak256(ethers.toUtf8Bytes(`parent-before-${start}`));
    for (let bn = start; bn <= end; bn++) {
      const tmpBlk = makeBlock(bn, parentHash);
      const { commit, validators: vals, headerHash0x } = buildCometCommit({
        cosmosChainId: "qorechain-diana",
        block: tmpBlk,
        validators,
        signerIndices
      });
      const blk = { ...tmpBlk, hash: headerHash0x };
      blocks.set(bn, blk);
      primary.blocks.set(bn, blk);
      secondary.blocks.set(bn, blk);
      comet.commits.set(bn, commit);
      comet.validators.set(bn, vals);
      parentHash = blk.hash;
    }

    const startCommit = comet.commits.get(start)!;
    const startVals = comet.validators.get(start)!;
    const startBlk = blocks.get(start)!;
    const trustedCheckpoint: TrustedCometCheckpointInput = {
      cosmosChainId: "qorechain-diana",
      trustedHeight: start,
      trustedBlockHash: startBlk.hash,
      trustedValidatorsHash: "0x" + startCommit.signed_header.header.validators_hash.toLowerCase(),
      signedHeader: startCommit,
      validators: startVals
    };
    const anchorNowMs = (startBlk.timestamp + 60) * 1000;

    return { primary, secondary, comet, blocks, trustedCheckpoint, anchorNowMs };
  }

  describe("1. Canonical CometBFT Hashing Test Vectors & Validator Authentication (Defect #1)", () => {
    it("matches official cosmjs-types SimpleValidator protobuf encoding and RFC-6962 SimpleHashFromByteSlices vectors", () => {
      // 1. Cross-check against official cosmjs-types SimpleValidator encoder
      const { SimpleValidator } = require("cosmjs-types/tendermint/types/validator");
      const rawPub = Buffer.alloc(32, 0xab);
      const power = 84617684923n;
      const expectedProto = Buffer.from(
        SimpleValidator.encode({
          pubKey: { ed25519: rawPub },
          votingPower: power
        }).finish()
      );
      const actualProto = encodeSimpleValidator(rawPub, power);
      expect(actualProto.toString("hex")).to.equal(expectedProto.toString("hex"));

      // 2. Canonical CometBFT Merkle vectors: empty, 1-leaf, 2-leaf, 3-leaf (odd promotion)
      expect(simpleHashFromByteSlices([]).toString("hex")).to.equal(
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
      );
      const a = Buffer.from("leaf-a");
      const b = Buffer.from("leaf-b");
      const c = Buffer.from("leaf-c");
      const hA = crypto.createHash("sha256").update(Buffer.concat([Buffer.from([0x00]), a])).digest();
      const hB = crypto.createHash("sha256").update(Buffer.concat([Buffer.from([0x00]), b])).digest();
      const hC = crypto.createHash("sha256").update(Buffer.concat([Buffer.from([0x00]), c])).digest();
      expect(simpleHashFromByteSlices([a]).toString("hex")).to.equal(hA.toString("hex"));
      const hAB = crypto.createHash("sha256").update(Buffer.concat([Buffer.from([0x01]), hA, hB])).digest();
      expect(simpleHashFromByteSlices([a, b]).toString("hex")).to.equal(hAB.toString("hex"));
      const hABC = crypto.createHash("sha256").update(Buffer.concat([Buffer.from([0x01]), hAB, hC])).digest();
      expect(simpleHashFromByteSlices([a, b, c]).toString("hex")).to.equal(hABC.toString("hex"));
    });

    it("rejects fabricated validator set with otherwise valid Ed25519 signatures and mismatched validators_hash", async () => {
      const store = new CustodyStore(":memory:");
      const realVals = [makeValidator(100n), makeValidator(100n), makeValidator(100n)];
      const attackerVals = [makeValidator(100n), makeValidator(100n), makeValidator(100n)];
      const { primary, secondary, comet, blocks, trustedCheckpoint, anchorNowMs } =
        setupLinearChain(100, 102, realVals, [0, 1, 2]);

      // Attacker signs block #101 with attacker's OWN keys, keeping header.validators_hash == realVals hash!
      const blk101 = blocks.get(101)!;
      const forged = buildCometCommit({
        cosmosChainId: "qorechain-diana",
        block: blk101,
        validators: attackerVals,
        signerIndices: [0, 1, 2],
        overrideValidatorsHashHex: computeValidatorsHashHex(realVals)
      });
      comet.commits.set(101, forged.commit);
      comet.validators.set(101, forged.validators);

      const ingestor = new DepositIngestor(
        store,
        primary,
        {
          chainId: CHAIN_ID,
          settlerAddress: SETTLER,
          contractVersion: "V2_ACTIVE",
          deploymentBlock: 100,
          requireSecondaryEvm: true,
          requireCometBft: true,
          trustedCheckpoint
        },
        { secondaryEvm: secondary, cometClient: comet, nowMs: () => anchorNowMs }
      );

      await expect(ingestor.pollOnce()).to.be.rejectedWith(
        FinalityVerificationError,
        /validators_hash authentication failed/
      );
      expect(store.getSyncCursor(CHAIN_ID, SETTLER)!.status).to.equal("DEPOSIT_REORG_HALTED");
      store.close();
    });

    it("rejects incorrect validators_hash, modified pubkey, modified voting power, duplicate validators, unsupported pub_key type, and incomplete validator pagination", async () => {
      const realVals = [makeValidator(100n), makeValidator(100n), makeValidator(100n)];
      const blk = makeBlock(200, ethers.ZeroHash);

      // 1. Incorrect validators_hash in header
      const badHashCommit = buildCometCommit({
        cosmosChainId: "qorechain-diana",
        block: blk,
        validators: realVals,
        overrideValidatorsHashHex: "FF".repeat(32)
      });
      expect(() =>
        authenticateCometValidatorSet(badHashCommit.validators)
      ).to.not.throw();
      const store = new CustodyStore(":memory:");
      const { primary, secondary, comet, trustedCheckpoint, anchorNowMs } = setupLinearChain(
        199,
        200,
        realVals,
        [0, 1, 2]
      );
      comet.commits.set(200, badHashCommit.commit);
      primary.blocks.set(200, blk);
      secondary.blocks.set(200, blk);
      // Link #200 parentHash to #199
      const linked200 = makeBlock(200, primary.blocks.get(199)!.hash);
      primary.blocks.set(200, linked200);
      secondary.blocks.set(200, linked200);
      comet.commits.set(
        200,
        buildCometCommit({
          cosmosChainId: "qorechain-diana",
          block: linked200,
          validators: realVals,
          overrideValidatorsHashHex: "FF".repeat(32)
        }).commit
      );
      const ingestor = new DepositIngestor(
        store,
        primary,
        {
          chainId: CHAIN_ID,
          settlerAddress: SETTLER,
          contractVersion: "V2_ACTIVE",
          deploymentBlock: 199,
          requireSecondaryEvm: true,
          requireCometBft: true,
          trustedCheckpoint
        },
        { secondaryEvm: secondary, cometClient: comet, nowMs: () => anchorNowMs }
      );
      await expect(ingestor.pollOnce()).to.be.rejectedWith(
        FinalityVerificationError,
        /validators_hash authentication failed/
      );
      store.close();

      // 2. Modified validator public key (address derivation check + validators_hash mismatch)
      const modifiedRawPub = Buffer.from(realVals[0].rawPubKey);
      modifiedRawPub[0] ^= 0x01;
      expect(() =>
        authenticateCometValidatorSet([
          {
            address: realVals[0].address,
            pub_key: { type: "tendermint/PubKeyEd25519", value: modifiedRawPub.toString("base64") },
            voting_power: "100"
          }
        ])
      ).to.throw(FinalityVerificationError, /does not match SHA256\(pubKey\)/);

      // 3. Modified validator voting power without updating header.validators_hash
      {
        const sPow = new CustodyStore(":memory:");
        const {
          primary: p2,
          secondary: s2,
          comet: c2,
          trustedCheckpoint: cp2,
          anchorNowMs: now2
        } = setupLinearChain(199, 200, realVals, [0, 1, 2]);
        const tamperedVals = c2.validators.get(200)!.map((v, i) =>
          i === 0 ? { ...v, voting_power: "101" } : v
        );
        c2.validators.set(200, tamperedVals);
        const ing2 = new DepositIngestor(
          sPow,
          p2,
          {
            chainId: CHAIN_ID,
            settlerAddress: SETTLER,
            contractVersion: "V2_ACTIVE",
            deploymentBlock: 199,
            requireSecondaryEvm: true,
            requireCometBft: true,
            trustedCheckpoint: cp2
          },
          { secondaryEvm: s2, cometClient: c2, nowMs: () => now2 }
        );
        await expect(ing2.pollOnce()).to.be.rejectedWith(
          FinalityVerificationError,
          /validators_hash authentication failed/
        );
        sPow.close();
      }

      // 4. Duplicate validator address
      const dupVals = [
        { address: realVals[0].address, pub_key: { type: "tendermint/PubKeyEd25519", value: realVals[0].pubKeyBase64 }, voting_power: "100" },
        { address: realVals[0].address, pub_key: { type: "tendermint/PubKeyEd25519", value: realVals[0].pubKeyBase64 }, voting_power: "100" }
      ];
      expect(() => authenticateCometValidatorSet(dupVals)).to.throw(
        FinalityVerificationError,
        /duplicate validator/
      );

      // 3. Unsupported validator key type (e.g. secp256k1)
      const secpVals = [
        { address: realVals[0].address, pub_key: { type: "tendermint/PubKeySecp256k1", value: realVals[0].pubKeyBase64 }, voting_power: "100" }
      ];
      expect(() => authenticateCometValidatorSet(secpVals)).to.throw(
        FinalityVerificationError,
        /unsupported validator pub_key type/
      );

      // 4. Missing validator pages in HttpCometBftClient.getValidators
      const origFetch = global.fetch;
      try {
        (global as any).fetch = async () => ({
          ok: true,
          status: 200,
          json: async () => ({
            result: {
              validators: [], // empty page while total says 4!
              total: "4"
            }
          })
        });
        const client = new HttpCometBftClient("http://localhost:26657");
        await expect(client.getValidators(100)).to.be.rejectedWith(
          FinalityVerificationError,
          /Incomplete CometBFT validator pages/
        );
      } finally {
        global.fetch = origFetch;
      }
    });

    it("computes canonical CometBFT v0.38.26 (block v11) Header.Hash matching live Diana checkpoint #10856571", () => {
      const cpPath = path.resolve(__dirname, "../../deployments/comet-checkpoint.json");
      const cp = JSON.parse(fs.readFileSync(cpPath, "utf8"));
      const header: CometBftHeader = cp.signedHeader.signed_header.header;
      const computed = computeCometBftHeaderHash(header);
      expect(computed).to.equal(cp.trustedBlockHash.toLowerCase());

      const verified = verifyCometBftCommitQuorum(
        cp.signedHeader,
        cp.validators,
        cp.cosmosChainId
      );
      expect(verified.height).to.equal(10856571);
      expect(verified.blockHash0x).to.equal(cp.trustedBlockHash.toLowerCase());
      expect(verified.verifiedSigners).to.be.greaterThan(0);
    });

    it("binds all 14 canonical CometBFT header fields to block_id.hash and rejects all 12 tampering/missing vectors before quorum", () => {
      const vals = [makeValidator(100n), makeValidator(100n), makeValidator(100n)];
      const altVals = [makeValidator(100n), makeValidator(100n), makeValidator(100n)];
      const rawBlk: EvmBlockHeader = {
        number: 777,
        hash: ethers.ZeroHash,
        parentHash: ethers.keccak256(ethers.toUtf8Bytes("parent-776")),
        timestamp: 1795550777,
        stateRoot: ethers.keccak256(ethers.toUtf8Bytes("state-777"))
      };
      const base = buildCometCommit({
        cosmosChainId: "qorechain-diana",
        block: rawBlk,
        validators: vals,
        signerIndices: [0, 1, 2]
      });
      const expectedBlk: EvmBlockHeader = { ...rawBlk, hash: base.headerHash0x };

      // Baseline passes cleanly
      expect(() =>
        verifyCometBftCommitQuorum(base.commit, base.validators, "qorechain-diana", expectedBlk, {
          verifyAppHashMatch: true,
          nowMs: expectedBlk.timestamp * 1000 + 5_000,
          maxClockDriftMs: 60_000
        })
      ).to.not.throw();

      const cloneCommit = (): CometSignedCommitResponse =>
        JSON.parse(JSON.stringify(base.commit)) as CometSignedCommitResponse;

      // 1. Tampered header.app_hash
      {
        const c = cloneCommit();
        c.signed_header.header.app_hash = "99".repeat(32);
        expect(() => verifyCometBftCommitQuorum(c, base.validators, "qorechain-diana")).to.throw(
          FinalityVerificationError,
          /Header\.Hash mismatch/
        );
      }

      // 2. Tampered header.height (even with commit.height synchronized to match)
      {
        const c = cloneCommit();
        c.signed_header.header.height = "778";
        c.signed_header.commit.height = "778";
        expect(() => verifyCometBftCommitQuorum(c, base.validators, "qorechain-diana")).to.throw(
          FinalityVerificationError,
          /Header\.Hash mismatch/
        );
      }

      // 3. Tampered header.time
      {
        const c = cloneCommit();
        c.signed_header.header.time = new Date((expectedBlk.timestamp + 1) * 1000).toISOString();
        expect(() => verifyCometBftCommitQuorum(c, base.validators, "qorechain-diana")).to.throw(
          FinalityVerificationError,
          /Header\.Hash mismatch/
        );
      }

      // 4. Tampered header.chain_id (tested with matching expected chain_id to isolate Header.Hash binding)
      {
        const c = cloneCommit();
        c.signed_header.header.chain_id = "forged-chain";
        expect(() => verifyCometBftCommitQuorum(c, base.validators, "forged-chain")).to.throw(
          FinalityVerificationError,
          /Header\.Hash mismatch/
        );
      }

      // 5. Tampered header.validators_hash (with matching forged validator set so validators_hash passes first)
      {
        const c = cloneCommit();
        const altCommit = buildCometCommit({
          cosmosChainId: "qorechain-diana",
          block: rawBlk,
          validators: altVals,
          signerIndices: [0, 1, 2]
        });
        c.signed_header.header.validators_hash = altCommit.commit.signed_header.header.validators_hash;
        expect(() => verifyCometBftCommitQuorum(c, altCommit.validators, "qorechain-diana")).to.throw(
          FinalityVerificationError,
          /Header\.Hash mismatch/
        );
      }

      // 6. Tampered header.next_validators_hash
      {
        const c = cloneCommit();
        c.signed_header.header.next_validators_hash = "AA".repeat(32);
        expect(() => verifyCometBftCommitQuorum(c, base.validators, "qorechain-diana")).to.throw(
          FinalityVerificationError,
          /Header\.Hash mismatch/
        );
      }

      // 7. Tampered header.last_block_id.hash
      {
        const c = cloneCommit();
        c.signed_header.header.last_block_id.hash = "BB".repeat(32);
        expect(() => verifyCometBftCommitQuorum(c, base.validators, "qorechain-diana")).to.throw(
          FinalityVerificationError,
          /Header\.Hash mismatch/
        );
      }

      // 8. Tampered header.data_hash
      {
        const c = cloneCommit();
        c.signed_header.header.data_hash = "CC".repeat(32);
        expect(() => verifyCometBftCommitQuorum(c, base.validators, "qorechain-diana")).to.throw(
          FinalityVerificationError,
          /Header\.Hash mismatch/
        );
      }

      // 9. Tampered header.consensus_hash
      {
        const c = cloneCommit();
        c.signed_header.header.consensus_hash = "DD".repeat(32);
        expect(() => verifyCometBftCommitQuorum(c, base.validators, "qorechain-diana")).to.throw(
          FinalityVerificationError,
          /Header\.Hash mismatch/
        );
      }

      // 10. Tampered header.proposer_address
      {
        const c = cloneCommit();
        c.signed_header.header.proposer_address = "EE".repeat(20);
        expect(() => verifyCometBftCommitQuorum(c, base.validators, "qorechain-diana")).to.throw(
          FinalityVerificationError,
          /Header\.Hash mismatch/
        );
      }

      // 11. Missing canonical header fields
      {
        const c = cloneCommit();
        delete (c.signed_header.header as any).consensus_hash;
        expect(() => verifyCometBftCommitQuorum(c, base.validators, "qorechain-diana")).to.throw(
          FinalityVerificationError,
          /Incomplete or malformed CometBFT header/
        );
      }

      // 12. Forged commit.block_id.hash != Header.Hash(header) even with 100% valid signatures on forged block_id.hash
      {
        const forgedCommit = buildCometCommit({
          cosmosChainId: "qorechain-diana",
          block: rawBlk,
          validators: vals,
          signerIndices: [0, 1, 2],
          overrideBlockIdHashHex: "12".repeat(32)
        });
        expect(() =>
          verifyCometBftCommitQuorum(forgedCommit.commit, forgedCommit.validators, "qorechain-diana")
        ).to.throw(FinalityVerificationError, /Header\.Hash mismatch/);
      }
    });
  });

  describe("2. Trusted Light-Client Checkpoint, Rotation, Skipping Overlap & Expiry (Defect #2)", () => {
    it("refuses CometBFT finality without an explicitly pinned trusted checkpoint and rejects bad pinned checkpoints", async () => {
      const store = new CustodyStore(":memory:");
      const vals = [makeValidator(100n), makeValidator(100n), makeValidator(100n)];
      const { primary, secondary, comet, trustedCheckpoint, anchorNowMs } = setupLinearChain(
        10,
        11,
        vals,
        [0, 1, 2]
      );

      // No trustedCheckpoint pinned -> pollOnce refuses automatic RPC initialization
      const ingestor = new DepositIngestor(
        store,
        primary,
        {
          chainId: CHAIN_ID,
          settlerAddress: SETTLER,
          contractVersion: "V2_ACTIVE",
          deploymentBlock: 10,
          requireSecondaryEvm: true,
          requireCometBft: true
        },
        { secondaryEvm: secondary, cometClient: comet, nowMs: () => anchorNowMs }
      );
      await expect(ingestor.pollOnce()).to.be.rejectedWith(
        FinalityVerificationError,
        /no pinned trusted checkpoint/
      );
      expect(store.getSyncCursor(CHAIN_ID, SETTLER)!.status).to.equal(
        "FINALITY_UNVERIFIED_DEGRADED"
      );
      store.close();

      // Tampered trustedBlockHash on constructor pin -> rejects immediately
      const storeBad = new CustodyStore(":memory:");
      expect(
        () =>
          new DepositIngestor(
            storeBad,
            primary,
            {
              chainId: CHAIN_ID,
              settlerAddress: SETTLER,
              contractVersion: "V2_ACTIVE",
              deploymentBlock: 10,
              requireSecondaryEvm: true,
              requireCometBft: true,
              trustedCheckpoint: {
                ...trustedCheckpoint,
                trustedBlockHash: ethers.ZeroHash // wrong hash!
              }
            },
            { secondaryEvm: secondary, cometClient: comet, nowMs: () => anchorNowMs }
          )
      ).to.throw(DepositConflictError, /Trusted checkpoint blockHash mismatch/);
      storeBad.close();
    });

    it("detects incorrect next_validators_hash on adjacent height transition and authenticates genuine validator rotation", async () => {
      const valsEpoch1 = [makeValidator(100n), makeValidator(100n), makeValidator(100n)];
      const valsEpoch2 = [makeValidator(200n), makeValidator(200n), makeValidator(200n)]; // complete rotation!

      // Case A: Bad next_validators_hash mismatch on adjacent H+1 -> halt
      {
        const store = new CustodyStore(":memory:");
        const { primary, secondary, comet, blocks, trustedCheckpoint, anchorNowMs } =
          setupLinearChain(10, 11, valsEpoch1, [0, 1, 2]);
        const blk11 = blocks.get(11)!;
        // Rotate validator set at #11 cleanly, while header #10 next_validators_hash still points to valsEpoch1!
        const rotated11 = buildCometCommit({
          cosmosChainId: "qorechain-diana",
          block: blk11,
          validators: valsEpoch2,
          signerIndices: [0, 1, 2]
        });
        const rotatedBlk11 = { ...blk11, hash: rotated11.headerHash0x };
        primary.blocks.set(11, rotatedBlk11);
        secondary.blocks.set(11, rotatedBlk11);
        comet.commits.set(11, rotated11.commit);
        comet.validators.set(11, rotated11.validators);

        const ingestor = new DepositIngestor(
          store,
          primary,
          {
            chainId: CHAIN_ID,
            settlerAddress: SETTLER,
            contractVersion: "V2_ACTIVE",
            deploymentBlock: 10,
            requireSecondaryEvm: true,
            requireCometBft: true,
            trustedCheckpoint
          },
          { secondaryEvm: secondary, cometClient: comet, nowMs: () => anchorNowMs }
        );
        await expect(ingestor.pollOnce()).to.be.rejectedWith(
          FinalityVerificationError,
          /next_validators_hash mismatch/
        );
        expect(store.getSyncCursor(CHAIN_ID, SETTLER)!.status).to.equal("DEPOSIT_REORG_HALTED");
        store.close();
      }

      // Case B: Genuine adjacent validator rotation where #10.next_validators_hash == hash(valsEpoch2) -> SUCCEEDS & updates trusted checkpoint!
      {
        const store = new CustodyStore(":memory:");
        const primary = new MockEvmRpc(CHAIN_ID, 11);
        const secondary = new MockEvmRpc(CHAIN_ID, 11);
        const comet = new MockCometClient();
        const rawBlk10 = makeBlock(10, ethers.ZeroHash);
        const c10 = buildCometCommit({
          cosmosChainId: "qorechain-diana",
          block: rawBlk10,
          validators: valsEpoch1,
          nextValidators: valsEpoch2, // commits to upcoming rotation!
          signerIndices: [0, 1, 2]
        });
        const blk10 = { ...rawBlk10, hash: c10.headerHash0x };
        const rawBlk11 = makeBlock(11, blk10.hash);
        const c11 = buildCometCommit({
          cosmosChainId: "qorechain-diana",
          block: rawBlk11,
          validators: valsEpoch2,
          signerIndices: [0, 1, 2]
        });
        const blk11 = { ...rawBlk11, hash: c11.headerHash0x };
        primary.blocks.set(10, blk10);
        primary.blocks.set(11, blk11);
        secondary.blocks.set(10, blk10);
        secondary.blocks.set(11, blk11);
        comet.commits.set(10, c10.commit);
        comet.validators.set(10, c10.validators);
        comet.commits.set(11, c11.commit);
        comet.validators.set(11, c11.validators);

        const trustedCheckpoint: TrustedCometCheckpointInput = {
          cosmosChainId: "qorechain-diana",
          trustedHeight: 10,
          trustedBlockHash: blk10.hash,
          trustedValidatorsHash: "0x" + c10.commit.signed_header.header.validators_hash.toLowerCase(),
          signedHeader: c10.commit,
          validators: c10.validators
        };

        const ingestor = new DepositIngestor(
          store,
          primary,
          {
            chainId: CHAIN_ID,
            settlerAddress: SETTLER,
            contractVersion: "V2_ACTIVE",
            deploymentBlock: 10,
            requireSecondaryEvm: true,
            requireCometBft: true,
            trustedCheckpoint
          },
          { secondaryEvm: secondary, cometClient: comet, nowMs: () => (blk10.timestamp + 60) * 1000 }
        );
        const rep = await ingestor.pollOnce();
        expect(rep.status).to.equal("HEALTHY");
        const updatedCp = store.getTrustedCheckpoint(CHAIN_ID, SETTLER)!;
        expect(updatedCp.trustedHeight).to.equal(11);
        expect(updatedCp.trustedValidatorsHash).to.equal(
          "0x" + computeValidatorsHashHex(valsEpoch2).toLowerCase()
        );
        store.close();
      }
    });

    it("enforces trusting period expiry and insufficient trusted-validator overlap on skipped height (with trustLevel floor >= 1/3)", async () => {
      // Case A: Expired trusting period halts cleanly
      {
        const store = new CustodyStore(":memory:");
        const vals = [makeValidator(100n), makeValidator(100n), makeValidator(100n)];
        const { primary, secondary, comet, blocks, trustedCheckpoint } = setupLinearChain(
          10,
          12,
          vals,
          [0, 1, 2]
        );
        const trustedMs = blocks.get(10)!.timestamp * 1000;
        let clockMs = trustedMs + 1000;
        const ingestor = new DepositIngestor(
          store,
          primary,
          {
            chainId: CHAIN_ID,
            settlerAddress: SETTLER,
            contractVersion: "V2_ACTIVE",
            deploymentBlock: 10,
            requireSecondaryEvm: true,
            requireCometBft: true,
            trustingPeriodMs: 60_000, // 60s
            trustedCheckpoint: { ...trustedCheckpoint, trustingPeriodMs: 60_000 }
          },
          { secondaryEvm: secondary, cometClient: comet, nowMs: () => clockMs }
        );
        clockMs = trustedMs + 61_000; // exceed trustingPeriodMs!
        await expect(ingestor.pollOnce()).to.be.rejectedWith(
          FinalityVerificationError,
          /trusted checkpoint #10 expired/
        );
        expect(store.getSyncCursor(CHAIN_ID, SETTLER)!.status).to.equal(
          "FINALITY_UNVERIFIED_DEGRADED"
        );
        store.close();
      }

      // Case B: Skipping 10 -> 13 (beyond maxContiguousBlockScan=1) where vals[0] only has 40/100 power,
      // and trustLevel=1/2 (requires > 50/100 trusted overlap!), AND intermediate heights lack sufficient overlap -> fails!
      {
        const store = new CustodyStore(":memory:");
        const oldValA = makeValidator(40n);
        const oldValB = makeValidator(60n);
        const newValC = makeValidator(80n);
        const newValD = makeValidator(80n);
        // Set 1 (trusted at #10): [oldValA(40), oldValB(60)] -> total 100
        // Set 2 (blocks #11..#13): [oldValA(40), newValC(80), newValD(80)] -> total 200; all 3 sign (200/200 > 2/3 of Set 2),
        // BUT Set 1 overlap is ONLY oldValA = 40/100 = 40% which fails custom trustLevel = 1/2 (>50%) AND even if trustLevel=1/3 on Set 2 without oldValA -> fails!
        // Here we test direct jump 10 -> 13 with maxContiguousBlockScan=1 & #10.next_validators_hash NOT matching Set 2 on adjacent #11.
        const primary = new MockEvmRpc(CHAIN_ID, 13);
        const secondary = new MockEvmRpc(CHAIN_ID, 13);
        const comet = new MockCometClient();
        let prev = ethers.ZeroHash;
        for (let bn = 10; bn <= 13; bn++) {
          const rawBlk = makeBlock(bn, prev);
          const vSet = bn === 10 ? [oldValA, oldValB] : [oldValA, newValC, newValD];
          const sIdx = bn === 10 ? [0, 1] : [0, 1, 2];
          const c = buildCometCommit({
            cosmosChainId: "qorechain-diana",
            block: rawBlk,
            validators: vSet,
            signerIndices: sIdx
          });
          const blk = { ...rawBlk, hash: c.headerHash0x };
          primary.blocks.set(bn, blk);
          secondary.blocks.set(bn, blk);
          comet.commits.set(bn, c.commit);
          comet.validators.set(bn, c.validators);
          prev = blk.hash;
        }
        const c10 = comet.commits.get(10)!;
        const ingestor = new DepositIngestor(
          store,
          primary,
          {
            chainId: CHAIN_ID,
            settlerAddress: SETTLER,
            contractVersion: "V2_ACTIVE",
            deploymentBlock: 10,
            maxContiguousBlockScan: 1, // forces backfill jump 10 -> 13!
            requireSecondaryEvm: true,
            requireCometBft: true,
            trustLevelNumerator: 1,
            trustLevelDenominator: 2, // requires > 50% trusted overlap
            trustedCheckpoint: {
              cosmosChainId: "qorechain-diana",
              trustedHeight: 10,
              trustedBlockHash: primary.blocks.get(10)!.hash,
              trustedValidatorsHash: "0x" + c10.signed_header.header.validators_hash.toLowerCase(),
              signedHeader: c10,
              validators: comet.validators.get(10)!,
              trustLevelNumerator: 1,
              trustLevelDenominator: 2
            }
          },
          {
            secondaryEvm: secondary,
            cometClient: comet,
            nowMs: () => (primary.blocks.get(10)!.timestamp + 30) * 1000
          }
        );
        // 40/100 fails >50% overlap at 13, bisects to 11 (adjacent to 10) where next_validators_hash catches invalid set transition!
        await expect(ingestor.pollOnce()).to.be.rejectedWith(FinalityVerificationError);
        expect(store.getSyncCursor(CHAIN_ID, SETTLER)!.status).to.not.equal("HEALTHY");
        store.close();
      }
    });

    it("rejects commit when 3/4 sign (75% count) with <=2/3 voting power, and accepts 2/4 (>2/3 power)", async () => {
      const vals = [makeValidator(10n), makeValidator(10n), makeValidator(10n), makeValidator(100n)];

      // 30/130 fails
      {
        const store = new CustodyStore(":memory:");
        const { primary, secondary, comet, trustedCheckpoint, anchorNowMs } = setupLinearChain(
          50,
          51,
          vals,
          [0, 1, 2, 3]
        );
        // Corrupt #51 back to only [0,1,2] signing
        const blk51 = primary.blocks.get(51)!;
        const c51 = buildCometCommit({
          cosmosChainId: "qorechain-diana",
          block: blk51,
          validators: vals,
          signerIndices: [0, 1, 2]
        });
        comet.commits.set(51, c51.commit);
        const ingestor = new DepositIngestor(
          store,
          primary,
          {
            chainId: CHAIN_ID,
            settlerAddress: SETTLER,
            contractVersion: "V2_ACTIVE",
            deploymentBlock: 50,
            requireSecondaryEvm: true,
            requireCometBft: true,
            trustedCheckpoint
          },
          { secondaryEvm: secondary, cometClient: comet, nowMs: () => anchorNowMs }
        );
        await expect(ingestor.pollOnce()).to.be.rejectedWith(
          FinalityVerificationError,
          /CometBFT commit quorum failed/
        );
        store.close();
      }

      // 110/130 (2/4 signers) succeeds
      {
        const store = new CustodyStore(":memory:");
        const { primary, secondary, comet, trustedCheckpoint, anchorNowMs } = setupLinearChain(
          50,
          51,
          vals,
          [0, 3]
        );
        const ingestor = new DepositIngestor(
          store,
          primary,
          {
            chainId: CHAIN_ID,
            settlerAddress: SETTLER,
            contractVersion: "V2_ACTIVE",
            deploymentBlock: 50,
            requireSecondaryEvm: true,
            requireCometBft: true,
            trustedCheckpoint
          },
          { secondaryEvm: secondary, cometClient: comet, nowMs: () => anchorNowMs }
        );
        const rep = await ingestor.pollOnce();
        expect(rep.status).to.equal("HEALTHY");
        expect(store.getFinalizedBlock(CHAIN_ID, SETTLER, 51)!.verifiedVotingPower).to.equal("110");
        store.close();
      }
    });

    it("enforces Diana EVM stateRoot == CometBFT app_hash by default and halts on mismatch", async () => {
      const store = new CustodyStore(":memory:");
      const vals = [makeValidator(100n), makeValidator(100n), makeValidator(100n)];
      const { primary, secondary, comet, blocks, trustedCheckpoint, anchorNowMs } =
        setupLinearChain(10, 11, vals, [0, 1, 2]);
      const blk11 = blocks.get(11)!;
      // Preserve cryptographically authentic CometBFT header #11, while reporting a divergent EVM stateRoot
      primary.blocks.set(11, { ...blk11, stateRoot: "0x" + "99".repeat(32) });
      secondary.blocks.set(11, { ...blk11, stateRoot: "0x" + "99".repeat(32) });

      const ingestor = new DepositIngestor(
        store,
        primary,
        {
          chainId: CHAIN_ID,
          settlerAddress: SETTLER,
          contractVersion: "V2_ACTIVE",
          deploymentBlock: 10,
          requireSecondaryEvm: true,
          requireCometBft: true,
          trustedCheckpoint
        },
        { secondaryEvm: secondary, cometClient: comet, nowMs: () => anchorNowMs }
      );

      await expect(ingestor.pollOnce()).to.be.rejectedWith(
        FinalityVerificationError,
        /EVM stateRoot vs CometBFT app_hash mismatch/
      );
      expect(store.getSyncCursor(CHAIN_ID, SETTLER)!.status).to.equal("DEPOSIT_REORG_HALTED");
      store.close();
    });
  });

  describe("3. Complete Historical Deposit Verification Beyond 5 Blocks (Defect #3)", () => {
    it("detects disappearance/reorg of an applied_batch_id!=NULL deposit beyond the 5-block window", async () => {
      const store = new CustodyStore(":memory:");
      const vals = [makeValidator(100n)];
      const { primary, secondary, comet, blocks, trustedCheckpoint, anchorNowMs } =
        setupLinearChain(1, 15, vals, [0]);

      const depTx = ethers.keccak256(ethers.toUtf8Bytes("old-assigned-dep"));
      const blk2 = blocks.get(2)!;
      const log2 = makeDepositLog({
        settlerAddress: SETTLER,
        user: TRADER_A,
        asset: ethers.ZeroAddress,
        amount: ethers.parseEther("42"),
        block: blk2,
        txHash: depTx,
        logIndex: 0
      });
      primary.addDeposit(log2);
      secondary.addDeposit(log2);

      // Set primary tip to #15 (13 blocks AFTER deposit #2 -> strictly outside 5-block window!)
      const ingestor = new DepositIngestor(
        store,
        primary,
        {
          chainId: CHAIN_ID,
          settlerAddress: SETTLER,
          contractVersion: "V2_ACTIVE",
          deploymentBlock: 1,
          historyVerifyWindow: 5,
          approvedFeeVault: FEE_VAULT,
          requireSecondaryEvm: true,
          requireCometBft: true,
          trustedCheckpoint
        },
        { secondaryEvm: secondary, cometClient: comet, nowMs: () => anchorNowMs }
      );
      await ingestor.pollOnce();

      // Simulate batch #1 consuming deposit #2 (applied_batch_id = 1)
      const wallet = ethers.Wallet.createRandom();
      const daPayloadHex = "0x02" + "00".repeat(80);
      const dataHash = ethers.keccak256(daPayloadHex);
      const signedRawTx = await wallet.signTransaction({
        to: SETTLER,
        nonce: 0,
        gasLimit: 200000n,
        gasPrice: 110_000_000_000n,
        chainId: CHAIN_ID,
        data: "0x1234"
      });
      store.prepareBatchSubmission({
        chainId: CHAIN_ID,
        settlerAddress: SETTLER,
        batchId: 1,
        epochId: 1,
        prevBatchCutoffBlock: 0,
        depositCutoffBlock: 10,
        depositCutoffHash: blocks.get(10)!.hash,
        feeVault: FEE_VAULT,
        prevStateRoot: ethers.ZeroHash,
        newStateRoot: ethers.keccak256(ethers.toUtf8Bytes("s1")),
        withdrawalRoot: ethers.ZeroHash,
        dataHash,
        daPayloadHex,
        commitmentHash: ethers.keccak256(ethers.toUtf8Bytes("c1")),
        signatureHex: "0x" + "aa".repeat(32),
        sequencerSender: wallet.address,
        txNonce: 0,
        signedRawTx
      });
      store.markBatchBroadcast(CHAIN_ID, SETTLER, 1);
      store.markBatchMined(CHAIN_ID, SETTLER, 1, 11, blocks.get(11)!.hash);
      store.markBatchFinalized(CHAIN_ID, SETTLER, 1, dataHash);
      const assignedCount = store.bindIngestedDepositsToFinalizedBatch(CHAIN_ID, SETTLER, 1);
      expect(assignedCount).to.equal(1);
      expect(store.getDeposits(CHAIN_ID, SETTLER)[0].appliedBatchId).to.equal(1);

      // Mutate block #2 hash on primary (13 blocks deep, well past 5-block historyVerifyWindow!)
      const reorgBlk2 = makeBlock(2, blocks.get(1)!.hash, "deep-reorg");
      primary.blocks.set(2, reorgBlk2);

      await expect(ingestor.pollOnce()).to.be.rejectedWith(
        FinalityVerificationError,
        /Historical deposit block #2 hash contradiction/
      );
      expect(store.getSyncCursor(CHAIN_ID, SETTLER)!.status).to.equal("DEPOSIT_REORG_HALTED");
      store.close();
    });

    it("detects mutated batch cutoff block hash and distinguishes incomplete RPC getLogs (DEGRADED) from confirmed disappearance (REORG_HALTED)", async () => {
      // Subcase A: Incomplete primary getLogs while receipt & secondary corroborate -> FINALITY_UNVERIFIED_DEGRADED (never REORG_HALTED)
      {
        const store = new CustodyStore(":memory:");
        const vals = [makeValidator(100n)];
        const { primary, secondary, comet, blocks, trustedCheckpoint, anchorNowMs } =
          setupLinearChain(1, 8, vals, [0]);
        const txHash = ethers.keccak256(ethers.toUtf8Bytes("incomplete-log"));
        const depLog = makeDepositLog({
          settlerAddress: SETTLER,
          user: TRADER_A,
          asset: ethers.ZeroAddress,
          amount: ethers.parseEther("7"),
          block: blocks.get(2)!,
          txHash,
          logIndex: 0
        });
        primary.addDeposit(depLog);
        secondary.addDeposit(depLog);

        const ingestor = new DepositIngestor(
          store,
          primary,
          {
            chainId: CHAIN_ID,
            settlerAddress: SETTLER,
            contractVersion: "V2_ACTIVE",
            deploymentBlock: 1,
            requireSecondaryEvm: true,
            requireCometBft: true,
            trustedCheckpoint
          },
          { secondaryEvm: secondary, cometClient: comet, nowMs: () => anchorNowMs }
        );
        await ingestor.pollOnce();

        // Simulate incomplete primary getLogs omitting block #2 while block hash & receipt still agree
        primary.omitLogsAtBlocks.add(2);
        await expect(ingestor.pollOnce()).to.be.rejectedWith(
          FinalityVerificationError,
          /getLogs omitted historical deposit/
        );
        expect(store.getSyncCursor(CHAIN_ID, SETTLER)!.status).to.equal(
          "FINALITY_UNVERIFIED_DEGRADED"
        );
        store.close();
      }

      // Subcase B: Authenticated batch cutoff block hash mutates -> DEPOSIT_REORG_HALTED
      {
        const store = new CustodyStore(":memory:");
        const vals = [makeValidator(100n)];
        const { primary, secondary, comet, blocks, trustedCheckpoint, anchorNowMs } =
          setupLinearChain(1, 10, vals, [0]);
        const ingestor = new DepositIngestor(
          store,
          primary,
          {
            chainId: CHAIN_ID,
            settlerAddress: SETTLER,
            contractVersion: "V2_ACTIVE",
            deploymentBlock: 1,
            approvedFeeVault: FEE_VAULT,
            requireSecondaryEvm: true,
            requireCometBft: true,
            trustedCheckpoint
          },
          { secondaryEvm: secondary, cometClient: comet, nowMs: () => anchorNowMs }
        );
        await ingestor.pollOnce();

        const wallet = ethers.Wallet.createRandom();
        const daPayloadHex = "0x02" + "00".repeat(80);
        const dataHash = ethers.keccak256(daPayloadHex);
        const signedRawTx = await wallet.signTransaction({
          to: SETTLER,
          nonce: 0,
          gasLimit: 200000n,
          gasPrice: 110_000_000_000n,
          chainId: CHAIN_ID,
          data: "0x1234"
        });
        store.prepareBatchSubmission({
          chainId: CHAIN_ID,
          settlerAddress: SETTLER,
          batchId: 1,
          epochId: 1,
          prevBatchCutoffBlock: 0,
          depositCutoffBlock: 3,
          depositCutoffHash: blocks.get(3)!.hash,
          feeVault: FEE_VAULT,
          prevStateRoot: ethers.ZeroHash,
          newStateRoot: ethers.keccak256(ethers.toUtf8Bytes("s1")),
          withdrawalRoot: ethers.ZeroHash,
          dataHash,
          daPayloadHex,
          commitmentHash: ethers.keccak256(ethers.toUtf8Bytes("c1")),
          signatureHex: "0x" + "aa".repeat(32),
          sequencerSender: wallet.address,
          txNonce: 0,
          signedRawTx
        });

        // Mutate cutoff block #3 hash beyond the 5-block tail window (#10 -> tail #6..#10)
        primary.blocks.set(3, makeBlock(3, blocks.get(2)!.hash, "cutoff-reorg"));
        await expect(ingestor.pollOnce()).to.be.rejectedWith(
          FinalityVerificationError,
          /Batch cutoff batch#1 block #3 hash contradiction/
        );
        expect(store.getSyncCursor(CHAIN_ID, SETTLER)!.status).to.equal("DEPOSIT_REORG_HALTED");
        store.close();
      }

      // Subcase C: Deep unassigned deposit (applied_batch_id=NULL) disappears across corroborated RPCs -> DEPOSIT_REORG_HALTED
      {
        const store = new CustodyStore(":memory:");
        const vals = [makeValidator(100n)];
        const { primary, secondary, comet, blocks, trustedCheckpoint, anchorNowMs } =
          setupLinearChain(1, 12, vals, [0]);
        const txHash = ethers.keccak256(ethers.toUtf8Bytes("unassigned-vanish"));
        const depLog = makeDepositLog({
          settlerAddress: SETTLER,
          user: TRADER_A,
          asset: ethers.ZeroAddress,
          amount: ethers.parseEther("9"),
          block: blocks.get(2)!,
          txHash,
          logIndex: 0
        });
        primary.addDeposit(depLog);
        secondary.addDeposit(depLog);

        const ingestor = new DepositIngestor(
          store,
          primary,
          {
            chainId: CHAIN_ID,
            settlerAddress: SETTLER,
            contractVersion: "V2_ACTIVE",
            deploymentBlock: 1,
            historyVerifyWindow: 5,
            requireSecondaryEvm: true,
            requireCometBft: true,
            trustedCheckpoint
          },
          { secondaryEvm: secondary, cometClient: comet, nowMs: () => anchorNowMs }
        );
        await ingestor.pollOnce();
        expect(store.getDeposits(CHAIN_ID, SETTLER)[0].appliedBatchId).to.equal(null);

        // Receipt disappears across both primary and secondary RPCs at #2 (10 blocks deep)
        primary.receipts.set(txHash, null);
        secondary.receipts.set(txHash, null);
        await expect(ingestor.pollOnce()).to.be.rejectedWith(
          FinalityVerificationError,
          /disappeared across corroborated providers/
        );
        expect(store.getSyncCursor(CHAIN_ID, SETTLER)!.status).to.equal("DEPOSIT_REORG_HALTED");
        store.close();
      }
    });

    it("handles legacy database migration, bounded deposit/cutoff sweeps, restarts, mid-sweep insertions, and no double-completion", async () => {
      // A. Existing legacy SQLite database migration (without last_audited_sweep & current_sweep_id)
      const migDir = makeTempDir();
      const legacyDbPath = path.join(migDir, "legacy.sqlite");
      const rawDb = new DatabaseSync(legacyDbPath);
      rawDb.exec(`
        CREATE TABLE protocol_config (chain_id INTEGER, settler_address TEXT, approved_fee_vault TEXT, contract_version TEXT, deployment_block INTEGER, updated_at TEXT, PRIMARY KEY (chain_id, settler_address));
        CREATE TABLE sync_cursor (chain_id INTEGER, settler_address TEXT, contract_version TEXT, deployment_block INTEGER, last_finalized_block INTEGER, last_finalized_hash TEXT, last_batch_id INTEGER, last_batch_cutoff_block INTEGER, last_batch_cutoff_hash TEXT, latest_state_root TEXT, status TEXT, halt_reason TEXT, updated_at TEXT, PRIMARY KEY (chain_id, settler_address));
        CREATE TABLE finalized_blocks (chain_id INTEGER, settler_address TEXT, block_number INTEGER, block_hash TEXT, parent_hash TEXT, block_timestamp INTEGER, comet_height INTEGER, comet_block_hash TEXT, comet_app_hash TEXT, verified_voting_power TEXT, total_voting_power TEXT, verified_at TEXT, PRIMARY KEY (chain_id, settler_address, block_number));
        CREATE TABLE ingested_deposits (chain_id INTEGER, settler_address TEXT, tx_hash TEXT, log_index INTEGER, block_number INTEGER, block_hash TEXT, user_address TEXT, asset_address TEXT, amount_wei TEXT, applied_batch_id INTEGER, ingested_at TEXT, PRIMARY KEY (chain_id, settler_address, tx_hash, log_index));
        CREATE TABLE ledger_balances (chain_id INTEGER, settler_address TEXT, account_kind TEXT, account_address TEXT, asset_address TEXT, balance_wei TEXT, updated_at TEXT, PRIMARY KEY (chain_id, settler_address, account_kind, account_address, asset_address));
        CREATE TABLE consumed_nonces (chain_id INTEGER, settler_address TEXT, trader_address TEXT, order_nonce TEXT, batch_id INTEGER, consumed_at TEXT, PRIMARY KEY (chain_id, settler_address, trader_address, order_nonce));
        CREATE TABLE batch_submissions (chain_id INTEGER, settler_address TEXT, batch_id INTEGER, epoch_id INTEGER, prev_batch_cutoff_block INTEGER, deposit_cutoff_block INTEGER, deposit_cutoff_hash TEXT, fee_vault TEXT, prev_state_root TEXT, new_state_root TEXT, withdrawal_root TEXT, data_hash TEXT, da_payload_hex TEXT, commitment_hash TEXT, signature_hex TEXT, lifecycle_state TEXT, sequencer_sender TEXT, tx_nonce INTEGER, signed_raw_tx TEXT, tx_hash TEXT, mined_block_number INTEGER, mined_block_hash TEXT, finalized_block_number INTEGER, finalized_block_hash TEXT, failure_reason TEXT, created_at TEXT, updated_at TEXT, PRIMARY KEY (chain_id, settler_address, batch_id));
        CREATE TABLE withdrawal_leaves (chain_id INTEGER, settler_address TEXT, batch_id INTEGER, withdrawal_index INTEGER, leaf_hash TEXT, recipient TEXT, asset_address TEXT, amount_wei TEXT, status TEXT, executed_tx_hash TEXT, executed_block INTEGER, PRIMARY KEY (chain_id, settler_address, batch_id, withdrawal_index));
        CREATE TABLE reconciliation_snapshots (id INTEGER PRIMARY KEY AUTOINCREMENT, chain_id INTEGER, settler_address TEXT, at_block_number INTEGER, at_batch_id INTEGER, asset_address TEXT, vault_balance_v TEXT, user_liabilities_u TEXT, fee_vault_f TEXT, pending_withdrawals_w TEXT, sequencer_bond_b TEXT, l1_reported_liability TEXT, passed INTEGER, details TEXT, created_at TEXT);
        CREATE TABLE halt_events (id INTEGER PRIMARY KEY AUTOINCREMENT, chain_id INTEGER, settler_address TEXT, status TEXT, reason TEXT, expected_hash TEXT, observed_hash TEXT, at_block_number INTEGER, created_at TEXT);
        CREATE TABLE historical_audit_state (chain_id INTEGER, settler_address TEXT, last_deposit_block INTEGER, last_deposit_tx_hash TEXT, last_deposit_log_index INTEGER, completed_sweeps INTEGER, last_audit_at TEXT, PRIMARY KEY (chain_id, settler_address));
      `);
      const legBlk = makeBlock(5, ethers.ZeroHash);
      const legTx = ethers.keccak256(ethers.toUtf8Bytes("legacy-dep"));
      const nowIso = new Date().toISOString();
      rawDb.prepare(`INSERT INTO protocol_config VALUES (?, ?, NULL, 'V2_ACTIVE', 1, ?)`).run(CHAIN_ID, SETTLER, nowIso);
      rawDb.prepare(`INSERT INTO sync_cursor VALUES (?, ?, 'V2_ACTIVE', 1, 5, ?, 0, 0, ?, ?, 'HEALTHY', NULL, ?)`).run(CHAIN_ID, SETTLER, legBlk.hash, ethers.ZeroHash, ethers.ZeroHash, nowIso);
      rawDb.prepare(`INSERT INTO finalized_blocks VALUES (?, ?, 5, ?, ?, ?, NULL, NULL, NULL, NULL, NULL, ?)`).run(CHAIN_ID, SETTLER, legBlk.hash, legBlk.parentHash, legBlk.timestamp, nowIso);
      rawDb.prepare(`INSERT INTO ingested_deposits VALUES (?, ?, ?, 0, 5, ?, ?, ?, '1000000000000000000', NULL, ?)`).run(CHAIN_ID, SETTLER, legTx, legBlk.hash, TRADER_A, ethers.ZeroAddress, nowIso);
      rawDb.prepare(`INSERT INTO historical_audit_state VALUES (?, ?, 5, ?, 0, 2, ?)`).run(CHAIN_ID, SETTLER, legTx, nowIso);
      rawDb.close();

      // Reopen with CustodyStore -> idempotently migrates and marks pre-existing rows unaudited under sweep 3
      const migratedStore = new CustodyStore(legacyDbPath);
      const migCounts = migratedStore.getHistoricalAuditPendingCounts(CHAIN_ID, SETTLER);
      expect(migCounts.currentSweepId).to.equal(3);
      expect(migCounts.completedSweeps).to.equal(2);
      expect(migCounts.outstandingDeposits).to.equal(1);
      expect(migratedStore.getDeposits(CHAIN_ID, SETTLER)).to.have.lengthOf(1);
      migratedStore.close();

      // B. Multi-slice bounded deposits + cutoffs + restart + mid-sweep insertion + failed RPC + idempotency
      const dbPath = makeTempDbPath();
      const vals = [makeValidator(100n)];
      const { primary, secondary, comet, blocks, trustedCheckpoint, anchorNowMs } =
        setupLinearChain(1, 14, vals, [0]);

      // Add 5 initial deposits in blocks #2..#6 (note reversed logIndex ordering on block #2 for tie-break check)
      const tx2b = ethers.keccak256(ethers.toUtf8Bytes("sweep-tx-2b"));
      const tx2a = ethers.keccak256(ethers.toUtf8Bytes("sweep-tx-2a"));
      for (const l of [
        makeDepositLog({ settlerAddress: SETTLER, user: TRADER_A, asset: ethers.ZeroAddress, amount: ethers.parseEther("1"), block: blocks.get(2)!, txHash: tx2b, logIndex: 0 }),
        makeDepositLog({ settlerAddress: SETTLER, user: TRADER_B, asset: ethers.ZeroAddress, amount: ethers.parseEther("2"), block: blocks.get(2)!, txHash: tx2a, logIndex: 1 }),
        makeDepositLog({ settlerAddress: SETTLER, user: TRADER_A, asset: ethers.ZeroAddress, amount: ethers.parseEther("3"), block: blocks.get(3)!, txHash: ethers.keccak256(ethers.toUtf8Bytes("sweep-tx-3")), logIndex: 0 }),
        makeDepositLog({ settlerAddress: SETTLER, user: TRADER_A, asset: ethers.ZeroAddress, amount: ethers.parseEther("4"), block: blocks.get(4)!, txHash: ethers.keccak256(ethers.toUtf8Bytes("sweep-tx-4")), logIndex: 0 }),
        makeDepositLog({ settlerAddress: SETTLER, user: TRADER_A, asset: ethers.ZeroAddress, amount: ethers.parseEther("5"), block: blocks.get(5)!, txHash: ethers.keccak256(ethers.toUtf8Bytes("sweep-tx-5")), logIndex: 0 })
      ]) {
        primary.addDeposit(l);
        secondary.addDeposit(l);
      }

      primary.finalizedBlockNumber = 6;
      secondary.finalizedBlockNumber = 6;

      let store1 = new CustodyStore(dbPath);
      const makeIngestor = (st: CustodyStore) =>
        new DepositIngestor(
          st,
          primary,
          {
            chainId: CHAIN_ID,
            settlerAddress: SETTLER,
            contractVersion: "V2_ACTIVE",
            deploymentBlock: 1,
            approvedFeeVault: FEE_VAULT,
            historicalAuditBatchSize: 2,
            historicalAuditCutoffBatchSize: 2,
            requireSecondaryEvm: true,
            requireCometBft: true,
            trustedCheckpoint
          },
          { secondaryEvm: secondary, cometClient: comet, nowMs: () => anchorNowMs }
        );

      let ingestor = makeIngestor(store1);

      // Poll 1: ingests 5 deposits -> must return PARTIAL_AUDIT_PENDING with exact outstanding=5!
      const p1 = await ingestor.pollOnce();
      expect(p1.status).to.equal("PARTIAL_AUDIT_PENDING");
      expect(p1.insertedDeposits).to.equal(5);
      expect(p1.outstandingHistoricalDeposits).to.equal(5);
      expect(p1.completedAuditSweeps).to.equal(0);

      // Add 4 eligible batch cutoffs (batch 1..4) plus 1 FAILED_REVERTED batch (batch 5, excluded)
      const wallet = ethers.Wallet.createRandom();
      const daPayloadHex = "0x02" + "00".repeat(80);
      const dataHash = ethers.keccak256(daPayloadHex);
      const signedRawTx = await wallet.signTransaction({
        to: SETTLER, nonce: 1, gasLimit: 200000n, gasPrice: 110_000_000_000n, chainId: CHAIN_ID, data: "0x1234"
      });
      for (let bid = 1; bid <= 5; bid++) {
        store1.prepareBatchSubmission({
          chainId: CHAIN_ID, settlerAddress: SETTLER, batchId: bid, epochId: bid,
          prevBatchCutoffBlock: bid - 1, depositCutoffBlock: bid + 1, depositCutoffHash: blocks.get(bid + 1)!.hash,
          feeVault: FEE_VAULT, prevStateRoot: ethers.ZeroHash,
          newStateRoot: ethers.keccak256(ethers.toUtf8Bytes(`sr-${bid}`)), withdrawalRoot: ethers.ZeroHash,
          dataHash, daPayloadHex, commitmentHash: ethers.keccak256(ethers.toUtf8Bytes(`cm-${bid}`)),
          signatureHex: "0x" + "aa".repeat(32), sequencerSender: wallet.address, txNonce: bid, signedRawTx
        });
      }
      store1.markBatchReverted(CHAIN_ID, SETTLER, 5, "gas");

      const beforeP2 = ingestor.getHistoricalAuditPendingCounts();
      expect(beforeP2.outstandingDeposits).to.equal(5);
      expect(beforeP2.outstandingCutoffs).to.equal(4);

      // Poll 2 (no new finalized blocks): audits 2 deposits (ordered block, logIndex, txHash -> tx2b then tx2a!) + 2 cutoffs
      const p2 = await ingestor.pollOnce();
      expect(p2.status).to.equal("PARTIAL_AUDIT_PENDING");
      expect(p2.auditedHistoricalDeposits).to.equal(2);
      expect(p2.auditedBatchCutoffs).to.equal(2);
      expect(p2.outstandingHistoricalDeposits).to.equal(3);
      expect(p2.outstandingHistoricalCutoffs).to.equal(2);
      expect(p2.completedAuditSweeps).to.equal(0);

      // Simulate restart during incomplete sweep + insert a new finalized deposit (#7) while sweep is active
      store1.close();
      const dep7 = makeDepositLog({
        settlerAddress: SETTLER, user: TRADER_B, asset: ethers.ZeroAddress,
        amount: ethers.parseEther("6"), block: blocks.get(7)!,
        txHash: ethers.keccak256(ethers.toUtf8Bytes("sweep-tx-7")), logIndex: 0
      });
      primary.addDeposit(dep7);
      secondary.addDeposit(dep7);
      primary.finalizedBlockNumber = 7;
      secondary.finalizedBlockNumber = 7;

      const store2 = new CustodyStore(dbPath);
      try {
        ingestor = makeIngestor(store2);
        const restartedCounts = ingestor.getHistoricalAuditPendingCounts();
        expect(restartedCounts.outstandingDeposits).to.equal(3);
        expect(restartedCounts.outstandingCutoffs).to.equal(2);

        // Failed RPC verification leaves remaining counts unchanged and does NOT advance sweep state
        primary.omitLogsAtBlocks.add(3); // block #3 belongs to slice #2 -> triggers DEGRADED before marking slice!
        await expect(ingestor.pollOnce()).to.be.rejectedWith(FinalityVerificationError, /getLogs omitted/);
        expect(store2.getSyncCursor(CHAIN_ID, SETTLER)!.status).to.equal("FINALITY_UNVERIFIED_DEGRADED");
        expect(ingestor.getHistoricalAuditPendingCounts().outstandingDeposits).to.equal(3);
        expect(ingestor.getHistoricalAuditPendingCounts().outstandingCutoffs).to.equal(2);

        primary.omitLogsAtBlocks.delete(3);
        store2.clearHalt(CHAIN_ID, SETTLER);

        // Poll 3: audits deposits 3 & 4 + cutoffs 3 & 4, AND ingests newly discovered deposit #7 (so 1 + 1 = 2 left!)
        const p3 = await ingestor.pollOnce();
        expect(p3.status).to.equal("PARTIAL_AUDIT_PENDING");
        expect(p3.auditedHistoricalDeposits).to.equal(2);
        expect(p3.auditedBatchCutoffs).to.equal(2);
        expect(p3.insertedDeposits).to.equal(1);
        expect(p3.outstandingHistoricalDeposits).to.equal(2); // dep5 + newly inserted dep7!
        expect(p3.outstandingHistoricalCutoffs).to.equal(0);

        // Cannot start next sweep while 2 deposits remain unaudited
        expect(() => ingestor.startNextHistoricalAuditSweep()).to.throw(
          CustodyInvariantError,
          /still has .* unaudited/
        );

        // Poll 4 (no new blocks, finishes remaining 2 deposits): transitions PARTIAL_AUDIT_PENDING -> HEALTHY!
        const p4 = await ingestor.pollOnce();
        expect(p4.status).to.equal("HEALTHY");
        expect(p4.auditedHistoricalDeposits).to.equal(2);
        expect(p4.totalOutstandingHistoricalAudit).to.equal(0);
        expect(p4.completedAuditSweeps).to.equal(1);

        // Poll 5 (no new blocks, nothing left to audit): distinct NO_NEW_FINALIZED_BLOCKS status
        const p5 = await ingestor.pollOnce();
        expect(p5.status).to.equal("NO_NEW_FINALIZED_BLOCKS");
        expect(p5.totalOutstandingHistoricalAudit).to.equal(0);

        // No double-completion if markHistoricalAuditSliceCompleted called again on same sweepId=1
        const idemCounts = store2.markHistoricalAuditSliceCompleted({
          chainId: CHAIN_ID,
          settlerAddress: SETTLER,
          sweepId: 1,
          verifiedDeposits: [{ blockNumber: 2, txHash: tx2a, logIndex: 1 }],
          verifiedCutoffBatchIds: [1]
        });
        expect(idemCounts.completedSweeps).to.equal(1);

        // Newly inserted record immediately AFTER a completed sweep turns status back to PARTIAL_AUDIT_PENDING
        const dep8 = makeDepositLog({
          settlerAddress: SETTLER, user: TRADER_A, asset: ethers.ZeroAddress,
          amount: ethers.parseEther("8"), block: blocks.get(8)!,
          txHash: ethers.keccak256(ethers.toUtf8Bytes("sweep-tx-8")), logIndex: 0
        });
        primary.addDeposit(dep8);
        secondary.addDeposit(dep8);
        primary.finalizedBlockNumber = 8;
        secondary.finalizedBlockNumber = 8;

        const p6 = await ingestor.pollOnce();
        expect(p6.status).to.equal("PARTIAL_AUDIT_PENDING");
        expect(p6.outstandingHistoricalDeposits).to.equal(1);

        const p7 = await ingestor.pollOnce();
        expect(p7.status).to.equal("HEALTHY");
        expect(p7.totalOutstandingHistoricalAudit).to.equal(0);
        expect(p7.completedAuditSweeps).to.equal(1);
      } finally {
        store2.close();
      }
    });

    it("enforces CometBFT clock drift limits (within, exact boundary, beyond, initial checkpoint, bisection) and fail-closed defaults", async () => {
      const vals = [makeValidator(100n), makeValidator(100n), makeValidator(100n)];

      // 1. Fail-closed requireCometBft defaults & explicit test-only bypass check
      {
        const s = new CustodyStore(":memory:");
        const p = new MockEvmRpc(CHAIN_ID, 1);
        expect(
          () =>
            new DepositIngestor(s, p, {
              chainId: CHAIN_ID,
              settlerAddress: SETTLER,
              contractVersion: "V2_ACTIVE",
              deploymentBlock: 1
            })
        ).to.throw(CustodyInvariantError, /CometBFT client is required/);

        expect(
          () =>
            new DepositIngestor(s, p, {
              chainId: CHAIN_ID,
              settlerAddress: SETTLER,
              contractVersion: "V2_ACTIVE",
              deploymentBlock: 1,
              requireCometBft: false
            })
        ).to.throw(CustodyInvariantError, /insecureTestOnlyDisableCometBft/);
        s.close();
      }

      // 2. Clock drift boundary checks: within drift accepted, exact (now + 10_000ms) accepted, (now + 10_001ms) rejected
      {
        const store = new CustodyStore(":memory:");
        try {
          const { primary, secondary, comet, trustedCheckpoint } = setupLinearChain(
            10,
            13,
            vals,
            [0, 1, 2]
          );
          const b11HeaderMs = parseCometTimestampMs(
            comet.commits.get(11)!.signed_header.header.time
          ).epochMs;
          const b12HeaderMs = parseCometTimestampMs(
            comet.commits.get(12)!.signed_header.header.time
          ).epochMs;
          const b13HeaderMs = parseCometTimestampMs(
            comet.commits.get(13)!.signed_header.header.time
          ).epochMs;

          // Within drift for block #11 (+5_000ms <= 10_000ms)
          let localNowMs = b11HeaderMs - 5_000;
          primary.finalizedBlockNumber = 11;
          secondary.finalizedBlockNumber = 11;

          const ingestor = new DepositIngestor(
            store,
            primary,
            {
              chainId: CHAIN_ID,
              settlerAddress: SETTLER,
              contractVersion: "V2_ACTIVE",
              deploymentBlock: 10,
              requireSecondaryEvm: true,
              trustedCheckpoint
            },
            { secondaryEvm: secondary, cometClient: comet, nowMs: () => localNowMs }
          );
          const okWithinRep = await ingestor.pollOnce();
          expect(okWithinRep.lastFinalizedBlock).to.equal(11);

          // Exact boundary for block #12: nowMs = b12HeaderMs - 10_000 -> timeMs === nowMs + DEFAULT_MAX_CLOCK_DRIFT_MS
          localNowMs = b12HeaderMs - DEFAULT_MAX_CLOCK_DRIFT_MS;
          primary.finalizedBlockNumber = 12;
          secondary.finalizedBlockNumber = 12;
          const okExactRep = await ingestor.pollOnce();
          expect(okExactRep.lastFinalizedBlock).to.equal(12);

          // Beyond boundary for block #13 by 1ms: nowMs = b13HeaderMs - 10_001 -> must halt cleanly!
          localNowMs = b13HeaderMs - DEFAULT_MAX_CLOCK_DRIFT_MS - 1;
          primary.finalizedBlockNumber = 13;
          secondary.finalizedBlockNumber = 13;

          await expect(ingestor.pollOnce()).to.be.rejectedWith(
            FinalityVerificationError,
            /exceeds local clock drift allowance/
          );
          expect(store.getSyncCursor(CHAIN_ID, SETTLER)!.status).to.equal(
            "FINALITY_UNVERIFIED_DEGRADED"
          );
          // Checkpoint and cursor must not advance past #12
          expect(store.getSyncCursor(CHAIN_ID, SETTLER)!.lastFinalizedBlock).to.equal(12);
          expect(store.getTrustedCheckpoint(CHAIN_ID, SETTLER)!.trustedHeight).to.equal(12);
        } finally {
          store.close();
        }
      }

      // 3. Reject initial pinned checkpoint if timestamp > nowMs + maxClockDriftMs
      {
        const store = new CustodyStore(":memory:");
        try {
          const { primary, secondary, comet, trustedCheckpoint } = setupLinearChain(
            10,
            10,
            vals,
            [0, 1, 2]
          );
          const b10HeaderMs = parseCometTimestampMs(
            comet.commits.get(10)!.signed_header.header.time
          ).epochMs;
          const tooEarlyNowMs = b10HeaderMs - DEFAULT_MAX_CLOCK_DRIFT_MS - 1;
          expect(
            () =>
              new DepositIngestor(
                store,
                primary,
                {
                  chainId: CHAIN_ID,
                  settlerAddress: SETTLER,
                  contractVersion: "V2_ACTIVE",
                  deploymentBlock: 10,
                  requireSecondaryEvm: true,
                  trustedCheckpoint
                },
                { secondaryEvm: secondary, cometClient: comet, nowMs: () => tooEarlyNowMs }
              )
          ).to.throw(FinalityVerificationError, /exceeds local clock drift allowance/);
        } finally {
          store.close();
        }
      }

      // 4. Reject future-dated intermediate header encountered during midpoint bisection
      {
        const store = new CustodyStore(":memory:");
        const setA = [makeValidator(100n), makeValidator(100n), makeValidator(100n)];
        const setB = [makeValidator(100n), makeValidator(100n), makeValidator(100n)];
        const primary = new MockEvmRpc(CHAIN_ID, 14);
        const secondary = new MockEvmRpc(CHAIN_ID, 14);
        const comet = new MockCometClient();
        const baseTs = 1795550000;
        let prev = ethers.ZeroHash;

        // #10 (setA) -> #12 (mid, setB, timestamp + 60s FUTURE!) -> #14 (target, setB, within drift? Wait: monotonic rule means #14 >= #12, OR #14 has normal ts if #12 is > now+drift and #14 checked first!)
        // Wait: target #14 is checked first (timestamp <= now + 10_000). Let #12 have timestamp just under #14? No, if #14 is within drift and #12 is BEFORE #14 in block order, #12 cannot be > #14 AND <= now+drift simultaneously unless #14 is checked at time T, or #12 is ahead of local clock when #14 also wasn't? Wait: if #12 is future-dated (+20s) and #14 has normal ts (+3s), bisection catches #12's clock drift BEFORE reaching monotonic check!
        for (let bn = 10; bn <= 14; bn++) {
          const ts = bn === 12 ? baseTs + 60 : baseTs + bn;
          const rawBlk: EvmBlockHeader = {
            number: bn,
            hash: ethers.ZeroHash,
            parentHash: prev,
            timestamp: ts,
            stateRoot: ethers.keccak256(ethers.toUtf8Bytes(`bisect-sr-${bn}`))
          };
          const vSet = bn === 10 ? setA : setB;
          const c = buildCometCommit({
            cosmosChainId: "qorechain-diana",
            block: rawBlk,
            validators: vSet,
            nextValidators: setB,
            signerIndices: [0, 1, 2]
          });
          const blk = { ...rawBlk, hash: c.headerHash0x };
          primary.blocks.set(bn, blk);
          secondary.blocks.set(bn, blk);
          comet.commits.set(bn, c.commit);
          comet.validators.set(bn, c.validators);
          prev = blk.hash;
        }
        const c10 = comet.commits.get(10)!;
        const localNowMs = (baseTs + 14) * 1000; // #14 is exact local time (0s drift), #12 is +46s in future!

        const ingestor = new DepositIngestor(
          store,
          primary,
          {
            chainId: CHAIN_ID,
            settlerAddress: SETTLER,
            contractVersion: "V2_ACTIVE",
            deploymentBlock: 10,
            maxContiguousBlockScan: 1, // forces skipping 10 -> 14 -> overlap fails -> bisects to #12!
            maxClockDriftMs: DEFAULT_MAX_CLOCK_DRIFT_MS,
            requireSecondaryEvm: true,
            trustedCheckpoint: {
              cosmosChainId: "qorechain-diana",
              trustedHeight: 10,
              trustedBlockHash: primary.blocks.get(10)!.hash,
              trustedValidatorsHash: "0x" + c10.signed_header.header.validators_hash.toLowerCase(),
              signedHeader: c10,
              validators: comet.validators.get(10)!
            }
          },
          { secondaryEvm: secondary, cometClient: comet, nowMs: () => localNowMs }
        );

        await expect(ingestor.pollOnce()).to.be.rejectedWith(
          FinalityVerificationError,
          /header #12 timestamp .* exceeds local clock drift allowance/
        );
        expect(store.getTrustedCheckpoint(CHAIN_ID, SETTLER)!.trustedHeight).to.equal(10);
        expect(store.getSyncCursor(CHAIN_ID, SETTLER)!.lastFinalizedBlock).to.equal(9);
        store.close();
      }
    });
  });

  describe("4. Explicit OS Child-Process SIGKILL SQLite WAL Crash Recovery Tests", () => {
    it("rolls back uncommitted transaction atomically when child receives SIGKILL mid-transaction", async () => {
      const dir = makeTempDir();
      const dbPath = path.join(dir, "sigkill-uncommitted.sqlite");
      const custodyStoreImportPath = path.resolve(__dirname, "../../sequencer/custodyStore.ts").replace(/\\/g, "/");

      // Pre-initialize scope at block 9
      const initStore = new CustodyStore(dbPath);
      initStore.initializeScope({
        chainId: CHAIN_ID,
        settlerAddress: SETTLER,
        contractVersion: "V2_ACTIVE",
        deploymentBlock: 10,
        deploymentBlockHash: ethers.ZeroHash
      });
      initStore.close();

      const workerPath = path.join(dir, "child-uncommitted.ts");
      const blk10 = makeBlock(10, ethers.ZeroHash);
      const depTx = ethers.keccak256(ethers.toUtf8Bytes("sigkill-tx"));
      fs.writeFileSync(
        workerPath,
        `
        import { CustodyStore } from "${custodyStoreImportPath}";
        const store = new CustodyStore(${JSON.stringify(dbPath)});
        store.beginUncommittedDepositTxForCrashTest({
          chainId: ${CHAIN_ID},
          settlerAddress: ${JSON.stringify(SETTLER)},
          block: {
            blockNumber: 10,
            blockHash: ${JSON.stringify(blk10.hash)},
            parentHash: ${JSON.stringify(blk10.parentHash)},
            blockTimestamp: ${blk10.timestamp},
            cometHeight: null,
            cometBlockHash: null,
            cometAppHash: null,
            verifiedVotingPower: null,
            totalVotingPower: null
          },
          deposit: {
            chainId: ${CHAIN_ID},
            settlerAddress: ${JSON.stringify(SETTLER)},
            txHash: ${JSON.stringify(depTx)},
            logIndex: 0,
            blockNumber: 10,
            blockHash: ${JSON.stringify(blk10.hash)},
            userAddress: ${JSON.stringify(TRADER_A)},
            assetAddress: ${JSON.stringify(ethers.ZeroAddress)},
            amountWei: "1000000000000000000"
          }
        });
        process.send?.("PENDING_UNCOMMITTED");
        setInterval(() => {}, 60000);
        `,
        "utf8"
      );

      const child = spawn(
        process.execPath,
        ["-r", "ts-node/register/transpile-only", workerPath],
        { stdio: ["ignore", "pipe", "pipe", "ipc"] }
      );

      await new Promise<void>((resolve, reject) => {
        let settled = false;
        child.on("message", (msg) => {
          if (msg === "PENDING_UNCOMMITTED") {
            child.kill("SIGKILL");
          }
        });
        child.on("error", (err) => {
          if (!settled) { settled = true; reject(err); }
        });
        child.on("exit", (code, signal) => {
          if (!settled) {
            settled = true;
            // On Windows, child.kill('SIGKILL') terminates the child immediately (signal SIGKILL or null non-zero exit)
            if (code === 0) reject(new Error("Expected abrupt termination, got exit 0"));
            else resolve();
          }
          void signal;
        });
      });

      const reopened = new CustodyStore(dbPath);
      const cursor = reopened.getSyncCursor(CHAIN_ID, SETTLER)!;
      expect(cursor.lastFinalizedBlock).to.equal(9);
      expect(reopened.getDeposits(CHAIN_ID, SETTLER)).to.have.lengthOf(0);
      expect(reopened.getFinalizedBlock(CHAIN_ID, SETTLER, 10)).to.equal(null);
      reopened.close();
    });

    it("preserves committed deposit and cursor across immediate SIGKILL and prevents duplication on replay", async () => {
      const dir = makeTempDir();
      const dbPath = path.join(dir, "sigkill-committed.sqlite");
      const custodyStoreImportPath = path.resolve(__dirname, "../../sequencer/custodyStore.ts").replace(/\\/g, "/");

      const initStore = new CustodyStore(dbPath);
      initStore.initializeScope({
        chainId: CHAIN_ID,
        settlerAddress: SETTLER,
        contractVersion: "V2_ACTIVE",
        deploymentBlock: 10,
        deploymentBlockHash: ethers.ZeroHash
      });
      initStore.close();

      const workerPath = path.join(dir, "child-committed.ts");
      const blk10 = makeBlock(10, ethers.ZeroHash);
      const depTx = ethers.keccak256(ethers.toUtf8Bytes("sigkill-committed-tx"));
      fs.writeFileSync(
        workerPath,
        `
        import { CustodyStore } from "${custodyStoreImportPath}";
        const store = new CustodyStore(${JSON.stringify(dbPath)});
        store.commitFinalizedSyncBatch({
          chainId: ${CHAIN_ID},
          settlerAddress: ${JSON.stringify(SETTLER)},
          blocks: [{
            blockNumber: 10,
            blockHash: ${JSON.stringify(blk10.hash)},
            parentHash: ${JSON.stringify(blk10.parentHash)},
            blockTimestamp: ${blk10.timestamp},
            cometHeight: null,
            cometBlockHash: null,
            cometAppHash: null,
            verifiedVotingPower: null,
            totalVotingPower: null
          }],
          deposits: [{
            chainId: ${CHAIN_ID},
            settlerAddress: ${JSON.stringify(SETTLER)},
            txHash: ${JSON.stringify(depTx)},
            logIndex: 0,
            blockNumber: 10,
            blockHash: ${JSON.stringify(blk10.hash)},
            userAddress: ${JSON.stringify(TRADER_A)},
            assetAddress: ${JSON.stringify(ethers.ZeroAddress)},
            amountWei: "25000000000000000000"
          }],
          targetLastFinalizedBlock: 10,
          targetLastFinalizedHash: ${JSON.stringify(blk10.hash)}
        });
        process.send?.("COMMITTED_OK");
        setInterval(() => {}, 60000);
        `,
        "utf8"
      );

      const child = spawn(
        process.execPath,
        ["-r", "ts-node/register/transpile-only", workerPath],
        { stdio: ["ignore", "pipe", "pipe", "ipc"] }
      );

      await new Promise<void>((resolve, reject) => {
        let settled = false;
        child.on("message", (msg) => {
          if (msg === "COMMITTED_OK") {
            child.kill("SIGKILL");
          }
        });
        child.on("error", (err) => {
          if (!settled) { settled = true; reject(err); }
        });
        child.on("exit", () => {
          if (!settled) { settled = true; resolve(); }
        });
      });

      const reopened = new CustodyStore(dbPath);
      expect(reopened.getSyncCursor(CHAIN_ID, SETTLER)!.lastFinalizedBlock).to.equal(10);
      const savedDeps = reopened.getDeposits(CHAIN_ID, SETTLER);
      expect(savedDeps).to.have.lengthOf(1);
      expect(savedDeps[0].amountWei).to.equal("25000000000000000000");
      expect(savedDeps[0].appliedBatchId).to.equal(null);

      // Replaying same event does not duplicate
      const replay = reopened.commitFinalizedSyncBatch({
        chainId: CHAIN_ID,
        settlerAddress: SETTLER,
        blocks: [],
        deposits: [
          {
            chainId: CHAIN_ID,
            settlerAddress: SETTLER,
            txHash: depTx,
            logIndex: 0,
            blockNumber: 10,
            blockHash: blk10.hash,
            userAddress: TRADER_A,
            assetAddress: ethers.ZeroAddress,
            amountWei: "25000000000000000000"
          }
        ],
        targetLastFinalizedBlock: 10,
        targetLastFinalizedHash: blk10.hash
      });
      expect(replay.insertedCount).to.equal(0);
      expect(replay.deduplicatedCount).to.equal(1);
      expect(reopened.getDeposits(CHAIN_ID, SETTLER)).to.have.lengthOf(1);
      reopened.close();
    });
  });

  describe("5. Chunking, Duplicate Delivery, Secondary RPC Disagreement, Batch Lifecycle & Scoping", () => {
    it("chunks >10k scans <= 9,000 blocks and dedups overlapping deliveries across restarts", async () => {
      const dbPath = makeTempDbPath();
      const bigPrimary = new MockEvmRpc(CHAIN_ID, 19500);
      let parent = ethers.ZeroHash;
      for (let bn = 1; bn <= 19500; bn++) {
        const blk = makeBlock(bn, parent);
        bigPrimary.blocks.set(bn, blk);
        parent = blk.hash;
      }
      const depLog = makeDepositLog({
        settlerAddress: SETTLER,
        user: TRADER_A,
        asset: ethers.ZeroAddress,
        amount: ethers.parseEther("10"),
        block: bigPrimary.blocks.get(18500)!,
        txHash: ethers.keccak256(ethers.toUtf8Bytes("big-scan-tx")),
        logIndex: 0
      });
      bigPrimary.addDeposit(depLog);

      const store1 = new CustodyStore(dbPath);
      try {
        const ingestor1 = new DepositIngestor(store1, bigPrimary, {
          chainId: CHAIN_ID,
          settlerAddress: SETTLER,
          contractVersion: "V2_ACTIVE",
          deploymentBlock: 1,
          requireSecondaryEvm: false,
          insecureTestOnlyDisableCometBft: true
        });

        const rep = await ingestor1.pollOnce();
        expect(rep.insertedDeposits).to.equal(1);
        expect(rep.status).to.equal("PARTIAL_AUDIT_PENDING");
        expect(rep.outstandingHistoricalDeposits).to.equal(1);
        expect(bigPrimary.recordedLogRanges).to.deep.equal([
          { fromBlock: 1, toBlock: 9000 },
          { fromBlock: 9001, toBlock: 18000 },
          { fromBlock: 18001, toBlock: 19500 }
        ]);
        for (const r of bigPrimary.recordedLogRanges) {
          expect(r.toBlock - r.fromBlock + 1).to.be.lessThanOrEqual(MAX_DIANA_LOG_RANGE);
        }

        const repVerified = await ingestor1.pollOnce();
        expect(repVerified.status).to.equal("HEALTHY");
        expect(repVerified.totalOutstandingHistoricalAudit).to.equal(0);
      } finally {
        store1.close();
      }

      // Close, reopen, duplicate commit -> 0 inserted, 1 deduplicated
      const store2 = new CustodyStore(dbPath);
      try {
        const dedup = store2.commitFinalizedSyncBatch({
          chainId: CHAIN_ID,
          settlerAddress: SETTLER,
          blocks: [],
          deposits: [
            {
              chainId: CHAIN_ID,
              settlerAddress: SETTLER,
              txHash: depLog.transactionHash,
              logIndex: 0,
              blockNumber: 18500,
              blockHash: bigPrimary.blocks.get(18500)!.hash,
              userAddress: TRADER_A,
              assetAddress: ethers.ZeroAddress,
              amountWei: ethers.parseEther("10").toString()
            }
          ],
          targetLastFinalizedBlock: 19500,
          targetLastFinalizedHash: bigPrimary.blocks.get(19500)!.hash
        });
        expect(dedup.insertedCount).to.equal(0);
        expect(dedup.deduplicatedCount).to.equal(1);
        expect(store2.getScopedLedgerBalances(CHAIN_ID, SETTLER)).to.have.lengthOf(0);
      } finally {
        store2.close();
      }
    });

    it("halts on secondary RPC disagreement and enforces batch recovery + collision/decimal invariants", async () => {
      const store = new CustodyStore(":memory:");
      const vals = [makeValidator(100n)];
      const { primary, secondary, comet, blocks, trustedCheckpoint, anchorNowMs } =
        setupLinearChain(10, 12, vals, [0]);
      secondary.blocks.set(11, makeBlock(11, blocks.get(10)!.hash, "fork"));

      const ingestor = new DepositIngestor(
        store,
        primary,
        {
          chainId: CHAIN_ID,
          settlerAddress: SETTLER,
          contractVersion: "V2_ACTIVE",
          deploymentBlock: 10,
          requireSecondaryEvm: true,
          requireCometBft: true,
          trustedCheckpoint
        },
        { secondaryEvm: secondary, cometClient: comet, nowMs: () => anchorNowMs }
      );
      await expect(ingestor.pollOnce()).to.be.rejectedWith(
        FinalityVerificationError,
        /Cross-RPC finalized disagreement/
      );
      expect(store.getSyncCursor(CHAIN_ID, SETTLER)!.status).to.equal("DEPOSIT_REORG_HALTED");
      store.close();

      // Batch recovery & scoping & collision checks
      const dbPath = makeTempDbPath();
      const s1 = new CustodyStore(dbPath);
      const b100 = makeBlock(100, ethers.ZeroHash);
      s1.initializeScope({
        chainId: CHAIN_ID,
        settlerAddress: SETTLER,
        contractVersion: "V2_ACTIVE",
        deploymentBlock: 100,
        deploymentBlockHash: b100.hash,
        approvedFeeVault: FEE_VAULT
      });
      s1.initializeScope({
        chainId: CHAIN_ID,
        settlerAddress: SETTLER_ALT,
        contractVersion: "V2_ACTIVE",
        deploymentBlock: 100,
        deploymentBlockHash: b100.hash
      });
      s1.commitFinalizedSyncBatch({
        chainId: CHAIN_ID,
        settlerAddress: SETTLER,
        blocks: [{
          blockNumber: 100,
          blockHash: b100.hash,
          parentHash: b100.parentHash,
          blockTimestamp: b100.timestamp,
          cometHeight: null,
          cometBlockHash: null,
          cometAppHash: null,
          verifiedVotingPower: null,
          totalVotingPower: null
        }],
        deposits: [],
        targetLastFinalizedBlock: 100,
        targetLastFinalizedHash: b100.hash
      });

      const wallet = ethers.Wallet.createRandom();
      const daPayloadHex = "0x02" + "00".repeat(80);
      const dataHash = ethers.keccak256(daPayloadHex);
      const signedRawTx = await wallet.signTransaction({
        to: SETTLER,
        nonce: 7,
        gasLimit: 250000n,
        gasPrice: 110_000_000_000n,
        chainId: CHAIN_ID,
        data: "0x12345678"
      });
      const expectedTxHash = ethers.keccak256(signedRawTx).toLowerCase();

      s1.prepareBatchSubmission({
        chainId: CHAIN_ID,
        settlerAddress: SETTLER,
        batchId: 1,
        epochId: 1,
        prevBatchCutoffBlock: 99,
        depositCutoffBlock: 100,
        depositCutoffHash: b100.hash,
        feeVault: FEE_VAULT,
        prevStateRoot: ethers.ZeroHash,
        newStateRoot: ethers.keccak256(ethers.toUtf8Bytes("s1")),
        withdrawalRoot: ethers.ZeroHash,
        dataHash,
        daPayloadHex,
        commitmentHash: ethers.keccak256(ethers.toUtf8Bytes("commit1")),
        signatureHex: "0x" + "aa".repeat(32),
        sequencerSender: wallet.address,
        txNonce: 7,
        signedRawTx
      });
      s1.close();

      const s2 = new CustodyStore(dbPath);
      const unfin = s2.getUnfinalizedBatchSubmissions(CHAIN_ID, SETTLER);
      expect(unfin).to.have.lengthOf(1);
      expect(unfin[0].signedRawTx).to.equal(signedRawTx.toLowerCase());
      expect(unfin[0].txHash).to.equal(expectedTxHash);
      s2.markBatchBroadcast(CHAIN_ID, SETTLER, 1, expectedTxHash);
      const b101 = makeBlock(101, b100.hash);
      s2.markBatchMined(CHAIN_ID, SETTLER, 1, 101, b101.hash);
      expect(() => s2.markBatchFinalized(CHAIN_ID, SETTLER, 1, dataHash)).to.throw(
        DepositConflictError,
        /not confirmed in finalized_blocks/
      );
      s2.commitFinalizedSyncBatch({
        chainId: CHAIN_ID,
        settlerAddress: SETTLER,
        blocks: [{
          blockNumber: 101,
          blockHash: b101.hash,
          parentHash: b101.parentHash,
          blockTimestamp: b101.timestamp,
          cometHeight: null,
          cometBlockHash: null,
          cometAppHash: null,
          verifiedVotingPower: null,
          totalVotingPower: null
        }],
        deposits: [],
        targetLastFinalizedBlock: 101,
        targetLastFinalizedHash: b101.hash
      });
      expect(s2.markBatchFinalized(CHAIN_ID, SETTLER, 1, dataHash).lifecycleState).to.equal("FINALIZED");

      expect(() =>
        s2.setScopedLedgerBalance({
          chainId: CHAIN_ID,
          settlerAddress: SETTLER,
          accountKind: "TRADER",
          accountAddress: FEE_VAULT,
          assetAddress: ethers.ZeroAddress,
          balanceWei: "100"
        })
      ).to.throw(CustodyInvariantError, /System account collision/);

      expect(() =>
        s2.setScopedLedgerBalance({
          chainId: CHAIN_ID,
          settlerAddress: SETTLER,
          accountKind: "TRADER",
          accountAddress: TRADER_A,
          assetAddress: ethers.ZeroAddress,
          balanceWei: "1.5"
        })
      ).to.throw(CustodyInvariantError);
      s2.close();
    });

    it("Stage 5B.1: enforces protobuf uint32 bounds on parts.total/block_id_flag and rejects missing hdr.version.block in CosmosRestCometBftClient", async () => {
      const vals = [makeValidator(100n)];
      const blk910: EvmBlockHeader = {
        number: 910,
        hash: "0x" + "11".repeat(32),
        parentHash: "0x" + "22".repeat(32),
        timestamp: 1700000910,
        stateRoot: "0x" + "aa".repeat(32)
      };
      const built = buildCometCommit({
        cosmosChainId: "qorechain-diana",
        block: blk910,
        validators: vals,
        signerIndices: [0]
      });

      const badLastParts = structuredClone(built.commit);
      badLastParts.signed_header.header.last_block_id.parts.total = 4_294_967_296; // > 0xFFFFFFFF
      expect(() =>
        verifyCometBftCommitQuorum(badLastParts, built.validators, "qorechain-diana")
      ).to.throw(/uint32/);

      const badCommitParts = structuredClone(built.commit);
      badCommitParts.signed_header.commit.block_id.parts.total = 4_294_967_296;
      expect(() =>
        verifyCometBftCommitQuorum(badCommitParts, built.validators, "qorechain-diana")
      ).to.throw(/uint32/);

      const badFlag = structuredClone(built.commit);
      badFlag.signed_header.commit.signatures[0].block_id_flag = 99 as any;
      expect(() =>
        verifyCometBftCommitQuorum(badFlag, built.validators, "qorechain-diana")
      ).to.throw(/block_id_flag/);

      const origFetch = globalThis.fetch;
      globalThis.fetch = (async (input: string | URL | Request) => {
        const url = String(input);
        const jsonBody = url.includes("/blocks/910")
          ? {
              block: {
                header: {
                  version: { app: "0" }, // missing block version!
                  chain_id: "qorechain-diana",
                  height: "910",
                  time: "2026-12-01T00:00:00.000Z"
                }
              }
            }
          : {
              sdk_block: {
                last_commit: {
                  height: "910",
                  round: 0,
                  block_id: {
                    hash: Buffer.alloc(32, 1).toString("base64"),
                    part_set_header: { total: 1, hash: Buffer.alloc(32, 2).toString("base64") }
                  },
                  signatures: []
                }
              }
            };
        return new Response(JSON.stringify(jsonBody), {
          status: 200,
          headers: { "Content-Type": "application/json" }
        });
      }) as typeof fetch;
      try {
        const restClient = new CosmosRestCometBftClient("https://mock-rest.local");
        expect(await restClient.getCommit(910)).to.equal(null);
      } finally {
        globalThis.fetch = origFetch;
      }
    });
  });
});
