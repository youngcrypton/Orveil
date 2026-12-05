import { ethers } from "ethers";
import * as fs from "fs";
import * as path from "path";
import {
  OrderParams,
  SealedOrderEnvelope,
  KemKeypair,
  sealOrder,
  unsealOrder,
  signOrderEIP712,
  signOrderMLDSA,
  signOrderMLDSA44,
  createVerifiedKemContext,
  VerifiedKemContext,
  QoreChainKemKeyResponse
} from "../../client/orderClient";
import {
  AccountLedger,
  executeBatchFBA,
  BatchExecutionResult,
  WithdrawalClaim,
  parseValidBlockHeight
} from "../../sequencer/matchingEngine";
import {
  BatchSequencer,
  BatchCommitmentPayload,
  SequencerKeypair,
  DIANA_CHAIN_ID
} from "../../sequencer/batchSequencer";
import {
  ML_DSA_87_PUBLIC_KEY_LENGTH,
  ML_DSA_87_SECRET_KEY_LENGTH
} from "@qorechain/qoresign";
import { ML_KEM_1024_PUBLIC_KEY_SIZE } from "@qorechain/sdk";
import {
  ML_KEM_1024_SECRET_KEY_SIZE
} from "../../client/orderClient";
import { CanonicalOrderInbox } from "../../sequencer/orderInbox";

export interface TraderIdentity {
  name: string;
  address: string;
  wallet?: ethers.Wallet;
  initialBalances: Map<string, bigint>;
}

export interface OffchainBatchConfig {
  batchId: number;
  epochId: number;
  chainId?: number;
  settlerAddress?: string;
  currentL1BlockNumber?: number | bigint;
  provider?: ethers.Provider;
  tokenDecimals?: Map<string, number>;
  feeVault?: string;
  depositCutoff?: { blockNumber: number | bigint; blockHash: string };
  orderAuthMode?: "eip712" | "mldsa" | "mldsa44";
  requirePqOrderAuth?: boolean;
  traderDsaKeypairs?: Map<string, { publicKey: Uint8Array; secretKey: Uint8Array }>;
  deposits?: Array<{ trader: string; asset: string; amount: bigint }>;
  baseToken: string;
  quoteToken: string;
  orders: OrderParams[];
  withdrawals?: WithdrawalClaim[];
  dryRun?: boolean;
}

export interface OffchainBatchResult {
  config: OffchainBatchConfig;
  sealedEnvelopes: SealedOrderEnvelope[];
  executionResult: BatchExecutionResult;
  commitmentPayload: BatchCommitmentPayload;
  stateCheckpoint: string;
  verifiedLocally: boolean;
}

export interface OffchainPipelineOptions {
  sequencerDsaKeyPath?: string;
  sequencerKemKeyPath?: string;
  chainId?: number;
  settlerAddress?: string;
  dsaKeypair?: SequencerKeypair;
  kemKeypair?: KemKeypair;
  initialLedger?: AccountLedger;
  /** Optional persistent SQLite-backed CanonicalOrderInbox for replay prevention across restarts. */
  orderInbox?: CanonicalOrderInbox;
  /** Optional SQLite path to initialize an owned CanonicalOrderInbox bound to (chainId, settlerAddress). */
  orderInboxDbPath?: string;
}

/** Archived deployment. Pass explicitly only when validating historical V1 artefacts. */
export const ARCHIVED_V1_SETTLER_ADDRESS = "0xc6dCB4577c1B36B78721F9Ac656Df684F89a6e44";
export const DEFAULT_SETTLER_V2_ADDRESS = "0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0";
/** Active Diana V2 deployment used by new off-chain batches. */
export const DEFAULT_SETTLER_ADDRESS = DEFAULT_SETTLER_V2_ADDRESS;
export const DEFAULT_V2_FEE_VAULT = "0x7DE7d6CC73002f44A76334392555C9A4dDc0B561";

/**
 * OffchainRollupPipeline
 * 
 * Production off-chain execution and state engine for OreVeil rollup:
 * 1. Manages deterministic trader setup and account ledger.
 * 2. Seals client orders into confidential envelopes (NIST FIPS 203 ML-KEM-1024 + AES-256-GCM).
 * 3. Decapsulates envelopes and clears orders via Frequent Batch Auction (FBA) at uniform price P*.
 * 4. Ensures strict zero-wei token conservation across all assets.
 * 5. Transitions binary Merkle state roots and Sparse Merkle withdrawal roots.
 * 6. Generates authentic NIST FIPS 204 (ML-DSA-87 / Dilithium-5) batch commitment signatures (4,627B).
 * 7. Supports state checkpointing and atomic rollback protection against execution anomalies.
 */
export class OffchainRollupPipeline {
  public chainId: number;
  public settlerAddress: string;
  public dsaKeypair: SequencerKeypair;
  public kemKeypair: KemKeypair;
  public sequencer: BatchSequencer;
  public ledger: AccountLedger;
  public contractKemKeyHash: string;
  public verifiedKemContext: VerifiedKemContext;
  public traderWallets: Map<string, ethers.Wallet> = new Map();
  public orderInbox?: CanonicalOrderInbox;
  private ownsOrderInbox = false;

  constructor(options?: OffchainPipelineOptions) {
    this.chainId = options?.chainId ?? DIANA_CHAIN_ID;
    if (typeof this.chainId !== "number" || !Number.isInteger(this.chainId) || this.chainId <= 0) {
      throw new Error(`OffchainRollupPipeline: chainId must be a positive integer, got ${this.chainId}`);
    }
    this.settlerAddress = options?.settlerAddress || DEFAULT_SETTLER_ADDRESS;
    if (!ethers.isAddress(this.settlerAddress) || ethers.getAddress(this.settlerAddress) === ethers.ZeroAddress) {
      throw new Error(`OffchainRollupPipeline: invalid or zero settlerAddress "${this.settlerAddress}"`);
    }

    // 1. Initialize ML-DSA-87 Sequencer Keypair
    if (options?.dsaKeypair) {
      this.dsaKeypair = options.dsaKeypair;
    } else {
      const defaultDsaPath =
        fs.existsSync(path.join(process.cwd(), "deployments", "account-pqc-key.json"))
          ? path.join(process.cwd(), "deployments", "account-pqc-key.json")
          : undefined;
      const dsaPath =
        options?.sequencerDsaKeyPath ||
        process.env.OREVEIL_SEQUENCER_KEY_PATH?.trim() ||
        defaultDsaPath;
      if (!dsaPath) {
        throw new Error(
          "Missing V2 Sequencer ML-DSA-87 key: deployments/account-pqc-key.json not found and OREVEIL_SEQUENCER_KEY_PATH is not set. Historical deployments/sequencer-key.json belongs to V1 and will not be silently selected for V2."
        );
      }
      if (!fs.existsSync(dsaPath)) {
        throw new Error(`Sequencer ML-DSA-87 keyfile not found at ${dsaPath}`);
      }
      const raw = JSON.parse(fs.readFileSync(dsaPath, "utf8"));
      const pubKey = Buffer.from(raw.publicKey.replace("0x", ""), "hex");
      const secKey = Buffer.from(raw.secretKey.replace("0x", ""), "hex");
      if (pubKey.length !== ML_DSA_87_PUBLIC_KEY_LENGTH) {
        throw new Error(`Invalid DSA public key length: ${pubKey.length}`);
      }
      if (secKey.length !== ML_DSA_87_SECRET_KEY_LENGTH) {
        throw new Error(`Invalid DSA secret key length: ${secKey.length}`);
      }
      this.dsaKeypair = { publicKey: pubKey, secretKey: secKey };
    }

    // 2. Initialize ML-KEM-1024 Sequencer Keypair
    if (options?.kemKeypair) {
      this.kemKeypair = options.kemKeypair;
    } else {
      const kemPath =
        options?.sequencerKemKeyPath ||
        path.join(process.cwd(), "deployments", "sequencer-kem-key.json");
      if (!fs.existsSync(kemPath)) {
        throw new Error(`Sequencer ML-KEM-1024 keyfile not found at ${kemPath}`);
      }
      const raw = JSON.parse(fs.readFileSync(kemPath, "utf8"));
      const pubKey = Buffer.from(raw.publicKey.replace("0x", ""), "hex");
      const secKey = Buffer.from(raw.secretKey.replace("0x", ""), "hex");
      if (pubKey.length !== ML_KEM_1024_PUBLIC_KEY_SIZE) {
        throw new Error(`Invalid KEM public key length: ${pubKey.length}`);
      }
      if (secKey.length !== ML_KEM_1024_SECRET_KEY_SIZE) {
        throw new Error(`Invalid KEM secret key length: ${secKey.length}`);
      }
      this.kemKeypair = { publicKey: pubKey, secretKey: secKey };
    }
    this.contractKemKeyHash = ethers.keccak256(this.kemKeypair.publicKey);
    const registryRecord: QoreChainKemKeyResponse = {
      found: true,
      key: {
        address: this.settlerAddress,
        algorithm_id: 2,
        algorithm_name: "ML-KEM-1024",
        public_key: Buffer.from(this.kemKeypair.publicKey).toString("base64")
      }
    };
    this.verifiedKemContext = createVerifiedKemContext({
      registryResponse: registryRecord,
      expectedSequencerAddress: this.settlerAddress,
      contractKemKeyHash: this.contractKemKeyHash,
      isRotationPaused: false
    });

    // 3. Initialize Batch Sequencer
    this.sequencer = new BatchSequencer(this.dsaKeypair, this.settlerAddress, this.chainId);

    // 4. Initialize Account Ledger & Optional Persistent Replay Inbox
    this.ledger = options?.initialLedger ?? new AccountLedger();
    if (options?.orderInbox) {
      if (
        options.orderInbox.chainId !== this.chainId ||
        options.orderInbox.settlerAddress.toLowerCase() !== ethers.getAddress(this.settlerAddress).toLowerCase()
      ) {
        throw new Error(
          `OffchainRollupPipeline: orderInbox domain (${options.orderInbox.chainId}, ${options.orderInbox.settlerAddress}) mismatches pipeline (${this.chainId}, ${this.settlerAddress})`
        );
      }
      this.orderInbox = options.orderInbox;
    } else if (options?.orderInboxDbPath) {
      this.orderInbox = new CanonicalOrderInbox({
        dbPath: options.orderInboxDbPath,
        chainId: this.chainId,
        settlerAddress: this.settlerAddress
      });
      this.ownsOrderInbox = true;
    }
  }

  public close(): void {
    if (this.ownsOrderInbox && this.orderInbox) {
      this.orderInbox.close();
      this.orderInbox = undefined;
    }
  }

  /**
   * Generates a deterministic trader identity with checksummed EVM address.
   */
  public static createDeterministicTrader(
    name: string,
    initialBalances?: Array<{ asset: string; amount: bigint }>
  ): TraderIdentity {
    const seed = ethers.keccak256(ethers.toUtf8Bytes("oreveil-deterministic-trader-" + name));
    const wallet = new ethers.Wallet(seed);
    const balanceMap = new Map<string, bigint>();
    if (initialBalances) {
      for (const item of initialBalances) {
        balanceMap.set(item.asset.toLowerCase(), item.amount);
      }
    }
    return {
      name,
      address: wallet.address,
      wallet,
      initialBalances: balanceMap
    };
  }

  /**
   * Initializes the ledger by crediting deterministic trader accounts.
   */
  public initializeLedger(traders: TraderIdentity[]): AccountLedger {
    for (const trader of traders) {
      if (trader.wallet) {
        this.traderWallets.set(trader.address.toLowerCase(), trader.wallet);
      }
      for (const [asset, amount] of trader.initialBalances.entries()) {
        if (amount > 0n) {
          this.ledger.credit(trader.address, asset, amount);
        }
      }
    }
    return this.ledger;
  }

  /**
   * Captures an atomic snapshot of current ledger balances.
   */
  public createCheckpoint(): string {
    const accounts = this.ledger.getAllAccounts();
    return JSON.stringify(
      accounts.map((a) => ({
        trader: a.trader,
        asset: a.asset,
        balance: a.balance.toString()
      }))
    );
  }

  /**
   * Restores ledger balances from a serialized snapshot.
   */
  public restoreCheckpoint(snapshot: string): void {
    const parsed = JSON.parse(snapshot) as Array<{
      trader: string;
      asset: string;
      balance: string;
    }>;
    const newLedger = new AccountLedger();
    for (const item of parsed) {
      const amt = BigInt(item.balance);
      if (amt > 0n) {
        newLedger.credit(item.trader, item.asset, amt);
      }
    }
    this.ledger = newLedger;
  }

  /**
   * Seals a set of client orders using NIST FIPS 203 (ML-KEM-1024) and AES-256-GCM.
   * @internal TEST SIMULATION FIXTURE ONLY:
   * In this offline simulation harness, if an order lacks a signature, it is signed using
   * the local simulated test wallet. Production clients MUST invoke signOrderEIP712 or
   * signOrderMLDSA before calling sealOrder.
   */
  public async sealOrders(
    orders: OrderParams[],
    epochId: number,
    authOpts?: {
      orderAuthMode?: "eip712" | "mldsa" | "mldsa44";
      traderDsaKeypairs?: Map<string, { publicKey: Uint8Array; secretKey: Uint8Array }>;
      chainId?: number;
      settlerAddress?: string;
    }
  ): Promise<SealedOrderEnvelope[]> {
    const targetChainId = authOpts?.chainId ?? this.chainId;
    const targetSettler = authOpts?.settlerAddress ?? this.settlerAddress;
    const envelopes: SealedOrderEnvelope[] = [];
    for (const order of orders) {
      let orderToSeal = order;
      if (!orderToSeal.signature || !orderToSeal.sigType) {
        if (authOpts?.orderAuthMode === "mldsa" || authOpts?.orderAuthMode === "mldsa44") {
          const dsaKey = authOpts.traderDsaKeypairs?.get(order.trader.toLowerCase());
          if (!dsaKey) {
            throw new Error(`sealOrders: orderAuthMode="${authOpts.orderAuthMode}" requested but no trader ML-DSA keypair provided for ${order.trader}`);
          }
          orderToSeal =
            authOpts.orderAuthMode === "mldsa44"
              ? signOrderMLDSA44(
                  { ...order, epochId },
                  dsaKey.secretKey,
                  targetChainId,
                  targetSettler
                )
              : signOrderMLDSA(
                  { ...order, epochId },
                  dsaKey.secretKey,
                  targetChainId,
                  targetSettler
                );
        } else {
          const wallet = this.traderWallets.get(order.trader.toLowerCase());
          if (wallet) {
            orderToSeal = await signOrderEIP712(
              { ...order, epochId },
              wallet,
              targetChainId,
              targetSettler
            );
          }
        }
      }
      const env = sealOrder(
        orderToSeal,
        this.verifiedKemContext,
        epochId,
        targetChainId,
        targetSettler
      );
      envelopes.push(env);
    }
    return envelopes;
  }

  /**
   * Decapsulates sealed envelopes using the sequencer's ML-KEM-1024 secret key,
   * enforces domain binding (expectedChainId, expectedSettlerAddress), and when configured
   * records consumed nonces in persistent CanonicalOrderInbox to block replays across restarts.
   */
  public async decapsulateOrders(
    envelopes: SealedOrderEnvelope[],
    traderDsaKeypairs?: Map<string, { publicKey: Uint8Array; secretKey: Uint8Array }>,
    orderTraders?: string[],
    requirePqOrderAuth?: boolean,
    domainOpts?: {
      expectedChainId?: number;
      expectedSettlerAddress?: string;
      expectedEpochId?: number;
      currentL1BlockNumber?: number | bigint;
      persistInbox?: boolean;
      insertedInboxSeqsOut?: number[];
    }
  ): Promise<OrderParams[]> {
    const expectedChainId = domainOpts?.expectedChainId ?? this.chainId;
    const expectedSettlerAddress = ethers.getAddress(
      domainOpts?.expectedSettlerAddress ?? this.settlerAddress
    );
    const expectedEpochId = domainOpts?.expectedEpochId;
    const shouldPersist = domainOpts?.persistInbox !== false && Boolean(this.orderInbox);
    if (shouldPersist && this.orderInbox) {
      if (
        this.orderInbox.chainId !== expectedChainId ||
        this.orderInbox.settlerAddress.toLowerCase() !== expectedSettlerAddress.toLowerCase()
      ) {
        throw new Error(
          `decapsulateOrders: orderInbox domain (${this.orderInbox.chainId}, ${this.orderInbox.settlerAddress}) mismatches (${expectedChainId}, ${expectedSettlerAddress})`
        );
      }
    }

    const orders: OrderParams[] = [];
    try {
      for (let i = 0; i < envelopes.length; i++) {
        const env = envelopes[i];
        const traderHint = orderTraders?.[i]?.toLowerCase();
        const traderMldsaPubKey = traderHint ? traderDsaKeypairs?.get(traderHint)?.publicKey : undefined;
        const order = unsealOrder(env, this.kemKeypair.secretKey, {
          expectedChainId,
          expectedSettlerAddress,
          expectedEpochId,
          traderMldsaPubKey,
          requirePqOrderAuth
        });
        if (shouldPersist && this.orderInbox) {
          const entry = this.orderInbox.enqueueOrder(order, {
            traderMldsaPubKey,
            currentL1BlockNumber: domainOpts?.currentL1BlockNumber
          });
          domainOpts?.insertedInboxSeqsOut?.push(entry.inboxSeq);
        }
        orders.push(order);
      }
      return orders;
    } catch (err) {
      if (shouldPersist && this.orderInbox && domainOpts?.insertedInboxSeqsOut?.length) {
        this.orderInbox.removeUncommittedEntries(domainOpts.insertedInboxSeqsOut);
        domainOpts.insertedInboxSeqsOut.length = 0;
      }
      throw err;
    }
  }

  /**
   * Executes the complete off-chain rollup pipeline for a batch:
   * 1. Takes an atomic ledger checkpoint.
   * 2. Encrypts orders into sealed envelopes (client-side simulation).
   * 3. Decapsulates envelopes using sequencer KEM secret key.
   * 4. Executes FBA clearing at uniform price P* and checks zero wei leakage.
   * 5. Transitions binary Merkle state roots and Sparse Merkle withdrawal roots.
   * 6. Signs batch commitment with ML-DSA-87 (4,627 bytes).
   * 7. Validates signature locally via pqVerify.
   * 8. Reverts ledger state if dryRun is true or an anomaly occurs.
   */
  public async processBatch(config: OffchainBatchConfig): Promise<OffchainBatchResult> {
    const checkpoint = this.createCheckpoint();
    const effectiveChainId = config.chainId ?? this.chainId;
    const effectiveSettler = config.settlerAddress ?? this.settlerAddress;
    const insertedInboxSeqs: number[] = [];

    try {
      // 1. Seal client orders
      const sealedEnvelopes = await this.sealOrders(config.orders, config.epochId, {
        orderAuthMode: config.orderAuthMode,
        traderDsaKeypairs: config.traderDsaKeypairs,
        chainId: effectiveChainId,
        settlerAddress: effectiveSettler
      });

      // 2. Resolve trusted L1 block height first so inbox expiry & execution match
      let trustedBlockBig: bigint;

      if (config.provider) {
        const net = await config.provider.getNetwork();
        if (Number(net.chainId) !== effectiveChainId) {
          throw new Error(
            `OffchainRollupPipeline: chainId mismatch. Expected ${effectiveChainId}, connected provider reports ${net.chainId}`
          );
        }
        const liveBlockHeight = await config.provider.getBlockNumber();
        trustedBlockBig = parseValidBlockHeight(
          liveBlockHeight,
          "OffchainRollupPipeline (live provider.getBlockNumber)"
        );

        // Reject stale caller-supplied snapshot if it disagrees with live provider height
        if (config.currentL1BlockNumber !== undefined) {
          const suppliedBig = parseValidBlockHeight(
            config.currentL1BlockNumber,
            "OffchainRollupPipeline (config.currentL1BlockNumber)"
          );
          if (suppliedBig !== trustedBlockBig) {
            throw new Error(
              `OffchainRollupPipeline: stale or mismatched currentL1BlockNumber (${suppliedBig}) conflicts with live provider block height (${trustedBlockBig}). Omit currentL1BlockNumber when using a live provider.`
            );
          }
        }
      } else {
        if (config.currentL1BlockNumber === undefined) {
          throw new Error(
            `OffchainRollupPipeline: trusted currentL1BlockNumber (or L1 provider) is required, got ${config.currentL1BlockNumber}`
          );
        }
        trustedBlockBig = parseValidBlockHeight(
          config.currentL1BlockNumber,
          "OffchainRollupPipeline (offline currentL1BlockNumber)"
        );
      }

      // 3. Decapsulate orders via sequencer KEM secret key (domain-bound + persistent inbox replay guard)
      const decapsulatedOrders = await this.decapsulateOrders(
        sealedEnvelopes,
        config.traderDsaKeypairs,
        config.orders.map((o) => o.trader),
        config.requirePqOrderAuth,
        {
          expectedChainId: effectiveChainId,
          expectedSettlerAddress: effectiveSettler,
          expectedEpochId: config.epochId,
          currentL1BlockNumber: trustedBlockBig,
          persistInbox: !config.dryRun,
          insertedInboxSeqsOut: insertedInboxSeqs
        }
      );

      const isHistoricalV1 =
        effectiveSettler.toLowerCase() === ARCHIVED_V1_SETTLER_ADDRESS.toLowerCase();
      const effectiveFeeVault =
        config.feeVault ??
        (effectiveSettler.toLowerCase() === DEFAULT_SETTLER_V2_ADDRESS.toLowerCase()
          ? DEFAULT_V2_FEE_VAULT
          : undefined);

      let effectiveDepositCutoff = config.depositCutoff;
      if (!effectiveDepositCutoff && !isHistoricalV1 && config.provider && typeof config.provider.getBlock === "function") {
        const cutoffBlock = await config.provider.getBlock(Number(trustedBlockBig));
        if (cutoffBlock?.hash) {
          effectiveDepositCutoff = {
            blockNumber: trustedBlockBig,
            blockHash: cutoffBlock.hash
          };
        }
      }

      const executionResult = executeBatchFBA(
        config.batchId,
        config.epochId,
        decapsulatedOrders,
        this.ledger,
        config.withdrawals ?? [],
        effectiveChainId,
        effectiveSettler,
        trustedBlockBig,
        0n,
        effectiveFeeVault,
        config.tokenDecimals,
        effectiveDepositCutoff,
        config.deposits
      );

      // 4. Assemble and sign batch commitment with ML-DSA-87
      const commitmentPayload = this.sequencer.prepareAndSignBatch(
        executionResult,
        config.batchId
      );

      // 5. Verify signature locally
      const verifiedLocally = this.sequencer.verifySignatureLocally(
        commitmentPayload.commitmentHash,
        commitmentPayload.signature
      );
      if (!verifiedLocally) {
        throw new Error("Local ML-DSA-87 signature verification failed for commitment payload");
      }

      // 6. Handle dryRun revert or commit inbox entries
      if (config.dryRun) {
        if (this.orderInbox && insertedInboxSeqs.length > 0) {
          this.orderInbox.removeUncommittedEntries(insertedInboxSeqs);
        }
        this.restoreCheckpoint(checkpoint);
      } else if (this.orderInbox && insertedInboxSeqs.length > 0) {
        this.orderInbox.markBatchCommitted(config.epochId, config.batchId, executionResult.dataHash);
      }

      return {
        config,
        sealedEnvelopes,
        executionResult,
        commitmentPayload,
        stateCheckpoint: checkpoint,
        verifiedLocally
      };
    } catch (err) {
      // Revert state and uncommitted inbox entries atomically on failure
      if (this.orderInbox && insertedInboxSeqs.length > 0) {
        this.orderInbox.removeUncommittedEntries(insertedInboxSeqs);
      }
      this.restoreCheckpoint(checkpoint);
      throw err;
    }
  }

  public getLedger(): AccountLedger {
    return this.ledger;
  }

  public getStateRoot(): string {
    return this.ledger.computeStateRoot();
  }
}
