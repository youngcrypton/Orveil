import { DatabaseSync } from "node:sqlite";
import { ethers } from "ethers";
import {
  AuthenticatedOrder,
  OrderParams,
  SignatureType,
  computeOrderDigest,
  verifyOrderSignature
} from "../client/orderClient";

export interface InboxEntry {
  inboxSeq: number;
  chainId: number;
  settlerAddress: string;
  epochId: number;
  trader: string;
  orderNonce: bigint;
  sigType: SignatureType;
  orderDigest: string;
  order: AuthenticatedOrder;
  committedBatchId: number | null;
  committedDataHash: string | null;
  receivedAt: string;
}

export interface CanonicalOrderInboxConfig {
  dbPath: string;
  chainId: number;
  settlerAddress: string;
  requirePqOrderAuth?: boolean;
}

/**
 * Persistent append-only L2 Order Inbox (`qledger-v1` / OreVeil FBA compatible).
 * Authenticates incoming orders (ML-DSA-44, ML-DSA-87, or EIP-712 ECDSA unless requirePqOrderAuth=true),
 * prevents duplicate (trader, orderNonce) replay, assigns monotonic inbox sequence numbers,
 * and binds epochs deterministically to settled L1 batches.
 */
export class CanonicalOrderInbox {
  private db: DatabaseSync;
  public readonly chainId: number;
  public readonly settlerAddress: string;
  public readonly requirePqOrderAuth: boolean;

  constructor(config: CanonicalOrderInboxConfig) {
    if (!Number.isInteger(config.chainId) || config.chainId <= 0) {
      throw new Error(`CanonicalOrderInbox: invalid chainId ${config.chainId}`);
    }
    this.chainId = config.chainId;
    this.settlerAddress = ethers.getAddress(config.settlerAddress);
    this.requirePqOrderAuth = config.requirePqOrderAuth ?? false;

    this.db = new DatabaseSync(config.dbPath);
    this.db.exec(`PRAGMA journal_mode = WAL;`);
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS l2_order_inbox (
        inbox_seq           INTEGER PRIMARY KEY AUTOINCREMENT,
        chain_id            INTEGER NOT NULL,
        settler_address     TEXT NOT NULL,
        epoch_id            INTEGER NOT NULL,
        trader              TEXT NOT NULL,
        order_nonce         TEXT NOT NULL,
        sig_type            TEXT NOT NULL,
        order_digest        TEXT NOT NULL,
        order_json          TEXT NOT NULL,
        committed_batch_id  INTEGER,
        committed_data_hash TEXT,
        received_at         TEXT NOT NULL,
        UNIQUE(chain_id, settler_address, trader, order_nonce)
      );
      CREATE INDEX IF NOT EXISTS idx_l2_inbox_epoch
        ON l2_order_inbox (chain_id, settler_address, epoch_id, inbox_seq);
    `);
  }

  public enqueueOrder(
    order: AuthenticatedOrder,
    opts?: {
      traderMldsaPubKey?: Uint8Array;
      currentL1BlockNumber?: number | bigint;
    }
  ): InboxEntry {
    if (this.requirePqOrderAuth && order.sigType === "ECDSA") {
      throw new Error("CanonicalOrderInbox: rejected classical ECDSA order (requirePqOrderAuth=true)");
    }
    if (order.amount <= 0n || order.limitPrice <= 0n) {
      throw new Error("CanonicalOrderInbox: order amount and limitPrice must be positive");
    }
    const epochId = Number(order.epochId ?? 0);
    if (!Number.isInteger(epochId) || epochId <= 0) {
      throw new Error(`CanonicalOrderInbox: invalid epochId ${order.epochId}`);
    }
    if (opts?.currentL1BlockNumber !== undefined && order.expiryBlock !== undefined) {
      if (BigInt(opts.currentL1BlockNumber) > BigInt(order.expiryBlock)) {
        throw new Error(
          `CanonicalOrderInbox: order expired (currentBlock=${opts.currentL1BlockNumber} > expiryBlock=${order.expiryBlock})`
        );
      }
    }

    const validSig = verifyOrderSignature(
      order,
      this.chainId,
      this.settlerAddress,
      opts?.traderMldsaPubKey
    );
    if (!validSig) {
      throw new Error(`CanonicalOrderInbox: invalid ${order.sigType} signature for trader ${order.trader}`);
    }

    const trader = ethers.getAddress(order.trader);
    const orderNonce = BigInt(order.orderNonce ?? order.nonce ?? 0);
    const orderDigest = computeOrderDigest(
      { ...order, orderNonce, epochId },
      this.chainId,
      this.settlerAddress
    );
    const receivedAt = new Date().toISOString();
    const serialized = JSON.stringify(order, (_, v) => (typeof v === "bigint" ? v.toString() : v));

    try {
      const res = this.db
        .prepare(
          `INSERT INTO l2_order_inbox
            (chain_id, settler_address, epoch_id, trader, order_nonce, sig_type, order_digest, order_json, received_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
        )
        .run(
          this.chainId,
          this.settlerAddress,
          epochId,
          trader.toLowerCase(),
          orderNonce.toString(),
          order.sigType,
          orderDigest,
          serialized,
          receivedAt
        );
      return {
        inboxSeq: Number(res.lastInsertRowid),
        chainId: this.chainId,
        settlerAddress: this.settlerAddress,
        epochId,
        trader,
        orderNonce,
        sigType: order.sigType,
        orderDigest,
        order,
        committedBatchId: null,
        committedDataHash: null,
        receivedAt
      };
    } catch (err: any) {
      if (String(err?.message || "").includes("UNIQUE")) {
        throw new Error(
          `CanonicalOrderInbox: duplicate (trader=${trader}, orderNonce=${orderNonce}) rejected`
        );
      }
      throw err;
    }
  }

  public getEpochEntries(epochId: number): InboxEntry[] {
    const rows = this.db
      .prepare(
        `SELECT * FROM l2_order_inbox
         WHERE chain_id = ? AND settler_address = ? AND epoch_id = ?
         ORDER BY inbox_seq ASC`
      )
      .all(this.chainId, this.settlerAddress, epochId) as any[];

    return rows.map((r) => {
      const parsed = JSON.parse(String(r.order_json));
      const order: AuthenticatedOrder = {
        ...parsed,
        amount: BigInt(parsed.amount),
        limitPrice: BigInt(parsed.limitPrice),
        orderNonce: BigInt(parsed.orderNonce ?? parsed.nonce ?? 0),
        nonce: BigInt(parsed.orderNonce ?? parsed.nonce ?? 0),
        expiryBlock: parsed.expiryBlock !== undefined ? BigInt(parsed.expiryBlock) : undefined
      };
      return {
        inboxSeq: Number(r.inbox_seq),
        chainId: Number(r.chain_id),
        settlerAddress: String(r.settler_address),
        epochId: Number(r.epoch_id),
        trader: ethers.getAddress(String(r.trader)),
        orderNonce: BigInt(String(r.order_nonce)),
        sigType: String(r.sig_type) as SignatureType,
        orderDigest: String(r.order_digest),
        order,
        committedBatchId: r.committed_batch_id !== null ? Number(r.committed_batch_id) : null,
        committedDataHash: r.committed_data_hash !== null ? String(r.committed_data_hash) : null,
        receivedAt: String(r.received_at)
      };
    });
  }

  public getEpochOrders(epochId: number): OrderParams[] {
    return this.getEpochEntries(epochId).map((e) => e.order);
  }

  public computeInboxRoot(epochId: number): string {
    const entries = this.getEpochEntries(epochId);
    if (entries.length === 0) return ethers.ZeroHash;
    let acc = ethers.solidityPackedKeccak256(
      ["string", "uint256", "address", "uint256"],
      ["OREVEIL_CANONICAL_INBOX_V1", BigInt(this.chainId), this.settlerAddress, BigInt(epochId)]
    );
    for (const e of entries) {
      acc = ethers.solidityPackedKeccak256(
        ["bytes32", "uint64", "bytes32"],
        [acc, BigInt(e.inboxSeq), e.orderDigest]
      );
    }
    return acc;
  }

  public markBatchCommitted(epochId: number, batchId: number, dataHash: string): number {
    const res = this.db
      .prepare(
        `UPDATE l2_order_inbox
         SET committed_batch_id = ?, committed_data_hash = ?
         WHERE chain_id = ? AND settler_address = ? AND epoch_id = ? AND committed_batch_id IS NULL`
      )
      .run(batchId, dataHash, this.chainId, this.settlerAddress, epochId);
    return Number(res.changes);
  }

  public removeUncommittedEntries(inboxSeqs: number[]): number {
    if (inboxSeqs.length === 0) return 0;
    const stmt = this.db.prepare(
      `DELETE FROM l2_order_inbox WHERE inbox_seq = ? AND chain_id = ? AND settler_address = ? AND committed_batch_id IS NULL`
    );
    let removed = 0;
    for (const seq of inboxSeqs) {
      const res = stmt.run(seq, this.chainId, this.settlerAddress);
      removed += Number(res.changes);
    }
    return removed;
  }

  public close(): void {
    this.db.close();
  }
}
