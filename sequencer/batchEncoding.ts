import { ethers } from "ethers";

export const CANONICAL_DA_VERSION = 2;
export const MAX_CHALLENGEABLE_ACCOUNTS = 256;
export const MIN_GLOBAL_HEADER_LENGTH = 83; // version(1) + batchId(8) + epochId(8) + feeVault(20) + depositCutoffBlockNumber(8) + depositCutoffBlockHash(32) + postAccountCount(4) + marketCount(2)
export const MARKET_HEADER_LENGTH = 74;     // baseToken(20) + quoteToken(20) + clearingPrice(16) + totalVolume(16) + fillCount(2)
export const FILL_RECORD_LENGTH = 93;       // orderNonce(8) + trader(20) + orderId(16) + side(1) + baseAmountFilled(16) + quoteAmountFilled(16) + feeAmount(16)
export const WITHDRAWAL_HEADER_LENGTH = 2;  // withdrawalCount(2)
export const MIN_COMPLETE_PAYLOAD_LENGTH = MIN_GLOBAL_HEADER_LENGTH + WITHDRAWAL_HEADER_LENGTH; // 85 bytes
export const WITHDRAWAL_RECORD_LENGTH = 58; // index(2) + recipient(20) + asset(20) + amount(16)
export const DEFAULT_EMPTY_FEE_VAULT = "0x000000000000000000000000000000000000fee1";

/**
 * Maximum fee encodable in 16-byte uint128 field of Version 2 DA Fill Record:
 * 2^128 - 1, matching quoteAmountFilled / baseAmountFilled precision for general 18-decimal assets.
 */
export const MAX_ENCODABLE_FEE = 0xffffffffffffffffffffffffffffffffn;
export const MAX_UINT64_NONCE = 0xffffffffffffffffn;

export interface CanonicalFillRecord {
  orderNonce: number | bigint;
  trader: string;
  orderId: string; // 16 bytes hex (0x prefixed 32 chars)
  side: "BUY" | "SELL";
  baseAmountFilled: bigint;
  quoteAmountFilled: bigint;
  feeAmount: bigint;
}

export interface CanonicalMarketSection {
  baseToken: string;
  quoteToken: string;
  clearingPrice: bigint;
  totalVolume: bigint;
  fills: CanonicalFillRecord[];
}

export interface CanonicalWithdrawalRecord {
  index: number;
  recipient: string;
  asset: string;
  amount: bigint;
}

export interface CanonicalBatchDAPayload {
  version: number;
  batchId: number | bigint;
  epochId: number | bigint;
  feeVault?: string;
  depositCutoffBlockNumber?: number | bigint;
  depositCutoffBlockHash?: string;
  postAccountCount?: number;
  markets: CanonicalMarketSection[];
  withdrawals: CanonicalWithdrawalRecord[];
}

/**
 * Scale base amount to quote amount using 18-decimal fixed point clearing price
 * and explicit asset decimals.
 * quoteAmount = (baseAmount * clearingPrice * 10^quoteDecimals) / (10^baseDecimals * 10^18)
 */
export function calculateQuoteAmountWithDecimals(
  baseAmount: bigint,
  clearingPrice: bigint,
  baseDecimals: number,
  quoteDecimals: number
): bigint {
  if (baseAmount < 0n || clearingPrice < 0n) {
    throw new Error("calculateQuoteAmount: baseAmount and clearingPrice must be non-negative");
  }
  if (baseDecimals < 0 || quoteDecimals < 0 || baseDecimals > 36 || quoteDecimals > 36) {
    throw new Error(`Invalid token decimals: base=${baseDecimals}, quote=${quoteDecimals}`);
  }
  const bd = BigInt(baseDecimals);
  const qd = BigInt(quoteDecimals);
  const numerator = baseAmount * clearingPrice * (10n ** qd);
  const denominator = (10n ** bd) * (10n ** 18n);
  return numerator / denominator;
}

/**
 * Generate canonical order ID (16 bytes hex) bound to trader, nonce, and epochId.
 */
export function computeCanonicalOrderId(
  trader: string,
  orderNonce: number | bigint,
  epochId: number | bigint
): string {
  const hash = ethers.solidityPackedKeccak256(
    ["address", "uint64", "uint64"],
    [ethers.getAddress(trader), BigInt(orderNonce), BigInt(epochId)]
  );
  return "0x" + hash.slice(2, 34); // First 16 bytes (32 hex characters)
}

/**
 * Serializes batch execution data into canonical binary bytes for Layer 1 Data Availability.
 * Enforces deterministic sorting:
 * 1. Markets are sorted ascending by baseToken then quoteToken.
 * 2. Fills within each market are sorted: BUYs first (by orderNonce ascending), then SELLs (by orderNonce ascending).
 * 3. Withdrawals are sorted ascending by index.
 */
export function encodeBatchDA(payload: CanonicalBatchDAPayload): Uint8Array {
  if (payload.version !== CANONICAL_DA_VERSION) {
    throw new Error(`Unsupported DA payload version: ${payload.version}, expected ${CANONICAL_DA_VERSION}`);
  }
  const batchIdBig = BigInt(payload.batchId);
  const epochIdBig = BigInt(payload.epochId);
  if (batchIdBig < 0n || batchIdBig > 0xffffffffffffffffn) {
    throw new Error(`batchId out of uint64 range: ${batchIdBig}`);
  }
  if (epochIdBig < 0n || epochIdBig > 0xffffffffffffffffn) {
    throw new Error(`epochId out of uint64 range: ${epochIdBig}`);
  }

  // Deterministically sort markets
  const sortedMarkets = [...payload.markets].sort((a, b) => {
    const aBase = ethers.getAddress(a.baseToken).toLowerCase();
    const bBase = ethers.getAddress(b.baseToken).toLowerCase();
    const baseCmp = aBase.localeCompare(bBase);
    if (baseCmp !== 0) return baseCmp;
    const aQuote = ethers.getAddress(a.quoteToken).toLowerCase();
    const bQuote = ethers.getAddress(b.quoteToken).toLowerCase();
    return aQuote.localeCompare(bQuote);
  });

  // Calculate exact payload length
  let totalLength = MIN_GLOBAL_HEADER_LENGTH;
  for (const m of sortedMarkets) {
    totalLength += MARKET_HEADER_LENGTH;
    totalLength += m.fills.length * FILL_RECORD_LENGTH;
  }
  totalLength += WITHDRAWAL_HEADER_LENGTH;
  totalLength += payload.withdrawals.length * WITHDRAWAL_RECORD_LENGTH;

  const buf = Buffer.alloc(totalLength);
  let offset = 0;

  // 1. Global Header (V2: 83 bytes)
  const feeVaultAddr = ethers.getAddress(payload.feeVault ?? DEFAULT_EMPTY_FEE_VAULT);
  const cutoffBlockBig = BigInt(payload.depositCutoffBlockNumber ?? 0n);
  if (cutoffBlockBig < 0n || cutoffBlockBig > 0xffffffffffffffffn) {
    throw new Error(`encodeBatchDA: depositCutoffBlockNumber out of uint64 range: ${cutoffBlockBig}`);
  }
  const cutoffHashHex = (payload.depositCutoffBlockHash ?? ethers.ZeroHash).toLowerCase();
  if (!ethers.isHexString(cutoffHashHex, 32)) {
    throw new Error(`encodeBatchDA: depositCutoffBlockHash must be 32 bytes, got ${cutoffHashHex}`);
  }
  const postAccountCount = payload.postAccountCount ?? 0;
  if (!Number.isInteger(postAccountCount) || postAccountCount < 0 || postAccountCount > 0xffffffff) {
    throw new Error(`encodeBatchDA: postAccountCount out of uint32 range: ${postAccountCount}`);
  }

  buf.writeUInt8(payload.version, offset);
  offset += 1;
  buf.writeBigUInt64BE(batchIdBig, offset);
  offset += 8;
  buf.writeBigUInt64BE(epochIdBig, offset);
  offset += 8;
  Buffer.from(feeVaultAddr.slice(2), "hex").copy(buf, offset);
  offset += 20;
  buf.writeBigUInt64BE(cutoffBlockBig, offset);
  offset += 8;
  Buffer.from(cutoffHashHex.slice(2), "hex").copy(buf, offset);
  offset += 32;
  buf.writeUInt32BE(postAccountCount, offset);
  offset += 4;
  buf.writeUInt16BE(sortedMarkets.length, offset);
  offset += 2;

  // 2. Market Sections
  for (const market of sortedMarkets) {
    const baseAddr = ethers.getAddress(market.baseToken);
    const quoteAddr = ethers.getAddress(market.quoteToken);
    Buffer.from(baseAddr.slice(2), "hex").copy(buf, offset);
    offset += 20;
    Buffer.from(quoteAddr.slice(2), "hex").copy(buf, offset);
    offset += 20;

    const priceHex = market.clearingPrice.toString(16).padStart(32, "0");
    Buffer.from(priceHex, "hex").copy(buf, offset);
    offset += 16;

    const volHex = market.totalVolume.toString(16).padStart(32, "0");
    Buffer.from(volHex, "hex").copy(buf, offset);
    offset += 16;

    // Deterministically sort fills: BUYs by nonce ascending, then SELLs by nonce ascending
    const sortedFills = [...market.fills].sort((a, b) => {
      if (a.side !== b.side) {
        return a.side === "BUY" ? -1 : 1;
      }
      const nonceA = BigInt(a.orderNonce);
      const nonceB = BigInt(b.orderNonce);
      return nonceA < nonceB ? -1 : nonceA > nonceB ? 1 : 0;
    });

    buf.writeUInt16BE(sortedFills.length, offset);
    offset += 2;

    for (const fill of sortedFills) {
      const nonceBig = BigInt(fill.orderNonce);
      if (nonceBig < 0n || nonceBig > MAX_UINT64_NONCE) {
        throw new Error(`encodeBatchDA: fill orderNonce ${fill.orderNonce} exceeds uint64 bounds [0, 2^64-1]`);
      }
      buf.writeBigUInt64BE(nonceBig, offset);
      offset += 8;

      const traderAddr = ethers.getAddress(fill.trader);
      Buffer.from(traderAddr.slice(2), "hex").copy(buf, offset);
      offset += 20;

      // orderId: 16 bytes
      const rawOrderId = fill.orderId.startsWith("0x") ? fill.orderId.slice(2) : fill.orderId;
      const cleanOrderId = rawOrderId.padStart(32, "0").slice(0, 32);
      Buffer.from(cleanOrderId, "hex").copy(buf, offset);
      offset += 16;

      buf.writeUInt8(fill.side === "BUY" ? 0 : 1, offset);
      offset += 1;

      const baseFilledHex = fill.baseAmountFilled.toString(16).padStart(32, "0");
      Buffer.from(baseFilledHex, "hex").copy(buf, offset);
      offset += 16;

      const quoteFilledHex = fill.quoteAmountFilled.toString(16).padStart(32, "0");
      Buffer.from(quoteFilledHex, "hex").copy(buf, offset);
      offset += 16;

      const feeBig = BigInt(fill.feeAmount);
      if (feeBig < 0n || feeBig > MAX_ENCODABLE_FEE) {
        throw new Error(
          `encodeBatchDA: fill feeAmount ${fill.feeAmount} exceeds uint128 max encodable fee (${MAX_ENCODABLE_FEE})`
        );
      }
      const feeHex = feeBig.toString(16).padStart(32, "0");
      Buffer.from(feeHex, "hex").copy(buf, offset);
      offset += 16;
    }
  }

  // 3. Withdrawals Section
  const sortedWithdrawals = [...payload.withdrawals].sort((a, b) => a.index - b.index);
  buf.writeUInt16BE(sortedWithdrawals.length, offset);
  offset += 2;

  for (const w of sortedWithdrawals) {
    buf.writeUInt16BE(w.index, offset);
    offset += 2;

    const recAddr = ethers.getAddress(w.recipient);
    Buffer.from(recAddr.slice(2), "hex").copy(buf, offset);
    offset += 20;

    const assetAddr = ethers.getAddress(w.asset);
    Buffer.from(assetAddr.slice(2), "hex").copy(buf, offset);
    offset += 20;

    const amtHex = w.amount.toString(16).padStart(32, "0");
    Buffer.from(amtHex, "hex").copy(buf, offset);
    offset += 16;
  }

  if (offset !== totalLength) {
    throw new Error(`Serialization byte length mismatch: allocated ${totalLength}, wrote ${offset}`);
  }

  return new Uint8Array(buf);
}

/**
 * Deserializes canonical binary DA bytes back into structured batch execution data.
 * Validates length, version, bounds, and throws on malformed or truncated inputs.
 */
export function decodeBatchDA(data: Uint8Array): CanonicalBatchDAPayload {
  if (data.length < MIN_GLOBAL_HEADER_LENGTH + WITHDRAWAL_HEADER_LENGTH) {
    throw new Error(
      `decodeBatchDA: payload truncated: expected at least ${MIN_GLOBAL_HEADER_LENGTH + WITHDRAWAL_HEADER_LENGTH} bytes, got ${data.length}`
    );
  }

  const buf = Buffer.from(data);
  let offset = 0;

  // 1. Global Header (V2: 79 bytes)
  const version = buf.readUInt8(offset);
  offset += 1;
  if (version !== CANONICAL_DA_VERSION) {
    throw new Error(`decodeBatchDA: unsupported version ${version}, expected ${CANONICAL_DA_VERSION}`);
  }

  const batchId = buf.readBigUInt64BE(offset);
  offset += 8;
  const epochId = buf.readBigUInt64BE(offset);
  offset += 8;
  const feeVault = ethers.getAddress("0x" + buf.subarray(offset, offset + 20).toString("hex"));
  offset += 20;
  const depositCutoffBlockNumber = buf.readBigUInt64BE(offset);
  offset += 8;
  const depositCutoffBlockHash = "0x" + buf.subarray(offset, offset + 32).toString("hex");
  offset += 32;
  const postAccountCount = buf.readUInt32BE(offset);
  offset += 4;
  const marketCount = buf.readUInt16BE(offset);
  offset += 2;

  // 2. Markets
  const markets: CanonicalMarketSection[] = [];
  for (let m = 0; m < marketCount; m++) {
    if (offset + MARKET_HEADER_LENGTH > buf.length) {
      throw new Error(`decodeBatchDA: payload truncated while reading market #${m} header at offset ${offset}`);
    }
    const baseToken = ethers.getAddress("0x" + buf.subarray(offset, offset + 20).toString("hex"));
    offset += 20;
    const quoteToken = ethers.getAddress("0x" + buf.subarray(offset, offset + 20).toString("hex"));
    offset += 20;

    const clearingPrice = BigInt("0x" + buf.subarray(offset, offset + 16).toString("hex"));
    offset += 16;
    const totalVolume = BigInt("0x" + buf.subarray(offset, offset + 16).toString("hex"));
    offset += 16;

    const fillCount = buf.readUInt16BE(offset);
    offset += 2;

    const fills: CanonicalFillRecord[] = [];
    for (let f = 0; f < fillCount; f++) {
      if (offset + FILL_RECORD_LENGTH > buf.length) {
        throw new Error(
          `decodeBatchDA: payload truncated while reading fill #${f} in market #${m} at offset ${offset}`
        );
      }
      const orderNonce = buf.readBigUInt64BE(offset);
      offset += 8;

      const trader = ethers.getAddress("0x" + buf.subarray(offset, offset + 20).toString("hex"));
      offset += 20;

      const orderId = "0x" + buf.subarray(offset, offset + 16).toString("hex");
      offset += 16;

      const sideByte = buf.readUInt8(offset);
      offset += 1;
      if (sideByte !== 0 && sideByte !== 1) {
        throw new Error(`decodeBatchDA: invalid trade side ${sideByte} at offset ${offset - 1}`);
      }
      const side = sideByte === 0 ? "BUY" : "SELL";

      const baseAmountFilled = BigInt("0x" + buf.subarray(offset, offset + 16).toString("hex"));
      offset += 16;

      const quoteAmountFilled = BigInt("0x" + buf.subarray(offset, offset + 16).toString("hex"));
      offset += 16;

      const feeAmount = BigInt("0x" + buf.subarray(offset, offset + 16).toString("hex"));
      offset += 16;

      fills.push({
        orderNonce,
        trader,
        orderId,
        side,
        baseAmountFilled,
        quoteAmountFilled,
        feeAmount
      });
    }

    markets.push({
      baseToken,
      quoteToken,
      clearingPrice,
      totalVolume,
      fills
    });
  }

  // 3. Withdrawals
  if (offset + WITHDRAWAL_HEADER_LENGTH > buf.length) {
    throw new Error(`decodeBatchDA: payload truncated at withdrawals section header at offset ${offset}`);
  }
  const withdrawalCount = buf.readUInt16BE(offset);
  offset += 2;

  const withdrawals: CanonicalWithdrawalRecord[] = [];
  for (let w = 0; w < withdrawalCount; w++) {
    if (offset + WITHDRAWAL_RECORD_LENGTH > buf.length) {
      throw new Error(`decodeBatchDA: payload truncated while reading withdrawal #${w} at offset ${offset}`);
    }
    const index = buf.readUInt16BE(offset);
    offset += 2;

    const recipient = ethers.getAddress("0x" + buf.subarray(offset, offset + 20).toString("hex"));
    offset += 20;

    const asset = ethers.getAddress("0x" + buf.subarray(offset, offset + 20).toString("hex"));
    offset += 20;

    const amount = BigInt("0x" + buf.subarray(offset, offset + 16).toString("hex"));
    offset += 16;

    withdrawals.push({
      index,
      recipient,
      asset,
      amount
    });
  }

  if (offset !== buf.length) {
    throw new Error(
      `decodeBatchDA: trailing unparsed garbage bytes detected: expected end at ${offset}, got ${buf.length}`
    );
  }

  return {
    version,
    batchId,
    epochId,
    feeVault,
    depositCutoffBlockNumber,
    depositCutoffBlockHash,
    postAccountCount,
    markets,
    withdrawals
  };
}

/**
 * Historical V1 decoder retained strictly for reading legacy V1 DA payloads.
 * Live V2 settlement and Watchtower paths must use decodeBatchDA().
 */
export function decodeBatchDAV1(data: Uint8Array): CanonicalBatchDAPayload {
  if (data.length < 21) {
    throw new Error(`decodeBatchDAV1: payload truncated: got ${data.length} bytes`);
  }
  const buf = Buffer.from(data);
  let offset = 0;
  const version = buf.readUInt8(offset++);
  if (version !== 1) {
    throw new Error(`decodeBatchDAV1: expected version 1, got ${version}`);
  }
  const batchId = buf.readBigUInt64BE(offset);
  offset += 8;
  const epochId = buf.readBigUInt64BE(offset);
  offset += 8;
  const marketCount = buf.readUInt16BE(offset);
  offset += 2;
  const markets: CanonicalMarketSection[] = [];
  for (let m = 0; m < marketCount; m++) {
    if (offset + MARKET_HEADER_LENGTH > buf.length) {
      throw new Error(`decodeBatchDAV1: truncated market #${m}`);
    }
    const baseToken = ethers.getAddress("0x" + buf.subarray(offset, offset + 20).toString("hex"));
    offset += 20;
    const quoteToken = ethers.getAddress("0x" + buf.subarray(offset, offset + 20).toString("hex"));
    offset += 20;
    const clearingPrice = BigInt("0x" + buf.subarray(offset, offset + 16).toString("hex"));
    offset += 16;
    const totalVolume = BigInt("0x" + buf.subarray(offset, offset + 16).toString("hex"));
    offset += 16;
    const fillCount = buf.readUInt16BE(offset);
    offset += 2;
    const fills: CanonicalFillRecord[] = [];
    for (let f = 0; f < fillCount; f++) {
      if (offset + 85 > buf.length) throw new Error(`decodeBatchDAV1: truncated fill #${f}`);
      const orderNonce = buf.readBigUInt64BE(offset);
      offset += 8;
      const trader = ethers.getAddress("0x" + buf.subarray(offset, offset + 20).toString("hex"));
      offset += 20;
      const orderId = "0x" + buf.subarray(offset, offset + 16).toString("hex");
      offset += 16;
      const sideByte = buf.readUInt8(offset++);
      if (sideByte !== 0 && sideByte !== 1) throw new Error(`decodeBatchDAV1: invalid side ${sideByte}`);
      const baseAmountFilled = BigInt("0x" + buf.subarray(offset, offset + 16).toString("hex"));
      offset += 16;
      const quoteAmountFilled = BigInt("0x" + buf.subarray(offset, offset + 16).toString("hex"));
      offset += 16;
      const feeAmount = buf.readBigUInt64BE(offset);
      offset += 8;
      fills.push({
        orderNonce,
        trader,
        orderId,
        side: sideByte === 0 ? "BUY" : "SELL",
        baseAmountFilled,
        quoteAmountFilled,
        feeAmount
      });
    }
    markets.push({ baseToken, quoteToken, clearingPrice, totalVolume, fills });
  }
  if (offset + 2 > buf.length) throw new Error("decodeBatchDAV1: truncated withdrawals");
  const withdrawalCount = buf.readUInt16BE(offset);
  offset += 2;
  const withdrawals: CanonicalWithdrawalRecord[] = [];
  for (let w = 0; w < withdrawalCount; w++) {
    if (offset + WITHDRAWAL_RECORD_LENGTH > buf.length) throw new Error(`decodeBatchDAV1: truncated withdrawal #${w}`);
    const index = buf.readUInt16BE(offset);
    offset += 2;
    const recipient = ethers.getAddress("0x" + buf.subarray(offset, offset + 20).toString("hex"));
    offset += 20;
    const asset = ethers.getAddress("0x" + buf.subarray(offset, offset + 20).toString("hex"));
    offset += 20;
    const amount = BigInt("0x" + buf.subarray(offset, offset + 16).toString("hex"));
    offset += 16;
    withdrawals.push({ index, recipient, asset, amount });
  }
  if (offset !== buf.length) throw new Error("decodeBatchDAV1: trailing bytes");
  return { version, batchId, epochId, markets, withdrawals };
}

/**
 * Computes the authoritative 32-byte Data Availability hash (dataHash).
 * Matches keccak256(canonical DA bytes).
 */
export function computeCanonicalDataHash(data: Uint8Array | CanonicalBatchDAPayload): string {
  const bytes = data instanceof Uint8Array ? data : encodeBatchDA(data);
  return ethers.keccak256(bytes);
}

/**
 * Construct canonical empty V2 batch DA payload.
 */
export function createCanonicalEmptyBatchPayload(
  batchId: number | bigint,
  epochId: number | bigint,
  opts?: {
    feeVault?: string;
    depositCutoffBlockNumber?: number | bigint;
    depositCutoffBlockHash?: string;
    postAccountCount?: number;
  }
): CanonicalBatchDAPayload {
  return {
    version: CANONICAL_DA_VERSION,
    batchId: BigInt(batchId),
    epochId: BigInt(epochId),
    feeVault: opts?.feeVault ?? DEFAULT_EMPTY_FEE_VAULT,
    depositCutoffBlockNumber: opts?.depositCutoffBlockNumber ?? 0n,
    depositCutoffBlockHash: opts?.depositCutoffBlockHash ?? ethers.ZeroHash,
    postAccountCount: opts?.postAccountCount ?? 0,
    markets: [],
    withdrawals: []
  };
}
