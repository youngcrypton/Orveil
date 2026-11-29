import { ethers } from "ethers";
import { OrderParams, OrderSide } from "../client/orderClient";
import {
  CanonicalBatchDAPayload,
  CanonicalMarketSection,
  encodeBatchDA,
  computeCanonicalDataHash,
  computeCanonicalOrderId,
  CANONICAL_DA_VERSION,
  MAX_ENCODABLE_FEE,
  MAX_CHALLENGEABLE_ACCOUNTS
} from "./batchEncoding";

export { MAX_ENCODABLE_FEE, MAX_CHALLENGEABLE_ACCOUNTS };
export type AccountStateRootVersion = "V1_READONLY" | "V2_ACTIVE";

export interface TradeFill {
  orderId: string;
  orderNonce: bigint;
  trader: string;
  side: OrderSide;
  baseToken: string;
  quoteToken: string;
  baseAmountFilled: bigint;
  quoteAmountFilled: bigint;
  clearingPrice: bigint; // 18 decimals fixed point
  feeAmount: bigint;
}

export interface WithdrawalClaim {
  index: number;
  recipient: string;
  asset: string;
  amount: bigint;
}

export interface BatchExecutionResult {
  batchId: number;
  epochId: number;
  clearingPrice: bigint;
  totalVolume: bigint;
  fills: TradeFill[];
  prevStateRoot: string;
  newStateRoot: string;
  withdrawalRoot: string;
  dataHash: string;
  daPayload?: Uint8Array;
  withdrawals?: WithdrawalClaim[];
  unfilledOrders: OrderParams[];
  postAccountCount?: number;
}

/**
 * Standard Merkle Tree implementation using commutative pair hashing.
 * Matches OpenZeppelin MerkleProof.sol: hash(min(a, b), max(a, b)).
 */
export function hashPair(a: string, b: string): string {
  const aBig = BigInt(a);
  const bBig = BigInt(b);
  return aBig < bBig
    ? ethers.keccak256(ethers.concat([a, b]))
    : ethers.keccak256(ethers.concat([b, a]));
}

export class MerkleTree {
  public leaves: string[];
  public layers: string[][];

  constructor(leaves: string[]) {
    this.leaves = leaves.map((l) => (l.startsWith("0x") ? l : "0x" + l));
    this.layers = [];
    this.buildTree();
  }

  private buildTree(): void {
    if (this.leaves.length === 0) {
      this.layers = [[]];
      return;
    }
    this.layers = [this.leaves];
    while (this.layers[this.layers.length - 1].length > 1) {
      const current = this.layers[this.layers.length - 1];
      const next: string[] = [];
      for (let i = 0; i < current.length; i += 2) {
        if (i + 1 < current.length) {
          next.push(hashPair(current[i], current[i + 1]));
        } else {
          next.push(current[i]);
        }
      }
      this.layers.push(next);
    }
  }

  public getRoot(): string {
    if (this.leaves.length === 0) return ethers.ZeroHash;
    return this.layers[this.layers.length - 1][0];
  }

  public getProof(index: number): string[] {
    const proof: string[] = [];
    let idx = index;
    for (let i = 0; i < this.layers.length - 1; i++) {
      const layer = this.layers[i];
      const isRight = idx % 2 === 1;
      const siblingIdx = isRight ? idx - 1 : idx + 1;
      if (siblingIdx < layer.length) {
        proof.push(layer[siblingIdx]);
      }
      idx = Math.floor(idx / 2);
    }
    return proof;
  }
}

/**
 * Default decimal places for EVM Native QOR (address(0)): 18 decimals (wei).
 * Note: Cosmos native interface uses 6 decimals (uqor), where 1 uqor = 10^12 wei.
 * Conversion must happen explicitly at the Cosmos-EVM boundary.
 * ERC-20 tokens MUST have their decimals explicitly registered; never assume 18 decimals.
 */
export const DEFAULT_NATIVE_QOR_EVM_DECIMALS = 18;

const tokenDecimalsRegistry = new Map<string, number>([
  [ethers.ZeroAddress.toLowerCase(), DEFAULT_NATIVE_QOR_EVM_DECIMALS]
]);

/**
 * Registers the exact decimal precision for an ERC-20 token address.
 */
export function registerTokenDecimals(tokenAddress: string, decimals: number): void {
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 36) {
    throw new Error(`registerTokenDecimals: invalid decimals ${decimals} for token ${tokenAddress}`);
  }
  const norm =
    !tokenAddress || tokenAddress === "" || tokenAddress.toLowerCase() === ethers.ZeroAddress.toLowerCase()
      ? ethers.ZeroAddress.toLowerCase()
      : ethers.getAddress(tokenAddress).toLowerCase();
  tokenDecimalsRegistry.set(norm, decimals);
}

/**
 * Clears custom ERC-20 decimals registrations (preserves EVM Native QOR = 18 decimals).
 */
export function clearTokenDecimalsRegistry(): void {
  tokenDecimalsRegistry.clear();
  tokenDecimalsRegistry.set(ethers.ZeroAddress.toLowerCase(), DEFAULT_NATIVE_QOR_EVM_DECIMALS);
}

/**
 * Determine token decimal places. Fails closed if an ERC-20 token has not been configured.
 * - EVM Native QOR (address(0)): 18 decimals (wei)
 * - ERC-20 tokens: strictly uses registered or explicitly provided token decimals
 */
export function getTokenDecimals(tokenAddress: string, customRegistry?: Map<string, number>): number {
  const norm =
    !tokenAddress || tokenAddress === "" || tokenAddress.toLowerCase() === ethers.ZeroAddress.toLowerCase()
      ? ethers.ZeroAddress.toLowerCase()
      : ethers.getAddress(tokenAddress).toLowerCase();

  if (customRegistry) {
    if (customRegistry.has(norm)) return customRegistry.get(norm)!;
    const checksumNorm = ethers.getAddress(norm);
    if (customRegistry.has(checksumNorm)) return customRegistry.get(checksumNorm)!;
  }

  if (tokenDecimalsRegistry.has(norm)) {
    return tokenDecimalsRegistry.get(norm)!;
  }

  throw new Error(
    `getTokenDecimals: decimal configuration not registered for token ${tokenAddress}. Register via registerTokenDecimals() or pass tokenDecimals.`
  );
}

/**
 * Scale token amount to quote token currency using 18-decimal fixed-point price.
 * quoteAmount = (baseAmount * clearingPrice * 10^quoteDecimals) / (10^baseDecimals * 10^18)
 */
export function calculateQuoteAmount(
  baseAmount: bigint,
  clearingPrice: bigint,
  baseToken: string,
  quoteToken: string,
  tokenDecimals?: Map<string, number>
): bigint {
  const baseDec = BigInt(getTokenDecimals(baseToken, tokenDecimals));
  const quoteDec = BigInt(getTokenDecimals(quoteToken, tokenDecimals));
  const numerator = baseAmount * clearingPrice * 10n ** quoteDec;
  const denominator = 10n ** baseDec * 10n ** 18n;
  return numerator / denominator;
}

/**
 * In-memory state tracking balances for (trader, asset) => balance
 */
export class AccountLedger {
  private balances: Map<string, bigint> = new Map();
  private consumedFillNonces: Map<string, Set<bigint>> = new Map();

  private makeKey(trader: string, asset: string): string {
    return `${trader.toLowerCase()}:${asset.toLowerCase()}`;
  }

  public getBalance(trader: string, asset: string): bigint {
    return this.balances.get(this.makeKey(trader, asset)) ?? 0n;
  }

  public credit(trader: string, asset: string, amount: bigint): void {
    const current = this.getBalance(trader, asset);
    this.balances.set(this.makeKey(trader, asset), current + amount);
  }

  public debit(trader: string, asset: string, amount: bigint): void {
    const current = this.getBalance(trader, asset);
    if (current < amount) {
      throw new Error(
        `Insufficient balance: trader ${trader} has ${current} of ${asset}, cannot debit ${amount}`
      );
    }
    this.balances.set(this.makeKey(trader, asset), current - amount);
  }

  public isFillNonceConsumed(trader: string, nonce: number | bigint): boolean {
    const set = this.consumedFillNonces.get(trader.toLowerCase());
    return set ? set.has(BigInt(nonce)) : false;
  }

  public consumeFillNonce(trader: string, nonce: number | bigint): void {
    const key = trader.toLowerCase();
    let set = this.consumedFillNonces.get(key);
    if (!set) {
      set = new Set<bigint>();
      this.consumedFillNonces.set(key, set);
    }
    set.add(BigInt(nonce));
  }

  public unconsumeFillNonce(trader: string, nonce: number | bigint): void {
    const key = trader.toLowerCase();
    const set = this.consumedFillNonces.get(key);
    if (set) {
      set.delete(BigInt(nonce));
    }
  }

  public getBalancesSnapshot(): Map<string, bigint> {
    return new Map(this.balances);
  }

  public restoreBalances(snapshot: Map<string, bigint>): void {
    this.balances = new Map(snapshot);
  }

  public getConsumedNoncesSnapshot(): Map<string, Set<bigint>> {
    const copy = new Map<string, Set<bigint>>();
    for (const [k, v] of this.consumedFillNonces.entries()) {
      copy.set(k, new Set(v));
    }
    return copy;
  }

  public restoreConsumedNonces(snapshot: Map<string, Set<bigint>>): void {
    const copy = new Map<string, Set<bigint>>();
    for (const [k, v] of snapshot.entries()) {
      copy.set(k, new Set(v));
    }
    this.consumedFillNonces = copy;
  }

  public getConsumedFillNonces(trader: string): Set<bigint> {
    return this.consumedFillNonces.get(trader.toLowerCase()) ?? new Set<bigint>();
  }

  public getAllAccounts(): { trader: string; asset: string; balance: bigint }[] {
    const result: { trader: string; asset: string; balance: bigint }[] = [];
    for (const [key, balance] of this.balances.entries()) {
      const [trader, asset] = key.split(":");
      result.push({ trader, asset, balance });
    }
    // Sort deterministically by lowercase trader then asset (matches Solidity uint160 ascending order)
    result.sort((a, b) => {
      const ta = a.trader.toLowerCase();
      const tb = b.trader.toLowerCase();
      if (ta < tb) return -1;
      if (ta > tb) return 1;
      const aa = a.asset.toLowerCase();
      const ab = b.asset.toLowerCase();
      if (aa < ab) return -1;
      if (aa > ab) return 1;
      return 0;
    });
    return result;
  }

  public getNonZeroAccountCount(): number {
    return this.getAllAccounts().filter((a) => a.balance > 0n).length;
  }

  public computeStateRoot(version: AccountStateRootVersion = "V2_ACTIVE"): string {
    return computeAccountStateRootForVersion(this.getAllAccounts(), version);
  }
}

export function computeAccountStateRootV1(
  accounts: Array<{ trader: string; asset: string; balance: bigint }>
): string {
  const nonZero = accounts
    .filter((a) => a.balance > 0n)
    .sort((a, b) => {
      const ta = a.trader.toLowerCase();
      const tb = b.trader.toLowerCase();
      if (ta < tb) return -1;
      if (ta > tb) return 1;
      const aa = a.asset.toLowerCase();
      const ab = b.asset.toLowerCase();
      return aa < ab ? -1 : aa > ab ? 1 : 0;
    });
  if (nonZero.length === 0) return ethers.ZeroHash;
  const leaves = nonZero.map((acc) =>
    ethers.solidityPackedKeccak256(["address", "address", "uint256"], [acc.trader, acc.asset, acc.balance])
  );
  return new MerkleTree(leaves).getRoot();
}

export function computeAccountStateRootV2(
  accounts: Array<{ trader: string; asset: string; balance: bigint }>
): string {
  const nonZero = accounts
    .filter((a) => a.balance > 0n)
    .sort((a, b) => {
      const ta = a.trader.toLowerCase();
      const tb = b.trader.toLowerCase();
      if (ta < tb) return -1;
      if (ta > tb) return 1;
      const aa = a.asset.toLowerCase();
      const ab = b.asset.toLowerCase();
      return aa < ab ? -1 : aa > ab ? 1 : 0;
    });
  if (nonZero.length === 0) return ethers.ZeroHash;
  let layer = nonZero.map((acc) =>
    ethers.solidityPackedKeccak256(
      ["uint8", "string", "address", "address", "uint256"],
      [0x00, "OREVEIL_ACCT_V2", acc.trader, acc.asset, acc.balance]
    )
  );
  while (layer.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < layer.length; i += 2) {
      if (i + 1 < layer.length) {
        const a = BigInt(layer[i]);
        const b = BigInt(layer[i + 1]);
        next.push(
          a <= b
            ? ethers.solidityPackedKeccak256(["uint8", "bytes32", "bytes32"], [0x01, layer[i], layer[i + 1]])
            : ethers.solidityPackedKeccak256(["uint8", "bytes32", "bytes32"], [0x01, layer[i + 1], layer[i]])
        );
      } else {
        next.push(layer[i]);
      }
    }
    layer = next;
  }
  return ethers.solidityPackedKeccak256(
    ["string", "uint256", "bytes32"],
    ["OREVEIL_STATE_ROOT_V2", BigInt(nonZero.length), layer[0]]
  );
}

export function computeAccountStateRootForVersion(
  accounts: Array<{ trader: string; asset: string; balance: bigint }>,
  version: AccountStateRootVersion
): string {
  if (version === "V1_READONLY") return computeAccountStateRootV1(accounts);
  if (version === "V2_ACTIVE") return computeAccountStateRootV2(accounts);
  throw new Error(`Unsupported account state root version: ${String(version)}`);
}

/**
 * Build the Sparse Merkle Tree for L1 withdrawals (Fail-Closed).
 * Canonical V2 Leaf: keccak256(abi.encode(chainId, settlerAddress, batchId, withdrawalIndex, recipient, asset, amount))
 * Matches OreVeilSettler.sol:executeWithdrawal() LEAF_VERSION = 2.
 *
 * Strictly requires valid chainId (> 0 integer), non-zero checksummed settlerAddress, and non-negative batchId.
 */
export function buildWithdrawalTree(
  withdrawals: WithdrawalClaim[],
  chainId: number,
  settlerAddress: string,
  batchId: number | bigint
): { tree: MerkleTree; root: string; getProof: (index: number) => string[] } {
  if (typeof chainId !== "number" || !Number.isInteger(chainId) || chainId <= 0) {
    throw new Error(`buildWithdrawalTree: chainId must be a positive integer, got ${chainId}`);
  }
  if (!settlerAddress || typeof settlerAddress !== "string" || !ethers.isAddress(settlerAddress)) {
    throw new Error(`buildWithdrawalTree: invalid or missing settlerAddress "${settlerAddress}"`);
  }
  const normSettler = ethers.getAddress(settlerAddress);
  if (normSettler === ethers.ZeroAddress) {
    throw new Error("buildWithdrawalTree: settlerAddress cannot be the zero address");
  }
  if (batchId === undefined || batchId === null) {
    throw new Error("buildWithdrawalTree: batchId is required");
  }
  const batchIdBig = BigInt(batchId);
  if (batchIdBig < 0n) {
    throw new Error(`buildWithdrawalTree: batchId must be non-negative, got ${batchId}`);
  }

  if (withdrawals.length === 0) {
    const emptyTree = new MerkleTree([]);
    return {
      tree: emptyTree,
      root: ethers.ZeroHash,
      getProof: () => []
    };
  }

  const leaves = withdrawals.map((w, idx) => {
    const indexToUse = w.index !== undefined ? w.index : idx;
    const normRecipient = ethers.getAddress(w.recipient);
    const normAsset =
      !w.asset || w.asset === ethers.ZeroAddress || w.asset === ""
        ? ethers.ZeroAddress
        : ethers.getAddress(w.asset);

    const encoded = ethers.AbiCoder.defaultAbiCoder().encode(
      ["uint256", "address", "uint256", "uint256", "address", "address", "uint256"],
      [
        BigInt(chainId),
        normSettler,
        batchIdBig,
        BigInt(indexToUse),
        normRecipient,
        normAsset,
        BigInt(w.amount)
      ]
    );
    return ethers.keccak256(encoded);
  });

  const tree = new MerkleTree(leaves);
  return {
    tree,
    root: tree.getRoot(),
    getProof: (index: number) => tree.getProof(index)
  };
}

/**
 * Calculate the single Uniform Clearing Price (P*) that maximizes executed volume.
 * Deterministic midpoint plateau resolution when multiple prices yield identical maximum volume.
 */
export function calculateUniformClearingPrice(
  orders: OrderParams[],
  tokenDecimals?: Map<string, number>
): {
  clearingPrice: bigint;
  maxVolume: bigint;
} {
  const buys = orders.filter((o) => o.side === "BUY" && o.amount > 0n && o.limitPrice > 0n);
  const sells = orders.filter((o) => o.side === "SELL" && o.amount > 0n && o.limitPrice > 0n);

  if (buys.length === 0 || sells.length === 0) {
    return { clearingPrice: 0n, maxVolume: 0n };
  }

  // Extract unique price levels
  const priceSet = new Set<string>();
  for (const o of orders) {
    if (o.amount > 0n && o.limitPrice > 0n) {
      priceSet.add(o.limitPrice.toString());
    }
  }
  const uniquePrices = Array.from(priceSet)
    .map((p) => BigInt(p))
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  let maxVol = 0n;
  const candidatePrices: bigint[] = [];

  for (const p of uniquePrices) {
    // Demand D(P): all buys with limitPrice >= P
    let demand = 0n;
    for (const b of buys) {
      if (b.limitPrice >= p) demand += b.amount;
    }

    // Supply S(P): all sells with limitPrice <= P
    let supply = 0n;
    for (const s of sells) {
      if (s.limitPrice <= p) supply += s.amount;
    }

    const execVol = demand < supply ? demand : supply;

    if (execVol > maxVol) {
      maxVol = execVol;
      candidatePrices.length = 0;
      candidatePrices.push(p);
    } else if (execVol === maxVol && execVol > 0n) {
      candidatePrices.push(p);
    }
  }

  if (maxVol === 0n || candidatePrices.length === 0) {
    return { clearingPrice: 0n, maxVolume: 0n };
  }

  // Deterministic midpoint plateau resolution: (minPrice + maxPrice) / 2
  const minP = candidatePrices[0];
  const maxP = candidatePrices[candidatePrices.length - 1];
  const uniformPrice = (minP + maxP) / 2n;

  // Zero-total-quote check: if integer quoteAmount at P* clears 0 quote units, reject match
  const baseDec = BigInt(getTokenDecimals(orders[0].baseToken, tokenDecimals));
  const quoteDec = BigInt(getTokenDecimals(orders[0].quoteToken, tokenDecimals));
  const totalQuote = (maxVol * uniformPrice * 10n ** quoteDec) / (10n ** baseDec * 10n ** 18n);
  if (totalQuote === 0n) {
    return { clearingPrice: 0n, maxVolume: 0n };
  }

  return { clearingPrice: uniformPrice, maxVolume: maxVol };
}

/**
 * Allocate execution fills at uniform clearing price P*.
 * Implements BCS decoupled marginal rationing (marginal prices P_M^B, P_M^S decoupled from P*),
 * pre-allocation quantum dust filtering with mutual volume recalculation,
 * Hamilton-Hare Largest Remainder Method for exact quote conservation,
 * and seller-deducted fee accounting.
 */
export function allocateFills(
  orders: OrderParams[],
  clearingPrice: bigint,
  maxVolume: bigint,
  epochId: number = 0,
  protocolFeeBps: bigint = 0n,
  tokenDecimals?: Map<string, number>
): { fills: TradeFill[]; unfilledOrders: OrderParams[] } {
  if (maxVolume === 0n || clearingPrice === 0n || orders.length === 0) {
    return { fills: [], unfilledOrders: [...orders] };
  }

  const baseDec = BigInt(getTokenDecimals(orders[0].baseToken, tokenDecimals));
  const quoteDec = BigInt(getTokenDecimals(orders[0].quoteToken, tokenDecimals));

  // 1. Quantum Dust Threshold: minimum base quantum yielding >= 1 quote wei
  const numerator = 10n ** baseDec * 10n ** 18n;
  const denominator = clearingPrice * 10n ** quoteDec;
  const deltaQMin = (numerator + denominator - 1n) / denominator;

  // 2. Pre-allocation dust filtering
  const activeOrders = orders.filter((o) => o.amount >= deltaQMin && o.limitPrice > 0n);

  const eligibleBuys = activeOrders
    .filter((o) => o.side === "BUY" && o.limitPrice >= clearingPrice)
    .sort((a, b) => (b.limitPrice > a.limitPrice ? 1 : b.limitPrice < a.limitPrice ? -1 : 0));

  const eligibleSells = activeOrders
    .filter((o) => o.side === "SELL" && o.limitPrice <= clearingPrice)
    .sort((a, b) => (a.limitPrice > b.limitPrice ? 1 : a.limitPrice < b.limitPrice ? -1 : 0));

  if (eligibleBuys.length === 0 || eligibleSells.length === 0) {
    return { fills: [], unfilledOrders: [...orders] };
  }

  // 3. Decoupled Marginal Rationing - BUY side (Highest limit price first)
  const buyFillsMap = new Map<OrderParams, bigint>();
  let remainingBuyVol = maxVolume;

  const buysByPrice = new Map<bigint, OrderParams[]>();
  for (const b of eligibleBuys) {
    const list = buysByPrice.get(b.limitPrice) ?? [];
    list.push(b);
    buysByPrice.set(b.limitPrice, list);
  }
  const buyPrices = Array.from(buysByPrice.keys()).sort((a, b) => (b > a ? 1 : b < a ? -1 : 0));

  for (const p of buyPrices) {
    if (remainingBuyVol === 0n) break;
    const ordersAtPrice = buysByPrice.get(p)!;
    let demandAtPrice = 0n;
    for (const o of ordersAtPrice) demandAtPrice += o.amount;

    if (demandAtPrice <= remainingBuyVol) {
      // Inframarginal level
      for (const o of ordersAtPrice) {
        buyFillsMap.set(o, o.amount);
      }
      remainingBuyVol -= demandAtPrice;
    } else {
      // Marginal price level
      const validOrders = ordersAtPrice.filter(
        (o) => (o.amount * remainingBuyVol) / demandAtPrice >= deltaQMin
      );
      if (validOrders.length > 0) {
        const validDemand = validOrders.reduce((acc, o) => acc + o.amount, 0n);
        let allocatedMarginal = 0n;
        const tempAllocations: { order: OrderParams; share: bigint }[] = [];

        for (const o of validOrders) {
          const share = (o.amount * remainingBuyVol) / validDemand;
          tempAllocations.push({ order: o, share });
          allocatedMarginal += share;
        }

        let rem = remainingBuyVol - allocatedMarginal;
        // Deterministic tie-breaking for base remainder: orderNonce ascending, then trader ascending
        validOrders.sort((a, b) => {
          const na = BigInt(a.nonce ?? a.orderNonce ?? 0);
          const nb = BigInt(b.nonce ?? b.orderNonce ?? 0);
          if (na !== nb) return na < nb ? -1 : 1;
          return a.trader.toLowerCase().localeCompare(b.trader.toLowerCase());
        });

        for (let i = 0; i < validOrders.length && rem > 0n; i++) {
          const item = tempAllocations.find((t) => t.order === validOrders[i])!;
          if (item.share < validOrders[i].amount) {
            item.share += 1n;
            rem -= 1n;
          }
        }

        for (const item of tempAllocations) {
          if (item.share > 0n) {
            buyFillsMap.set(item.order, item.share);
          }
        }
        remainingBuyVol = 0n;
      }
      break;
    }
  }

  // 4. Decoupled Marginal Rationing - SELL side (Lowest limit price first)
  const sellFillsMap = new Map<OrderParams, bigint>();
  let remainingSellVol = maxVolume;

  const sellsByPrice = new Map<bigint, OrderParams[]>();
  for (const s of eligibleSells) {
    const list = sellsByPrice.get(s.limitPrice) ?? [];
    list.push(s);
    sellsByPrice.set(s.limitPrice, list);
  }
  const sellPrices = Array.from(sellsByPrice.keys()).sort((a, b) => (a > b ? 1 : a < b ? -1 : 0));

  for (const p of sellPrices) {
    if (remainingSellVol === 0n) break;
    const ordersAtPrice = sellsByPrice.get(p)!;
    let supplyAtPrice = 0n;
    for (const o of ordersAtPrice) supplyAtPrice += o.amount;

    if (supplyAtPrice <= remainingSellVol) {
      // Inframarginal level
      for (const o of ordersAtPrice) {
        sellFillsMap.set(o, o.amount);
      }
      remainingSellVol -= supplyAtPrice;
    } else {
      // Marginal price level
      const validOrders = ordersAtPrice.filter(
        (o) => (o.amount * remainingSellVol) / supplyAtPrice >= deltaQMin
      );
      if (validOrders.length > 0) {
        const validSupply = validOrders.reduce((acc, o) => acc + o.amount, 0n);
        let allocatedMarginal = 0n;
        const tempAllocations: { order: OrderParams; share: bigint }[] = [];

        for (const o of validOrders) {
          const share = (o.amount * remainingSellVol) / validSupply;
          tempAllocations.push({ order: o, share });
          allocatedMarginal += share;
        }

        let rem = remainingSellVol - allocatedMarginal;
        validOrders.sort((a, b) => {
          const na = BigInt(a.nonce ?? a.orderNonce ?? 0);
          const nb = BigInt(b.nonce ?? b.orderNonce ?? 0);
          if (na !== nb) return na < nb ? -1 : 1;
          return a.trader.toLowerCase().localeCompare(b.trader.toLowerCase());
        });

        for (let i = 0; i < validOrders.length && rem > 0n; i++) {
          const item = tempAllocations.find((t) => t.order === validOrders[i])!;
          if (item.share < validOrders[i].amount) {
            item.share += 1n;
            rem -= 1n;
          }
        }

        for (const item of tempAllocations) {
          if (item.share > 0n) {
            sellFillsMap.set(item.order, item.share);
          }
        }
        remainingSellVol = 0n;
      }
      break;
    }
  }

  // 5. Mutual Volume Recalculation & Discrete Quantum Post-Validation Loop
  // Revalidates mutual volume and enforces that every retained fill is strictly >= deltaQMin.
  // If asymmetric trimming reduces an order's fill below deltaQMin, that fill is deterministically
  // eliminated, mutual volume is recalculated, and trimming re-evaluates until all fills satisfy
  // deltaQMin and sum(buy) == sum(sell), or the book safely resolves to zero fills.
  while (true) {
    let totalBuyBase = Array.from(buyFillsMap.values()).reduce((acc, v) => acc + v, 0n);
    let totalSellBase = Array.from(sellFillsMap.values()).reduce((acc, v) => acc + v, 0n);
    const qFinal = totalBuyBase < totalSellBase ? totalBuyBase : totalSellBase;

    if (qFinal === 0n) {
      return { fills: [], unfilledOrders: [...orders] };
    }

    let adjustedInThisPass = false;

    // Trim excess BUY volume if asymmetrical
    if (totalBuyBase > qFinal) {
      let excess = totalBuyBase - qFinal;
      const sortedBuys = Array.from(buyFillsMap.entries()).sort((a, b) => {
        if (a[0].limitPrice !== b[0].limitPrice) {
          return a[0].limitPrice > b[0].limitPrice ? 1 : -1; // lowest price trimmed first
        }
        const na = BigInt(a[0].nonce ?? a[0].orderNonce ?? 0);
        const nb = BigInt(b[0].nonce ?? b[0].orderNonce ?? 0);
        if (na !== nb) return na > nb ? -1 : 1; // highest nonce trimmed first
        return b[0].trader.toLowerCase().localeCompare(a[0].trader.toLowerCase());
      });

      for (const [order, filled] of sortedBuys) {
        if (excess === 0n) break;
        if (filled <= excess) {
          buyFillsMap.delete(order);
          excess -= filled;
          adjustedInThisPass = true;
        } else {
          const remaining = filled - excess;
          if (remaining < deltaQMin) {
            buyFillsMap.delete(order);
            adjustedInThisPass = true;
            break;
          } else {
            buyFillsMap.set(order, remaining);
            excess = 0n;
            adjustedInThisPass = true;
            break;
          }
        }
      }
    }

    // Trim excess SELL volume if asymmetrical
    totalBuyBase = Array.from(buyFillsMap.values()).reduce((acc, v) => acc + v, 0n);
    totalSellBase = Array.from(sellFillsMap.values()).reduce((acc, v) => acc + v, 0n);
    const qFinalAfterBuyTrim = totalBuyBase < totalSellBase ? totalBuyBase : totalSellBase;

    if (qFinalAfterBuyTrim === 0n) {
      return { fills: [], unfilledOrders: [...orders] };
    }

    if (totalSellBase > qFinalAfterBuyTrim) {
      let excess = totalSellBase - qFinalAfterBuyTrim;
      const sortedSells = Array.from(sellFillsMap.entries()).sort((a, b) => {
        if (a[0].limitPrice !== b[0].limitPrice) {
          return a[0].limitPrice < b[0].limitPrice ? 1 : -1; // highest price trimmed first
        }
        const na = BigInt(a[0].nonce ?? a[0].orderNonce ?? 0);
        const nb = BigInt(b[0].nonce ?? b[0].orderNonce ?? 0);
        if (na !== nb) return na > nb ? -1 : 1; // highest nonce trimmed first
        return b[0].trader.toLowerCase().localeCompare(a[0].trader.toLowerCase());
      });

      for (const [order, filled] of sortedSells) {
        if (excess === 0n) break;
        if (filled <= excess) {
          sellFillsMap.delete(order);
          excess -= filled;
          adjustedInThisPass = true;
        } else {
          const remaining = filled - excess;
          if (remaining < deltaQMin) {
            sellFillsMap.delete(order);
            adjustedInThisPass = true;
            break;
          } else {
            sellFillsMap.set(order, remaining);
            excess = 0n;
            adjustedInThisPass = true;
            break;
          }
        }
      }
    }

    // Recheck: filter any residual fills strictly below deltaQMin
    for (const [order, filled] of Array.from(buyFillsMap.entries())) {
      if (filled < deltaQMin) {
        buyFillsMap.delete(order);
        adjustedInThisPass = true;
      }
    }
    for (const [order, filled] of Array.from(sellFillsMap.entries())) {
      if (filled < deltaQMin) {
        sellFillsMap.delete(order);
        adjustedInThisPass = true;
      }
    }

    const finalBuy = Array.from(buyFillsMap.values()).reduce((acc, v) => acc + v, 0n);
    const finalSell = Array.from(sellFillsMap.values()).reduce((acc, v) => acc + v, 0n);

    if (finalBuy === 0n || finalSell === 0n) {
      return { fills: [], unfilledOrders: [...orders] };
    }

    if (finalBuy === finalSell && !adjustedInThisPass) {
      break;
    }
    if (finalBuy === finalSell) {
      const allBuysValid = Array.from(buyFillsMap.values()).every((v) => v >= deltaQMin);
      const allSellsValid = Array.from(sellFillsMap.values()).every((v) => v >= deltaQMin);
      if (allBuysValid && allSellsValid) {
        break;
      }
    }
  }

  const qFinal = Array.from(buyFillsMap.values()).reduce((acc, v) => acc + v, 0n);

  // 6. Canonical Market Total Quote
  const totalQuote = (qFinal * clearingPrice * 10n ** quoteDec) / (10n ** baseDec * 10n ** 18n);
  if (totalQuote === 0n) {
    return { fills: [], unfilledOrders: [...orders] };
  }

  // 7. Hamilton-Hare Quote Apportionment - BUY side
  const buyItems: {
    order: OrderParams;
    baseFilled: bigint;
    floorQuote: bigint;
    rem: bigint;
    finalQuote: bigint;
  }[] = [];

  let sumBuyFloor = 0n;
  for (const [order, baseFilled] of buyFillsMap.entries()) {
    if (baseFilled > 0n) {
      const exactQuote = baseFilled * totalQuote;
      const floorQuote = exactQuote / qFinal;
      const rem = exactQuote % qFinal;
      sumBuyFloor += floorQuote;
      buyItems.push({
        order,
        baseFilled,
        floorQuote,
        rem,
        finalQuote: floorQuote
      });
    }
  }

  const buyShortfall = Number(totalQuote - sumBuyFloor);
  buyItems.sort((a, b) => {
    if (a.rem !== b.rem) return a.rem > b.rem ? -1 : 1;
    const na = BigInt(a.order.nonce ?? a.order.orderNonce ?? 0);
    const nb = BigInt(b.order.nonce ?? b.order.orderNonce ?? 0);
    if (na !== nb) return na < nb ? -1 : 1;
    return a.order.trader.toLowerCase().localeCompare(b.order.trader.toLowerCase());
  });

  for (let i = 0; i < buyShortfall && i < buyItems.length; i++) {
    buyItems[i].finalQuote += 1n;
  }

  // 8. Hamilton-Hare Quote Apportionment - SELL side & Fee Accounting
  const sellItems: {
    order: OrderParams;
    baseFilled: bigint;
    floorQuote: bigint;
    rem: bigint;
    finalGrossQuote: bigint;
  }[] = [];

  let sumSellFloor = 0n;
  for (const [order, baseFilled] of sellFillsMap.entries()) {
    if (baseFilled > 0n) {
      const exactQuote = baseFilled * totalQuote;
      const floorQuote = exactQuote / qFinal;
      const rem = exactQuote % qFinal;
      sumSellFloor += floorQuote;
      sellItems.push({
        order,
        baseFilled,
        floorQuote,
        rem,
        finalGrossQuote: floorQuote
      });
    }
  }

  const sellShortfall = Number(totalQuote - sumSellFloor);
  sellItems.sort((a, b) => {
    if (a.rem !== b.rem) return a.rem > b.rem ? -1 : 1;
    const na = BigInt(a.order.nonce ?? a.order.orderNonce ?? 0);
    const nb = BigInt(b.order.nonce ?? b.order.orderNonce ?? 0);
    if (na !== nb) return na < nb ? -1 : 1;
    return a.order.trader.toLowerCase().localeCompare(b.order.trader.toLowerCase());
  });

  for (let i = 0; i < sellShortfall && i < sellItems.length; i++) {
    sellItems[i].finalGrossQuote += 1n;
  }

  // 9. Build Fill Records
  const fills: TradeFill[] = [];

  for (const b of buyItems) {
    const nonceBig = BigInt(b.order.nonce ?? b.order.orderNonce ?? 0);
    fills.push({
      orderId: computeCanonicalOrderId(b.order.trader, nonceBig, epochId),
      orderNonce: nonceBig,
      trader: b.order.trader,
      side: "BUY",
      baseToken: b.order.baseToken,
      quoteToken: b.order.quoteToken,
      baseAmountFilled: b.baseFilled,
      quoteAmountFilled: b.finalQuote,
      clearingPrice,
      feeAmount: 0n
    });
  }

  for (const s of sellItems) {
    const fee = protocolFeeBps > 0n ? (s.finalGrossQuote * protocolFeeBps) / 10000n : 0n;
    if (fee > s.finalGrossQuote) {
      throw new Error(`Fee amount ${fee} exceeds seller gross proceeds ${s.finalGrossQuote}`);
    }
    if (fee > MAX_ENCODABLE_FEE) {
      throw new Error(
        `Fee amount ${fee} exceeds 16-byte uint128 DA encoding limit (${MAX_ENCODABLE_FEE}).`
      );
    }
    const netQuote = s.finalGrossQuote - fee;
    const nonceBig = BigInt(s.order.nonce ?? s.order.orderNonce ?? 0);
    fills.push({
      orderId: computeCanonicalOrderId(s.order.trader, nonceBig, epochId),
      orderNonce: nonceBig,
      trader: s.order.trader,
      side: "SELL",
      baseToken: s.order.baseToken,
      quoteToken: s.order.quoteToken,
      baseAmountFilled: s.baseFilled,
      quoteAmountFilled: netQuote,
      clearingPrice,
      feeAmount: fee
    });
  }

  // 10. Unfilled orders tracking
  const unfilledOrders: OrderParams[] = [];
  for (const o of orders) {
    const filled = o.side === "BUY" ? (buyFillsMap.get(o) ?? 0n) : (sellFillsMap.get(o) ?? 0n);
    if (filled < o.amount) {
      unfilledOrders.push({ ...o, amount: o.amount - filled });
    }
  }

  return { fills, unfilledOrders };
}

/**
 * Compute the Data Availability hash (dataHash) for L1 batch anchoring.
 * Matches keccak256(canonical JSON byte encoding of fills).
 */
export function computeDataHash(fills: TradeFill[]): string {
  if (fills.length === 0) return ethers.ZeroHash;
  const serialized = JSON.stringify(
    fills.map((f) => ({
      orderId: f.orderId,
      trader: f.trader.toLowerCase(),
      side: f.side,
      baseFilled: f.baseAmountFilled.toString(),
      quoteFilled: f.quoteAmountFilled.toString(),
      clearingPrice: f.clearingPrice.toString()
    }))
  );
  return ethers.keccak256(ethers.toUtf8Bytes(serialized));
}

/**
 * Master Batch Execution Coordinator:
 * 1. Validates orders: intra-epoch deduplication, epoch expiration, and consumed fill nonces.
 * 2. Computes uniform clearing price P* and max volume Q*.
 * 3. Allocates fills with decoupled marginal fairness and Hamilton-Hare quote conservation.
 * 4. Updates AccountLedger balances and registers consumed fill nonces.
 * 5. Generates state commitments (newStateRoot, withdrawalRoot, dataHash, daPayload).
 */
export const MAX_UINT64_BLOCK = 0xffffffffffffffffn;

/**
 * Validates a block height using Number.isSafeInteger (for number inputs) or exact uint64 bigint bounds [1, 2^64 - 1].
 * Prevents IEEE-754 precision loss on block heights >= 2^53.
 */
export function parseValidBlockHeight(value: unknown, contextLabel: string): bigint {
  if (typeof value === "bigint") {
    if (value <= 0n || value > MAX_UINT64_BLOCK) {
      throw new Error(`${contextLabel}: block height ${value} out of uint64 bounds [1, 2^64-1]`);
    }
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value <= 0) {
      throw new Error(
        `${contextLabel}: block height must be a positive safe integer or uint64 bigint, got ${value}`
      );
    }
    return BigInt(value);
  }
  throw new Error(
    `${contextLabel}: block height must be a positive safe integer or uint64 bigint, got ${value}`
  );
}

export function executeBatchFBA(
  batchId: number,
  epochId: number,
  orders: OrderParams[],
  ledger: AccountLedger,
  withdrawals: WithdrawalClaim[],
  chainId: number,
  settlerAddress: string,
  currentL1BlockNumber: number | bigint,
  protocolFeeBps: bigint = 0n,
  feeVault?: string,
  tokenDecimals?: Map<string, number>,
  depositCutoff?: { blockNumber: number | bigint; blockHash: string },
  deposits?: Array<{ trader: string; asset: string; amount: bigint }>
): BatchExecutionResult {
  if (typeof chainId !== "number" || !Number.isSafeInteger(chainId) || chainId <= 0) {
    throw new Error(`executeBatchFBA: chainId must be a positive safe integer, got ${chainId}`);
  }
  if (!settlerAddress || typeof settlerAddress !== "string" || !ethers.isAddress(settlerAddress)) {
    throw new Error(`executeBatchFBA: invalid or missing settlerAddress "${settlerAddress}"`);
  }
  if (ethers.getAddress(settlerAddress) === ethers.ZeroAddress) {
    throw new Error("executeBatchFBA: settlerAddress cannot be the zero address");
  }
  const currentBlockBig = parseValidBlockHeight(
    currentL1BlockNumber,
    "executeBatchFBA: trusted currentL1BlockNumber"
  );

  const prevStateRoot = ledger.computeStateRoot();

  if (deposits && deposits.length > 0) {
    for (const dep of deposits) {
      if (dep.amount > 0n) {
        ledger.credit(dep.trader, dep.asset, dep.amount);
      }
    }
  }

  // 0. Pre-matching Order Hygiene, Expiry Enforcement & Model A Nonce Filtering
  // A. Count occurrences of (trader, nonce) within this batch and validate uint64 range
  const nonceCounts = new Map<string, number>();
  for (const o of orders) {
    const rawNonce = o.orderNonce ?? o.nonce ?? 0;
    const nonceBig = BigInt(rawNonce);
    if (nonceBig < 0n || nonceBig > 0xffffffffffffffffn) {
      throw new Error(`executeBatchFBA: order nonce ${rawNonce} out of uint64 range [0, 2^64-1]`);
    }
    const key = `${o.trader.toLowerCase()}:${nonceBig.toString()}`;
    nonceCounts.set(key, (nonceCounts.get(key) ?? 0) + 1);
  }

  // B. Filter valid orders: reject invalid/expired expiryBlock, wrong epochId, intra-epoch duplicates, and consumed fill nonces
  const validOrders = orders.filter((o) => {
    if (o.amount <= 0n || o.limitPrice <= 0n) return false;
    // Mandatory expiryBlock validation using safe-integer / uint64 bigint bounds [1, 2^64-1]
    let expiryBig: bigint;
    if (typeof o.expiryBlock === "bigint") {
      if (o.expiryBlock <= 0n || o.expiryBlock > MAX_UINT64_BLOCK) return false;
      expiryBig = o.expiryBlock;
    } else if (typeof o.expiryBlock === "number") {
      if (!Number.isSafeInteger(o.expiryBlock) || o.expiryBlock <= 0) return false;
      expiryBig = BigInt(o.expiryBlock);
    } else {
      return false;
    }
    // Semantics: expiryBlock is the final L1 block height in which the order remains valid (inclusive).
    // Orders are strictly invalid when currentL1BlockNumber > expiryBlock.
    if (currentBlockBig > expiryBig) {
      return false;
    }
    // Epoch binding check: if order has an epochId, it must match current epochId
    if (o.epochId !== undefined && o.epochId !== epochId) return false;
    const nonceBig = BigInt(o.orderNonce ?? o.nonce ?? 0);
    // Check if nonce was already executed in a past fill
    if (ledger.isFillNonceConsumed(o.trader, nonceBig)) return false;
    // Intra-epoch deduplication: if multiple orders share (trader, nonce), drop all of them
    const key = `${o.trader.toLowerCase()}:${nonceBig.toString()}`;
    if ((nonceCounts.get(key) ?? 0) > 1) return false;
    return true;
  });

  // 1. Calculate Uniform Clearing Price
  const { clearingPrice, maxVolume } = calculateUniformClearingPrice(validOrders, tokenDecimals);

  // 2. Allocate Fills
  const { fills, unfilledOrders } = allocateFills(
    validOrders,
    clearingPrice,
    maxVolume,
    epochId,
    protocolFeeBps,
    tokenDecimals
  );

  // 3. Update Ledger Balances and Consume Nonces
  for (const fill of fills) {
    if (fill.side === "BUY") {
      // Buyer pays quote token, receives base token
      ledger.debit(fill.trader, fill.quoteToken, fill.quoteAmountFilled);
      ledger.credit(fill.trader, fill.baseToken, fill.baseAmountFilled);
    } else {
      // Seller pays base token, receives net quote token
      ledger.debit(fill.trader, fill.baseToken, fill.baseAmountFilled);
      ledger.credit(fill.trader, fill.quoteToken, fill.quoteAmountFilled);
      if (fill.feeAmount > 0n && feeVault) {
        ledger.credit(feeVault, fill.quoteToken, fill.feeAmount);
      }
    }
    // Model A: consume persistent fill nonce upon execution
    ledger.consumeFillNonce(fill.trader, fill.orderNonce);
  }

  // 4. Process L1 Withdrawals
  for (const w of withdrawals) {
    ledger.debit(w.recipient, w.asset, w.amount);
  }

  // 5. Compute State Roots and DA Payload
  const newStateRoot = ledger.computeStateRoot("V2_ACTIVE");
  const postAccountCount = ledger.getNonZeroAccountCount();
  if (postAccountCount > MAX_CHALLENGEABLE_ACCOUNTS) {
    throw new Error(
      `executeBatchFBA: resulting non-zero account count (${postAccountCount}) exceeds MAX_CHALLENGEABLE_ACCOUNTS (${MAX_CHALLENGEABLE_ACCOUNTS})`
    );
  }
  const { root: withdrawalRoot } = buildWithdrawalTree(
    withdrawals,
    chainId,
    settlerAddress,
    batchId
  );

  // Group fills by market (baseToken, quoteToken)
  const marketsMap = new Map<string, CanonicalMarketSection>();
  for (const fill of fills) {
    const key = `${fill.baseToken.toLowerCase()}:${fill.quoteToken.toLowerCase()}`;
    let market = marketsMap.get(key);
    if (!market) {
      market = {
        baseToken: fill.baseToken,
        quoteToken: fill.quoteToken,
        clearingPrice: fill.clearingPrice,
        totalVolume: 0n,
        fills: []
      };
      marketsMap.set(key, market);
    }
    if (fill.side === "BUY") {
      market.totalVolume += fill.baseAmountFilled;
    }
    market.fills.push({
      orderNonce: fill.orderNonce,
      trader: fill.trader,
      orderId: fill.orderId,
      side: fill.side,
      baseAmountFilled: fill.baseAmountFilled,
      quoteAmountFilled: fill.quoteAmountFilled,
      feeAmount: fill.feeAmount
    });
  }

  const markets = Array.from(marketsMap.values());
  const daPayloadData: CanonicalBatchDAPayload = {
    version: CANONICAL_DA_VERSION,
    batchId,
    epochId,
    feeVault: feeVault ? ethers.getAddress(feeVault) : undefined,
    depositCutoffBlockNumber: depositCutoff?.blockNumber ?? 0n,
    depositCutoffBlockHash: depositCutoff?.blockHash ?? ethers.ZeroHash,
    postAccountCount,
    markets,
    withdrawals: withdrawals.map((w) => ({
      index: w.index,
      recipient: w.recipient,
      asset: w.asset,
      amount: w.amount
    }))
  };

  const daPayload = encodeBatchDA(daPayloadData);
  const dataHash = computeCanonicalDataHash(daPayload);

  const actualClearedVolume =
    fills.length > 0
      ? fills.filter((f) => f.side === "BUY").reduce((a, f) => a + f.baseAmountFilled, 0n)
      : 0n;

  return {
    batchId,
    epochId,
    clearingPrice,
    totalVolume: actualClearedVolume,
    fills,
    prevStateRoot,
    newStateRoot,
    withdrawalRoot,
    dataHash,
    daPayload,
    withdrawals,
    unfilledOrders,
    postAccountCount
  };
}

// ============================================================================
// Native QOR Denomination Boundary Utilities
// QoreChain EVM uses 18 decimals (wei); Cosmos uses 6 decimals (uqor).
// 1 uqor = 10^12 wei (1 QOR = 10^6 uqor = 10^18 wei)
// ============================================================================
export const WEI_PER_UQOR = 1_000_000_000_000n; // 10^12 wei

export function uqorToWei(uqor: bigint): bigint {
  return uqor * WEI_PER_UQOR;
}

export function weiToUqor(wei: bigint): { uqor: bigint; remainderWei: bigint } {
  return {
    uqor: wei / WEI_PER_UQOR,
    remainderWei: wei % WEI_PER_UQOR
  };
}

export function weiToUqorStrict(wei: bigint): bigint {
  const { uqor, remainderWei } = weiToUqor(wei);
  if (remainderWei !== 0n) {
    throw new Error(
      `weiToUqorStrict: sub-uqor remainder of ${remainderWei} wei cannot be converted to uqor without loss of precision`
    );
  }
  return uqor;
}
