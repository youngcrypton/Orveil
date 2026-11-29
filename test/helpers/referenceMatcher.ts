import { ethers } from "ethers";
import { OrderParams, OrderSide } from "../../client/orderClient";

/**
 * Cleanroom Reference Matcher & PRNG Test Harness
 * 
 * Strict cleanroom implementation with zero imports from sequencer/matchingEngine.ts.
 * Implements:
 * 1. SeededPRNG using Knuth 32-bit Linear Congruential Generator (LCG).
 * 2. Independent BCS decoupled marginal rationing matching engine.
 * 3. Pre-allocation quantum dust filtering with mutual volume recalculation.
 * 4. Hamilton-Hare Largest Remainder quote token apportionment.
 * 5. Seller-deducted protocol fee accounting.
 */

export class SeededPRNG {
  private state: bigint;

  constructor(seed: number | bigint = 0x05765001) {
    this.state = BigInt(seed) & 0xffffffffn;
  }

  public next(): number {
    this.state = (this.state * 1664525n + 1013904223n) & 0xffffffffn;
    return Number(this.state) / 4294967296;
  }

  public nextInt(min: number, max: number): number {
    return Math.floor(this.next() * (max - min + 1)) + min;
  }

  public shuffle<T>(array: T[]): T[] {
    const copy = [...array];
    for (let i = copy.length - 1; i > 0; i--) {
      const j = Math.floor(this.next() * (i + 1));
      [copy[i], copy[j]] = [copy[j], copy[i]];
    }
    return copy;
  }
}

export interface ReferenceTradeFill {
  orderNonce: bigint;
  trader: string;
  side: OrderSide;
  baseToken: string;
  quoteToken: string;
  baseAmountFilled: bigint;
  quoteAmountFilled: bigint;
  clearingPrice: bigint;
  feeAmount: bigint;
}

const refTokenDecimalsRegistry = new Map<string, number>([
  [ethers.ZeroAddress.toLowerCase(), 18] // EVM Native QOR = 18 decimals (wei)
]);

export function registerRefTokenDecimals(tokenAddress: string, decimals: number): void {
  const norm =
    !tokenAddress || tokenAddress === "" || tokenAddress.toLowerCase() === ethers.ZeroAddress.toLowerCase()
      ? ethers.ZeroAddress.toLowerCase()
      : ethers.getAddress(tokenAddress).toLowerCase();
  refTokenDecimalsRegistry.set(norm, decimals);
}

export function getRefTokenDecimals(tokenAddress: string): number {
  const norm =
    !tokenAddress || tokenAddress === "" || tokenAddress.toLowerCase() === ethers.ZeroAddress.toLowerCase()
      ? ethers.ZeroAddress.toLowerCase()
      : ethers.getAddress(tokenAddress).toLowerCase();
  if (refTokenDecimalsRegistry.has(norm)) {
    return refTokenDecimalsRegistry.get(norm)!;
  }
  throw new Error(`getRefTokenDecimals: unregistered token decimals for ${tokenAddress}`);
}

export function calculateRefQuoteAmount(
  baseAmount: bigint,
  clearingPrice: bigint,
  baseToken: string,
  quoteToken: string
): bigint {
  const baseDec = BigInt(getRefTokenDecimals(baseToken));
  const quoteDec = BigInt(getRefTokenDecimals(quoteToken));
  const numerator = baseAmount * clearingPrice * 10n ** quoteDec;
  const denominator = 10n ** baseDec * 10n ** 18n;
  return numerator / denominator;
}

export function calculateReferenceUniformClearingPrice(orders: OrderParams[]): {
  clearingPrice: bigint;
  maxVolume: bigint;
} {
  const buys = orders.filter((o) => o.side === "BUY" && o.amount > 0n && o.limitPrice > 0n);
  const sells = orders.filter((o) => o.side === "SELL" && o.amount > 0n && o.limitPrice > 0n);

  if (buys.length === 0 || sells.length === 0) {
    return { clearingPrice: 0n, maxVolume: 0n };
  }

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
    let demand = 0n;
    for (const b of buys) {
      if (b.limitPrice >= p) demand += b.amount;
    }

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

  const minP = candidatePrices[0];
  const maxP = candidatePrices[candidatePrices.length - 1];
  const uniformPrice = (minP + maxP) / 2n;

  // Zero-total-quote check
  const baseDec = BigInt(getRefTokenDecimals(orders[0].baseToken));
  const quoteDec = BigInt(getRefTokenDecimals(orders[0].quoteToken));
  const totalQuote = (maxVol * uniformPrice * 10n ** quoteDec) / (10n ** baseDec * 10n ** 18n);
  if (totalQuote === 0n) {
    return { clearingPrice: 0n, maxVolume: 0n };
  }

  return { clearingPrice: uniformPrice, maxVolume: maxVol };
}

export function allocateReferenceFills(
  orders: OrderParams[],
  clearingPrice: bigint,
  maxVolume: bigint,
  protocolFeeBps: bigint = 0n
): { fills: ReferenceTradeFill[]; unfilledOrders: OrderParams[] } {
  if (maxVolume === 0n || clearingPrice === 0n || orders.length === 0) {
    return { fills: [], unfilledOrders: [...orders] };
  }

  const baseDec = BigInt(getRefTokenDecimals(orders[0].baseToken));
  const quoteDec = BigInt(getRefTokenDecimals(orders[0].quoteToken));

  // 1. Quantum Dust Threshold
  const numerator = 10n ** baseDec * 10n ** 18n;
  const denominator = clearingPrice * 10n ** quoteDec;
  const deltaQMin = (numerator + denominator - 1n) / denominator;

  // 2. Filter orders that have total amount < deltaQMin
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

  // 3. Decoupled Marginal Rationing - BUY side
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

  // 4. Decoupled Marginal Rationing - SELL side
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
          return a[0].limitPrice > b[0].limitPrice ? 1 : -1;
        }
        const na = BigInt(a[0].nonce ?? a[0].orderNonce ?? 0);
        const nb = BigInt(b[0].nonce ?? b[0].orderNonce ?? 0);
        if (na !== nb) return na > nb ? -1 : 1;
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
          return a[0].limitPrice < b[0].limitPrice ? 1 : -1;
        }
        const na = BigInt(a[0].nonce ?? a[0].orderNonce ?? 0);
        const nb = BigInt(b[0].nonce ?? b[0].orderNonce ?? 0);
        if (na !== nb) return na > nb ? -1 : 1;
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
  const fills: ReferenceTradeFill[] = [];

  for (const b of buyItems) {
    const nonceBig = BigInt(b.order.nonce ?? b.order.orderNonce ?? 0);
    fills.push({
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
    const netQuote = s.finalGrossQuote - fee;
    const nonceBig = BigInt(s.order.nonce ?? s.order.orderNonce ?? 0);
    fills.push({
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
