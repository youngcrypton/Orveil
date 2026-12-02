/** Truncate hex strings or addresses for compact table/header display. */
export function truncateHex(value: string, head = 8, tail = 6): string {
  if (!value || value.length <= head + tail + 3) {
    return value;
  }
  return `${value.slice(0, head)}...${value.slice(-tail)}`;
}

/** Format an ISO timestamp or Unix seconds into a concise UTC string. */
export function formatTimestamp(value: string | number | null | undefined): string {
  if (value === null || value === undefined || value === "") {
    return "Unavailable";
  }
  const date = typeof value === "number" ? new Date(value * 1000) : new Date(value);
  if (Number.isNaN(date.getTime())) {
    return String(value);
  }
  return date.toISOString().replace("T", " ").replace(/\.\d{3}Z$/, " UTC");
}

/** Format a duration in seconds into a compact human-readable string. */
export function formatDurationSeconds(totalSeconds: number | null | undefined): string {
  if (totalSeconds === null || totalSeconds === undefined || !Number.isFinite(totalSeconds)) {
    return "Unavailable";
  }
  const s = Math.max(0, Math.floor(totalSeconds));
  if (s === 0) return "0s";
  const hours = Math.floor(s / 3600);
  const mins = Math.floor((s % 3600) / 60);
  const secs = s % 60;
  const parts: string[] = [];
  if (hours > 0) parts.push(`${hours}h`);
  if (mins > 0) parts.push(`${mins}m`);
  if (secs > 0 || parts.length === 0) parts.push(`${secs}s`);
  return parts.join(" ");
}

/** Format elapsed age between two Unix-second timestamps into d/h/m. */
export function formatRelativeAgeSeconds(
  pastUnix: number | null | undefined,
  refUnix: number | null | undefined
): string | null {
  if (
    pastUnix === null ||
    pastUnix === undefined ||
    refUnix === null ||
    refUnix === undefined ||
    !Number.isFinite(pastUnix) ||
    !Number.isFinite(refUnix)
  ) {
    return null;
  }
  const diff = Math.max(0, Math.floor(refUnix - pastUnix));
  const days = Math.floor(diff / 86400);
  const hours = Math.floor((diff % 86400) / 3600);
  const mins = Math.floor((diff % 3600) / 60);
  if (days > 0) return `${days}d ${hours}h ago`;
  if (hours > 0) return `${hours}h ${mins}m ago`;
  if (mins > 0) return `${mins}m ago`;
  return `${diff}s ago`;
}

export interface CustodyBreakdown {
  vaultWei: bigint;
  bondWei: bigint;
  liabilitiesWei: bigint;
  expectedWei: bigint;
  deltaWei: bigint;
  bondBps: bigint;
  liabilitiesBps: bigint;
  bondPctLabel: string;
  liabilitiesPctLabel: string;
  deltaLabel: string;
}

function formatBps(bps: bigint): string {
  const whole = bps / 100n;
  const frac = (bps % 100n).toString().padStart(2, "0");
  return `${whole.toString()}.${frac}%`;
}

/**
 * Compute exact custody breakdown and proportional allocation percentages
 * strictly using BigInt integer arithmetic (zero floating-point math).
 */
export function computeCustodyBreakdown(
  vaultWeiStr: string,
  bondWeiStr: string,
  liabilitiesWeiStr: string,
  expectedWeiStr: string
): CustodyBreakdown | null {
  try {
    const vaultWei = BigInt(vaultWeiStr);
    const bondWei = BigInt(bondWeiStr);
    const liabilitiesWei = BigInt(liabilitiesWeiStr);
    const expectedWei = BigInt(expectedWeiStr);
    const deltaWei = vaultWei - expectedWei;
    const denominator = bondWei + liabilitiesWei;

    const bondBps = denominator > 0n ? (bondWei * 10_000n) / denominator : 0n;
    const liabilitiesBps = denominator > 0n ? 10_000n - bondBps : 0n;

    const deltaLabel =
      deltaWei === 0n
        ? "0 wei discrepancy"
        : deltaWei > 0n
          ? `+${deltaWei.toString()} wei surplus`
          : `${deltaWei.toString()} wei deficit`;

    return {
      vaultWei,
      bondWei,
      liabilitiesWei,
      expectedWei,
      deltaWei,
      bondBps,
      liabilitiesBps,
      bondPctLabel: formatBps(bondBps),
      liabilitiesPctLabel: formatBps(liabilitiesBps),
      deltaLabel
    };
  } catch {
    return null;
  }
}

export const DIANA_EXPLORER_BASE = "https://explore.qore.network";

/** Format an integer wei string into a fixed-decimal QOR/token string using BigInt arithmetic only. */
export function formatWeiToFixed(
  weiStr: string | null | undefined,
  decimals = 18,
  displayDecimals = 6
): string {
  if (!weiStr || !/^-?\d+$/.test(weiStr)) {
    return "Unavailable";
  }
  const raw = BigInt(weiStr);
  const negative = raw < 0n;
  const abs = negative ? -raw : raw;
  const scale = 10n ** BigInt(decimals);
  const whole = abs / scale;
  const rem = abs % scale;
  const fracFull = rem.toString().padStart(decimals, "0");
  const fracTrimmed = fracFull.slice(0, Math.min(displayDecimals, decimals)).replace(/0+$/, "");
  const formatted = fracTrimmed.length > 0 ? `${whole.toString()}.${fracTrimmed}` : whole.toString();
  return negative ? `-${formatted}` : formatted;
}

/** Count byte length of a 0x-prefixed hex payload without allocating buffers. */
export function hexByteLength(hexStr: string | null | undefined): number | null {
  if (!hexStr || typeof hexStr !== "string") return null;
  const stripped = hexStr.startsWith("0x") ? hexStr.slice(2) : hexStr;
  if (stripped.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(stripped)) return null;
  return stripped.length / 2;
}


