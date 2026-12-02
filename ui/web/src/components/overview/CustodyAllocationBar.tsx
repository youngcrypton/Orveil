import type { CustodyBreakdown } from "@/lib/format";

interface CustodyAllocationBarProps {
  breakdown: CustodyBreakdown;
  solvencyExact: boolean;
}

export function CustodyAllocationBar({ breakdown, solvencyExact }: CustodyAllocationBarProps) {
  const bondWidthPct = `${Number(breakdown.bondBps / 100n)}.${(breakdown.bondBps % 100n)
    .toString()
    .padStart(2, "0")}%`;
  const liabilitiesWidthPct = `${Number(breakdown.liabilitiesBps / 100n)}.${(
    breakdown.liabilitiesBps % 100n
  )
    .toString()
    .padStart(2, "0")}%`;

  const hasLiabilities = breakdown.liabilitiesWei > 0n;
  const hasBond = breakdown.bondWei > 0n;

  return (
    <div className="flex flex-col gap-2">
      <div
        role="img"
        aria-label={`Custody partition: Sequencer Bond ${breakdown.bondPctLabel}, User Liabilities ${breakdown.liabilitiesPctLabel}, discrepancy ${breakdown.deltaLabel}`}
        className="flex h-2.5 w-full overflow-hidden rounded-[4px] border border-[var(--border-subtle)] bg-[var(--bg-secondary)]"
      >
        {hasBond && (
          <div
            style={{ width: bondWidthPct }}
            className="h-full bg-[var(--accent-primary)]"
            title={`Sequencer Bond: ${breakdown.bondPctLabel}`}
          />
        )}
        {hasLiabilities && (
          <div
            style={{ width: liabilitiesWidthPct }}
            className="h-full min-w-[6px] border-l border-[var(--bg-primary)] bg-[var(--status-success)]"
            title={`User Liabilities: ${breakdown.liabilitiesPctLabel}`}
          />
        )}
      </div>

      <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-1.5 text-[12px]">
        <div className="flex flex-wrap items-center gap-x-5 gap-y-1">
          <span className="inline-flex items-center gap-2 text-[var(--text-secondary)]">
            <span className="h-2 w-2 rounded-[2px] bg-[var(--accent-primary)]" aria-hidden="true" />
            <span>Sequencer Bond</span>
            <span className="tabular-nums-mono text-[var(--text-primary)]">{breakdown.bondPctLabel}</span>
          </span>
          <span className="inline-flex items-center gap-2 text-[var(--text-secondary)]">
            <span className="h-2 w-2 rounded-[2px] bg-[var(--status-success)]" aria-hidden="true" />
            <span>User Liabilities</span>
            <span className="tabular-nums-mono text-[var(--text-primary)]">
              {breakdown.liabilitiesPctLabel}
            </span>
          </span>
        </div>

        <span
          className={`tabular-nums-mono ${
            solvencyExact ? "text-[var(--status-success-text)]" : "text-[var(--status-error-text)]"
          }`}
        >
          {breakdown.deltaLabel}
        </span>
      </div>
    </div>
  );
}
