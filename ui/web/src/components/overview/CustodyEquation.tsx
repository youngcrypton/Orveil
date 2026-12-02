import { ShieldAlert, ShieldCheck, XCircle } from "lucide-react";
import { CustodyAllocationBar } from "@/components/overview/CustodyAllocationBar";
import { MetricReadout } from "@/components/shared/MetricReadout";
import { ProvenanceLine } from "@/components/shared/ProvenanceLine";
import { Badge } from "@/components/ui/badge";
import type { OverviewResponse } from "@/lib/api";
import { computeCustodyBreakdown } from "@/lib/format";

interface CustodyEquationProps {
  overview: OverviewResponse | null;
  loading: boolean;
}

export function CustodyEquation({ overview, loading }: CustodyEquationProps) {
  const breakdown = overview
    ? computeCustodyBreakdown(
        overview.custody.vaultBalanceWei,
        overview.sequencer.bondWei,
        overview.custody.totalUserLiabilitiesNativeWei,
        overview.custody.expectedVaultWei
      )
    : null;

  return (
    <section aria-labelledby="zone-custody-heading" className="flex flex-col gap-4 py-5 border-b border-[var(--border-subtle)]">
      <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex flex-col gap-1 sm:flex-row sm:flex-wrap sm:items-baseline sm:gap-3">
          <h2
            id="zone-custody-heading"
            className="text-[12px] font-semibold uppercase tracking-[0.06em] text-[var(--text-muted)]"
          >
            Zone A · Custody Invariant
          </h2>
          <ProvenanceLine source={overview ? "derived" : loading ? "static" : "unavailable"} detail="UNPINNED LATEST RPC READS" />
        </div>

        {loading && !overview ? (
          <Badge variant="neutral" className="self-start sm:self-auto">Verifying Solvency</Badge>
        ) : !overview ? (
          <Badge variant="error" className="self-start sm:self-auto">
            <XCircle className="h-3.5 w-3.5" />
            Solvency Unavailable
          </Badge>
        ) : overview.custody.solvencyExact ? (
          <Badge variant="success" className="self-start sm:self-auto">
            <ShieldCheck className="h-3.5 w-3.5" />
            Solvent · Exact Match
          </Badge>
        ) : (
          <Badge variant="error" className="self-start sm:self-auto">
            <ShieldAlert className="h-3.5 w-3.5" />
            Insolvent · Balance Mismatch
          </Badge>
        )}
      </div>

      {loading && !overview ? (
        <div className="flex flex-col gap-4" aria-busy="true" aria-label="Loading custody balance sheet">
          <div className="h-14 w-full max-w-2xl rounded-[6px] bg-[var(--surface-main)]" />
          <div className="h-3 w-full rounded-[4px] bg-[var(--surface-main)]" />
        </div>
      ) : overview && breakdown ? (
        <>
          <div className="grid grid-cols-1 gap-5 lg:grid-cols-12 lg:items-start">
            <div className="lg:col-span-5 flex flex-col gap-1">
              <MetricReadout
                size="hero"
                label="Actual L1 Vault Balance"
                value={overview.custody.vaultBalanceQor}
                unit="QOR"
                sublabel={`${overview.custody.vaultBalanceWei} wei`}
              />
            </div>

            <div className="lg:col-span-7 flex flex-col gap-2.5 lg:border-l lg:border-[var(--border-subtle)] lg:pl-6">
              <div className="text-[11px] font-mono uppercase tracking-[0.05em] text-[var(--text-muted)]">
                Vault Balance = Sequencer Bond + User Liabilities
              </div>
              <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:gap-5">
                <MetricReadout
                  size="secondary"
                  label={`Active Sequencer Bond (${overview.sequencer.statusLabel})`}
                  value={overview.sequencer.bondQor}
                  unit="QOR"
                  sublabel={`${overview.sequencer.bondWei} wei`}
                />
                <span className="hidden sm:inline tabular-nums-mono text-[20px] text-[var(--text-muted)] select-none" aria-hidden="true">
                  +
                </span>
                <MetricReadout
                  size="secondary"
                  label="Outstanding User Liabilities"
                  value={overview.custody.totalUserLiabilitiesNativeQor}
                  unit="QOR"
                  sublabel={`${overview.custody.totalUserLiabilitiesNativeWei} wei`}
                />
              </div>
            </div>
          </div>

          <CustodyAllocationBar breakdown={breakdown} solvencyExact={overview.custody.solvencyExact} />

          <div className="grid grid-cols-1 gap-y-2 border-t border-[var(--border-subtle)] pt-3 text-[12px] sm:flex sm:flex-wrap sm:items-center sm:justify-between sm:gap-x-6">
            <div className="flex items-center justify-between gap-2 sm:justify-start">
              <span className="text-[var(--text-muted)]">Cumulative Deposits</span>
              <span className="tabular-nums-mono text-[var(--text-primary)]">
                {overview.custody.totalNativeDepositedQor} QOR{" "}
                <span className="text-[var(--text-muted)]">
                  ({overview.custody.depositLogLength}{" "}
                  {overview.custody.depositLogLength === 1 ? "entry" : "entries"})
                </span>
              </span>
            </div>
            <div className="flex items-center justify-between gap-2 sm:justify-start">
              <span className="text-[var(--text-muted)]">Cumulative Withdrawals</span>
              <span className="tabular-nums-mono text-[var(--text-primary)]">
                {overview.custody.totalNativeWithdrawnQor} QOR
              </span>
            </div>
            <div className="flex items-center justify-between gap-2 sm:justify-start">
              <span className="text-[var(--text-muted)]">Expected Vault Total</span>
              <span className="tabular-nums-mono text-[var(--text-secondary)]">
                {overview.custody.expectedVaultWei} wei
              </span>
            </div>
          </div>
        </>
      ) : (
        <p className="text-[13px] text-[var(--text-muted)]">
          Custody balance sheet unavailable while QoreChain Diana Testnet RPC cannot be reached.
        </p>
      )}
    </section>
  );
}
