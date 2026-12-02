import * as React from "react";
import { ArrowRight, ExternalLink, Search } from "lucide-react";
import { CopyButton } from "@/components/shared/CopyButton";
import { ProvenanceLine } from "@/components/shared/ProvenanceLine";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import type { OverviewResponse } from "@/lib/api";
import { formatDurationSeconds, formatTimestamp, truncateHex } from "@/lib/format";

interface SettlementLedgerProps {
  overview: OverviewResponse | null;
  loading: boolean;
  accountInput: string;
  accountValidationError: string | null;
  activeAccountQuery: string;
  onAccountInputChange: (value: string) => void;
  onInspectSubmit: (e: React.FormEvent) => void;
  onClearAccount: () => void;
  onOpenBatches: () => void;
}

export function SettlementLedger({
  overview,
  loading,
  accountInput,
  accountValidationError,
  activeAccountQuery,
  onAccountInputChange,
  onInspectSubmit,
  onClearAccount,
  onOpenBatches
}: SettlementLedgerProps) {
  return (
    <section aria-labelledby="zone-settlement-heading" className="pt-5">
      <div className="grid grid-cols-1 gap-7 lg:grid-cols-12">
        {/* Left 8 cols: On-chain Deposit Ledger + Latest Batch Summary */}
        <div className="lg:col-span-8 flex flex-col gap-4 min-w-0">
          <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex flex-col gap-1 sm:flex-row sm:flex-wrap sm:items-baseline sm:gap-3">
              <h2
                id="zone-settlement-heading"
                className="text-[12px] font-semibold uppercase tracking-[0.06em] text-[var(--text-muted)]"
              >
                Zone C · Settlement Ledger &amp; Deposit Ingress
              </h2>
              <ProvenanceLine
                source={overview ? "live" : loading ? "static" : "unavailable"}
                detail={overview ? `DEPOSITLOG (${overview.custody.deposits.length} SHOWN)` : "DEPOSITLOG"}
              />
            </div>

            {overview && (
              <button
                type="button"
                onClick={onOpenBatches}
                className="inline-flex items-center gap-1.5 shrink-0 self-start sm:self-auto text-[12px] font-medium text-[var(--accent-text)] hover:text-[var(--text-primary)] cursor-pointer focus-visible:outline-2 focus-visible:outline-[var(--focus-ring)] focus-visible:outline-offset-2 rounded-[4px]"
              >
                <span>Latest Batch #{overview.contract.latestBatchId}</span>
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            )}
          </div>

          {overview && (
            <div className="flex flex-wrap items-center justify-between gap-3 border-y border-[var(--border-subtle)] py-2.5 text-[12px]">
              <div className="flex flex-wrap items-center gap-x-4 gap-y-1 min-w-0">
                <span className="text-[var(--text-muted)]">Latest State Root:</span>
                <span className="inline-flex items-center gap-1">
                  <span className="tabular-nums-mono text-[var(--text-primary)]" title={overview.contract.latestStateRoot}>
                    {truncateHex(overview.contract.latestStateRoot, 12, 10)}
                  </span>
                  <CopyButton value={overview.contract.latestStateRoot} label="Copy latest state root" />
                </span>
              </div>
              <div className="tabular-nums-mono text-[var(--text-muted)]">
                Cutoff Block #{overview.contract.lastDepositCutoffBlock.toLocaleString()}
              </div>
            </div>
          )}

          {loading && !overview ? (
            <div className="flex flex-col gap-2" aria-busy="true">
              <div className="h-9 w-full rounded-[6px] bg-[var(--surface-main)]" />
              <div className="h-9 w-full rounded-[6px] bg-[var(--surface-main)]" />
            </div>
          ) : !overview || overview.custody.deposits.length === 0 ? (
            <div className="border-y border-[var(--border-subtle)] py-6 text-[13px] text-[var(--text-muted)]">
              {overview
                ? "No deposit records returned by settler.depositLog(i)."
                : "On-chain deposit ledger unavailable while Diana RPC is disconnected."}
            </div>
          ) : (
            <div className="overflow-x-auto border-b border-[var(--border-subtle)]">
              <table className="w-full border-collapse text-left text-[13px]">
                <thead>
                  <tr className="border-b border-[var(--border-subtle)] text-[11px] font-medium uppercase tracking-[0.05em] text-[var(--text-muted)]">
                    <th className="py-2.5 pr-4">Index</th>
                    <th className="py-2.5 px-4">Depositor</th>
                    <th className="py-2.5 px-4">Asset</th>
                    <th className="py-2.5 px-4 text-right">Amount</th>
                    <th className="py-2.5 pl-4 text-right">L1 Block</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-subtle)]">
                  {overview.custody.deposits.map((dep) => (
                    <tr key={dep.index} className="hover:bg-[var(--surface-main)] transition-colors">
                      <td className="py-2.5 pr-4 tabular-nums-mono text-[var(--text-muted)]">
                        #{dep.index}
                      </td>
                      <td className="py-2.5 px-4">
                        <div className="flex items-center gap-1.5">
                          <span className="tabular-nums-mono text-[var(--text-primary)]" title={dep.user}>
                            {truncateHex(dep.user, 10, 8)}
                          </span>
                          <CopyButton value={dep.user} label="Copy depositor address" />
                        </div>
                      </td>
                      <td className="py-2.5 px-4">
                        <Badge variant="neutral">{dep.assetSymbol}</Badge>
                      </td>
                      <td className="py-2.5 px-4 text-right tabular-nums-mono text-[var(--text-primary)]">
                        {dep.amountFormatted}
                      </td>
                      <td className="py-2.5 pl-4 text-right">
                        <a
                          href={dep.explorerBlockUrl}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1 tabular-nums-mono text-[var(--accent-text)] hover:underline"
                        >
                          #{dep.blockNumber.toLocaleString()}
                          <ExternalLink className="h-3 w-3" />
                        </a>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Right 4 cols: Read-Only Account Inspector + Contract Parameters */}
        <aside className="lg:col-span-4 flex flex-col gap-6 lg:border-l lg:border-[var(--border-subtle)] lg:pl-6">
          <div className="flex flex-col gap-3 rounded-[8px] border border-[var(--border-subtle)] bg-[var(--bg-secondary)] p-4">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-[13px] font-semibold text-[var(--text-primary)]">
                Read-Only Account Lookup
              </h3>
              <ProvenanceLine source="live" />
            </div>
            <p className="text-[12px] leading-[18px] text-[var(--text-muted)]">
              Inspect L1 QOR balance and cumulative deposits for any EVM address. No wallet signing.
            </p>
            <form onSubmit={onInspectSubmit} className="flex flex-col gap-2">
              <label htmlFor="inspect-account-input" className="sr-only">
                EVM Account Address
              </label>
              <Input
                id="inspect-account-input"
                value={accountInput}
                onChange={(e) => onAccountInputChange(e.target.value)}
                placeholder="0x... (42-char EVM address)"
                className="tabular-nums-mono text-[12px]"
                aria-invalid={Boolean(accountValidationError)}
              />
              {accountValidationError && (
                <span className="text-[12px] text-[var(--status-error-text)]">
                  {accountValidationError}
                </span>
              )}
              <div className="flex items-center gap-2">
                <Button type="submit" variant="primary" size="sm" className="flex-1" disabled={loading}>
                  <Search className="h-3.5 w-3.5" />
                  Inspect Address
                </Button>
                {activeAccountQuery && (
                  <Button type="button" variant="secondary" size="sm" onClick={onClearAccount} disabled={loading}>
                    Clear
                  </Button>
                )}
              </div>
            </form>

            {overview?.inspectedAccount && (
              overview.inspectedAccount.validAddress ? (
                <dl className="divide-y divide-[var(--border-subtle)] border-t border-[var(--border-subtle)] pt-2 text-[12px]">
                  <div className="flex items-center justify-between gap-2 py-1.5">
                    <dt className="text-[var(--text-muted)]">Address</dt>
                    <dd className="flex items-center gap-1">
                      <span className="tabular-nums-mono text-[var(--text-primary)]">
                        {truncateHex(overview.inspectedAccount.address ?? "", 8, 6)}
                      </span>
                      {overview.inspectedAccount.address && (
                        <CopyButton value={overview.inspectedAccount.address} label="Copy inspected address" />
                      )}
                      {overview.inspectedAccount.explorerUrl && (
                        <a
                          href={overview.inspectedAccount.explorerUrl}
                          target="_blank"
                          rel="noreferrer"
                          aria-label="Open inspected address on QoreScan"
                          className="text-[var(--accent-text)] hover:text-[var(--text-primary)]"
                        >
                          <ExternalLink className="h-3 w-3" />
                        </a>
                      )}
                    </dd>
                  </div>
                  <div className="flex items-center justify-between gap-2 py-1.5">
                    <dt className="text-[var(--text-muted)]">L1 QOR Balance</dt>
                    <dd className="tabular-nums-mono text-[var(--text-primary)]">
                      {overview.inspectedAccount.l1NativeBalanceQor} QOR
                    </dd>
                  </div>
                  <div className="flex items-center justify-between gap-2 py-1.5">
                    <dt className="text-[var(--text-muted)]">OreVeil Deposits</dt>
                    <dd className="tabular-nums-mono text-[var(--text-primary)]">
                      {overview.inspectedAccount.cumulativeDepositedNativeQor} QOR
                    </dd>
                  </div>
                </dl>
              ) : (
                <div className="rounded-[6px] border border-[var(--status-error)]/40 bg-[#EF4444]/15 px-3 py-2 text-[12px] text-[var(--status-error-text)]">
                  {overview.inspectedAccount.error ?? "Invalid EVM address."}
                </div>
              )
            )}
          </div>

          <div className="flex flex-col gap-2">
            <h3 className="text-[11px] font-semibold uppercase tracking-[0.06em] text-[var(--text-muted)]">
              Contract Governance Parameters
            </h3>
            {overview ? (
              <dl className="divide-y divide-[var(--border-subtle)] border-t border-[var(--border-subtle)] text-[12px]">
                <div className="flex items-center justify-between gap-2 py-2">
                  <dt className="text-[var(--text-muted)]">Settler V2</dt>
                  <dd className="flex items-center gap-1">
                    <span className="tabular-nums-mono text-[var(--text-secondary)]">
                      {truncateHex(overview.contract.address, 6, 4)}
                    </span>
                    <CopyButton value={overview.contract.address} label="Copy Settler V2 address" />
                    <a
                      href={overview.contract.explorerUrl}
                      target="_blank"
                      rel="noreferrer"
                      aria-label="Open Settler V2 on QoreScan"
                      className="text-[var(--accent-text)] hover:text-[var(--text-primary)]"
                    >
                      <ExternalLink className="h-3 w-3" />
                    </a>
                  </dd>
                </div>
                <div className="flex items-center justify-between gap-2 py-2">
                  <dt className="text-[var(--text-muted)]">Deployment Block</dt>
                  <dd className="tabular-nums-mono text-[var(--text-secondary)]">
                    #{overview.contract.deploymentBlock.toLocaleString()}
                  </dd>
                </div>
                <div className="flex items-center justify-between gap-2 py-2">
                  <dt className="text-[var(--text-muted)]">Challenge Window</dt>
                  <dd className="tabular-nums-mono text-[var(--text-primary)]">
                    {formatDurationSeconds(overview.contract.challengeWindowSeconds)}
                  </dd>
                </div>
                <div className="flex items-center justify-between gap-2 py-2">
                  <dt className="text-[var(--text-muted)]">Liveness Timeout</dt>
                  <dd className="tabular-nums-mono text-[var(--text-primary)]">
                    {formatDurationSeconds(overview.contract.livenessTimeoutSeconds)}
                  </dd>
                </div>
                <div className="flex items-center justify-between gap-2 py-2">
                  <dt className="text-[var(--text-muted)]">Trusted Fee Vault</dt>
                  <dd className="flex items-center gap-1">
                    <span className="tabular-nums-mono text-[var(--text-secondary)]">
                      {truncateHex(overview.contract.trustedFeeVault, 6, 4)}
                    </span>
                    <CopyButton value={overview.contract.trustedFeeVault} label="Copy fee vault address" />
                  </dd>
                </div>
                <div className="flex items-center justify-between gap-2 py-2">
                  <dt className="text-[var(--text-muted)]">Last Chain Block</dt>
                  <dd className="tabular-nums-mono text-[var(--text-secondary)]">
                    {formatTimestamp(overview.network.blockTimestamp)}
                  </dd>
                </div>
              </dl>
            ) : (
              <p className="text-[12px] text-[var(--text-muted)]">
                Contract parameters unavailable while RPC is disconnected.
              </p>
            )}
          </div>
        </aside>
      </div>
    </section>
  );
}
