import * as React from "react";
import { AlertTriangle, RefreshCw, XCircle } from "lucide-react";
import { CryptographicAttestation } from "@/components/overview/CryptographicAttestation";
import { CustodyEquation } from "@/components/overview/CustodyEquation";
import { SettlementLedger } from "@/components/overview/SettlementLedger";
import { ProvenanceLine } from "@/components/shared/ProvenanceLine";
import { Button } from "@/components/ui/button";
import { oreveilApi, type HealthResponse, type OverviewResponse } from "@/lib/api";
import { formatTimestamp } from "@/lib/format";

interface OverviewViewProps {
  health: HealthResponse | null;
  healthError: string | null;
  onOpenBatches: () => void;
}

const EVM_ADDRESS_RE = /^0x[a-fA-F0-9]{40}$/;

export function OverviewView({ health, healthError, onOpenBatches }: OverviewViewProps) {
  const [overview, setOverview] = React.useState<OverviewResponse | null>(null);
  const [loading, setLoading] = React.useState<boolean>(true);
  const [error, setError] = React.useState<string | null>(null);
  const [isStale, setIsStale] = React.useState<boolean>(false);

  const [accountInput, setAccountInput] = React.useState<string>("");
  const [accountValidationError, setAccountValidationError] = React.useState<string | null>(null);
  const [activeAccountQuery, setActiveAccountQuery] = React.useState<string>("");

  const loadOverview = React.useCallback(
    async (account?: string, bypassCache = false) => {
      setLoading(true);
      setError(null);
      try {
        const data = await oreveilApi.getOverview(account || undefined, bypassCache);
        setOverview(data);
        setIsStale(false);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to load protocol overview.");
        setIsStale((prev) => prev || overview !== null);
      } finally {
        setLoading(false);
      }
    },
    [overview]
  );

  React.useEffect(() => {
    void loadOverview("", false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const handleInspectSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = accountInput.trim();
    if (!trimmed) {
      setAccountValidationError(null);
      setActiveAccountQuery("");
      void loadOverview("", true);
      return;
    }
    if (!EVM_ADDRESS_RE.test(trimmed)) {
      setAccountValidationError("Enter a valid 42-character EVM address starting with 0x.");
      return;
    }
    setAccountValidationError(null);
    setActiveAccountQuery(trimmed);
    void loadOverview(trimmed, true);
  };

  const handleClearAccount = () => {
    setAccountInput("");
    setAccountValidationError(null);
    setActiveAccountQuery("");
    void loadOverview("", false);
  };

  return (
    <div className="flex flex-col">
      {/* Open-Canvas Protocol Masthead */}
      <header className="flex flex-col gap-3 border-b border-[var(--border-subtle)] pb-4 sm:flex-row sm:items-end sm:justify-between">
        <div className="flex flex-col gap-1.5">
          <div className="flex flex-wrap items-center gap-3">
            <ProvenanceLine
              source={overview ? "live" : healthError || error ? "unavailable" : "static"}
              detail={
                overview
                  ? `BLOCK #${overview.network.blockNumber.toLocaleString()} · CHAIN ${overview.network.chainId}`
                  : `QORECHAIN-DIANA · CHAIN ${health?.chainId ?? 9800}`
              }
            />
          </div>
          <h1 className="text-[24px] leading-[30px] font-semibold tracking-[-0.02em] text-[var(--text-primary)]">
            Custody &amp; Settlement Overview
          </h1>
          <p className="text-[13px] leading-[20px] text-[var(--text-muted)]">
            Read-only vault accounting, sequencer ML-DSA-87 attestation, and L1 deposit ingress on QoreChain Diana Testnet.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          {overview && (
            <span className="tabular-nums-mono text-[11px] text-[var(--text-muted)] whitespace-nowrap">
              {formatTimestamp(overview.fetchedAt)}
            </span>
          )}
          <Button
            type="button"
            variant="secondary"
            size="sm"
            onClick={() => void loadOverview(activeAccountQuery, true)}
            disabled={loading}
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </Button>
        </div>
      </header>

      {error && (
        <div
          role="alert"
          className="mt-5 flex flex-col gap-2 rounded-[6px] border border-[var(--status-error)]/50 bg-[#EF4444]/15 px-4 py-3 sm:flex-row sm:items-center sm:justify-between"
        >
          <div className="flex items-start gap-2.5">
            <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-[var(--status-error-text)]" />
            <div className="flex flex-col gap-0.5">
              <span className="text-[13px] font-medium text-[var(--status-error-text)]">
                {isStale ? "Refresh Failed — Displaying Previous State" : "Diana RPC / API Unavailable"}
              </span>
              <span className="text-[12px] text-[var(--text-secondary)]">{error}</span>
            </div>
          </div>
          <Button
            type="button"
            variant="secondary"
            size="sm"
            onClick={() => void loadOverview(activeAccountQuery, true)}
            disabled={loading}
          >
            Retry
          </Button>
        </div>
      )}

      {isStale && !error && (
        <div
          role="status"
          className="mt-5 flex items-center gap-2 rounded-[6px] border border-[var(--status-warning)]/40 bg-[#F59E0B]/15 px-4 py-2.5 text-[12px] text-[var(--status-warning-text)]"
        >
          <AlertTriangle className="h-4 w-4 shrink-0" />
          <span>Displayed metrics may be stale. Use Refresh to query Diana RPC again.</span>
        </div>
      )}

      {/* Zone A: Custody Invariant */}
      <CustodyEquation overview={overview} loading={loading} />

      {/* Zone B: Cryptographic Attestation */}
      <CryptographicAttestation overview={overview} loading={loading} />

      {/* Zone C: Settlement Ledger & Deposit Ingress */}
      <SettlementLedger
        overview={overview}
        loading={loading}
        accountInput={accountInput}
        accountValidationError={accountValidationError}
        activeAccountQuery={activeAccountQuery}
        onAccountInputChange={(val) => {
          setAccountInput(val);
          if (accountValidationError) setAccountValidationError(null);
        }}
        onInspectSubmit={handleInspectSubmit}
        onClearAccount={handleClearAccount}
        onOpenBatches={onOpenBatches}
      />
    </div>
  );
}
