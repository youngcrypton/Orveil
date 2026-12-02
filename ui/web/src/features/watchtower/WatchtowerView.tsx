import * as React from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  ExternalLink,
  RefreshCw,
  ShieldAlert,
  XCircle
} from "lucide-react";
import { CopyButton } from "@/components/shared/CopyButton";
import { MetricReadout } from "@/components/shared/MetricReadout";
import { ProvenanceLine } from "@/components/shared/ProvenanceLine";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  oreveilApi,
  type WatchtowerIntegrityStatus,
  type WatchtowerResponse
} from "@/lib/api";
import {
  DIANA_EXPLORER_BASE,
  formatTimestamp,
  formatWeiToFixed,
  truncateHex
} from "@/lib/format";

function renderIntegrityBadge(status: WatchtowerIntegrityStatus) {
  if (status === "HEALTHY_AND_VERIFIED") {
    return (
      <Badge
        variant="success"
        title="Watchtower verified block continuity, CometBFT Header.Hash() quorum, batch roots, and solvency."
      >
        <CheckCircle2 className="h-3.5 w-3.5" />
        Healthy &amp; Verified (CometBFT v2)
      </Badge>
    );
  }
  if (status === "INITIALIZING") {
    return (
      <Badge
        variant="warning"
        title="Watchtower database is initializing and has not completed verified batch reconstruction."
      >
        <Clock className="h-3.5 w-3.5" />
        Initializing · Unverified
      </Badge>
    );
  }
  if (status === "AUTHENTICATION_INCOMPLETE") {
    return (
      <Badge
        variant="warning"
        title="Stored verification predates canonical CometBFT Header.Hash() enforcement or lacks a checkpoint."
      >
        <AlertTriangle className="h-3.5 w-3.5" />
        Authentication Incomplete
      </Badge>
    );
  }
  if (status === "STALE") {
    return (
      <Badge
        variant="warning"
        title="Watchtower sync trails the CometBFT head or freshness threshold."
      >
        <Clock className="h-3.5 w-3.5" />
        Stale Sync
      </Badge>
    );
  }
  if (status === "DIVERGENT") {
    return (
      <Badge
        variant="error"
        title="Watchtower detected fraud alerts, root divergence, or asset insolvency."
      >
        <ShieldAlert className="h-3.5 w-3.5" />
        Divergent / Alert Active
      </Badge>
    );
  }
  return (
    <Badge variant="error" title="Watchtower SQLite database is unavailable or unreadable.">
      <XCircle className="h-3.5 w-3.5" />
      DB Unavailable
    </Badge>
  );
}

export function WatchtowerView() {
  const [data, setData] = React.useState<WatchtowerResponse | null>(null);
  const [loading, setLoading] = React.useState<boolean>(true);
  const [error, setError] = React.useState<string | null>(null);

  const loadWatchtower = React.useCallback(async (bypassCache = false) => {
    setLoading(true);
    setError(null);
    try {
      const res = await oreveilApi.getWatchtower(bypassCache);
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load Watchtower diagnostics.");
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void loadWatchtower(false);
  }, [loadWatchtower]);

  const pub = data?.publicVerification;
  const audit = pub?.lastVerifiedAuditSummary ?? null;
  const diag = data?.operatorDiagnostics;
  const cp = pub?.cometCheckpoint ?? null;
  const dbCp = pub?.dbTrustedCheckpoint ?? null;
  const comet = pub?.cometLive ?? null;

  return (
    <div className="flex flex-col">
      {/* Open-Canvas Masthead */}
      <header className="flex flex-col gap-3 border-b border-[var(--border-subtle)] pb-4 sm:flex-row sm:items-end sm:justify-between">
        <div className="flex flex-col gap-1.5">
          <div className="flex flex-wrap items-center gap-4">
            <ProvenanceLine
              source={pub?.dbAvailable ? "sqlite" : loading ? "static" : "unavailable"}
              detail={
                data
                  ? `${data.source}`
                  : "GET /API/WATCHTOWER"
              }
            />
            {comet && (
              <ProvenanceLine
                source={comet.reachable ? "live" : "unavailable"}
                detail={
                  comet.reachable && comet.latestBlockHeight != null
                    ? `COMETBFT HEAD #${comet.latestBlockHeight.toLocaleString()}`
                    : "COMETBFT RPC UNREACHABLE"
                }
              />
            )}
          </div>
          <h1 className="text-[24px] leading-[30px] font-semibold tracking-[-0.02em] text-[var(--text-primary)]">
            Watchtower Monitor
          </h1>
          <p className="text-[13px] leading-[20px] text-[var(--text-muted)]">
            Read-only CometBFT header authentication, L1 deposit ingestion, batch integrity reconstruction, vault solvency audits, and fraud alert telemetry.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          {data && (
            <span className="tabular-nums-mono text-[11px] text-[var(--text-muted)]">
              Polled {formatTimestamp(data.fetchedAt)}
            </span>
          )}
          <Button
            type="button"
            variant="secondary"
            size="sm"
            onClick={() => void loadWatchtower(true)}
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
          className="mt-4 flex items-center gap-2 rounded-[6px] border border-[var(--status-error)]/40 bg-[#EF4444]/10 px-3.5 py-2.5 text-[13px] text-[var(--status-error-text)]"
        >
          <XCircle className="h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {loading && !data ? (
        <div className="py-6 flex flex-col gap-3" aria-busy="true">
          <div className="h-24 w-full rounded-[6px] bg-[var(--surface-main)]" />
          <div className="h-48 w-full rounded-[6px] bg-[var(--surface-main)]" />
        </div>
      ) : data && pub ? (
        <>
          {/* Integrity Verdict Banner */}
          <section
            aria-labelledby="wt-verdict-heading"
            className="border-b border-[var(--border-subtle)] py-5 flex flex-col gap-3.5"
          >
            <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex flex-wrap items-center gap-3">
                <h2
                  id="wt-verdict-heading"
                  className="text-[12px] font-semibold uppercase tracking-[0.06em] text-[var(--text-muted)]"
                >
                  Effective Watchtower Integrity Verdict
                </h2>
                <span className="font-mono text-[11px] text-[var(--text-muted)]">
                  {diag?.watchtowerDbPath ?? "watchtower-v2.db"} · Auto-Challenge{" "}
                  {diag?.autoChallengeBroadcastEnabled ? "ENABLED" : "MONITOR-ONLY (DISABLED)"}
                </span>
              </div>
              <div className="self-start sm:self-auto">{renderIntegrityBadge(pub.integrityStatus)}</div>
            </div>

            <div
              className={`flex items-start gap-2.5 rounded-[6px] border px-4 py-3 text-[12px] ${
                pub.integrityStatus === "HEALTHY_AND_VERIFIED"
                  ? "border-[var(--status-success)]/35 bg-[#10B981]/10 text-[var(--text-secondary)]"
                  : pub.integrityStatus === "DIVERGENT" || pub.integrityStatus === "UNAVAILABLE"
                    ? "border-[var(--status-error)]/40 bg-[#EF4444]/10 text-[var(--status-error-text)]"
                    : "border-[var(--status-warning)]/35 bg-[#F59E0B]/10 text-[var(--text-secondary)]"
              }`}
            >
              {pub.integrityStatus === "HEALTHY_AND_VERIFIED" ? (
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[var(--status-success-text)]" />
              ) : pub.integrityStatus === "DIVERGENT" || pub.integrityStatus === "UNAVAILABLE" ? (
                <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
              ) : (
                <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[var(--status-warning-text)]" />
              )}
              <div className="flex flex-col gap-1">
                <span className="font-medium text-[var(--text-primary)]">{pub.statusReason}</span>
                {audit && (
                  <span className="tabular-nums-mono text-[11px] text-[var(--text-muted)]">
                    rawDbStatus={audit.rawDbIntegrityStatus ?? "none"} · algo=v{audit.verificationAlgoVersion} /
                    required=v{audit.requiredVerificationAlgoVersion} · requiresReverification=
                    {String(audit.requiresReverification)} · continuityValid={String(audit.continuityValid)} · stale=
                    {String(audit.stale)}
                  </span>
                )}
              </div>
            </div>

            {/* Key Watchtower Audit Readouts */}
            <div className="grid grid-cols-1 gap-5 pt-1 sm:grid-cols-2 lg:grid-cols-4">
              <MetricReadout
                label="Synced Block & Range"
                value={
                  !pub.dbAvailable || !audit
                    ? "Unavailable"
                    : audit.syncedBlock !== null
                      ? `#${audit.syncedBlock.toLocaleString()}`
                      : "Not Synced"
                }
                size="compact"
                sublabel={
                  !pub.dbAvailable || !audit
                    ? "Watchtower SQLite DB unavailable"
                    : audit.blockRange
                      ? `Verified range ${audit.blockRange}`
                      : "No verified block range recorded"
                }
              />
              <MetricReadout
                label="Deposits Ingested"
                value={pub.dbAvailable && audit ? String(audit.depositsIngested) : "Unavailable"}
                size="compact"
                sublabel={
                  !pub.dbAvailable || !audit
                    ? "DB unavailable"
                    : audit.rawDbIntegrityStatus !== null
                      ? `Last verified cutoff #${audit.lastVerifiedCutoff.toLocaleString()}`
                      : "No wt_sync_state cutoff recorded"
                }
              />
              <MetricReadout
                label="Batches Verified"
                value={pub.dbAvailable && audit ? String(audit.batchesVerified) : "Unavailable"}
                size="compact"
                sublabel={
                  !pub.dbAvailable || !audit
                    ? "DB unavailable"
                    : `Last batch #${audit.lastVerifiedBatchId} · Withdrawals ${audit.withdrawalsExecuted}/${audit.withdrawalsTracked}`
                }
              />
              <MetricReadout
                label="Fraud & Divergence"
                value={pub.dbAvailable && audit ? `${audit.fraudAlertCount} alerts` : "Unavailable"}
                size="compact"
                sublabel={
                  pub.dbAvailable && audit ? `${audit.divergentBatches} divergent batches` : "DB unavailable"
                }
              />
            </div>
          </section>

          {/* Zone A: Authenticated Block Verification (CometBFT Checkpoint + Live Head + DB Anchor) */}
          <section aria-labelledby="wt-blocks-heading" className="border-b border-[var(--border-subtle)] py-5 flex flex-col gap-4">
            <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
              <h2
                id="wt-blocks-heading"
                className="text-[12px] font-semibold uppercase tracking-[0.06em] text-[var(--text-muted)]"
              >
                Zone A · Authenticated Block Verification &amp; CometBFT Quorum
              </h2>
              <ProvenanceLine
                source={cp?.checkpointVerified ? "checkpoint" : cp ? "unavailable" : "static"}
                detail={
                  cp?.checkpointVerified
                    ? `COMETBFT HEADER.HASH() VERIFIED (${cp.validatorCount} VALIDATORS)`
                    : "CHECKPOINT UNVERIFIED OR MISSING"
                }
              />
            </div>

            <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
              <div className="lg:col-span-6 flex flex-col gap-3 min-w-0">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[11px] uppercase tracking-[0.06em] text-[var(--text-muted)]">
                    Pinned File Checkpoint (comet-checkpoint.json)
                  </span>
                  {cp ? (
                    cp.checkpointVerified ? (
                      <Badge variant="success">Quorum &amp; Hash Verified</Badge>
                    ) : (
                      <Badge variant="error">Checkpoint Verification Failed</Badge>
                    )
                  ) : (
                    <Badge variant="warning">Missing</Badge>
                  )}
                </div>

                {cp ? (
                  <dl className="divide-y divide-[var(--border-subtle)] border-y border-[var(--border-subtle)] text-[12px]">
                    <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                      <dt className="text-[var(--text-muted)]">Chain / Trusted Height</dt>
                      <dd className="tabular-nums-mono text-[var(--text-primary)]">
                        {cp.cosmosChainId} · #{cp.trustedHeight?.toLocaleString() ?? "?"} ({cp.validatorCount} validators)
                      </dd>
                    </div>
                    <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                      <dt className="text-[var(--text-muted)]">Commit Timestamp</dt>
                      <dd className="tabular-nums-mono text-[var(--text-secondary)]">
                        {formatTimestamp(cp.commitTimestamp)}
                      </dd>
                    </div>
                    <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                      <dt className="text-[var(--text-muted)]">Trusted Block Hash</dt>
                      <dd className="flex items-center gap-1.5">
                        <span className="tabular-nums-mono text-[var(--text-secondary)]" title={cp.trustedBlockHash}>
                          {truncateHex(cp.trustedBlockHash, 10, 8)}
                        </span>
                        <CopyButton value={cp.trustedBlockHash} label="Copy trusted block hash" />
                      </dd>
                    </div>
                    <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                      <dt className="text-[var(--text-muted)]">Validators Hash</dt>
                      <dd className="flex items-center gap-1.5">
                        <span className="tabular-nums-mono text-[var(--text-secondary)]" title={cp.trustedValidatorsHash}>
                          {truncateHex(cp.trustedValidatorsHash, 10, 8)}
                        </span>
                        <CopyButton value={cp.trustedValidatorsHash} label="Copy validators hash" />
                      </dd>
                    </div>
                    {cp.checkpointVerificationError && (
                      <div className="py-2 text-[var(--status-error-text)]">
                        Error: {cp.checkpointVerificationError}
                      </div>
                    )}
                  </dl>
                ) : (
                  <div className="border-y border-[var(--border-subtle)] py-4 text-[12px] text-[var(--text-muted)]">
                    No pinned <code className="tabular-nums-mono">deployments/comet-checkpoint.json</code> found.
                  </div>
                )}
              </div>

              <div className="lg:col-span-6 lg:border-l lg:border-[var(--border-subtle)] lg:pl-6 flex flex-col gap-3 min-w-0">
                <span className="font-mono text-[11px] uppercase tracking-[0.06em] text-[var(--text-muted)]">
                  Live CometBFT Head &amp; SQLite DB Checkpoint
                </span>

                <dl className="divide-y divide-[var(--border-subtle)] border-y border-[var(--border-subtle)] text-[12px]">
                  <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                    <dt className="text-[var(--text-muted)]">Live CometBFT Head</dt>
                    <dd className="tabular-nums-mono text-[var(--text-primary)]">
                      {comet?.reachable && comet.latestBlockHeight != null
                        ? `#${comet.latestBlockHeight.toLocaleString()} (${comet.catchingUp ? "catching up" : "synced"})`
                        : comet?.error ?? "Unavailable"}
                    </dd>
                  </div>
                  <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                    <dt className="text-[var(--text-muted)]">Head Time &amp; Delta</dt>
                    <dd className="tabular-nums-mono text-[var(--text-secondary)]">
                      {comet?.latestBlockTime ? formatTimestamp(comet.latestBlockTime) : "Unavailable"}
                      {pub.blocksSinceCheckpoint !== null
                        ? ` · +${pub.blocksSinceCheckpoint.toLocaleString()} blocks since cp`
                        : ""}
                    </dd>
                  </div>
                  <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                    <dt className="text-[var(--text-muted)]">SQLite DB Checkpoint</dt>
                    <dd className="tabular-nums-mono text-[var(--text-secondary)]">
                      {dbCp
                        ? `#${dbCp.trustedHeight.toLocaleString()} (${formatTimestamp(dbCp.updatedAt)})`
                        : "None stored in wt_trusted_checkpoint"}
                    </dd>
                  </div>
                  <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                    <dt className="text-[var(--text-muted)]">SQLite Last Updated</dt>
                    <dd className="tabular-nums-mono text-[var(--text-secondary)]">
                      {audit?.updatedAt ? formatTimestamp(audit.updatedAt) : "Never"}
                    </dd>
                  </div>
                </dl>
              </div>
            </div>
          </section>

          {/* Zone B: Deposit Monitoring & Batch Integrity */}
          <section aria-labelledby="wt-integrity-heading" className="border-b border-[var(--border-subtle)] py-5 flex flex-col gap-4">
            <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
              <h2
                id="wt-integrity-heading"
                className="text-[12px] font-semibold uppercase tracking-[0.06em] text-[var(--text-muted)]"
              >
                Zone B · Deposit Monitoring &amp; Batch Integrity
              </h2>
              <ProvenanceLine
                source={pub.dbAvailable ? "sqlite" : "unavailable"}
                detail={
                  audit
                    ? `ALGO v${audit.verificationAlgoVersion} / REQUIRED v${audit.requiredVerificationAlgoVersion}`
                    : "DB UNAVAILABLE"
                }
              />
            </div>

            <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
              <div className="lg:col-span-6 flex flex-col gap-3 min-w-0">
                <span className="font-mono text-[11px] uppercase tracking-[0.06em] text-[var(--text-muted)]">
                  Deposit &amp; Withdrawal Tracking
                </span>
                <dl className="divide-y divide-[var(--border-subtle)] border-y border-[var(--border-subtle)] text-[12px]">
                  <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                    <dt className="text-[var(--text-muted)]">Finalized L1 Deposits Ingested</dt>
                    <dd className="tabular-nums-mono text-[var(--text-primary)]">
                      {pub.dbAvailable && audit ? audit.depositsIngested : "Unavailable"}
                    </dd>
                  </div>
                  <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                    <dt className="text-[var(--text-muted)]">Last Verified Deposit Cutoff</dt>
                    <dd className="tabular-nums-mono text-[var(--text-secondary)]">
                      {!pub.dbAvailable || !audit
                        ? "Unavailable"
                        : audit.rawDbIntegrityStatus !== null
                          ? `#${audit.lastVerifiedCutoff.toLocaleString()}`
                          : "None (no wt_sync_state row)"}
                    </dd>
                  </div>
                  <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                    <dt className="text-[var(--text-muted)]">Tracked Withdrawals (Executed / Total)</dt>
                    <dd className="tabular-nums-mono text-[var(--text-secondary)]">
                      {pub.dbAvailable && audit
                        ? `${audit.withdrawalsExecuted} / ${audit.withdrawalsTracked}`
                        : "Unavailable"}
                    </dd>
                  </div>
                </dl>
              </div>

              <div className="lg:col-span-6 lg:border-l lg:border-[var(--border-subtle)] lg:pl-6 flex flex-col gap-3 min-w-0">
                <span className="font-mono text-[11px] uppercase tracking-[0.06em] text-[var(--text-muted)]">
                  Batch Reconstruction &amp; Verification Schema
                </span>
                <dl className="divide-y divide-[var(--border-subtle)] border-y border-[var(--border-subtle)] text-[12px]">
                  <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                    <dt className="text-[var(--text-muted)]">Verified Batches / Last Batch ID</dt>
                    <dd className="tabular-nums-mono text-[var(--text-primary)]">
                      {pub.dbAvailable && audit
                        ? `${audit.batchesVerified} verified · Last #${audit.lastVerifiedBatchId}`
                        : "Unavailable"}
                    </dd>
                  </div>
                  <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                    <dt className="text-[var(--text-muted)]">Last Verified State Root</dt>
                    <dd className="flex items-center gap-1.5">
                      {audit?.lastVerifiedRoot ? (
                        <>
                          <span className="tabular-nums-mono text-[var(--text-secondary)]" title={audit.lastVerifiedRoot}>
                            {truncateHex(audit.lastVerifiedRoot, 10, 8)}
                          </span>
                          <CopyButton value={audit.lastVerifiedRoot} label="Copy last verified state root" />
                        </>
                      ) : (
                        <span className="text-[var(--text-muted)]">None recorded</span>
                      )}
                    </dd>
                  </div>
                  <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                    <dt className="text-[var(--text-muted)]">Header Verification &amp; Continuity</dt>
                    <dd className="tabular-nums-mono text-[var(--text-secondary)]">
                      {audit
                        ? `v${audit.verificationAlgoVersion} (req v${audit.requiredVerificationAlgoVersion}) · continuityValid=${String(audit.continuityValid)}`
                        : "Unavailable"}
                    </dd>
                  </div>
                </dl>
              </div>
            </div>
          </section>

          {/* Zone C: Solvency Audit & Fraud Alerts */}
          <section aria-labelledby="wt-solvency-heading" className="border-b border-[var(--border-subtle)] py-5 flex flex-col gap-4">
            <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
              <h2
                id="wt-solvency-heading"
                className="text-[12px] font-semibold uppercase tracking-[0.06em] text-[var(--text-muted)]"
              >
                Zone C · Watchtower Solvency Audit &amp; Fraud Alerts
              </h2>
              <ProvenanceLine
                source={pub.dbAvailable ? "sqlite" : "unavailable"}
                detail="WT_SOLVENCY_CHECKS & WT_FRAUD_ALERTS"
              />
            </div>

            <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
              {/* Latest Solvency Row */}
              <div className="lg:col-span-5 flex flex-col gap-3 min-w-0">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[11px] uppercase tracking-[0.06em] text-[var(--text-muted)]">
                    Latest SQLite Solvency Check
                  </span>
                  {audit?.latestSolvency ? (
                    audit.latestSolvency.isSolvent ? (
                      <Badge variant="success">Solvent Snapshot</Badge>
                    ) : (
                      <Badge variant="error">Insolvent Asset Detected</Badge>
                    )
                  ) : (
                    <Badge variant="warning">No Solvency Rows</Badge>
                  )}
                </div>

                {audit?.latestSolvency ? (
                  <dl className="divide-y divide-[var(--border-subtle)] border-y border-[var(--border-subtle)] text-[12px]">
                    <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                      <dt className="text-[var(--text-muted)]">Batch / Block</dt>
                      <dd className="tabular-nums-mono text-[var(--text-primary)]">
                        Batch #{audit.latestSolvency.batchId} · Block #{audit.latestSolvency.blockNumber.toLocaleString()}
                      </dd>
                    </div>
                    <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                      <dt className="text-[var(--text-muted)]">Asset</dt>
                      <dd className="tabular-nums-mono text-[var(--text-secondary)]">
                        {audit.latestSolvency.assetAddress === "0x0000000000000000000000000000000000000000"
                          ? "Native QOR"
                          : truncateHex(audit.latestSolvency.assetAddress, 10, 8)}
                      </dd>
                    </div>
                    <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                      <dt className="text-[var(--text-muted)]">Vault Balance</dt>
                      <dd className="tabular-nums-mono text-[var(--text-primary)]">
                        {audit.latestSolvency.assetAddress.toLowerCase() === "0x0000000000000000000000000000000000000000"
                          ? `${formatWeiToFixed(audit.latestSolvency.vaultBalanceWei)} QOR (${audit.latestSolvency.vaultBalanceWei} wei)`
                          : `${audit.latestSolvency.vaultBalanceWei} base units`}
                      </dd>
                    </div>
                    <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                      <dt className="text-[var(--text-muted)]">User + Fee + Pending</dt>
                      <dd className="tabular-nums-mono text-[var(--text-secondary)]">
                        {audit.latestSolvency.assetAddress.toLowerCase() === "0x0000000000000000000000000000000000000000"
                          ? `${formatWeiToFixed(audit.latestSolvency.userLiabilitiesWei)} / ${formatWeiToFixed(audit.latestSolvency.feeLiabilitiesWei)} / ${formatWeiToFixed(audit.latestSolvency.pendingWithdrawalsWei)} QOR`
                          : `${audit.latestSolvency.userLiabilitiesWei} / ${audit.latestSolvency.feeLiabilitiesWei} / ${audit.latestSolvency.pendingWithdrawalsWei} base`}
                      </dd>
                    </div>
                    <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                      <dt className="text-[var(--text-muted)]">Recorded At</dt>
                      <dd className="tabular-nums-mono text-[var(--text-muted)]">
                        {formatTimestamp(audit.latestSolvency.createdAt)}
                      </dd>
                    </div>
                  </dl>
                ) : (
                  <div className="border-y border-[var(--border-subtle)] py-4 text-[12px] text-[var(--text-muted)]">
                    {!pub.dbAvailable || !audit
                      ? "Watchtower SQLite database is unavailable; solvency checks cannot be read."
                      : (
                        <>
                          No rows recorded in <code className="tabular-nums-mono">wt_solvency_checks</code> for the current Watchtower SQLite snapshot. Off-chain-to-L1 Watchtower solvency cannot be marked verified from an empty table.
                        </>
                      )}
                  </div>
                )}
              </div>

              {/* Fraud Alerts List */}
              <div className="lg:col-span-7 lg:border-l lg:border-[var(--border-subtle)] lg:pl-6 flex flex-col gap-3 min-w-0">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-[11px] uppercase tracking-[0.06em] text-[var(--text-muted)]">
                    Recent Fraud &amp; Divergence Alerts ({pub.dbAvailable && audit ? audit.recentAlerts.length : "Unavailable"})
                  </span>
                  {!pub.dbAvailable || !audit ? (
                    <Badge variant="error">DB Unavailable</Badge>
                  ) : audit.fraudAlertCount > 0 ? (
                    <Badge variant="error">{audit.fraudAlertCount} Alert(s)</Badge>
                  ) : (
                    <Badge variant="neutral">0 Recorded Alerts</Badge>
                  )}
                </div>

                {audit && audit.recentAlerts.length > 0 ? (
                  <div className="overflow-x-auto border-y border-[var(--border-subtle)]">
                    <table className="w-full border-collapse text-left text-[12px]">
                      <thead>
                        <tr className="border-b border-[var(--border-subtle)] text-[11px] uppercase tracking-[0.05em] text-[var(--text-muted)]">
                          <th className="py-2 pr-3">Batch</th>
                          <th className="py-2 px-3">Block</th>
                          <th className="py-2 px-3">Reason</th>
                          <th className="py-2 px-3">Tx</th>
                          <th className="py-2 pl-3 text-right">Detected</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[var(--border-subtle)]">
                        {audit.recentAlerts.map((alert) => (
                          <tr key={alert.id}>
                            <td className="py-2 pr-3 tabular-nums-mono text-[var(--status-error-text)]">
                              #{alert.batchId}
                            </td>
                            <td className="py-2 px-3 tabular-nums-mono text-[var(--text-secondary)]">
                              #{alert.blockNumber.toLocaleString()}
                            </td>
                            <td className="py-2 px-3 text-[var(--text-primary)]">{alert.reason}</td>
                            <td className="py-2 px-3 tabular-nums-mono">
                              <a
                                href={`${DIANA_EXPLORER_BASE}/tx/${alert.transactionHash}`}
                                target="_blank"
                                rel="noreferrer"
                                className="inline-flex items-center gap-1 text-[var(--accent-text)] hover:text-[var(--text-primary)]"
                              >
                                {truncateHex(alert.transactionHash, 6, 4)}
                                <ExternalLink className="h-3 w-3" />
                              </a>
                            </td>
                            <td className="py-2 pl-3 text-right tabular-nums-mono text-[var(--text-muted)]">
                              {formatTimestamp(alert.detectedAt)}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <div className="border-y border-[var(--border-subtle)] py-4 text-[12px] text-[var(--text-muted)]">
                    {!pub.dbAvailable || !audit ? (
                      "Watchtower SQLite database is unavailable; fraud alert records cannot be read."
                    ) : (
                      <>
                        No fraud alerts stored in <code className="tabular-nums-mono">wt_fraud_alerts</code>{" "}
                        {audit.syncedBlock !== null
                          ? `up to synced block #${audit.syncedBlock.toLocaleString()}.`
                          : "because the Watchtower has not completed batch sync yet."}
                      </>
                    )}
                  </div>
                )}
              </div>
            </div>
          </section>

          {/* Zone D: QoreChain PQC Registry, QoreX Window & CBOM Telemetry */}
          <section aria-labelledby="wt-ops-heading" className="pt-5 flex flex-col gap-4">
            <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
              <h2
                id="wt-ops-heading"
                className="text-[12px] font-semibold uppercase tracking-[0.06em] text-[var(--text-muted)]"
              >
                Zone D · QoreChain KEM Registry, EVM Authorization Window &amp; CBOM
              </h2>
              <ProvenanceLine
                source={pub.kemRegistry.reachable || diag?.evmWindow.reachable ? "live" : "unavailable"}
                detail="DIANA COSMOS REST · LOCAL CBOM.JSON"
              />
            </div>

            <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
              <div className="lg:col-span-6 flex flex-col gap-3 min-w-0">
                <span className="font-mono text-[11px] uppercase tracking-[0.06em] text-[var(--text-muted)]">
                  Cosmos PQC &amp; QoreX EVM Window Diagnostics
                </span>
                <dl className="divide-y divide-[var(--border-subtle)] border-y border-[var(--border-subtle)] text-[12px]">
                  <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                    <dt className="text-[var(--text-muted)]">Sequencer ML-KEM-1024 Registry</dt>
                    <dd className="tabular-nums-mono text-[var(--text-primary)]">
                      {pub.kemRegistry.reachable
                        ? pub.kemRegistry.found
                          ? `${pub.kemRegistry.algorithmName ?? "ML-KEM-1024"} (Alg ${pub.kemRegistry.algorithmId}) · height #${pub.kemRegistry.registeredHeight?.toLocaleString() ?? "?"}`
                          : "Not registered"
                        : pub.kemRegistry.error ?? "REST unreachable"}
                    </dd>
                  </div>
                  <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                    <dt className="text-[var(--text-muted)]">QoreX EVM Auth Window</dt>
                    <dd className="tabular-nums-mono text-[var(--text-primary)]">
                      {diag?.evmWindow.reachable
                        ? diag.evmWindow.live
                          ? `LIVE (${diag.evmWindow.remainingTxs ?? 0} txs left, expires #${diag.evmWindow.expiryHeight?.toLocaleString() ?? "?"})`
                          : diag.evmWindow.found
                            ? `EXPIRED (expired #${diag.evmWindow.expiryHeight?.toLocaleString() ?? "?"})`
                            : "No window found"
                        : diag?.evmWindow.error ?? "REST unreachable"}
                    </dd>
                  </div>
                  <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                    <dt className="text-[var(--text-muted)]">Scoped V2 Contract Window</dt>
                    <dd className="tabular-nums-mono text-[var(--text-secondary)]">
                      {diag?.evmWindow.reachable
                        ? `nativeOnly=${String(diag.evmWindow.nativeOnly)} · scopesV2=${String(diag.evmWindow.scopesV2Settler)} · safe=${String(diag.evmWindow.qorexSafeContractWindow)}`
                        : "Unavailable"}
                    </dd>
                  </div>
                  <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                    <dt className="text-[var(--text-muted)]">Chain x/rdk Reference Params (Unused by Path B EVM)</dt>
                    <dd className="tabular-nums-mono text-[var(--text-muted)]">
                      {diag?.rdkReferenceParams.reachable
                        ? `window=${diag.rdkReferenceParams.defaultChallengeWindowSec ?? "?"}s · maxBlob=${diag.rdkReferenceParams.maxDaBlobSize ?? "?"}B`
                        : diag?.rdkReferenceParams.error ?? "Unavailable"}
                    </dd>
                  </div>
                </dl>
              </div>

              <div className="lg:col-span-6 lg:border-l lg:border-[var(--border-subtle)] lg:pl-6 flex flex-col gap-3 min-w-0">
                <span className="font-mono text-[11px] uppercase tracking-[0.06em] text-[var(--text-muted)]">
                  Cryptographic Inventory ({pub.cbomSummary.cryptoAssetCount} Assets · {pub.cbomSummary.bomFormat ?? "CBOM"})
                </span>
                {pub.cbomSummary.cryptoAssets.length > 0 ? (
                  <ul className="divide-y divide-[var(--border-subtle)] border-y border-[var(--border-subtle)] text-[12px]">
                    {pub.cbomSummary.cryptoAssets.map((asset) => (
                      <li key={asset.name} className="flex flex-col gap-0.5 py-2">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-medium text-[var(--text-primary)]">{asset.name}</span>
                          <span className="tabular-nums-mono text-[11px] text-[var(--accent-text)]">
                            {asset.primitive}
                            {asset.nistQuantumLevel !== null ? ` · NIST L${asset.nistQuantumLevel}` : ""}
                          </span>
                        </div>
                        {asset.description && (
                          <span className="text-[11px] text-[var(--text-muted)]">{asset.description}</span>
                        )}
                      </li>
                    ))}
                  </ul>
                ) : (
                  <div className="border-y border-[var(--border-subtle)] py-4 text-[12px] text-[var(--text-muted)]">
                    No CBOM cryptographic assets loaded.
                  </div>
                )}
              </div>
            </div>
          </section>
        </>
      ) : null}
    </div>
  );
}
