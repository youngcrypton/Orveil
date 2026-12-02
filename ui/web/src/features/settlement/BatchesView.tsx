import * as React from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  ExternalLink,
  Info,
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
  type BatchFinalityStatus,
  type BatchRecord,
  type BatchesResponse
} from "@/lib/api";
import { formatDurationSeconds, formatTimestamp, truncateHex } from "@/lib/format";

function renderFinalityBadge(status: BatchFinalityStatus) {
  if (status === "WATCHTOWER_COMET_VERIFIED") {
    return (
      <Badge variant="success">
        <CheckCircle2 className="h-3.5 w-3.5" />
        CometBFT Verified
      </Badge>
    );
  }
  if (status === "CHALLENGE_WINDOW_ELAPSED_UNPROVEN_COMET") {
    return (
      <Badge variant="warning">
        <Clock className="h-3.5 w-3.5" />
        EVM Elapsed · CometBFT Unproven
      </Badge>
    );
  }
  if (status === "CHALLENGE_WINDOW_ACTIVE") {
    return (
      <Badge variant="warning">
        <Clock className="h-3.5 w-3.5" />
        Challenge Window Active
      </Badge>
    );
  }
  if (status === "CHALLENGED") {
    return (
      <Badge variant="error">
        <ShieldAlert className="h-3.5 w-3.5" />
        Challenged
      </Badge>
    );
  }
  return (
    <Badge variant="neutral">
      <Clock className="h-3.5 w-3.5" />
      Unknown
    </Badge>
  );
}

function BatchDetailPanel({ batch }: { batch: BatchRecord }) {
  return (
    <div className="border-y border-[var(--border-strong)]/40 bg-[var(--bg-secondary)] px-4 py-5 sm:px-6">
      <div className="flex flex-col gap-5">
        <div className="flex flex-col gap-2 border-b border-[var(--border-subtle)] pb-3 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex flex-col gap-1">
            <div className="flex flex-wrap items-center gap-3">
              <h3 className="text-[14px] font-semibold text-[var(--text-primary)]">
                Batch #{batch.batchId} Technical Commitments &amp; Data Availability
              </h3>
              <ProvenanceLine
                source={batch.receiptAvailable ? "receipt" : "live"}
                detail={
                  batch.receiptAvailable
                    ? "ON-CHAIN COMMITMENTS + LOCAL STORED RECEIPT"
                    : "ON-CHAIN COMMITMENTS ONLY (NO LOCAL RECEIPT)"
                }
              />
            </div>
            <p className="text-[12px] text-[var(--text-muted)]">
              On-chain commitments record state transitions and the <code className="tabular-nums-mono">dataHash</code> on Diana Testnet; decoded auction payloads come from local receipt files when present.
            </p>
          </div>
          <div className="shrink-0 self-start sm:self-auto">
            {renderFinalityBadge(batch.finalityStatus)}
          </div>
        </div>

        <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
          {/* Left Column: On-Chain Commitments & Challenge Semantics */}
          <div className="lg:col-span-6 flex flex-col gap-4 min-w-0">
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono text-[11px] uppercase tracking-[0.06em] text-[var(--text-muted)]">
                State Roots &amp; Challenge Window
              </span>
              <ProvenanceLine source="live" detail="SETTLER V2 STORAGE" />
            </div>

            <dl className="divide-y divide-[var(--border-subtle)] border-y border-[var(--border-subtle)] text-[12px]">
              <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                <dt className="text-[var(--text-muted)]" title="Finality depends on challenge state and block timestamp exceeding unlockTimestamp">
                  Challenge Status
                </dt>
                <dd className="tabular-nums-mono text-[var(--text-primary)]">
                  {batch.challenged
                    ? "DISPUTED (challenged = true)"
                    : batch.finalityStatus === "WATCHTOWER_COMET_VERIFIED"
                      ? "ELAPSED · WATCHTOWER COMETBFT VERIFIED"
                      : batch.finalityStatus === "CHALLENGE_WINDOW_ELAPSED_UNPROVEN_COMET"
                        ? "EVM WINDOW ELAPSED (CometBFT Finality Unproven)"
                        : batch.finalityStatus === "CHALLENGE_WINDOW_ACTIVE"
                          ? `ACTIVE (${formatDurationSeconds(batch.remainingChallengeSeconds)} remaining)`
                          : "UNKNOWN"}
                </dd>
              </div>
              <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                <dt className="text-[var(--text-muted)]">Settled → Unlock</dt>
                <dd className="tabular-nums-mono text-[var(--text-secondary)]">
                  {formatTimestamp(batch.settledTimestamp)} → {formatTimestamp(batch.unlockTimestamp)}
                </dd>
              </div>
              <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                <dt className="text-[var(--text-muted)]" title="L1 block ceiling included in this batch's deposit ingestion">
                  Deposit Cutoff Block
                </dt>
                <dd className="tabular-nums-mono text-[var(--text-primary)]">
                  #{batch.depositCutoffBlockNumber.toLocaleString()} ({batch.postAccountCount} post-batch{" "}
                  {batch.postAccountCount === 1 ? "account" : "accounts"})
                </dd>
              </div>
              <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                <dt className="text-[var(--text-muted)]">Sequencer Identity (/api/batches)</dt>
                <dd className="text-[var(--text-muted)]">Unavailable on batch endpoint (see Overview)</dd>
              </div>
              {[
                ["Previous State Root", batch.prevStateRoot, "State root immediately prior to this batch"],
                ["New State Root", batch.newStateRoot, "Committed post-settlement account balance Merkle root"],
                ["Withdrawal Root", batch.withdrawalRoot, "Merkle root committing all withdrawals authorized in this batch"],
                ["Cutoff Block Hash", batch.depositCutoffBlockHash, "L1 block hash binding deposit ingestion boundary"],
                ["Batch Fee Vault", batch.feeVault, "On-chain fee recipient recorded for this batch"]
              ].map(([label, val, hint]) => (
                <div key={label} className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                  <dt className="text-[var(--text-muted)]" title={hint}>{label}</dt>
                  <dd className="flex items-center gap-1.5">
                    <span className="tabular-nums-mono text-[var(--text-primary)]" title={val}>
                      {truncateHex(val, 12, 10)}
                    </span>
                    <CopyButton value={val} label={`Copy ${label}`} />
                  </dd>
                </div>
              ))}
            </dl>
          </div>

          {/* Right Column: Dedicated Data Availability & ML-DSA-87 Metadata */}
          <div className="lg:col-span-6 flex flex-col gap-4 lg:border-l lg:border-[var(--border-subtle)] lg:pl-6 min-w-0">
            <div className="flex items-center justify-between gap-2">
              <span className="font-mono text-[11px] uppercase tracking-[0.06em] text-[var(--text-muted)]">
                Data Availability &amp; ML-DSA-87 Receipt
              </span>
              <ProvenanceLine
                source={batch.receiptAvailable ? "receipt" : "unavailable"}
                detail={batch.receiptAvailable ? "LOCAL RECEIPT JSON" : "NO LOCAL RECEIPT"}
              />
            </div>

            <div className="flex items-start gap-2 rounded-[6px] border border-[var(--border-subtle)] bg-[var(--surface-main)] px-3 py-2.5 text-[12px] text-[var(--text-secondary)]">
              <Info className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[var(--accent-text)]" />
              <span>
                The on-chain <code className="tabular-nums-mono text-[var(--text-primary)]">dataHash</code> records a commitment digest on Settler V2. A stored hash alone does not prove independent network data availability retrieval.
              </span>
            </div>

            <dl className="divide-y divide-[var(--border-subtle)] border-y border-[var(--border-subtle)] text-[12px]">
              <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                <dt className="text-[var(--text-muted)]">On-Chain DA Commitment</dt>
                <dd className="flex items-center gap-1.5">
                  <span className="tabular-nums-mono text-[var(--text-primary)]" title={batch.dataHash}>
                    {truncateHex(batch.dataHash, 12, 10)}
                  </span>
                  <CopyButton value={batch.dataHash} label="Copy DA commitment hash" />
                </dd>
              </div>
              <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                <dt className="text-[var(--text-muted)]">DA Header &amp; Payload Size</dt>
                <dd className="tabular-nums-mono text-[var(--text-primary)]">
                  {batch.daSummary
                    ? `v${batch.daSummary.version} · Epoch #${batch.daSummary.epochId} · ${batch.daSummary.payloadBytes} bytes`
                    : "Unavailable (no local receipt)"}
                </dd>
              </div>
              <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                <dt className="text-[var(--text-muted)]">L1 Submission Block</dt>
                <dd className="tabular-nums-mono text-[var(--text-secondary)]">
                  {batch.l1BlockNumber !== null
                    ? `#${batch.l1BlockNumber.toLocaleString()}`
                    : "Unavailable on /api/batches"}
                </dd>
              </div>
              <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                <dt className="text-[var(--text-muted)]">L1 Block Hash</dt>
                <dd className="flex items-center gap-1.5">
                  {batch.l1BlockHash ? (
                    <>
                      <span className="tabular-nums-mono text-[var(--text-secondary)]" title={batch.l1BlockHash}>
                        {truncateHex(batch.l1BlockHash, 10, 8)}
                      </span>
                      <CopyButton value={batch.l1BlockHash} label="Copy L1 block hash" />
                    </>
                  ) : (
                    <span className="text-[var(--text-muted)]">Unavailable</span>
                  )}
                </dd>
              </div>
              <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                <dt className="text-[var(--text-muted)]">Settlement TX Hash</dt>
                <dd className="flex items-center gap-1.5">
                  {batch.settleTxHash ? (
                    <>
                      <span className="tabular-nums-mono text-[var(--text-primary)]" title={batch.settleTxHash}>
                        {truncateHex(batch.settleTxHash, 10, 8)}
                      </span>
                      <CopyButton value={batch.settleTxHash} label="Copy settlement TX hash" />
                      {batch.explorerTxUrl && (
                        <a
                          href={batch.explorerTxUrl}
                          target="_blank"
                          rel="noreferrer"
                          aria-label="Open settlement transaction on QoreScan"
                          className="text-[var(--accent-text)] hover:text-[var(--text-primary)]"
                        >
                          <ExternalLink className="h-3.5 w-3.5" />
                        </a>
                      )}
                    </>
                  ) : (
                    <span className="text-[var(--text-muted)]">Unavailable</span>
                  )}
                </dd>
              </div>
              <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                <dt className="text-[var(--text-muted)]">ML-DSA-87 Signature</dt>
                <dd className="tabular-nums-mono text-[var(--text-secondary)]">
                  {batch.mlDsaSignaturePreview
                    ? `${batch.mlDsaSignatureBytes} B (${batch.mlDsaSignaturePreview})`
                    : `${batch.mlDsaSignatureBytes} B expected · preview unavailable`}
                </dd>
              </div>
              <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                <dt className="text-[var(--text-muted)]">Offline Receipt Verification</dt>
                <dd>
                  {batch.receiptAvailable ? (
                    batch.receiptOfflineValid ? (
                      <Badge variant="success">Offline Structural &amp; Digest Match</Badge>
                    ) : (
                      <Badge variant="error">Offline Check Failed</Badge>
                    )
                  ) : (
                    <span className="text-[var(--text-muted)]">No local receipt to verify</span>
                  )}
                </dd>
              </div>
            </dl>

            {batch.daSummary && batch.daSummary.markets.length > 0 && (
              <div className="flex flex-col gap-2">
                <span className="font-mono text-[11px] uppercase tracking-[0.06em] text-[var(--text-muted)]">
                  Decoded Market Clearing Summary ({batch.daSummary.fillsCount} fill
                  {batch.daSummary.fillsCount === 1 ? "" : "s"})
                </span>
                <div className="overflow-x-auto border border-[var(--border-subtle)] rounded-[6px]">
                  <table className="w-full border-collapse text-left text-[12px]">
                    <thead>
                      <tr className="border-b border-[var(--border-subtle)] bg-[var(--surface-main)] text-[var(--text-muted)]">
                        <th className="px-3 py-2">Pair</th>
                        <th className="px-3 py-2 text-right">Clearing Price</th>
                        <th className="px-3 py-2 text-right">Volume</th>
                        <th className="px-3 py-2 text-right">Fills</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--border-subtle)] bg-[var(--bg-primary)]">
                      {batch.daSummary.markets.map((m, idx) => (
                        <tr key={`${m.baseToken}-${m.quoteToken}-${idx}`}>
                          <td className="px-3 py-2 tabular-nums-mono text-[var(--text-primary)]">
                            {truncateHex(m.baseToken, 6, 4)} / {truncateHex(m.quoteToken, 6, 4)}
                          </td>
                          <td className="px-3 py-2 text-right tabular-nums-mono text-[var(--text-primary)]">
                            {m.clearingPriceFormatted}
                          </td>
                          <td className="px-3 py-2 text-right tabular-nums-mono text-[var(--text-secondary)]">
                            {m.totalVolumeFormatted}
                          </td>
                          <td className="px-3 py-2 text-right tabular-nums-mono text-[var(--text-secondary)]">
                            {m.fillsCount}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}

export function BatchesView() {
  const [data, setData] = React.useState<BatchesResponse | null>(null);
  const [loading, setLoading] = React.useState<boolean>(true);
  const [error, setError] = React.useState<string | null>(null);
  const [isStale, setIsStale] = React.useState<boolean>(false);
  const [expandedBatchId, setExpandedBatchId] = React.useState<number | null>(null);

  const loadBatches = React.useCallback(
    async (bypassCache = false) => {
      setLoading(true);
      setError(null);
      try {
        const res = await oreveilApi.getBatches(bypassCache);
        setData(res);
        setIsStale(false);
        setExpandedBatchId((prev) => prev ?? res.batches[0]?.batchId ?? null);
      } catch (err) {
        setError(err instanceof Error ? err.message : "Failed to load batch settlement records.");
        setIsStale((prev) => prev || data !== null);
      } finally {
        setLoading(false);
      }
    },
    [data]
  );

  React.useEffect(() => {
    void loadBatches(false);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const toggleBatch = (batchId: number) => {
    setExpandedBatchId((prev) => (prev === batchId ? null : batchId));
  };

  return (
    <div className="flex flex-col">
      {/* Open-Canvas Masthead */}
      <header className="flex flex-col gap-3 border-b border-[var(--border-subtle)] pb-4 sm:flex-row sm:items-end sm:justify-between">
        <div className="flex flex-col gap-1.5">
          <div className="flex flex-wrap items-center gap-4">
            <ProvenanceLine
              source={data ? "live" : loading ? "static" : "unavailable"}
              detail={data ? `CHAIN TIME ${formatTimestamp(data.chainTimestamp)}` : "SETTLER V2"}
            />
            <ProvenanceLine source="receipt" detail="EPOCH / DA PAYLOAD SUMMARIES" />
          </div>
          <h1 className="text-[24px] leading-[30px] font-semibold tracking-[-0.02em] text-[var(--text-primary)]">
            Batches &amp; Data Availability
          </h1>
          <p className="text-[13px] leading-[20px] text-[var(--text-muted)]">
            On-chain state commitments, challenge windows, local stored receipt DA payloads, and L1 withdrawal execution status.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          {data && (
            <span className="tabular-nums-mono text-[11px] text-[var(--text-muted)] whitespace-nowrap">
              {formatTimestamp(data.fetchedAt)}
            </span>
          )}
          <Button
            type="button"
            variant="secondary"
            size="sm"
            onClick={() => void loadBatches(true)}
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
                {isStale ? "Refresh Failed — Displaying Previous Batch State" : "Diana RPC / API Unavailable"}
              </span>
              <span className="text-[12px] text-[var(--text-secondary)]">{error}</span>
            </div>
          </div>
          <Button
            type="button"
            variant="secondary"
            size="sm"
            onClick={() => void loadBatches(true)}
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
          <span>Displayed batch state may be stale. Click Refresh to query Diana RPC again.</span>
        </div>
      )}

      {/* Settlement Summary Strip */}
      <section aria-label="Settlement summary metrics" className="border-b border-[var(--border-subtle)] py-5">
        {loading && !data ? (
          <div className="h-14 w-full rounded-[6px] bg-[var(--surface-main)]" aria-busy="true" />
        ) : data ? (
          <div className="grid grid-cols-2 gap-5 lg:grid-cols-4">
            <MetricReadout
              size="hero"
              label="Latest Settled Batch"
              value={`#${data.latestBatchId}`}
              sublabel={`${data.batches.length} indexed`}
            />
            <div className="lg:border-l lg:border-[var(--border-subtle)] lg:pl-5">
              <MetricReadout
                size="secondary"
                label="Challenge Window"
                value={formatDurationSeconds(data.challengeWindowSeconds)}
                sublabel={`${data.challengeWindowSeconds}s contract parameter`}
              />
            </div>
            <div className="lg:border-l lg:border-[var(--border-subtle)] lg:pl-5">
              <MetricReadout
                size="secondary"
                label="Withdrawals Decoded"
                value={String(data.withdrawals.length)}
                sublabel="From local batch receipts"
              />
            </div>
            <div className="col-span-2 sm:col-span-1 lg:border-l lg:border-[var(--border-subtle)] lg:pl-5 flex flex-col gap-1 min-w-0">
              <span className="text-[11px] leading-[16px] font-medium uppercase tracking-[0.05em] text-[var(--text-muted)]">
                Settler Contract
              </span>
              <div className="flex items-center gap-1.5 pt-0.5">
                <span className="tabular-nums-mono text-[14px] font-medium text-[var(--text-primary)]" title={data.settlerAddress}>
                  {truncateHex(data.settlerAddress, 8, 6)}
                </span>
                <CopyButton value={data.settlerAddress} label="Copy settler address" />
              </div>
              <span className="tabular-nums-mono text-[12px] text-[var(--text-muted)]">
                Read-only finality view
              </span>
            </div>
          </div>
        ) : (
          <p className="text-[13px] text-[var(--text-muted)]">
            Batch summary metrics unavailable while Diana RPC cannot be reached.
          </p>
        )}
      </section>

      {/* Zone A: Batch Explorer Table with Inline Expandable Technical & DA Details */}
      <section aria-labelledby="batches-explorer-heading" className="flex flex-col gap-4 py-5 border-b border-[var(--border-subtle)]">
        <div className="flex flex-col gap-1.5 sm:flex-row sm:items-end sm:justify-between">
          <div className="flex flex-col gap-1">
            <h2
              id="batches-explorer-heading"
              className="text-[12px] font-semibold uppercase tracking-[0.06em] text-[var(--text-muted)]"
            >
              Zone A · Batch Explorer &amp; Expandable Inspection
            </h2>
            <ProvenanceLine source={data ? "live" : loading ? "static" : "unavailable"} detail="SETTLER BATCH MAPS + RECEIPT SUMMARY" />
          </div>
          {data && (
            <span className="text-[12px] text-[var(--text-muted)] shrink-0">
              Expand a row to inspect commitments and DA payload
            </span>
          )}
        </div>

        {loading && !data ? (
          <div className="flex flex-col gap-2" aria-busy="true">
            <div className="h-10 w-full rounded-[6px] bg-[var(--surface-main)]" />
            <div className="h-10 w-full rounded-[6px] bg-[var(--surface-main)]" />
          </div>
        ) : !data || data.batches.length === 0 ? (
          <div className="border-y border-[var(--border-subtle)] py-6 text-[13px] text-[var(--text-muted)]">
            {data
              ? "No settled batches found on OreVeilSettler V2."
              : "Batch records unavailable while Diana RPC is disconnected."}
          </div>
        ) : (
          <div className="flex flex-col gap-5">
            <div className="overflow-x-auto border-t border-[var(--border-subtle)]">
              <table className="w-full border-collapse text-left text-[13px]">
                <thead>
                  <tr className="border-b border-[var(--border-subtle)] text-[11px] font-medium uppercase tracking-[0.05em] text-[var(--text-muted)]">
                    <th className="py-2.5 pr-4 whitespace-nowrap">Batch</th>
                    <th className="py-2.5 px-4 whitespace-nowrap">Epoch (Receipt)</th>
                    <th className="py-2.5 px-4 whitespace-nowrap">L1 Block</th>
                    <th className="py-2.5 px-4 whitespace-nowrap">Challenge &amp; Finality</th>
                    <th className="py-2.5 px-4 whitespace-nowrap">DA Commitment</th>
                    <th className="py-2.5 pl-4 text-right whitespace-nowrap">Details</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--border-subtle)]">
                  {data.batches.map((batch) => {
                    const expanded = expandedBatchId === batch.batchId;
                    return (
                      <tr
                        key={batch.batchId}
                        className={`transition-colors ${expanded ? "bg-[var(--surface-main)]" : "hover:bg-[var(--surface-main)]"
                          }`}
                      >
                        <td className="py-3 pr-4 whitespace-nowrap">
                          <div className="flex flex-col gap-0.5">
                            <span className="tabular-nums-mono font-semibold text-[var(--text-primary)]">
                              #{batch.batchId}
                            </span>
                            <span className="tabular-nums-mono text-[11px] text-[var(--text-muted)]">
                              {batch.postAccountCount} {batch.postAccountCount === 1 ? "account" : "accounts"}
                            </span>
                          </div>
                        </td>
                        <td className="py-3 px-4 whitespace-nowrap">
                          {batch.daSummary ? (
                            <div className="flex flex-col gap-0.5">
                              <span className="tabular-nums-mono text-[var(--text-primary)]">
                                Epoch #{batch.daSummary.epochId}
                              </span>
                              <span className="tabular-nums-mono text-[11px] text-[var(--text-muted)]">
                                {batch.daSummary.payloadBytes} B · {batch.daSummary.fillsCount} fill
                                {batch.daSummary.fillsCount === 1 ? "" : "s"}
                              </span>
                            </div>
                          ) : (
                            <span className="text-[12px] text-[var(--text-muted)]">Unavailable</span>
                          )}
                        </td>
                        <td className="py-3 px-4 tabular-nums-mono text-[var(--text-secondary)] whitespace-nowrap">
                          {batch.l1BlockNumber !== null ? `#${batch.l1BlockNumber.toLocaleString()}` : "Unavailable"}
                        </td>
                        <td className="py-3 px-4 whitespace-nowrap">
                          <div className="flex flex-col items-start gap-1">
                            {renderFinalityBadge(batch.finalityStatus)}
                            <span className="tabular-nums-mono text-[11px] text-[var(--text-muted)]">
                              {batch.finalityStatus === "CHALLENGE_WINDOW_ACTIVE"
                                ? `${formatDurationSeconds(batch.remainingChallengeSeconds)} remaining`
                                : batch.finalityStatus === "WATCHTOWER_COMET_VERIFIED"
                                  ? `Settled ${formatTimestamp(batch.settledTimestamp)} · Watchtower v2 verified`
                                  : batch.finalityStatus === "CHALLENGE_WINDOW_ELAPSED_UNPROVEN_COMET"
                                    ? `Settled ${formatTimestamp(batch.settledTimestamp)} · EVM elapsed only`
                                    : batch.finalityStatus === "CHALLENGED"
                                      ? "Disputed on-chain"
                                      : "Unsettled / unknown state"}
                            </span>
                          </div>
                        </td>
                        <td className="py-3 px-4 whitespace-nowrap">
                          <div className="flex items-center gap-1.5">
                            <span className="tabular-nums-mono text-[var(--text-secondary)]" title={batch.dataHash}>
                              {truncateHex(batch.dataHash, 10, 8)}
                            </span>
                            <CopyButton value={batch.dataHash} label="Copy batch dataHash" />
                          </div>
                        </td>
                        <td className="py-3 pl-4 text-right whitespace-nowrap">
                          <Button
                            type="button"
                            variant={expanded ? "primary" : "secondary"}
                            size="sm"
                            aria-expanded={expanded}
                            onClick={() => toggleBatch(batch.batchId)}
                          >
                            {expanded ? (
                              <>
                                <ChevronUp className="h-3.5 w-3.5" />
                                Hide
                              </>
                            ) : (
                              <>
                                <ChevronDown className="h-3.5 w-3.5" />
                                Inspect
                              </>
                            )}
                          </Button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {expandedBatchId !== null && (() => {
              const activeBatch = data.batches.find((b) => b.batchId === expandedBatchId);
              return activeBatch ? <BatchDetailPanel batch={activeBatch} /> : null;
            })()}
          </div>
        )}
      </section>

      {/* Zone B: Withdrawal Execution Ledger */}
      <section aria-labelledby="withdrawals-ledger-heading" className="flex flex-col gap-4 pt-5">
        <div className="flex flex-col gap-1 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex flex-col gap-1 sm:flex-row sm:items-baseline sm:gap-3">
            <h2
              id="withdrawals-ledger-heading"
              className="text-[12px] font-semibold uppercase tracking-[0.06em] text-[var(--text-muted)]"
            >
              Zone B · Withdrawal Execution Ledger
            </h2>
            <ProvenanceLine
              source={data ? "live" : loading ? "static" : "unavailable"}
              detail="LOCAL RECEIPT LEAVES CROSS-CHECKED VIA SETTLER.EXECUTEDWITHDRAWALS"
            />
          </div>
        </div>

        {loading && !data ? (
          <div className="h-16 w-full rounded-[6px] bg-[var(--surface-main)]" aria-busy="true" />
        ) : !data || data.withdrawals.length === 0 ? (
          <div className="border-y border-[var(--border-subtle)] py-6 text-[13px] text-[var(--text-muted)]">
            {data
              ? "No withdrawal leaves decoded from stored batch receipts."
              : "Withdrawal execution status unavailable while Diana RPC is disconnected."}
          </div>
        ) : (
          <div className="overflow-x-auto border-y border-[var(--border-subtle)]">
            <table className="w-full border-collapse text-left text-[13px]">
              <thead>
                <tr className="border-b border-[var(--border-subtle)] text-[11px] font-medium uppercase tracking-[0.05em] text-[var(--text-muted)]">
                  <th className="py-2.5 pr-4">Batch / Index</th>
                  <th className="py-2.5 px-4">Recipient</th>
                  <th className="py-2.5 px-4 text-right">Amount</th>
                  <th className="py-2.5 px-4">Leaf Hash</th>
                  <th className="py-2.5 px-4">L1 Execution Status</th>
                  <th className="py-2.5 pl-4 text-right">Withdrawal TX</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border-subtle)]">
                {data.withdrawals.map((w) => (
                  <tr
                    key={`${w.batchId}-${w.withdrawalIndex}-${w.leafHash}`}
                    className="hover:bg-[var(--surface-main)] transition-colors"
                  >
                    <td className="py-2.5 pr-4 tabular-nums-mono text-[var(--text-primary)]">
                      Batch #{w.batchId} · #{w.withdrawalIndex}
                    </td>
                    <td className="py-2.5 px-4">
                      <div className="flex items-center gap-1.5">
                        <span className="tabular-nums-mono text-[var(--text-primary)]" title={w.recipient}>
                          {truncateHex(w.recipient, 10, 8)}
                        </span>
                        <CopyButton value={w.recipient} label="Copy recipient address" />
                      </div>
                    </td>
                    <td className="py-2.5 px-4 text-right tabular-nums-mono text-[var(--text-primary)]">
                      {w.amountFormatted} {w.assetSymbol}
                    </td>
                    <td className="py-2.5 px-4">
                      <div className="flex items-center gap-1.5">
                        <span className="tabular-nums-mono text-[var(--text-secondary)]" title={w.leafHash}>
                          {truncateHex(w.leafHash, 10, 8)}
                        </span>
                        <CopyButton value={w.leafHash} label="Copy withdrawal leaf hash" />
                      </div>
                    </td>
                    <td className="py-2.5 px-4">
                      {w.executed ? (
                        <Badge variant="success">Executed on L1</Badge>
                      ) : w.finalityStatus === "WATCHTOWER_COMET_VERIFIED" ||
                        w.finalityStatus === "CHALLENGE_WINDOW_ELAPSED_UNPROVEN_COMET" ? (
                        <Badge variant="warning">Recorded · EVM Window Elapsed (Not Executed)</Badge>
                      ) : w.finalityStatus === "CHALLENGED" ? (
                        <Badge variant="error">Recorded · Batch Challenged</Badge>
                      ) : (
                        <Badge variant="neutral">Recorded · Pending Finality</Badge>
                      )}
                    </td>
                    <td className="py-2.5 pl-4 text-right">
                      {w.explorerTxUrl ? (
                        <a
                          href={w.explorerTxUrl}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1 tabular-nums-mono text-[var(--accent-text)] hover:underline"
                        >
                          {truncateHex(w.withdrawalTxHash ?? "", 8, 6)}
                          <ExternalLink className="h-3 w-3" />
                        </a>
                      ) : (
                        <span className="text-[12px] text-[var(--text-muted)]">Not recorded</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
