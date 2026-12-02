import * as React from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  ExternalLink,
  FileCode2,
  RefreshCw,
  Search,
  ShieldAlert,
  Upload,
  XCircle
} from "lucide-react";
import { CopyButton } from "@/components/shared/CopyButton";
import { MetricReadout } from "@/components/shared/MetricReadout";
import { ProvenanceLine } from "@/components/shared/ProvenanceLine";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  oreveilApi,
  type PortableSettlementReceipt,
  type ReceiptChallengerFinalityState,
  type ReceiptLookupResponse,
  type ReceiptVerificationCheck,
  type ReceiptVerificationClassification,
  type ReceiptVerificationReport
} from "@/lib/api";
import {
  DIANA_EXPLORER_BASE,
  formatDurationSeconds,
  formatTimestamp,
  formatWeiToFixed,
  hexByteLength,
  truncateHex
} from "@/lib/format";

function renderClassificationBadge(classification: ReceiptVerificationClassification) {
  if (classification === "L1_AUTHENTICATED") {
    return (
      <Badge
        variant="success"
        title="Cryptographic receipt checks AND live Diana L1 Settler V2, 0x0a02 PQC, and settleBatch calldata checks passed."
      >
        <CheckCircle2 className="h-3.5 w-3.5" />
        L1 Authenticated
      </Badge>
    );
  }
  if (classification === "SELF_SIGNED_OFFLINE_ONLY") {
    return (
      <Badge
        variant="warning"
        title="Internal ML-DSA-87 digest and DA checks passed against embedded receipt fields only. Does NOT verify L1 authority or execution."
      >
        <AlertTriangle className="h-3.5 w-3.5" />
        Self-Signed · Offline Only
      </Badge>
    );
  }
  return (
    <Badge variant="error" title="One or more cryptographic or L1 cross-checks failed.">
      <XCircle className="h-3.5 w-3.5" />
      Invalid Receipt
    </Badge>
  );
}

function renderFinalityBadge(state: ReceiptChallengerFinalityState) {
  if (state === "CHALLENGE_WINDOW_ELAPSED_ON_EVM_UNPROVEN_COMET_FINALITY") {
    return (
      <Badge
        variant="warning"
        title="Challenge window elapsed on L1 EVM timestamps, which alone does NOT prove CometBFT consensus finality without Watchtower commit verification."
      >
        <Clock className="h-3.5 w-3.5" />
        EVM Elapsed · CometBFT Unproven
      </Badge>
    );
  }
  if (state === "CHALLENGE_WINDOW_ACTIVE") {
    return (
      <Badge variant="warning" title="Batch is inside the active L1 challenge window and may still be disputed.">
        <Clock className="h-3.5 w-3.5" />
        Challenge Window Active
      </Badge>
    );
  }
  if (state === "CHALLENGED_OR_INVALID") {
    return (
      <Badge variant="error" title="Batch was challenged or failed L1 validation.">
        <ShieldAlert className="h-3.5 w-3.5" />
        Challenged / Invalid
      </Badge>
    );
  }
  return (
    <Badge variant="neutral" title="L1 challenge window and finality state were not checked.">
      <Clock className="h-3.5 w-3.5" />
      Finality Not Checked
    </Badge>
  );
}

function CheckListSection({
  title,
  provenanceSource,
  provenanceDetail,
  checks,
  emptyMessage
}: {
  title: string;
  provenanceSource: "live" | "receipt" | "unavailable";
  provenanceDetail: string;
  checks: ReceiptVerificationCheck[] | null;
  emptyMessage: string;
}) {
  const passedCount = checks ? checks.filter((c) => c.passed).length : 0;

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-mono text-[11px] uppercase tracking-[0.06em] text-[var(--text-muted)]">
          {title}
          {checks ? ` (${passedCount}/${checks.length} passed)` : ""}
        </span>
        <ProvenanceLine source={provenanceSource} detail={provenanceDetail} />
      </div>

      {!checks ? (
        <div className="border-y border-[var(--border-subtle)] py-4 text-[13px] text-[var(--text-muted)]">
          {emptyMessage}
        </div>
      ) : (
        <ul className="divide-y divide-[var(--border-subtle)] border-y border-[var(--border-subtle)]">
          {checks.map((check) => (
            <li key={check.name} className="flex items-start gap-2.5 py-2.5 text-[12px]">
              {check.passed ? (
                <CheckCircle2
                  className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[var(--status-success-text)]"
                  aria-label="Passed"
                />
              ) : (
                <XCircle
                  className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[var(--status-error-text)]"
                  aria-label="Failed"
                />
              )}
              <div className="flex min-w-0 flex-1 flex-col gap-0.5">
                <span className="font-medium text-[var(--text-primary)]">{check.name}</span>
                <span className="tabular-nums-mono break-words text-[var(--text-muted)]">
                  {check.details}
                </span>
              </div>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

export function ReceiptVerifierView() {
  const [batchInput, setBatchInput] = React.useState<string>("1");
  const [activeBatchId, setActiveBatchId] = React.useState<number>(1);
  const [verifyOnChain, setVerifyOnChain] = React.useState<boolean>(true);
  const [sourceMode, setSourceMode] = React.useState<"stored" | "custom">("stored");

  const [lookupData, setLookupData] = React.useState<ReceiptLookupResponse | null>(null);
  const [customReceipt, setCustomReceipt] = React.useState<PortableSettlementReceipt | null>(null);
  const [customOfflineReport, setCustomOfflineReport] = React.useState<ReceiptVerificationReport | null>(null);
  const [customOnChainReport, setCustomOnChainReport] = React.useState<ReceiptVerificationReport | null>(null);

  const [showCustomEditor, setShowCustomEditor] = React.useState<boolean>(false);
  const [customJsonText, setCustomJsonText] = React.useState<string>("");
  const [customError, setCustomError] = React.useState<string | null>(null);

  const [loading, setLoading] = React.useState<boolean>(true);
  const [error, setError] = React.useState<string | null>(null);
  const requestSeqRef = React.useRef<number>(0);

  const runStoredLookup = React.useCallback(
    async (batchId: number, checkOnChain: boolean, bypassCache = false) => {
      const seq = ++requestSeqRef.current;
      setLoading(true);
      setError(null);
      setCustomError(null);
      try {
        const res = await oreveilApi.getReceipt(batchId, !checkOnChain, bypassCache);
        if (seq !== requestSeqRef.current) return;
        setLookupData(res);
        setSourceMode("stored");
      } catch (err) {
        if (seq !== requestSeqRef.current) return;
        setLookupData(null);
        setSourceMode("stored");
        setError(err instanceof Error ? err.message : `Failed to load receipt for batch #${batchId}.`);
      } finally {
        if (seq === requestSeqRef.current) {
          setLoading(false);
        }
      }
    },
    []
  );

  React.useEffect(() => {
    void runStoredLookup(1, true, false);
  }, [runStoredLookup]);

  const handleBatchSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const parsed = Number(batchInput.trim());
    if (!Number.isInteger(parsed) || parsed < 1) {
      setError("Enter a valid positive integer batch ID (e.g. 1).");
      return;
    }
    setActiveBatchId(parsed);
    void runStoredLookup(parsed, verifyOnChain, true);
  };

  const handleModeChange = (nextOnChain: boolean) => {
    setVerifyOnChain(nextOnChain);
    if (sourceMode === "stored") {
      void runStoredLookup(activeBatchId, nextOnChain, false);
    } else if (customReceipt) {
      void runCustomVerify(customReceipt, nextOnChain);
    }
  };

  const runCustomVerify = async (
    receiptObj: PortableSettlementReceipt | Record<string, unknown>,
    checkOnChain: boolean
  ) => {
    const seq = ++requestSeqRef.current;
    setLoading(true);
    setCustomError(null);
    setError(null);
    try {
      const res = await oreveilApi.verifyReceipt(receiptObj, checkOnChain);
      if (seq !== requestSeqRef.current) return;
      setCustomReceipt(receiptObj as unknown as PortableSettlementReceipt);
      setCustomOfflineReport(res.offlineReport);
      setCustomOnChainReport(res.onChainReport);
      setSourceMode("custom");
    } catch (err) {
      if (seq !== requestSeqRef.current) return;
      setCustomReceipt(null);
      setCustomOfflineReport(null);
      setCustomOnChainReport(null);
      setSourceMode("custom");
      setCustomError(err instanceof Error ? err.message : "Failed to verify custom receipt JSON.");
    } finally {
      if (seq === requestSeqRef.current) {
        setLoading(false);
      }
    }
  };

  const handleCustomSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = customJsonText.trim();
    if (!trimmed) {
      setCustomError("Paste a PortableSettlementReceipt JSON object or load a stored batch receipt first.");
      return;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(trimmed);
    } catch (err) {
      setCustomError(
        `Invalid JSON syntax: ${err instanceof Error ? err.message : "Unable to parse JSON."}`
      );
      return;
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      setCustomError("Receipt payload must be a JSON object.");
      return;
    }
    void runCustomVerify(parsed as Record<string, unknown>, verifyOnChain);
  };

  const handleFileUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 1_000_000) {
      setCustomError("Receipt JSON file exceeds 1 MB limit.");
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === "string") {
        setCustomJsonText(reader.result);
        setCustomError(null);
      }
    };
    reader.onerror = () => {
      setCustomError("Unable to read selected JSON file.");
    };
    reader.readAsText(file);
  };

  const activeReceipt = sourceMode === "custom" ? customReceipt : lookupData?.receipt ?? null;
  const activeOffline = sourceMode === "custom" ? customOfflineReport : lookupData?.offlineReport ?? null;
  const activeOnChain = sourceMode === "custom" ? customOnChainReport : lookupData?.onChainReport ?? null;
  const primaryReport = activeOnChain ?? activeOffline;

  const caveats = React.useMemo(() => {
    const seen = new Set<string>();
    const list: string[] = [];
    for (const c of activeOnChain?.summary.caveats ?? []) {
      if (!seen.has(c)) {
        seen.add(c);
        list.push(c);
      }
    }
    for (const c of activeOffline?.summary.caveats ?? []) {
      if (!seen.has(c)) {
        seen.add(c);
        list.push(c);
      }
    }
    return list;
  }, [activeOffline, activeOnChain]);

  const daBytesLen = hexByteLength(activeReceipt?.daPayload);
  const sigBytesLen = hexByteLength(activeReceipt?.mlDsaSignature);
  const pubKeyBytesLen = hexByteLength(activeReceipt?.sequencerPublicKey);

  const l1SpecificChecks = React.useMemo(() => {
    if (!activeOnChain) return null;
    if (!activeOffline) return activeOnChain.checks;
    const offlineNames = new Set(activeOffline.checks.map((c) => c.name));
    const filtered = activeOnChain.checks.filter((c) => !offlineNames.has(c.name));
    return filtered.length > 0 ? filtered : activeOnChain.checks;
  }, [activeOffline, activeOnChain]);

  return (
    <div className="flex flex-col">
      {/* Open-Canvas Masthead */}
      <header className="flex flex-col gap-3 border-b border-[var(--border-subtle)] pb-4 sm:flex-row sm:items-end sm:justify-between">
        <div className="flex flex-col gap-1.5">
          <div className="flex flex-wrap items-center gap-3">
            <ProvenanceLine
              source={
                primaryReport
                  ? activeOnChain
                    ? activeOnChain.valid
                      ? "live"
                      : "unavailable"
                    : "receipt"
                  : loading
                    ? "static"
                    : "unavailable"
              }
              detail={
                activeOnChain
                  ? `ON-CHAIN SNAPSHOT #${activeOnChain.summary.snapshotBlockNumber ?? "?"}`
                  : activeOffline
                    ? "OFFLINE EMBEDDED VERIFICATION ONLY"
                    : "POST /API/RECEIPT/VERIFY"
              }
            />
            {activeReceipt && (
              <span className="font-mono text-[11px] uppercase tracking-[0.04em] text-[var(--text-muted)]">
                {activeReceipt.schemaVersion} · BATCH #{activeReceipt.batchId}
              </span>
            )}
          </div>
          <h1 className="text-[24px] leading-[30px] font-semibold tracking-[-0.02em] text-[var(--text-primary)]">
            Receipt Verifier
          </h1>
          <p className="text-[13px] leading-[20px] text-[var(--text-muted)]">
            Inspect portable V2 settlement receipts, verify ML-DSA-87 commitments and Merkle withdrawal proofs, and cross-check L1 calldata and 0x0a02 PQC registration on Diana Testnet.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <Button
            type="button"
            variant="secondary"
            size="sm"
            onClick={() => {
              if (!showCustomEditor && activeReceipt && !customJsonText) {
                setCustomJsonText(JSON.stringify(activeReceipt, null, 2));
              }
              setShowCustomEditor((prev) => !prev);
            }}
          >
            <FileCode2 className="h-3.5 w-3.5" />
            {showCustomEditor ? "Hide JSON Verifier" : "Verify Custom JSON"}
          </Button>
          <Button
            type="button"
            variant="secondary"
            size="sm"
            onClick={() => {
              if (sourceMode === "custom" && customReceipt) {
                void runCustomVerify(customReceipt as unknown as Record<string, unknown>, verifyOnChain);
              } else {
                void runStoredLookup(activeBatchId, verifyOnChain, true);
              }
            }}
            disabled={loading}
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            Re-Verify
          </Button>
        </div>
      </header>

      {/* Lookup & Mode Toolbar */}
      <section
        aria-label="Receipt lookup and verification mode"
        className="flex flex-col gap-3 border-b border-[var(--border-subtle)] py-4 lg:flex-row lg:items-center lg:justify-between"
      >
        <form onSubmit={handleBatchSubmit} className="flex flex-wrap items-center gap-2">
          <label htmlFor="receipt-batch-input" className="text-[12px] font-medium text-[var(--text-muted)]">
            Stored Batch Receipt:
          </label>
          <Input
            id="receipt-batch-input"
            type="number"
            min={1}
            step={1}
            value={batchInput}
            onChange={(e) => setBatchInput(e.target.value)}
            className="w-24 tabular-nums-mono"
            aria-label="Batch ID"
          />
          <Button type="submit" variant="primary" size="sm" disabled={loading}>
            <Search className="h-3.5 w-3.5" />
            Load Batch
          </Button>
        </form>

        <div className="flex flex-wrap items-center gap-2">
          <span className="text-[12px] text-[var(--text-muted)]">Verification Mode:</span>
          <div className="inline-flex rounded-[6px] border border-[var(--border-strong)] bg-[var(--bg-secondary)] p-0.5">
            <button
              type="button"
              onClick={() => handleModeChange(true)}
              disabled={loading}
              className={`rounded-[4px] px-3 py-1 text-[12px] font-medium transition-colors cursor-pointer ${
                verifyOnChain
                  ? "bg-[var(--accent-primary)] text-[var(--text-primary)]"
                  : "text-[var(--text-muted)] hover:text-[var(--text-primary)]"
              }`}
            >
              Offline + Live Diana L1
            </button>
            <button
              type="button"
              onClick={() => handleModeChange(false)}
              disabled={loading}
              className={`rounded-[4px] px-3 py-1 text-[12px] font-medium transition-colors cursor-pointer ${
                !verifyOnChain
                  ? "bg-[var(--surface-elevated)] text-[var(--text-primary)]"
                  : "text-[var(--text-muted)] hover:text-[var(--text-primary)]"
              }`}
            >
              Offline Only
            </button>
          </div>
        </div>
      </section>

      {/* Custom JSON Editor Drawer */}
      {showCustomEditor && (
        <section
          aria-label="Custom receipt JSON verifier"
          className="flex flex-col gap-3 border-b border-[var(--border-subtle)] bg-[var(--bg-secondary)] px-4 py-4 sm:px-5"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-col gap-0.5">
              <span className="text-[13px] font-semibold text-[var(--text-primary)]">
                Verify Arbitrary PortableSettlementReceipt JSON
              </span>
              <span className="text-[12px] text-[var(--text-muted)]">
                Paste a receipt JSON payload or upload a <code className="tabular-nums-mono">.json</code> file to test signature verification, DA digest parity, and L1 cross-checking.
              </span>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              {lookupData?.receipt && (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={() => {
                    setCustomJsonText(JSON.stringify(lookupData.receipt, null, 2));
                    setCustomError(null);
                  }}
                >
                  Reset to Batch #{lookupData.receipt.batchId}
                </Button>
              )}
              <label className="inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-[6px] border border-[var(--border-strong)] bg-[var(--surface-main)] px-3 text-[12px] font-medium text-[var(--text-secondary)] hover:bg-[var(--surface-elevated)] hover:text-[var(--text-primary)]">
                <Upload className="h-3.5 w-3.5" />
                Load JSON File
                <input
                  id="custom-receipt-file"
                  name="customReceiptFile"
                  type="file"
                  accept="application/json,.json"
                  onChange={handleFileUpload}
                  className="sr-only"
                />
              </label>
            </div>
          </div>

          <form onSubmit={handleCustomSubmit} className="flex flex-col gap-2.5">
            <label htmlFor="custom-receipt-json" className="sr-only">
              Custom PortableSettlementReceipt JSON
            </label>
            <textarea
              id="custom-receipt-json"
              name="customReceiptJson"
              value={customJsonText}
              onChange={(e) => setCustomJsonText(e.target.value)}
              rows={7}
              spellCheck={false}
              placeholder='{"schemaVersion": "oreveil-settlement-receipt-v1", ...}'
              className="w-full rounded-[6px] border border-[var(--border-strong)] bg-[var(--bg-primary)] p-3 font-mono text-[12px] leading-[18px] text-[var(--text-primary)] placeholder:text-[var(--text-muted)] focus-visible:border-[var(--focus-ring)] focus-visible:outline-2 focus-visible:outline-[var(--focus-ring)] focus-visible:outline-offset-2"
            />
            {customError && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-[6px] border border-[var(--status-error)]/40 bg-[#EF4444]/10 px-3 py-2 text-[12px] text-[var(--status-error-text)]"
              >
                <XCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                <span>{customError}</span>
              </div>
            )}
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="text-[11px] text-[var(--text-muted)]">
                Verified via <code className="tabular-nums-mono">POST /api/receipt/verify</code> (
                <code className="tabular-nums-mono">checkOnChain: {String(verifyOnChain)}</code>).
              </span>
              <Button type="submit" variant="primary" size="sm" disabled={loading}>
                Verify Pasted Receipt
              </Button>
            </div>
          </form>
        </section>
      )}

      {error && (
        <div
          role="alert"
          className="mt-4 flex items-center gap-2 rounded-[6px] border border-[var(--status-error)]/40 bg-[#EF4444]/10 px-3.5 py-2.5 text-[13px] text-[var(--status-error-text)]"
        >
          <XCircle className="h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {loading && !primaryReport ? (
        <div className="py-6 flex flex-col gap-3" aria-busy="true">
          <div className="h-24 w-full rounded-[6px] bg-[var(--surface-main)]" />
          <div className="h-56 w-full rounded-[6px] bg-[var(--surface-main)]" />
        </div>
      ) : activeReceipt && primaryReport ? (
        <>
          {/* Zone A: Verdict, Finality Classification & Readouts */}
          <section aria-labelledby="receipt-verdict-heading" className="border-b border-[var(--border-subtle)] py-5 flex flex-col gap-4">
            <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
              <div className="flex flex-wrap items-center gap-3">
                <h2
                  id="receipt-verdict-heading"
                  className="text-[12px] font-semibold uppercase tracking-[0.06em] text-[var(--text-muted)]"
                >
                  Verification Verdict &amp; Finality Boundary
                </h2>
                <span className="font-mono text-[11px] text-[var(--text-muted)]">
                  Source: {sourceMode === "custom" ? "CUSTOM JSON PAYLOAD" : `STORED BATCH #${activeReceipt.batchId}`}
                </span>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {renderClassificationBadge(primaryReport.summary.classification)}
                {renderFinalityBadge(primaryReport.summary.challengerFinalityState)}
              </div>
            </div>

            <div className="grid grid-cols-1 gap-5 sm:grid-cols-2 lg:grid-cols-4">
              <MetricReadout
                label="DA Provenance"
                value={
                  primaryReport.summary.daSource === "CROSS_CHECKED_WITH_L1_SETTLE_TX_CALLDATA"
                    ? "L1 Calldata Matched"
                    : "Embedded DA Only"
                }
                size="compact"
                sublabel={primaryReport.summary.daSource}
              />
              <MetricReadout
                label="L1 Snapshot Block"
                value={
                  primaryReport.summary.snapshotBlockNumber !== null
                    ? `#${primaryReport.summary.snapshotBlockNumber.toLocaleString()}`
                    : "Not Queried"
                }
                size="compact"
                sublabel={
                  primaryReport.summary.settleTxVerified === true
                    ? "settleBatch tx & event verified"
                    : primaryReport.summary.settleTxVerified === false
                      ? "settleBatch tx unverified"
                      : "Offline mode"
                }
              />
              <MetricReadout
                label="ML-DSA-87 Payload"
                value={`${sigBytesLen ?? 0} B sig`}
                size="compact"
                sublabel={`${pubKeyBytesLen ?? 0} B pubkey · ${daBytesLen ?? 0} B DA`}
              />
              <MetricReadout
                label="Offline Consistency"
                value={primaryReport.summary.offlineConsistent ? "CONSISTENT" : "FAILED"}
                size="compact"
                sublabel={
                  primaryReport.summary.l1Authenticated === true
                    ? "L1 authenticated = true"
                    : primaryReport.summary.l1Authenticated === false
                      ? "L1 authenticated = false"
                      : "L1 authenticated = not checked"
                }
              />
            </div>

            {/* Verification Limitations & Caveats */}
            <div className="flex flex-col gap-2 rounded-[6px] border border-[var(--status-warning)]/35 bg-[#F59E0B]/10 px-4 py-3 text-[12px]">
              <div className="flex items-center gap-2 font-semibold text-[var(--status-warning-text)]">
                <AlertTriangle className="h-4 w-4 shrink-0" />
                <span>Verification Limitations &amp; Security Scope</span>
              </div>
              <ul className="list-disc space-y-1 pl-5 text-[var(--text-secondary)]">
                {caveats.map((caveat) => (
                  <li key={caveat}>{caveat}</li>
                ))}
                <li>
                  Batch DA verification confirms canonical V2 serialization and hash/calldata parity; uniform-price clearing optimality over ML-KEM-1024 encrypted orders remains a sequencer trust assumption (no ZK validity proof).
                </li>
              </ul>
            </div>
          </section>

          {/* Zone B: Two-Column Checks & Receipt Commitments */}
          <section className="py-5 grid grid-cols-1 gap-7 lg:grid-cols-12">
            {/* Left: Itemized Checks */}
            <div className="lg:col-span-6 flex flex-col gap-6 min-w-0">
              <CheckListSection
                title="Offline Cryptographic & Structural Checks"
                provenanceSource="receipt"
                provenanceDetail="LOCAL PQVERIFY + DA DECODE"
                checks={activeOffline?.checks ?? null}
                emptyMessage="No offline verification checks returned."
              />

              <CheckListSection
                title="Live Diana L1 & 0x0a02 Cross-Checks"
                provenanceSource={activeOnChain ? "live" : "unavailable"}
                provenanceDetail={
                  activeOnChain
                    ? `SNAPSHOT #${activeOnChain.summary.snapshotBlockNumber ?? "?"}`
                    : "OFFLINE-ONLY MODE"
                }
                checks={l1SpecificChecks}
                emptyMessage="Offline-only mode is active. Switch to 'Offline + Live Diana L1' to cross-check settler storage, settleBatch calldata, 0x0a02 PQC registration, and withdrawal execution on Diana."
              />
            </div>

            {/* Right: Receipt Evidence Inspector */}
            <div className="lg:col-span-6 lg:border-l lg:border-[var(--border-subtle)] lg:pl-6 flex flex-col gap-6 min-w-0">
              <div className="flex flex-col gap-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-[11px] uppercase tracking-[0.06em] text-[var(--text-muted)]">
                    Receipt Commitments &amp; Metadata
                  </span>
                  <ProvenanceLine source="receipt" detail={`GENERATED ${formatTimestamp(activeReceipt.generatedAt)}`} />
                </div>

                <dl className="divide-y divide-[var(--border-subtle)] border-y border-[var(--border-subtle)] text-[12px]">
                  <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                    <dt className="text-[var(--text-muted)]">Network / Chain ID</dt>
                    <dd className="tabular-nums-mono text-[var(--text-primary)]">
                      {activeReceipt.network} · {activeReceipt.chainId}
                    </dd>
                  </div>
                  <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                    <dt className="text-[var(--text-muted)]">Settler Contract</dt>
                    <dd className="flex items-center gap-1.5">
                      <span className="tabular-nums-mono text-[var(--text-primary)]" title={activeReceipt.settlerAddress}>
                        {truncateHex(activeReceipt.settlerAddress, 10, 8)}
                      </span>
                      <CopyButton value={activeReceipt.settlerAddress} label="Copy settler address" />
                    </dd>
                  </div>
                  <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                    <dt className="text-[var(--text-muted)]">Settlement TX</dt>
                    <dd className="flex items-center gap-1.5">
                      <span className="tabular-nums-mono text-[var(--text-primary)]" title={activeReceipt.settleTxHash}>
                        {truncateHex(activeReceipt.settleTxHash, 10, 8)}
                      </span>
                      <CopyButton value={activeReceipt.settleTxHash} label="Copy settlement tx hash" />
                      <a
                        href={`${DIANA_EXPLORER_BASE}/tx/${activeReceipt.settleTxHash}`}
                        target="_blank"
                        rel="noreferrer"
                        aria-label="Open settlement tx on QoreScan"
                        className="text-[var(--accent-text)] hover:text-[var(--text-primary)]"
                      >
                        <ExternalLink className="h-3.5 w-3.5" />
                      </a>
                    </dd>
                  </div>
                  <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                    <dt className="text-[var(--text-muted)]">L1 Block &amp; Cutoff</dt>
                    <dd className="tabular-nums-mono text-[var(--text-secondary)]">
                      Settled #{activeReceipt.l1BlockNumber.toLocaleString()} · Cutoff #
                      {activeReceipt.depositCutoffBlockNumber.toLocaleString()} ({activeReceipt.postAccountCount} acct)
                    </dd>
                  </div>
                  <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                    <dt className="text-[var(--text-muted)]">Challenge Window</dt>
                    <dd className="tabular-nums-mono text-[var(--text-secondary)]">
                      {formatDurationSeconds(activeReceipt.challengeWindowSeconds)}
                    </dd>
                  </div>
                  {[
                    ["Sequencer Address", activeReceipt.sequencerAddress],
                    ["Sequencer ML-DSA Hash", activeReceipt.sequencerPublicKeyHash],
                    ["Fee Vault", activeReceipt.feeVault],
                    ["L1 Block Hash", activeReceipt.l1BlockHash],
                    ["Previous State Root", activeReceipt.prevStateRoot],
                    ["New State Root", activeReceipt.newStateRoot],
                    ["Withdrawal Root", activeReceipt.withdrawalRoot],
                    ["DA Data Hash", activeReceipt.dataHash],
                    ["Deposit Cutoff Hash", activeReceipt.depositCutoffBlockHash]
                  ].map(([label, value]) => (
                    <div key={label} className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                      <dt className="text-[var(--text-muted)]">{label}</dt>
                      <dd className="flex items-center gap-1.5">
                        <span className="tabular-nums-mono text-[var(--text-secondary)]" title={value}>
                          {truncateHex(value, 10, 8)}
                        </span>
                        <CopyButton value={value} label={`Copy ${label}`} />
                      </dd>
                    </div>
                  ))}
                </dl>
              </div>

              {/* Optional Withdrawal Proof Panel */}
              <div className="flex flex-col gap-3">
                <span className="font-mono text-[11px] uppercase tracking-[0.06em] text-[var(--text-muted)]">
                  Embedded 7-Field Withdrawal Merkle Proof
                </span>
                {activeReceipt.withdrawalProof ? (
                  <dl className="divide-y divide-[var(--border-subtle)] border-y border-[var(--border-subtle)] text-[12px]">
                    <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                      <dt className="text-[var(--text-muted)]">Withdrawal Index &amp; Amount</dt>
                      <dd className="tabular-nums-mono text-[var(--text-primary)]">
                        {activeReceipt.withdrawalProof.asset === "0x0000000000000000000000000000000000000000" ? (
                          <>
                            #{activeReceipt.withdrawalProof.withdrawalIndex} ·{" "}
                            {formatWeiToFixed(activeReceipt.withdrawalProof.amountWei)} QOR (
                            {activeReceipt.withdrawalProof.amountWei} wei)
                          </>
                        ) : (
                          <>
                            #{activeReceipt.withdrawalProof.withdrawalIndex} ·{" "}
                            {activeReceipt.withdrawalProof.amountWei} base units (ERC-20 decimals not in receipt)
                          </>
                        )}
                      </dd>
                    </div>
                    <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                      <dt className="text-[var(--text-muted)]">Recipient</dt>
                      <dd className="flex items-center gap-1.5">
                        <span className="tabular-nums-mono text-[var(--text-secondary)]" title={activeReceipt.withdrawalProof.recipient}>
                          {truncateHex(activeReceipt.withdrawalProof.recipient, 10, 8)}
                        </span>
                        <CopyButton value={activeReceipt.withdrawalProof.recipient} label="Copy recipient" />
                      </dd>
                    </div>
                    <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                      <dt className="text-[var(--text-muted)]">Asset Address</dt>
                      <dd className="tabular-nums-mono text-[var(--text-secondary)]">
                        {activeReceipt.withdrawalProof.asset === "0x0000000000000000000000000000000000000000"
                          ? "Native QOR (0x0000...0000)"
                          : truncateHex(activeReceipt.withdrawalProof.asset, 10, 8)}
                      </dd>
                    </div>
                    <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                      <dt className="text-[var(--text-muted)]">Leaf Hash &amp; Proof Path</dt>
                      <dd className="flex items-center gap-1.5">
                        <span className="tabular-nums-mono text-[var(--text-secondary)]" title={activeReceipt.withdrawalProof.leafHash}>
                          {truncateHex(activeReceipt.withdrawalProof.leafHash, 10, 8)}
                        </span>
                        <span className="tabular-nums-mono text-[var(--text-muted)]">
                          ({activeReceipt.withdrawalProof.merkleProof.length} siblings)
                        </span>
                        <CopyButton value={activeReceipt.withdrawalProof.leafHash} label="Copy withdrawal leaf hash" />
                      </dd>
                    </div>
                    {activeReceipt.withdrawalProof.withdrawalTxHash && (
                      <div className="flex flex-col gap-1 py-2 sm:flex-row sm:items-center sm:justify-between">
                        <dt className="text-[var(--text-muted)]">Execution TX</dt>
                        <dd className="flex items-center gap-1.5">
                          <span className="tabular-nums-mono text-[var(--text-primary)]" title={activeReceipt.withdrawalProof.withdrawalTxHash}>
                            {truncateHex(activeReceipt.withdrawalProof.withdrawalTxHash, 10, 8)}
                          </span>
                          {activeReceipt.withdrawalProof.withdrawalBlockNumber !== undefined && (
                            <span className="tabular-nums-mono text-[var(--text-muted)]">
                              (#{activeReceipt.withdrawalProof.withdrawalBlockNumber.toLocaleString()})
                            </span>
                          )}
                          <CopyButton value={activeReceipt.withdrawalProof.withdrawalTxHash} label="Copy withdrawal tx hash" />
                          <a
                            href={`${DIANA_EXPLORER_BASE}/tx/${activeReceipt.withdrawalProof.withdrawalTxHash}`}
                            target="_blank"
                            rel="noreferrer"
                            aria-label="Open withdrawal tx on QoreScan"
                            className="text-[var(--accent-text)] hover:text-[var(--text-primary)]"
                          >
                            <ExternalLink className="h-3.5 w-3.5" />
                          </a>
                        </dd>
                      </div>
                    )}
                  </dl>
                ) : (
                  <div className="border-y border-[var(--border-subtle)] py-4 text-[12px] text-[var(--text-muted)]">
                    No withdrawal Merkle proof embedded in this receipt.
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
