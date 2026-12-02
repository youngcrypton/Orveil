import { CheckCircle2, ShieldAlert } from "lucide-react";
import { CopyButton } from "@/components/shared/CopyButton";
import { ProvenanceLine } from "@/components/shared/ProvenanceLine";
import { Badge } from "@/components/ui/badge";
import type { OverviewResponse } from "@/lib/api";
import { formatDurationSeconds, formatRelativeAgeSeconds, formatTimestamp, truncateHex } from "@/lib/format";

interface CryptographicAttestationProps {
  overview: OverviewResponse | null;
  loading: boolean;
}

export function CryptographicAttestation({ overview, loading }: CryptographicAttestationProps) {
  const pqc = overview?.sequencer.pqcKeyStatus;
  const activityAge = overview
    ? formatRelativeAgeSeconds(overview.sequencer.lastActivityTimestamp, overview.network.blockTimestamp)
    : null;

  return (
    <section
      aria-labelledby="zone-crypto-heading"
      className="flex flex-col gap-3.5 py-5 border-b border-[var(--border-subtle)]"
    >
      <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:justify-between">
        <div className="flex flex-col gap-1 sm:flex-row sm:flex-wrap sm:items-baseline sm:gap-3">
          <h2
            id="zone-crypto-heading"
            className="text-[12px] font-semibold uppercase tracking-[0.06em] text-[var(--text-muted)]"
          >
            Zone B · Cryptographic Attestation
          </h2>
          <ProvenanceLine
            source={pqc?.available ? "live" : overview ? "unavailable" : loading ? "static" : "unavailable"}
            detail={pqc?.available ? "0x0a02 PQC REGISTRY + SETTLER V2 STORAGE" : "PRECOMPILE 0x0a02"}
          />
        </div>

        {overview && (
          pqc?.available ? (
            pqc.matchesSettlerKey && pqc.registered && pqc.possessionProven ? (
              <Badge
                variant="success"
                className="self-start sm:self-auto"
                title="Precompile 0x0a02 confirms sequencer registration, algorithmId=1, Proof-of-Possession, and keccak256 parity with Settler.sequencerPublicKey. Does not verify batch signatures."
              >
                <CheckCircle2 className="h-3.5 w-3.5" />
                0x0a02 Registered · PoP Parity
              </Badge>
            ) : (
              <Badge variant="error" className="self-start sm:self-auto">
                <ShieldAlert className="h-3.5 w-3.5" />
                0x0a02 Parity Mismatch
              </Badge>
            )
          ) : (
            <Badge variant="warning" className="self-start sm:self-auto">0x0a02 Probe Unavailable</Badge>
          )
        )}
      </div>

      {loading && !overview ? (
        <div className="h-20 w-full rounded-[6px] bg-[var(--surface-main)]" aria-busy="true" />
      ) : overview ? (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
          <div className="flex flex-col gap-1 border-l-2 border-[var(--accent-primary)] pl-3">
            <span className="text-[11px] uppercase tracking-[0.05em] text-[var(--text-muted)]">
              ML-DSA-87 Key Spec
            </span>
            <span className="tabular-nums-mono text-[15px] font-semibold text-[var(--text-primary)]">
              {overview.sequencer.publicKeyBytes} bytes
            </span>
            <span className="text-[12px] text-[var(--text-muted)]">
              Settler status: <span className="tabular-nums-mono text-[var(--text-secondary)]">{overview.sequencer.statusLabel}</span>
            </span>
          </div>

          <div className="flex flex-col gap-1 border-l border-[var(--border-subtle)] pl-3">
            <span className="text-[11px] uppercase tracking-[0.05em] text-[var(--text-muted)]">
              0x0a02 Registry &amp; PoP Check
            </span>
            <span className="tabular-nums-mono text-[14px] font-medium text-[var(--text-primary)]">
              {pqc?.available
                ? `Registered: ${pqc.registered ? "YES" : "NO"} · PoP: ${pqc.possessionProven ? "YES" : "NO"}`
                : "Probe Failed"}
            </span>
            <span className="text-[12px] text-[var(--text-muted)]">
              {pqc?.available
                ? `Alg ID ${pqc.algorithmId ?? "?"} · ${pqc.publicKeyBytes ?? 0}B key parity ${pqc.matchesSettlerKey ? "matched" : "mismatch"}`
                : pqc?.error ?? "Precompile did not respond"}
            </span>
          </div>

          <div className="flex flex-col gap-1 border-l border-[var(--border-subtle)] pl-3">
            <span className="text-[11px] uppercase tracking-[0.05em] text-[var(--text-muted)]">
              Sequencer Signer
            </span>
            <div className="flex items-center gap-1.5">
              <span className="tabular-nums-mono text-[13px] text-[var(--text-primary)]" title={overview.sequencer.address}>
                {truncateHex(overview.sequencer.address, 10, 6)}
              </span>
              <CopyButton value={overview.sequencer.address} label="Copy sequencer EVM address" />
            </div>
            <div className="flex items-center gap-1.5">
              <span className="tabular-nums-mono text-[12px] text-[var(--text-muted)]" title={overview.sequencer.bech32Address}>
                {truncateHex(overview.sequencer.bech32Address, 10, 6)}
              </span>
              <CopyButton value={overview.sequencer.bech32Address} label="Copy sequencer Bech32 address" />
            </div>
          </div>

          <div className="flex flex-col gap-1 border-l border-[var(--border-subtle)] pl-3">
            <span className="text-[11px] uppercase tracking-[0.05em] text-[var(--text-muted)]">
              Key Commitment Hashes
            </span>
            <div className="flex items-center gap-1.5">
              <span className="text-[11px] text-[var(--text-muted)]">DSA:</span>
              <span className="tabular-nums-mono text-[12px] text-[var(--text-secondary)]" title={overview.sequencer.publicKeyHash}>
                {truncateHex(overview.sequencer.publicKeyHash, 8, 6)}
              </span>
              <CopyButton value={overview.sequencer.publicKeyHash} label="Copy ML-DSA public key hash" />
            </div>
            <div className="flex items-center gap-1.5">
              <span className="text-[11px] text-[var(--text-muted)]">KEM:</span>
              <span className="tabular-nums-mono text-[12px] text-[var(--text-secondary)]" title={overview.sequencer.kemKeyHash}>
                {truncateHex(overview.sequencer.kemKeyHash, 8, 6)}
              </span>
              <CopyButton value={overview.sequencer.kemKeyHash} label="Copy ML-KEM key hash" />
            </div>
          </div>
        </div>
      ) : (
        <p className="text-[13px] text-[var(--text-muted)]">
          Cryptographic verification status is unavailable while RPC is disconnected.
        </p>
      )}

      {overview && (
        <div className="flex flex-wrap items-center gap-x-6 gap-y-1 text-[12px] text-[var(--text-muted)]">
          <span title="On-chain settler.lastSequencerActivityTime() updated by registerSequencer, settleBatch, or sequencerHeartbeat">
            Last Sequencer Activity (Settler Storage):{" "}
            <span className="tabular-nums-mono text-[var(--text-secondary)]">
              {formatTimestamp(overview.sequencer.lastActivityTimestamp)}
              {activityAge ? ` (${activityAge})` : ""}
            </span>
          </span>
          <span>
            Liveness Window:{" "}
            <span className="tabular-nums-mono text-[var(--text-secondary)]">
              {formatDurationSeconds(overview.contract.livenessTimeoutSeconds)}
            </span>
          </span>
          <span>
            Key Rotation Pending:{" "}
            <span className="tabular-nums-mono text-[var(--text-secondary)]">
              {overview.sequencer.rotationPending ? "YES" : "NO"}
            </span>
          </span>
          <span>
            Batch Sig Verifier:{" "}
            <span className="tabular-nums-mono text-[var(--text-secondary)]">
              {truncateHex(overview.contract.pqcVerifierPrecompile, 6, 4)}
            </span>
          </span>
        </div>
      )}
    </section>
  );
}
