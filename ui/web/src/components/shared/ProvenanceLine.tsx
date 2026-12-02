import { cn } from "@/lib/utils";

export type ProvenanceSource =
  | "live"
  | "derived"
  | "receipt"
  | "sqlite"
  | "checkpoint"
  | "static"
  | "unavailable";

const SOURCE_CONFIG: Record<
  ProvenanceSource,
  { dotClass: string; textClass: string; defaultLabel: string; title: string }
> = {
  live: {
    dotClass: "bg-[var(--status-success)]",
    textClass: "text-[var(--status-success-text)]",
    defaultLabel: "DIANA RPC (UNPINNED LATEST)",
    title: "Queried from QoreChain Diana EVM RPC at 'latest' without single-block blockTag pinning"
  },
  derived: {
    dotClass: "bg-[var(--accent-primary)]",
    textClass: "text-[var(--accent-text)]",
    defaultLabel: "DERIVED FROM LATEST RPC",
    title: "Computed deterministically from unpinned 'latest' Diana RPC reads"
  },
  receipt: {
    dotClass: "bg-[var(--status-warning)]",
    textClass: "text-[var(--status-warning-text)]",
    defaultLabel: "LOCAL RECEIPT",
    title: "Read from local stored settlement receipt JSON"
  },
  sqlite: {
    dotClass: "bg-[var(--accent-primary)]",
    textClass: "text-[var(--accent-text)]",
    defaultLabel: "WATCHTOWER SQLITE (READ-ONLY)",
    title: "Read strictly read-only from the local Watchtower SQLite database"
  },
  checkpoint: {
    dotClass: "bg-[var(--status-success)]",
    textClass: "text-[var(--status-success-text)]",
    defaultLabel: "PINNED CHECKPOINT (ED25519)",
    title: "Cryptographically verified offline from pinned CometBFT signed header and validator quorum"
  },
  static: {
    dotClass: "bg-[var(--text-muted)]",
    textClass: "text-[var(--text-muted)]",
    defaultLabel: "CONFIG / METADATA",
    title: "Configured protocol network or deployment metadata"
  },
  unavailable: {
    dotClass: "bg-[var(--status-error)]",
    textClass: "text-[var(--status-error-text)]",
    defaultLabel: "UNAVAILABLE",
    title: "Live data currently unreachable"
  }
};

interface ProvenanceLineProps {
  source: ProvenanceSource;
  detail?: string;
  className?: string;
}

export function ProvenanceLine({ source, detail, className }: ProvenanceLineProps) {
  const cfg = SOURCE_CONFIG[source];
  return (
    <span
      title={cfg.title}
      className={cn(
        "inline-flex items-center gap-1.5 font-mono text-[11px] leading-[16px] tracking-[0.04em] uppercase break-words",
        cfg.textClass,
        className
      )}
    >
      <span className={cn("h-1.5 w-1.5 rounded-full shrink-0", cfg.dotClass)} aria-hidden="true" />
      <span>{detail ? `${cfg.defaultLabel} · ${detail}` : cfg.defaultLabel}</span>
    </span>
  );
}
