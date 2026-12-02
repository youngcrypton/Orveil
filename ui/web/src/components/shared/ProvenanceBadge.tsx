import { Badge } from "@/components/ui/badge";

export type ProvenanceKind = "live" | "receipt" | "derived" | "static" | "unavailable";

const PROVENANCE_META: Record<
  ProvenanceKind,
  { label: string; variant: "success" | "warning" | "accent" | "neutral" | "error"; title: string }
> = {
  live: {
    label: "Live Diana RPC",
    variant: "success",
    title: "Queried directly from QoreChain Diana Testnet EVM RPC"
  },
  receipt: {
    label: "Local Receipt",
    variant: "warning",
    title: "Read from local stored settlement receipt JSON; not independently re-fetched from RPC"
  },
  derived: {
    label: "Derived",
    variant: "accent",
    title: "Computed deterministically from live RPC state"
  },
  static: {
    label: "Config / Static",
    variant: "neutral",
    title: "Configured network or deployment metadata"
  },
  unavailable: {
    label: "Unavailable",
    variant: "error",
    title: "Data unavailable from RPC or local storage"
  }
};

export function ProvenanceBadge({ kind }: { kind: ProvenanceKind }) {
  const meta = PROVENANCE_META[kind];
  return (
    <Badge variant={meta.variant} title={meta.title}>
      {meta.label}
    </Badge>
  );
}
