import * as React from "react";
import { Menu, RefreshCw, X } from "lucide-react";
import { CopyButton } from "@/components/shared/CopyButton";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import type { HealthResponse } from "@/lib/api";
import { truncateHex } from "@/lib/format";

export type WorkspaceId = "overview" | "batches" | "receipts" | "watchtower" | "sandbox";

export interface WorkspaceNavItem {
  id: WorkspaceId;
  code: string;
  label: string;
  endpointSummary: string;
}

export const WORKSPACE_NAV: WorkspaceNavItem[] = [
  { id: "overview", code: "01", label: "Overview", endpointSummary: "GET /api/health, GET /api/overview" },
  { id: "batches", code: "02", label: "Batches & DA", endpointSummary: "GET /api/batches" },
  { id: "receipts", code: "03", label: "Receipt Verifier", endpointSummary: "GET /api/receipt/:batchId, POST /api/receipt/verify" },
  { id: "watchtower", code: "04", label: "Watchtower", endpointSummary: "GET /api/watchtower" },
  { id: "sandbox", code: "05", label: "Order Sandbox", endpointSummary: "POST /api/sandbox/seal-preview, POST /api/sandbox/clear-preview" }
];

interface ProtocolRailProps {
  activeWorkspace: WorkspaceId;
  onSelectWorkspace: (id: WorkspaceId) => void;
  health: HealthResponse | null;
  healthLoading: boolean;
  healthError: string | null;
  onRefreshHealth: () => void;
}

function RailBody({
  activeWorkspace,
  onSelectWorkspace,
  health,
  healthLoading,
  healthError,
  onRefreshHealth,
  onAfterNavigate
}: ProtocolRailProps & { onAfterNavigate?: () => void }) {
  const chainId = health?.chainId ?? 9800;
  const settler = health?.settlerAddress ?? "0x20451C81515E35ab3389D9344C06B2b9F36E8Ee0";

  return (
    <div className="flex h-full flex-col justify-between bg-[var(--bg-secondary)]">
      <div className="flex flex-col">
        {/* Protocol Identity */}
        <div className="flex items-center gap-3 border-b border-[var(--border-subtle)] px-4 py-4">
          <img
            src="/brand/oreveil-logo-only.jpg"
            alt="OreVeil emblem"
            width={36}
            height={36}
            className="h-9 w-9 shrink-0 rounded-[6px] border border-[var(--border-subtle)] object-contain select-none"
          />
          <div className="flex flex-col min-w-0">
            <span className="text-[15px] leading-[18px] font-semibold tracking-[-0.015em] text-[var(--text-primary)]">
              OreVeil
            </span>
            <span className="font-mono text-[10px] leading-[14px] uppercase tracking-[0.08em] text-[var(--text-muted)]">
              Settlement Console
            </span>
          </div>
        </div>

        {/* Workspace Navigation */}
        <div className="px-2 py-4">
          <div className="px-2 pb-2 font-mono text-[10px] uppercase tracking-[0.08em] text-[var(--text-muted)]">
            Workspaces
          </div>
          <nav aria-label="Protocol workspaces" className="flex flex-col gap-0.5">
            {WORKSPACE_NAV.map((item) => {
              const active = item.id === activeWorkspace;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    onSelectWorkspace(item.id);
                    onAfterNavigate?.();
                  }}
                  aria-current={active ? "page" : undefined}
                  className={cn(
                    "relative flex w-full items-center gap-3 rounded-[4px] px-3 py-2 text-left text-[13px] transition-colors cursor-pointer focus-visible:outline-2 focus-visible:outline-[var(--focus-ring)] focus-visible:outline-offset-2",
                    active
                      ? "bg-[var(--surface-elevated)] font-medium text-[var(--text-primary)]"
                      : "text-[var(--text-muted)] hover:bg-[var(--surface-main)] hover:text-[var(--text-primary)]"
                  )}
                >
                  <span
                    aria-hidden="true"
                    className={cn(
                      "absolute left-0 top-1.5 bottom-1.5 w-[2px] rounded-r-[1px]",
                      active ? "bg-[var(--accent-primary)]" : "bg-transparent"
                    )}
                  />
                  <span
                    className={cn(
                      "tabular-nums-mono text-[11px]",
                      active ? "text-[var(--accent-text)]" : "text-[var(--text-muted)]"
                    )}
                  >
                    {item.code}
                  </span>
                  <span className="truncate">{item.label}</span>
                </button>
              );
            })}
          </nav>
        </div>
      </div>

      {/* Pinned Network & API Connectivity Anchor */}
      <div className="border-t border-[var(--border-subtle)] px-4 py-4 flex flex-col gap-3 text-[12px]">
        <div className="flex items-center justify-between gap-2">
          <span className="font-mono text-[10px] uppercase tracking-[0.08em] text-[var(--text-muted)]">
            Network Anchor
          </span>
          <button
            type="button"
            onClick={onRefreshHealth}
            disabled={healthLoading}
            aria-label="Refresh API health"
            title="Refresh API health"
            className="inline-flex h-6 w-6 items-center justify-center rounded-[4px] text-[var(--text-muted)] hover:bg-[var(--surface-elevated)] hover:text-[var(--text-primary)] cursor-pointer focus-visible:outline-2 focus-visible:outline-[var(--focus-ring)]"
          >
            <RefreshCw className={cn("h-3.5 w-3.5", healthLoading && "animate-spin")} />
          </button>
        </div>

        <div className="flex flex-col gap-1.5">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[var(--text-muted)]">Target</span>
            <span className="tabular-nums-mono text-[var(--text-primary)]">diana · {chainId}</span>
          </div>

          <div className="flex items-center justify-between gap-2">
            <span className="text-[var(--text-muted)]">API Server</span>
            <span className="inline-flex items-center gap-1.5 font-mono text-[11px]">
              <span
                className={cn(
                  "h-1.5 w-1.5 rounded-full",
                  healthLoading
                    ? "bg-[var(--text-muted)]"
                    : healthError
                      ? "bg-[var(--status-error)]"
                      : health
                        ? "bg-[var(--status-success)]"
                        : "bg-[var(--status-warning)]"
                )}
                aria-hidden="true"
              />
              <span
                className={cn(
                  healthLoading
                    ? "text-[var(--text-muted)]"
                    : healthError
                      ? "text-[var(--status-error-text)]"
                      : health
                        ? "text-[var(--status-success-text)]"
                        : "text-[var(--status-warning-text)]"
                )}
              >
                {healthLoading ? "CHECKING" : healthError ? "OFFLINE" : health ? "ONLINE" : "UNKNOWN"}
              </span>
            </span>
          </div>

          <div className="flex items-center justify-between gap-2">
            <span className="text-[var(--text-muted)]">Settler</span>
            <span className="inline-flex items-center gap-1">
              <span className="tabular-nums-mono text-[var(--text-secondary)]" title={settler}>
                {truncateHex(settler, 6, 4)}
              </span>
              <CopyButton value={settler} label="Copy settler address" />
            </span>
          </div>
        </div>
      </div>
    </div>
  );
}

export function ProtocolRail(props: ProtocolRailProps) {
  const [drawerOpen, setDrawerOpen] = React.useState(false);

  React.useEffect(() => {
    if (!drawerOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") setDrawerOpen(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [drawerOpen]);

  const activeItem = WORKSPACE_NAV.find((i) => i.id === props.activeWorkspace) ?? WORKSPACE_NAV[0];
  const chainId = props.health?.chainId ?? 9800;

  return (
    <>
      {/* Desktop Persistent 220px Instrument Rail */}
      <aside
        aria-label="Primary protocol navigation"
        className="hidden lg:block lg:w-[220px] lg:shrink-0 border-r border-[var(--border-subtle)] bg-[var(--bg-secondary)] sticky top-0 h-screen"
      >
        <RailBody {...props} />
      </aside>

      {/* Tablet / Mobile Compact Top Utility Bar */}
      <header className="lg:hidden sticky top-0 z-30 flex h-12 items-center justify-between gap-3 border-b border-[var(--border-subtle)] bg-[var(--bg-secondary)] px-4">
        <div className="flex items-center gap-2.5 min-w-0">
          <img
            src="/brand/oreveil-logo-only.jpg"
            alt="OreVeil emblem"
            width={28}
            height={28}
            className="h-7 w-7 shrink-0 rounded-[5px] border border-[var(--border-subtle)] object-contain select-none"
          />
          <span className="text-[14px] font-semibold text-[var(--text-primary)]">OreVeil</span>
          <span className="h-3.5 w-px bg-[var(--border-subtle)]" aria-hidden="true" />
          <span className="tabular-nums-mono text-[12px] text-[var(--text-muted)] truncate">
            {activeItem.code} {activeItem.label}
          </span>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <span className="inline-flex items-center gap-1.5 rounded-[4px] border border-[var(--border-subtle)] bg-[var(--surface-main)] px-2 py-0.5 font-mono text-[11px] text-[var(--text-secondary)]">
            <span
              className={cn(
                "h-1.5 w-1.5 rounded-full",
                props.healthError
                  ? "bg-[var(--status-error)]"
                  : props.health
                    ? "bg-[var(--status-success)]"
                    : "bg-[var(--status-warning)]"
              )}
              aria-hidden="true"
            />
            <span>{chainId}</span>
          </span>

          <Button
            type="button"
            variant="secondary"
            size="icon"
            className="h-8 w-8"
            onClick={() => setDrawerOpen(true)}
            aria-label="Open navigation drawer"
            aria-expanded={drawerOpen}
          >
            <Menu className="h-4 w-4" />
          </Button>
        </div>
      </header>

      {/* Tablet / Mobile Slide-Over Sheet Drawer */}
      {drawerOpen && (
        <div
          className="lg:hidden fixed inset-0 z-50 flex bg-[#040208]/78"
          role="dialog"
          aria-modal="true"
          aria-label="Protocol navigation drawer"
          onClick={(e) => {
            if (e.target === e.currentTarget) setDrawerOpen(false);
          }}
        >
          <div className="relative flex h-full w-[260px] max-w-[82vw] flex-col border-r border-[var(--border-strong)] bg-[var(--bg-secondary)]">
            <Button
              type="button"
              variant="ghost"
              size="icon"
              onClick={() => setDrawerOpen(false)}
              aria-label="Close navigation drawer"
              className="absolute right-2.5 top-3 z-10 h-7 w-7"
            >
              <X className="h-4 w-4" />
            </Button>
            <RailBody {...props} onAfterNavigate={() => setDrawerOpen(false)} />
          </div>
        </div>
      )}
    </>
  );
}
