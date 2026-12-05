import * as React from "react";
import { ServerOff, RefreshCw } from "lucide-react";
import { AppShell, WORKSPACE_NAV, type WorkspaceId } from "@/components/shared/AppShell";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { OverviewView } from "@/features/overview/OverviewView";
import { BatchesView } from "@/features/settlement/BatchesView";
import { ReceiptVerifierView } from "@/features/receipts/ReceiptVerifierView";
import { WatchtowerView } from "@/features/watchtower/WatchtowerView";
import { oreveilApi, type HealthResponse } from "@/lib/api";

export function App() {
  const [activeWorkspace, setActiveWorkspace] = React.useState<WorkspaceId>("overview");
  const [health, setHealth] = React.useState<HealthResponse | null>(null);
  const [healthLoading, setHealthLoading] = React.useState<boolean>(true);
  const [healthError, setHealthError] = React.useState<string | null>(null);

  const fetchHealth = React.useCallback(async () => {
    setHealthLoading(true);
    setHealthError(null);
    try {
      const data = await oreveilApi.getHealth();
      setHealth(data);
    } catch (err) {
      setHealth(null);
      setHealthError(
        err instanceof Error ? err.message : "Unable to reach the OreVeil API server."
      );
    } finally {
      setHealthLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void fetchHealth();
  }, [fetchHealth]);

  const activeNav = WORKSPACE_NAV.find((item) => item.id === activeWorkspace) ?? WORKSPACE_NAV[0];

  return (
    <AppShell
      activeWorkspace={activeWorkspace}
      onSelectWorkspace={setActiveWorkspace}
      health={health}
      healthLoading={healthLoading}
      healthError={healthError}
      onRefreshHealth={() => void fetchHealth()}
    >
      {healthError && (
        <div
          role="alert"
          className="mb-6 flex flex-col gap-3 rounded-[8px] border border-[var(--status-error)]/50 bg-[#EF4444]/15 p-4 sm:flex-row sm:items-center sm:justify-between"
        >
          <div className="flex items-start gap-3">
            <ServerOff className="mt-0.5 h-4 w-4 shrink-0 text-[var(--status-error-text)]" />
            <div className="flex flex-col gap-0.5">
              <span className="text-[14px] font-medium text-[var(--status-error-text)]">
                API Server Connection Unavailable
              </span>
              <span className="text-[13px] text-[var(--text-secondary)]">
                {healthError} — Ensure <code className="tabular-nums-mono text-[12px]">ui/server.ts</code> is running on port 4173.
              </span>
            </div>
          </div>
          <Button
            type="button"
            variant="secondary"
            size="sm"
            onClick={() => void fetchHealth()}
            disabled={healthLoading}
          >
            <RefreshCw className="h-3.5 w-3.5" />
            Retry
          </Button>
        </div>
      )}

      {activeWorkspace === "overview" ? (
        <OverviewView
          health={health}
          healthError={healthError}
          onOpenBatches={() => setActiveWorkspace("batches")}
        />
      ) : activeWorkspace === "batches" ? (
        <BatchesView />
      ) : activeWorkspace === "receipts" ? (
        <ReceiptVerifierView />
      ) : activeWorkspace === "watchtower" ? (
        <WatchtowerView />
      ) : (
        <Card>
          <CardHeader>
            <div className="flex items-center justify-between gap-2">
              <CardTitle>{activeNav.label} Workspace</CardTitle>
              <Badge variant="warning">Planned / Preview Endpoints Only</Badge>
            </div>
            <CardDescription>
              Local simulation preview endpoints <code className="tabular-nums-mono text-[12px]">{activeNav.endpointSummary}</code> are exposed by <code className="tabular-nums-mono text-[12px]">ui/server.ts</code> with typed schemas in <code className="tabular-nums-mono text-[12px]">ui/web/src/lib/api.ts</code>.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-col gap-3 text-[13px] text-[var(--text-secondary)]">
            <p>
              This workspace view is intentionally a non-interactive placeholder in the current console. Use the read-only workspaces, CLI tools, or local preview endpoints for sealing and FBA simulation.
            </p>
            <div>
              <Button type="button" variant="secondary" size="sm" onClick={() => setActiveWorkspace("overview")}>
                Return to Overview
              </Button>
            </div>
          </CardContent>
        </Card>
      )}
    </AppShell>
  );
}
