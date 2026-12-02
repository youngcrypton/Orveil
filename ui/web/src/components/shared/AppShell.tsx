import * as React from "react";
import { ProtocolRail, type WorkspaceId } from "@/components/shared/ProtocolRail";
import type { HealthResponse } from "@/lib/api";

export { WORKSPACE_NAV, type WorkspaceId } from "@/components/shared/ProtocolRail";

interface AppShellProps {
  activeWorkspace: WorkspaceId;
  onSelectWorkspace: (id: WorkspaceId) => void;
  health: HealthResponse | null;
  healthLoading: boolean;
  healthError: string | null;
  onRefreshHealth: () => void;
  children: React.ReactNode;
}

export function AppShell({
  activeWorkspace,
  onSelectWorkspace,
  health,
  healthLoading,
  healthError,
  onRefreshHealth,
  children
}: AppShellProps) {
  return (
    <div className="min-h-screen bg-[var(--bg-primary)] text-[var(--text-primary)] flex flex-col lg:flex-row">
      <ProtocolRail
        activeWorkspace={activeWorkspace}
        onSelectWorkspace={onSelectWorkspace}
        health={health}
        healthLoading={healthLoading}
        healthError={healthError}
        onRefreshHealth={onRefreshHealth}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        <main className="mx-auto w-full max-w-[1160px] flex-1 px-4 py-6 sm:px-6 lg:px-8">
          {children}
        </main>

        <footer className="border-t border-[var(--border-subtle)] bg-[var(--bg-primary)]">
          <div className="mx-auto flex max-w-[1160px] flex-col gap-1 px-4 py-3 text-[11px] font-mono text-[var(--text-muted)] sm:flex-row sm:items-center sm:justify-between sm:px-6 lg:px-8">
            <span>OREVEIL PROTOCOL SETTLEMENT CONSOLE · READ-ONLY</span>
            <span>qorechain-diana · EVM 9800</span>
          </div>
        </footer>
      </div>
    </div>
  );
}
