/*
 * Accessible modal dialog primitive skinned to OreVeil Stage 2B Design Constitution (ui/style.md).
 */
import * as React from "react";
import { X } from "lucide-react";
import { Button } from "@/components/ui/button";

interface DialogProps {
  open: boolean;
  onClose: () => void;
  title: string;
  description?: string;
  children: React.ReactNode;
}

export function Dialog({ open, onClose, title, description, children }: DialogProps) {
  React.useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-[#040208]/78"
      role="dialog"
      aria-modal="true"
      aria-labelledby="oreveil-dialog-title"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div className="flex max-h-[88vh] w-full max-w-3xl flex-col rounded-[8px] border border-[var(--border-strong)] bg-[var(--surface-elevated)] text-[var(--text-primary)]">
        <div className="flex items-start justify-between gap-4 border-b border-[var(--border-subtle)] px-5 py-4">
          <div className="flex flex-col gap-1 min-w-0">
            <h2
              id="oreveil-dialog-title"
              className="text-[18px] leading-[26px] font-semibold tracking-[-0.015em] text-[var(--text-primary)]"
            >
              {title}
            </h2>
            {description && (
              <p className="text-[13px] leading-[20px] text-[var(--text-muted)]">{description}</p>
            )}
          </div>
          <Button
            type="button"
            variant="ghost"
            size="icon"
            onClick={onClose}
            aria-label="Close dialog"
          >
            <X className="h-4 w-4" />
          </Button>
        </div>
        <div className="overflow-y-auto p-5">{children}</div>
      </div>
    </div>
  );
}
