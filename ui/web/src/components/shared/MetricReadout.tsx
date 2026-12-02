import * as React from "react";
import { cn } from "@/lib/utils";

interface MetricReadoutProps {
  label: string;
  value: string;
  unit?: string;
  sublabel?: React.ReactNode;
  size?: "hero" | "secondary" | "compact";
  className?: string;
}

export function MetricReadout({
  label,
  value,
  unit,
  sublabel,
  size = "secondary",
  className
}: MetricReadoutProps) {
  const valueClass =
    size === "hero"
      ? "text-[30px] sm:text-[34px] leading-[38px] font-semibold tracking-[-0.025em] text-[var(--text-primary)]"
      : size === "secondary"
        ? "text-[20px] leading-[26px] font-semibold tracking-[-0.015em] text-[var(--text-primary)]"
        : "text-[15px] leading-[22px] font-medium text-[var(--text-primary)]";

  return (
    <div className={cn("flex flex-col gap-1 min-w-0", className)}>
      <span className="text-[11px] leading-[16px] font-medium uppercase tracking-[0.05em] text-[var(--text-muted)]">
        {label}
      </span>
      <div className="flex items-baseline gap-1.5 flex-wrap">
        <span className={cn("tabular-nums-mono", valueClass)}>{value}</span>
        {unit && (
          <span className="tabular-nums-mono text-[13px] font-medium text-[var(--text-muted)]">
            {unit}
          </span>
        )}
      </div>
      {sublabel && (
        <div className="tabular-nums-mono text-[12px] leading-[18px] text-[var(--text-muted)] break-words [overflow-wrap:anywhere]">
          {sublabel}
        </div>
      )}
    </div>
  );
}
