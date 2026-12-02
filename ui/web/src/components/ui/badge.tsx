/*
 * Based on shadcn/ui Badge primitive (MIT License, Copyright (c) 2023 shadcn).
 * Skinned to OreVeil Stage 2B Design Constitution (ui/style.md) with verified WCAG AA+ text contrast.
 */
import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const badgeVariants = cva(
  "inline-flex items-center gap-1.5 rounded-[6px] border px-2.5 py-0.5 text-[12px] leading-[16px] font-medium whitespace-nowrap",
  {
    variants: {
      variant: {
        neutral:
          "bg-[var(--bg-secondary)] text-[var(--text-secondary)] border-[var(--border-strong)]",
        accent:
          "bg-[#7C3AED]/15 text-[var(--accent-text)] border-[#7C3AED]/40",
        success:
          "bg-[#10B981]/15 text-[var(--status-success-text)] border-[#10B981]/40",
        warning:
          "bg-[#F59E0B]/15 text-[var(--status-warning-text)] border-[#F59E0B]/40",
        error:
          "bg-[#EF4444]/15 text-[var(--status-error-text)] border-[#EF4444]/40"
      }
    },
    defaultVariants: {
      variant: "neutral"
    }
  }
);

export interface BadgeProps
  extends React.HTMLAttributes<HTMLSpanElement>,
    VariantProps<typeof badgeVariants> {}

export function Badge({ className, variant, ...props }: BadgeProps) {
  return <span className={cn(badgeVariants({ variant }), className)} {...props} />;
}
