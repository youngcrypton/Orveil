/*
 * Based on shadcn/ui Button primitive (MIT License, Copyright (c) 2023 shadcn).
 * Skinned to OreVeil Stage 2B Design Constitution (ui/style.md).
 */
import * as React from "react";
import { Slot } from "@radix-ui/react-slot";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const buttonVariants = cva(
  "inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-[6px] text-[14px] font-medium transition-colors disabled:pointer-events-none disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-[var(--focus-ring)] focus-visible:outline-offset-2 cursor-pointer",
  {
    variants: {
      variant: {
        primary:
          "bg-[var(--accent-primary)] text-[var(--text-primary)] border border-transparent hover:bg-[var(--accent-hover)]",
        secondary:
          "bg-[var(--bg-secondary)] text-[var(--text-secondary)] border border-[var(--border-strong)] hover:bg-[var(--surface-elevated)] hover:text-[var(--text-primary)]",
        ghost:
          "bg-transparent text-[var(--text-muted)] border border-transparent hover:bg-[var(--surface-elevated)] hover:text-[var(--text-primary)]"
      },
      size: {
        default: "h-9 px-3.5 py-2",
        sm: "h-8 px-3 text-[12px]",
        icon: "h-9 w-9 p-0"
      }
    },
    defaultVariants: {
      variant: "primary",
      size: "default"
    }
  }
);

export interface ButtonProps
  extends React.ButtonHTMLAttributes<HTMLButtonElement>,
    VariantProps<typeof buttonVariants> {
  asChild?: boolean;
}

export const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
  ({ className, variant, size, asChild = false, ...props }, ref) => {
    const Comp = asChild ? Slot : "button";
    return (
      <Comp
        ref={ref}
        className={cn(buttonVariants({ variant, size, className }))}
        {...props}
      />
    );
  }
);
Button.displayName = "Button";
