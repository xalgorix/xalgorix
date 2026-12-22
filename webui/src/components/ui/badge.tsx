import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";

const badgeVariants = cva(
  "inline-flex items-center gap-1 whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-medium [&_svg]:size-3 [&_svg]:shrink-0",
  {
    variants: {
      variant: {
        default: "bg-tint-neutral text-foreground",
        outline: "text-muted-foreground ring-1 ring-inset ring-border",
        muted: "bg-tint-neutral text-ink-neutral",
        info: "bg-tint-run text-ink-run",
        success: "bg-tint-ok text-ink-ok",
        warning: "bg-tint-medium text-ink-medium",
        destructive: "bg-tint-critical text-ink-critical",
      },
    },
    defaultVariants: { variant: "default" },
  },
);

export interface BadgeProps
  extends React.HTMLAttributes<HTMLSpanElement>,
    VariantProps<typeof badgeVariants> {}

export function Badge({ className, variant, ...props }: BadgeProps) {
  return <span className={cn(badgeVariants({ variant }), className)} {...props} />;
}
