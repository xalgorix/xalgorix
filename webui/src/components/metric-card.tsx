import { Link } from "react-router-dom";
import type { ReactNode } from "react";
import { cn } from "@/lib/utils";

const ACCENT = {
  default: "text-foreground",
  critical: "text-ink-critical",
  warning: "text-ink-medium",
  success: "text-ink-ok",
} as const;

export function MetricCard({
  label,
  value,
  hint,
  icon,
  to,
  className,
  accent = "default",
}: {
  label: string;
  value: ReactNode;
  hint?: ReactNode;
  icon?: ReactNode;
  to?: string;
  className?: string;
  accent?: keyof typeof ACCENT;
}) {
  const body = (
    <div
      className={cn(
        "flex h-full flex-col rounded-xl border border-border bg-card p-4 transition-colors",
        to && "hover:bg-surface-hover",
        className,
      )}
    >
      <div className="flex items-start justify-between gap-2">
        <p className="truncate text-[13px] text-muted-foreground">{label}</p>
        {icon && <span className="shrink-0 text-muted-foreground">{icon}</span>}
      </div>
      <div
        className={cn("mt-1.5 truncate text-metric tabular-nums", ACCENT[accent])}
        title={typeof value === "string" || typeof value === "number" ? String(value) : undefined}
      >
        {value}
      </div>
      {hint != null && (
        <div className="mt-auto truncate pt-1 text-[13px] text-muted-foreground">{hint}</div>
      )}
    </div>
  );
  return to ? (
    <Link to={to} className="block rounded-xl">
      {body}
    </Link>
  ) : (
    body
  );
}
