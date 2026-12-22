import type { ReactNode } from "react";
import { AlertCircle, Inbox } from "lucide-react";
import { cn } from "@/lib/utils";
import { useI18n } from "@/i18n";
import { Skeleton } from "@/components/ui/skeleton";

export function EmptyState({
  title,
  description,
  icon,
  action,
  className,
  flush = false,
}: {
  title: string;
  description?: string;
  icon?: ReactNode;
  action?: ReactNode;
  className?: string;
  /** Inside a panel that already has a border. */
  flush?: boolean;
}) {
  return (
    <div
      className={cn(
        "motion-swap flex flex-col items-center justify-center px-6 py-14 text-center",
        !flush && "rounded-xl border border-border bg-card",
        className,
      )}
    >
      <div
        aria-hidden="true"
        className="mb-4 flex size-10 items-center justify-center rounded-lg border border-border text-muted-foreground [&_svg]:size-5"
      >
        {icon || <Inbox />}
      </div>
      <p className="text-sm font-medium">{title}</p>
      {description && (
        <p className="mt-1 max-w-sm text-pretty text-[13px] text-muted-foreground">
          {description}
        </p>
      )}
      {action && <div className="mt-5">{action}</div>}
    </div>
  );
}

export function ErrorState({
  title,
  description,
  action,
  className,
  announce = false,
}: {
  title?: string;
  description?: string;
  action?: ReactNode;
  className?: string;
  /** Render as role="alert". Off by default: most callers sit under a polling
   * query that unmounts and remounts this state (or changes its text) on every
   * refetch, and each remount of an alert is announced again. */
  announce?: boolean;
}) {
  const { t } = useI18n();
  return (
    <div
      role={announce ? "alert" : undefined}
      className={cn(
        "flex items-start gap-3 rounded-xl border border-ink-critical/25 bg-tint-critical px-4 py-3.5",
        className,
      )}
    >
      <AlertCircle className="mt-0.5 size-4 shrink-0 text-ink-critical" aria-hidden="true" />
      <div className="min-w-0 flex-1">
        <p className="text-sm font-medium">{title || t("common.somethingWrong")}</p>
        {description && (
          <p className="mt-0.5 text-[13px] text-muted-foreground [overflow-wrap:anywhere]">
            {description}
          </p>
        )}
        {action && <div className="mt-3">{action}</div>}
      </div>
    </div>
  );
}

/** Stands in for a list while it loads, with rows the height of the real ones. */
export function RowsSkeleton({ rows = 6, className }: { rows?: number; className?: string }) {
  const { t } = useI18n();
  return (
    <div role="status" className={cn("divide-y divide-border", className)}>
      <span className="sr-only">{t("common.loading")}</span>
      {Array.from({ length: rows }, (_, i) => (
        <div key={i} className="flex h-15 items-center gap-4 px-4 sm:px-5">
          <div className="min-w-0 flex-1 space-y-2">
            <Skeleton className="h-3.5" style={{ width: `${38 - (i % 3) * 7}%` }} />
            <Skeleton className="h-3 w-[18%]" />
          </div>
          <Skeleton className="hidden h-3 w-20 sm:block" />
          <Skeleton className="h-3 w-14" />
        </div>
      ))}
    </div>
  );
}
