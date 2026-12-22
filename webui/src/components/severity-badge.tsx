import { cn, normalizeSeverity, type Severity } from "@/lib/utils";
import { useI18n } from "@/i18n";

const TINT: Record<Severity, string> = {
  critical: "bg-tint-critical text-ink-critical",
  high: "bg-tint-high text-ink-high",
  medium: "bg-tint-medium text-ink-medium",
  low: "bg-tint-low text-ink-low",
  info: "bg-tint-info text-ink-info",
};

/** The solid colour of a severity, for dots, bars and charts. */
export const SEVERITY_SOLID: Record<Severity, string> = {
  critical: "bg-severity-critical",
  high: "bg-severity-high",
  medium: "bg-severity-medium",
  low: "bg-severity-low",
  info: "bg-severity-info",
};

export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

export function SeverityBadge({
  severity,
  className,
}: {
  severity?: string;
  className?: string;
}) {
  const { t } = useI18n();
  const sev = normalizeSeverity(severity);
  return (
    <span
      className={cn(
        "inline-flex items-center whitespace-nowrap rounded-full px-2 py-0.5 text-xs font-medium",
        TINT[sev],
        className,
      )}
    >
      {t(`severity.${sev}`)}
    </span>
  );
}

/** A dot and the word, for legends and dense lists. */
export function SeverityDot({
  severity,
  className,
}: {
  severity?: string;
  className?: string;
}) {
  const { t } = useI18n();
  const sev = normalizeSeverity(severity);
  return (
    <span className={cn("inline-flex items-center gap-2 whitespace-nowrap text-[13px]", className)}>
      <span aria-hidden="true" className={cn("size-1.5 rounded-full", SEVERITY_SOLID[sev])} />
      {t(`severity.${sev}`)}
    </span>
  );
}
