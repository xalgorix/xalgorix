import { cn } from "@/lib/utils";
import { useI18n } from "@/i18n";

type Tone = "run" | "ok" | "wait" | "bad" | "idle";

// "finished" and "completed" are the same state under two names.
const STATUS_TONE: Record<string, Tone> = {
  running: "run",
  pending: "wait",
  paused: "wait",
  saved: "idle",
  finished: "ok",
  completed: "ok",
  stopped: "idle",
  failed: "bad",
};

const DOT: Record<Tone, string> = {
  run: "bg-status-run",
  ok: "bg-status-ok",
  wait: "bg-severity-medium",
  bad: "bg-severity-critical",
  idle: "bg-muted-foreground",
};

const PILL: Record<Tone, string> = {
  run: "bg-tint-run text-ink-run",
  ok: "bg-tint-ok text-ink-ok",
  wait: "bg-tint-medium text-ink-medium",
  bad: "bg-tint-critical text-ink-critical",
  idle: "bg-tint-neutral text-ink-neutral",
};

function useStatus(status?: string) {
  const { t } = useI18n();
  const key = (status || "").toLowerCase();
  const known = key in STATUS_TONE;
  return {
    key,
    tone: STATUS_TONE[key] ?? ("idle" as Tone),
    label: known ? t(`status.${key}`) : status || t("status.unknown"),
  };
}

function Dot({ tone, active }: { tone: Tone; active: boolean }) {
  return (
    <span
      aria-hidden="true"
      className={cn(
        "size-1.5 shrink-0 rounded-full transition-colors duration-300",
        DOT[tone],
        active && "motion-breathe",
      )}
    />
  );
}

/** A dot and the word. For rows, where a filled pill on every line is noise. */
export function ScanStatusDot({ status, className }: { status?: string; className?: string }) {
  const { key, tone, label } = useStatus(status);
  return (
    <span className={cn("inline-flex items-center gap-2 whitespace-nowrap text-[13px]", className)}>
      <Dot tone={tone} active={key === "running"} />
      {label}
    </span>
  );
}

/** The tinted form, for page headers. */
export function ScanStatusPill({ status, className }: { status?: string; className?: string }) {
  const { key, tone, label } = useStatus(status);
  return (
    <span
      className={cn(
        "inline-flex items-center gap-1.5 whitespace-nowrap rounded-full px-2.5 py-0.5 text-xs font-medium transition-colors duration-300",
        PILL[tone],
        className,
      )}
    >
      <Dot tone={tone} active={key === "running"} />
      {label}
    </span>
  );
}
