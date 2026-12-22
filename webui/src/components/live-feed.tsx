import { useEffect, useMemo, useRef, useState, type CSSProperties } from "react";
import * as DropdownMenu from "@radix-ui/react-dropdown-menu";
import {
  ArrowDown,
  ChevronRight,
  Download,
  FileText,
  Pause,
  Play,
  Radio,
  Trash2,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Segmented } from "@/components/ui/segmented";
import { useI18n } from "@/i18n";
import { prefersReducedMotion } from "@/lib/motion";
import { cn, menuContentClass, menuItemClass } from "@/lib/utils";
import { eventDedupeKey, eventOrderMs, useWSStore, type FeedEvent } from "@/store/ws";
import { exportFeedEvents, type FeedExportFormat } from "@/lib/feed-export";
import { EmptyState } from "./states";

export type FeedFilter =
  | "all"
  | "tools"
  | "findings"
  | "errors"
  | "agent"
  | "http"
  | "llm";

const FILTERS: FeedFilter[] = ["all", "tools", "findings", "errors", "agent", "http", "llm"];

function matchFilter(e: FeedEvent, f: FeedFilter): boolean {
  const t = e.type || "";
  if (t === "thinking" || t === "thought") return false;
  if (f === "all") return true;
  switch (f) {
    case "tools":
      return (
        t === "tool_call" ||
        t === "tool_result" ||
        t === "tool_output" ||
        t === "tool_error" ||
        !!e.tool_name
      );
    case "findings":
      return (
        t === "vuln" ||
        t === "vuln_found" ||
        t === "vulns" ||
        (Array.isArray(e.vulns) && e.vulns.length > 0)
      );
    case "errors":
      return t === "error" || !!e.error;
    case "agent":
      return (
        t === "agent" ||
        t === "thought" ||
        t === "decision" ||
        t === "message" ||
        t === "phase"
      );
    case "http":
      return t === "http" || t === "request" || t === "response";
    case "llm":
      return t === "llm" || t === "token" || t === "llm_output";
    default:
      if (isInternalLLMInstruction(e.content || e.error || e.output)) {
        return false;
      }
      return true;
  }
}

function isInternalLLMInstruction(text?: string | null): boolean {
  if (!text) return false;
  const t = text.toLowerCase();
  return (
    t.includes("authorization reminder") ||
    t.includes("do not call") ||
    t.includes("your next tool call must") ||
    t.includes("must use tools") ||
    t.includes("repeated call:") ||
    t.includes("no progress:") ||
    t.includes("pivot required:") ||
    t.includes("force finishing") ||
    t.includes("loop limit reached") ||
    t.includes("consecutive responses with no tool call") ||
    t.includes("consecutive empty responses")
  );
}

// Colour only where a row needs a second look; the rest stays grey, or a busy
// feed turns into confetti.
type EventTone = "error" | "finding" | "phase" | "ok" | "plain";

const EVENT_TONE: Record<string, EventTone> = {
  error: "error",
  tool_error: "error",
  vuln: "finding",
  vuln_found: "finding",
  vulns: "finding",
  phase: "phase",
  recovery: "phase",
  paused: "phase",
  target_started: "ok",
  target_completed: "ok",
  queue_started: "ok",
  queue_finished: "ok",
  report_ready: "ok",
  resumed: "ok",
  instance_started: "ok",
};

const TONE_TEXT: Record<EventTone, string> = {
  error: "text-ink-critical",
  finding: "text-ink-high",
  phase: "text-ink-medium",
  ok: "text-ink-ok",
  plain: "text-muted-foreground",
};

const TONE_DOT: Record<EventTone, string> = {
  error: "bg-severity-critical",
  finding: "bg-severity-high",
  phase: "bg-severity-medium",
  ok: "bg-status-ok",
  plain: "bg-border-strong",
};

/** What a tool was asked to do, in one line: the command, or "GET https://…". */
function summarizeArgs(args?: Record<string, string>): string {
  if (!args) return "";
  const pick = args.command || args.url || args.query || args.path || args.code || args.title;
  const text = pick ? [args.method, pick].filter(Boolean).join(" ") : Object.values(args).join(" ");
  return String(text).replace(/\s+/g, " ").slice(0, 300);
}

function useEventLabel() {
  const { t } = useI18n();
  return (type?: string) => {
    if (!type) return t("feed.type.message");
    const key = `feed.type.${type}`;
    const label = t(key);
    if (label !== key) return label;
    const words = type.replace(/_/g, " ");
    return words.charAt(0).toUpperCase() + words.slice(1);
  };
}

const ROW_CLASS =
  "grid w-full grid-cols-[auto_1fr_auto] items-baseline gap-x-3 gap-y-0.5 px-4 py-2 text-left sm:grid-cols-[4.75rem_7.5rem_1fr_auto] sm:px-5";
const DETAIL_CLASS =
  "max-h-72 overflow-auto whitespace-pre-wrap rounded-md border border-border bg-background p-3 font-mono text-xs leading-relaxed [overflow-wrap:anywhere]";

export function LiveEventRow({ event }: { event: FeedEvent }) {
  const labelFor = useEventLabel();
  const [open, setOpen] = useState(false);
  // Only a row that is new to the feed moves in, not every row of the history.
  const [arrived] = useState(() => Math.abs(Date.now() - eventOrderMs(event)) < 4000);
  const tone = event.error ? "error" : (EVENT_TONE[event.type] ?? "plain");
  const message =
    event.content ||
    event.output ||
    event.error ||
    summarizeArgs(event.tool_args) ||
    (event.tool_name ? "" : event.type);
  const hasDetails =
    !!event.output ||
    !!event.tool_args ||
    !!event.error ||
    (event.vulns && event.vulns.length > 0);
  const time = new Date(event.timestamp || event._receivedAt).toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });

  const summary = (
    <>
      <span className="font-mono text-xs tabular-nums text-muted-foreground">{time}</span>
      <span className={cn("flex items-baseline gap-2 text-[13px]", TONE_TEXT[tone])}>
        <span
          aria-hidden="true"
          className={cn("size-1.5 shrink-0 -translate-y-px rounded-full", TONE_DOT[tone])}
        />
        <span className="truncate">{labelFor(event.type)}</span>
      </span>
      <span className="col-span-full row-start-2 min-w-0 truncate font-mono text-xs leading-5 sm:col-span-1 sm:row-start-auto">
        {event.tool_name && (
          <span className="mr-2 text-muted-foreground">{event.tool_name}</span>
        )}
        {message}
      </span>
      {hasDetails && (
        <ChevronRight
          aria-hidden="true"
          className={cn(
            "col-start-3 row-start-1 size-3.5 self-center text-muted-foreground transition-transform duration-200 ease-enter sm:col-start-4",
            open && "rotate-90",
          )}
        />
      )}
    </>
  );

  return (
    <div
      className={cn(
        "border-b border-border last:border-0",
        arrived && (tone === "finding" ? "motion-arrive" : "motion-appear"),
      )}
      style={
        {
          contentVisibility: "auto",
          containIntrinsicSize: "auto none auto 2.25rem",
          "--arrive-tint": "var(--tint-high)",
        } as CSSProperties
      }
    >
      {/* Rows with nothing to expand are plain text, not (disabled) buttons:
          a feed of up to 1,000 "button, unavailable" rows is noise for a
          screen reader. */}
      {hasDetails ? (
        <button
          type="button"
          aria-expanded={open}
          onClick={() => setOpen((v) => !v)}
          className={cn(
            ROW_CLASS,
            "transition-colors hover:bg-surface-hover focus-visible:-outline-offset-2",
          )}
        >
          {summary}
        </button>
      ) : (
        <div className={ROW_CLASS}>{summary}</div>
      )}
      {open && hasDetails && (
        <div className="motion-swap space-y-2 px-4 pb-3 pt-1 sm:pl-[calc(4.75rem+2rem)] sm:pr-5">
          {event.error && (
            <pre className={cn(DETAIL_CLASS, "border-ink-critical/25 bg-tint-critical")}>
              {event.error}
            </pre>
          )}
          {event.tool_args && Object.keys(event.tool_args).length > 0 && (
            <pre className={DETAIL_CLASS}>{JSON.stringify(event.tool_args, null, 2)}</pre>
          )}
          {event.output && <pre className={DETAIL_CLASS}>{event.output}</pre>}
          {event.vulns && event.vulns.length > 0 && (
            <pre className={DETAIL_CLASS}>{JSON.stringify(event.vulns, null, 2)}</pre>
          )}
        </div>
      )}
    </div>
  );
}

export function LiveFeed({
  events,
  filter,
  onFilterChange,
  emptyTitle,
  emptyDescription,
  autoScroll = true,
  showControls = true,
  className,
  bodyClassName,
  onClearEvents,
  exportFilePrefix,
  exportScope,
}: {
  events: FeedEvent[];
  filter: FeedFilter;
  onFilterChange: (f: FeedFilter) => void;
  emptyTitle?: string;
  emptyDescription?: string;
  autoScroll?: boolean;
  showControls?: boolean;
  className?: string;
  /** Height of the scrolling part. */
  bodyClassName?: string;
  onClearEvents?: () => void;
  exportFilePrefix?: string;
  exportScope?: string;
}) {
  const { t } = useI18n();
  const paused = useWSStore((s) => s.paused);
  const setPaused = useWSStore((s) => s.setPaused);
  const clearEvents = useWSStore((s) => s.clearEvents);
  const scrollRef = useRef<HTMLDivElement>(null);
  // Following the newest row. Scrolling up to read stops it, and scrolling back
  // down or "Latest" starts it again.
  const following = useRef(true);
  const [behind, setBehind] = useState(false);

  const visible = useMemo(
    () => events.filter((e) => matchFilter(e, filter)),
    [events, filter],
  );

  // The same event arrives live first and from the saved log later, with a
  // different _key. Keying on what it says keeps an opened row open.
  const rows = useMemo(() => {
    const seen = new Map<string, number>();
    return visible.map((event) => {
      const base = eventDedupeKey(event, event._receivedAt);
      const n = seen.get(base) ?? 0;
      seen.set(base, n + 1);
      return { key: n ? `${base}#${n}` : base, event };
    });
  }, [visible]);
  const lastKey = rows.at(-1)?.key;

  function handleExport(format: FeedExportFormat) {
    exportFeedEvents({
      events: visible,
      format,
      filenamePrefix: exportFilePrefix,
      metadata: {
        filter,
        scope: exportScope,
        total_events: events.length,
        visible_events: visible.length,
      },
    });
  }

  function onScroll() {
    const el = scrollRef.current;
    if (!el) return;
    following.current = el.scrollHeight - el.scrollTop - el.clientHeight < 48;
    setBehind(!following.current);
  }

  useEffect(() => {
    const el = scrollRef.current;
    if (autoScroll && !paused && el && following.current) el.scrollTop = el.scrollHeight;
  }, [lastKey, visible.length, autoScroll, paused]);

  const hidden = events.length - visible.length;
  const filteredOut = filter !== "all" && hidden > 0;

  return (
    <div
      className={cn(
        "relative overflow-hidden rounded-xl border border-border bg-card",
        className,
      )}
    >
      {showControls && (
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border px-2 py-2">
          <Segmented
            label={t("feed.filter")}
            value={filter}
            onChange={onFilterChange}
            options={FILTERS.map((f) => ({ value: f, label: t(`feed.filter.${f}`) }))}
          />
          <div className="flex items-center gap-1">
            <FeedExportMenu
              disabled={visible.length === 0}
              visibleCount={visible.length}
              onExport={handleExport}
            />
            <Button size="sm" variant="ghost" onClick={() => setPaused(!paused)}>
              {paused ? <Play aria-hidden="true" /> : <Pause aria-hidden="true" />}
              {paused ? t("feed.resume") : t("feed.pause")}
            </Button>
            <Button size="sm" variant="ghost" onClick={onClearEvents ?? clearEvents}>
              <Trash2 aria-hidden="true" />
              {t("feed.clear")}
            </Button>
          </div>
        </div>
      )}
      <div
        ref={scrollRef}
        onScroll={onScroll}
        className={cn(
          "max-h-[60vh] min-h-64 overflow-auto",
          rows.length === 0 && "grid place-items-center",
          bodyClassName,
        )}
      >
        {rows.length === 0 ? (
          <EmptyState
            key={filteredOut ? "filtered" : "empty"}
            flush
            icon={<Radio />}
            title={filteredOut ? t("feed.noMatch") : (emptyTitle ?? t("feed.empty"))}
            description={
              filteredOut
                ? t("feed.noMatchHint", { n: hidden })
                : (emptyDescription ?? t("feed.emptyHint"))
            }
          />
        ) : (
          rows.map((row) => <LiveEventRow key={row.key} event={row.event} />)
        )}
      </div>
      {autoScroll && behind && rows.length > 0 && (
        <button
          type="button"
          onClick={() => {
            const el = scrollRef.current;
            if (!el) return;
            following.current = true;
            setBehind(false);
            el.scrollTo({
              top: el.scrollHeight,
              behavior: prefersReducedMotion() ? "auto" : "smooth",
            });
          }}
          className="motion-swap absolute bottom-3 left-1/2 inline-flex h-8 -translate-x-1/2 items-center gap-1.5 rounded-full border border-border bg-popover px-3 text-[13px] font-medium shadow-float transition-colors hover:bg-surface-selected"
        >
          <ArrowDown className="size-3.5" aria-hidden="true" />
          {t("feed.latest")}
        </button>
      )}
    </div>
  );
}

const EXPORTS: { format: FeedExportFormat; label: string; icon: typeof Download }[] = [
  { format: "json", label: "JSON", icon: Download },
  { format: "jsonl", label: "JSONL", icon: Download },
  { format: "txt", label: "feed.exportText", icon: FileText },
];

function FeedExportMenu({
  disabled,
  visibleCount,
  onExport,
}: {
  disabled: boolean;
  visibleCount: number;
  onExport: (format: FeedExportFormat) => void;
}) {
  const { t } = useI18n();
  return (
    <DropdownMenu.Root>
      <DropdownMenu.Trigger asChild>
        <Button size="sm" variant="ghost" disabled={disabled}>
          <Download aria-hidden="true" />
          {t("feed.export")}
        </Button>
      </DropdownMenu.Trigger>
      <DropdownMenu.Portal>
        <DropdownMenu.Content align="end" sideOffset={6} className={menuContentClass}>
          <DropdownMenu.Label className="px-2 py-1.5 text-xs text-muted-foreground">
            {t("feed.exportCount", { n: visibleCount.toLocaleString() })}
          </DropdownMenu.Label>
          {EXPORTS.map(({ format, label, icon: Icon }) => (
            <DropdownMenu.Item
              key={format}
              className={menuItemClass}
              onSelect={() => onExport(format)}
            >
              <Icon aria-hidden="true" />
              {t(label)}
            </DropdownMenu.Item>
          ))}
        </DropdownMenu.Content>
      </DropdownMenu.Portal>
    </DropdownMenu.Root>
  );
}
