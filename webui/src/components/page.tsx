// The frame every page is built from: a header, then panels and rows.
import { useEffect, useRef, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { create } from "zustand";
import { ChevronRight, Search, X } from "lucide-react";
import { cn } from "@/lib/utils";
import { useI18n } from "@/i18n";
import { AnimatedNumber } from "@/components/animated-number";

type PageTitleState = { title: string | null; set: (title: string | null) => void };

/** The page title, while its heading is scrolled out of view. The top bar
 * shows it then. */
export const useScrolledTitle = create<PageTitleState>((set) => ({
  title: null,
  set: (title) => set({ title }),
}));

export function PageHeader({
  title,
  description,
  actions,
  back,
  meta,
  mono = false,
}: {
  title: string;
  description?: ReactNode;
  /** Buttons on the right; below the text on phones. */
  actions?: ReactNode;
  /** The list this page belongs to. */
  back?: { to: string; label: string };
  /** Status and facts on one line under the title. */
  meta?: ReactNode;
  /** For titles that are an address or a host. */
  mono?: boolean;
}) {
  const ref = useRef<HTMLHeadingElement>(null);
  const setScrolled = useScrolledTitle((s) => s.set);

  useEffect(() => {
    const el = ref.current;
    if (!el || typeof IntersectionObserver === "undefined") return;
    const observer = new IntersectionObserver(
      (entries) => setScrolled(entries.at(-1)?.isIntersecting === false ? title : null),
      { root: el.closest("main") },
    );
    observer.observe(el);
    return () => {
      observer.disconnect();
      setScrolled(null);
    };
  }, [title, setScrolled]);

  return (
    <header className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
      <div className="min-w-0">
        {back && (
          <nav aria-label="Breadcrumb" className="mb-2 flex items-center gap-1 text-[13px]">
            <Link
              to={back.to}
              className="rounded-sm text-muted-foreground transition-colors hover:text-foreground"
            >
              {back.label}
            </Link>
            <ChevronRight className="size-3.5 text-muted-foreground" aria-hidden="true" />
          </nav>
        )}
        <h1
          ref={ref}
          className={cn(
            "text-title [overflow-wrap:anywhere]",
            mono && "font-mono text-xl tracking-[-0.02em]",
          )}
        >
          {title}
        </h1>
        {description && (
          <p className="mt-1 max-w-2xl text-pretty text-sm text-muted-foreground">
            {description}
          </p>
        )}
        {meta && (
          <div className="mt-2.5 flex flex-wrap items-center gap-x-3 gap-y-1.5 text-[13px] text-muted-foreground">
            {meta}
          </div>
        )}
      </div>
      {actions && <div className="flex shrink-0 flex-wrap items-center gap-2">{actions}</div>}
    </header>
  );
}

/** A bordered box with an optional header row. Rows inside go edge to edge. */
export function Panel({
  title,
  description,
  actions,
  children,
  className,
  bodyClassName,
}: {
  title?: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  children?: ReactNode;
  className?: string;
  bodyClassName?: string;
}) {
  return (
    <section
      className={cn("overflow-hidden rounded-xl border border-border bg-card", className)}
    >
      {(title || actions) && (
        <div className="flex min-h-13 items-center justify-between gap-3 border-b border-border px-4 py-2.5 sm:px-5">
          <div className="min-w-0">
            <h2 className="text-sm font-medium">{title}</h2>
            {description && (
              <p className="mt-0.5 text-pretty text-[13px] text-muted-foreground">{description}</p>
            )}
          </div>
          {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
        </div>
      )}
      <div className={bodyClassName}>{children}</div>
    </section>
  );
}

export type StatItem = {
  label: string;
  value: number | string;
  hint?: ReactNode;
  to?: string;
  /** Colours the number. Only for a state that needs attention. */
  tone?: "critical" | "high" | "medium" | "run";
  /** Work in progress. */
  live?: boolean;
};

const STAT_TONE = {
  critical: "text-ink-critical",
  high: "text-ink-high",
  medium: "text-ink-medium",
  run: "text-ink-run",
} as const;

/** One panel divided by hairlines, instead of a row of separate boxes. */
export function StatGrid({ items, className }: { items: StatItem[]; className?: string }) {
  return (
    <dl
      className={cn(
        "grid grid-cols-2 gap-px overflow-hidden rounded-xl border border-border bg-border sm:grid-cols-3",
        className,
      )}
    >
      {items.map((item) => {
        const body = (
          <>
            <dt className="flex items-center gap-2 text-[13px] text-muted-foreground">
              {item.label}
              {item.live && (
                <span
                  aria-hidden="true"
                  className="motion-breathe size-1.5 rounded-full bg-status-run"
                />
              )}
            </dt>
            <dd className={cn("mt-1.5 text-metric", item.tone && STAT_TONE[item.tone])}>
              <AnimatedNumber value={item.value} />
            </dd>
            {item.hint != null && (
              <dd className="mt-0.5 truncate text-[13px] text-muted-foreground">{item.hint}</dd>
            )}
          </>
        );
        return item.to ? (
          <div key={item.label} className="relative bg-card transition-colors hover:bg-surface-hover">
            <Link
              to={item.to}
              className="block h-full px-4 py-3.5 focus-visible:-outline-offset-2 sm:px-5 sm:py-4"
            >
              {body}
            </Link>
          </div>
        ) : (
          <div key={item.label} className="bg-card px-4 py-3.5 sm:px-5 sm:py-4">
            {body}
          </div>
        );
      })}
    </dl>
  );
}

export function SearchField({
  value,
  onChange,
  placeholder,
  className,
}: {
  value: string;
  onChange: (value: string) => void;
  placeholder: string;
  className?: string;
}) {
  const { t } = useI18n();
  const ref = useRef<HTMLInputElement>(null);
  return (
    <div className={cn("relative min-w-0 flex-1", className)}>
      <Search
        aria-hidden="true"
        className="pointer-events-none absolute left-3 top-1/2 size-4 -translate-y-1/2 text-muted-foreground"
      />
      <input
        ref={ref}
        type="search"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        aria-label={placeholder}
        className="field h-9 w-full pl-9 pr-9 text-base sm:text-sm [&::-webkit-search-cancel-button]:hidden"
      />
      {value && (
        <button
          type="button"
          onClick={() => {
            onChange("");
            ref.current?.focus();
          }}
          aria-label={t("common.clearSearch")}
          className="motion-appear tap-target absolute right-1.5 top-1/2 inline-flex size-6 -translate-y-1/2 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-surface-selected hover:text-foreground"
        >
          <X className="size-3.5" aria-hidden="true" />
        </button>
      )}
    </div>
  );
}
