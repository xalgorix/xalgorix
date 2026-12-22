import { clsx, type ClassValue } from "clsx";
import { extendTailwindMerge } from "tailwind-merge";
import { getLanguage } from "@/i18n";

// The text sizes styles.css adds. Without this, twMerge takes `text-title` for
// a colour and drops it next to `text-foreground`.
const twMerge = extendTailwindMerge({
  extend: { theme: { text: ["2xs", "title", "metric"], shadow: ["float"] } },
});

export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}

export function formatDuration(startISO: string, endISO?: string): string {
  if (!startISO) return "—";
  const start = new Date(startISO).getTime();
  if (Number.isNaN(start)) return "—";
  const end = endISO ? new Date(endISO).getTime() : Date.now();
  if (Number.isNaN(end)) return "—";
  const ms = Math.max(0, end - start);
  const s = Math.floor(ms / 1000);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${s % 60}s`;
  const h = Math.floor(m / 60);
  return `${h}h ${m % 60}m`;
}

/** Saved for later: the record exists, but nothing has run. The server still
 * reports a start time and phase 1 for it, which would read as progress. */
export function neverRan(scan: {
  status?: string;
  iterations?: number;
  tool_calls?: number;
}): boolean {
  return scan.status === "saved" && !scan.iterations && !scan.tool_calls;
}

export function timeAgo(iso?: string): string {
  if (!iso) return "—";
  const t = new Date(iso).getTime();
  if (Number.isNaN(t)) return "—";
  const diff = Date.now() - t;
  const s = Math.max(0, Math.floor(diff / 1000));
  const zh = getLanguage() === "zh-CN";
  if (s < 60) return zh ? `${s}秒前` : `${s}s ago`;
  const m = Math.floor(s / 60);
  if (m < 60) return zh ? `${m}分钟前` : `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return zh ? `${h}小时前` : `${h}h ago`;
  const d = Math.floor(h / 24);
  return zh ? `${d}天前` : `${d}d ago`;
}

export function formatTime(iso?: string): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString(undefined, {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function shortId(id?: string, n = 7): string {
  if (!id) return "—";
  return id.length > n ? id.slice(0, n) : id;
}

export type Severity = "critical" | "high" | "medium" | "low" | "info";

export function normalizeSeverity(s?: string): Severity {
  const v = (s || "").toLowerCase().trim();
  if (v === "critical") return "critical";
  if (v === "high") return "high";
  if (v === "medium" || v === "moderate") return "medium";
  if (v === "low") return "low";
  return "info";
}

export function severityRank(s?: string): number {
  switch (normalizeSeverity(s)) {
    case "critical":
      return 4;
    case "high":
      return 3;
    case "medium":
      return 2;
    case "low":
      return 1;
    default:
      return 0;
  }
}

/**
 * Copy text to the clipboard. The async Clipboard API only exists in a secure
 * context (HTTPS or localhost), so a dashboard opened over plain HTTP by IP or
 * LAN hostname has no navigator.clipboard. In that case, or when the API
 * rejects (permission denied, document not focused), fall back to copying from
 * a temporary off-screen textarea with document.execCommand("copy").
 */
export async function copyToClipboard(text: string): Promise<boolean> {
  if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fall through to the legacy path.
    }
  }
  return legacyCopyToClipboard(text);
}

function legacyCopyToClipboard(text: string): boolean {
  if (typeof document === "undefined" || !document.body) return false;
  const previousFocus =
    document.activeElement instanceof HTMLElement ? document.activeElement : null;
  const selection = document.getSelection();
  const previousRange =
    selection && selection.rangeCount > 0 ? selection.getRangeAt(0) : null;

  const textarea = document.createElement("textarea");
  textarea.value = text;
  textarea.setAttribute("readonly", "");
  textarea.setAttribute("aria-hidden", "true");
  textarea.tabIndex = -1;
  // Off-screen but still selectable; 12pt keeps iOS from zooming on focus.
  textarea.style.cssText =
    "position:fixed;top:0;left:-9999px;opacity:0;pointer-events:none;font-size:12pt;";
  document.body.appendChild(textarea);
  try {
    textarea.focus({ preventScroll: true });
    textarea.select();
    textarea.setSelectionRange(0, text.length);
    return document.execCommand("copy");
  } catch {
    return false;
  } finally {
    textarea.remove();
    // Best effort: a throw here would replace the copy result above.
    try {
      if (selection && previousRange) {
        selection.removeAllRanges();
        selection.addRange(previousRange);
      }
      previousFocus?.focus({ preventScroll: true });
    } catch {
      // The previous selection or focus target is gone; nothing to restore.
    }
  }
}

/** 9,412 · 48K · 13.2M: a count short enough for a row or a stat. */
export function compactNumber(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1).replace(/\.0$/, "")}M`;
  if (n >= 10_000) return `${Math.round(n / 1_000)}K`;
  return n.toLocaleString();
}

/** Shared Radix DropdownMenu content class (popover panel). */
export const menuContentClass =
  "motion-pop z-50 min-w-44 origin-(--radix-dropdown-menu-content-transform-origin) rounded-lg border border-border bg-popover p-1 text-sm text-popover-foreground shadow-float outline-none";

/** Shared Radix DropdownMenu item class (single row). */
export const menuItemClass =
  "flex w-full cursor-pointer select-none items-center gap-2 rounded-md px-2 py-1.5 text-left text-sm outline-none data-[highlighted]:bg-surface-selected data-[disabled]:pointer-events-none data-[disabled]:opacity-50 [&_svg]:size-4 [&_svg]:shrink-0 [&_svg]:text-muted-foreground";
