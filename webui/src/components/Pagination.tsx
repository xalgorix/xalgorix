import { useEffect } from "react";
import { useSearchParams } from "react-router-dom";
import { ChevronLeft, ChevronRight } from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { cn } from "@/lib/utils";
import { useI18n } from "@/i18n";

export const PAGE_SIZE_OPTIONS = [25, 50, 100, 200] as const;
export const DEFAULT_PAGE_SIZE = 50;

export interface PaginationProps {
  totalItems: number;
  /** 1-indexed current page. */
  page: number;
  pageSize: number;
  onPageChange: (page: number) => void;
  onPageSizeChange: (size: number) => void;
  className?: string;
}

/**
 * Build the page-number sequence to render. Includes 1, the last page, the
 * current page, and its neighbors. Distant gaps are represented by the
 * literal string "ellipsis".
 *
 * Example for current=6, total=99: [1, "ellipsis", 5, 6, 7, "ellipsis", 99].
 */
export function buildPageItems(
  current: number,
  totalPages: number,
): Array<number | "ellipsis"> {
  if (totalPages <= 1) return [1];
  const pages = new Set<number>();
  pages.add(1);
  pages.add(totalPages);
  for (let p = current - 1; p <= current + 1; p += 1) {
    if (p >= 1 && p <= totalPages) pages.add(p);
  }
  const sorted = Array.from(pages).sort((a, b) => a - b);
  const out: Array<number | "ellipsis"> = [];
  for (let i = 0; i < sorted.length; i += 1) {
    const n = sorted[i];
    if (i > 0 && n - sorted[i - 1] > 1) {
      out.push("ellipsis");
    }
    out.push(n);
  }
  return out;
}

/**
 * Pagination control with Prev / 1 2 … N / Next buttons and a page-size
 * selector. Component state is synced to the URL's `?page=` and `?size=`
 * query params, so reloading the page preserves the user's position.
 *
 * The page-size selector is rendered whenever there is at least one
 * item, so users with fewer items than the current page size can still
 * lower the page size to skim faster. The page-number strip is hidden
 * when there is only a single page.
 *
 * Returns `null` only when `totalItems === 0`.
 */
export function Pagination({
  totalItems,
  page,
  pageSize,
  onPageChange,
  onPageSizeChange,
  className,
}: PaginationProps) {
  const [searchParams, setSearchParams] = useSearchParams();
  const { t } = useI18n();

  // Hydrate from URL once on mount + whenever the URL changes externally.
  useEffect(() => {
    const urlPage = Number.parseInt(searchParams.get("page") ?? "", 10);
    const urlSize = Number.parseInt(searchParams.get("size") ?? "", 10);
    if (
      Number.isFinite(urlSize) &&
      (PAGE_SIZE_OPTIONS as readonly number[]).includes(urlSize) &&
      urlSize !== pageSize
    ) {
      onPageSizeChange(urlSize);
    }
    if (Number.isFinite(urlPage) && urlPage >= 1 && urlPage !== page) {
      onPageChange(urlPage);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [searchParams]);

  const totalPages = Math.max(1, Math.ceil(totalItems / Math.max(1, pageSize)));
  const safePage = Math.min(Math.max(1, page), totalPages);

  // Push state changes back into the URL so reload preserves position.
  useEffect(() => {
    const next = new URLSearchParams(searchParams);
    let changed = false;
    if (next.get("page") !== String(safePage)) {
      next.set("page", String(safePage));
      changed = true;
    }
    if (next.get("size") !== String(pageSize)) {
      next.set("size", String(pageSize));
      changed = true;
    }
    if (changed) setSearchParams(next, { replace: true });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [safePage, pageSize]);

  if (totalItems === 0) return null;

  const items = buildPageItems(safePage, totalPages);

  function go(p: number) {
    const clamped = Math.min(Math.max(1, p), totalPages);
    if (clamped !== safePage) onPageChange(clamped);
  }

  function changeSize(value: string) {
    const n = Number.parseInt(value, 10);
    if (Number.isFinite(n) && (PAGE_SIZE_OPTIONS as readonly number[]).includes(n)) {
      onPageSizeChange(n);
      // Reset to first page when page size changes so the user does not end
      // up past the new last page.
      onPageChange(1);
    }
  }

  const first = (safePage - 1) * pageSize + 1;
  const last = Math.min(totalItems, safePage * pageSize);

  return (
    <div
      className={cn(
        "flex flex-wrap items-center justify-between gap-x-6 gap-y-3 border-t border-border px-4 py-2.5 text-[13px] text-muted-foreground sm:px-5",
        className,
      )}
    >
      <div className="flex items-center gap-3">
        <span className="tabular-nums">
          {t("pagination.range", {
            first: first.toLocaleString(),
            last: last.toLocaleString(),
            total: totalItems.toLocaleString(),
          })}
        </span>
        <Select value={String(pageSize)} onValueChange={changeSize}>
          <SelectTrigger
            className="h-8 w-auto gap-1.5 px-2.5 text-[13px]"
            aria-label={t("pagination.rows")}
          >
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {PAGE_SIZE_OPTIONS.map((size) => (
              <SelectItem key={size} value={String(size)}>
                {t("pagination.perPage", { n: size })}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>

      {totalPages > 1 && (
        <nav aria-label={t("pagination.label")} className="flex items-center gap-0.5">
          <Button
            type="button"
            size="icon-sm"
            variant="ghost"
            disabled={safePage <= 1}
            onClick={() => go(safePage - 1)}
            aria-label={t("pagination.previous")}
          >
            <ChevronLeft />
          </Button>
          {items.map((item, i) =>
            item === "ellipsis" ? (
              <span key={`ellipsis-${i}`} className="px-1.5" aria-hidden="true">
                …
              </span>
            ) : (
              <button
                key={item}
                type="button"
                onClick={() => go(item)}
                aria-current={item === safePage ? "page" : undefined}
                aria-label={t("pagination.page", { n: item })}
                className="inline-flex h-8 min-w-8 items-center justify-center rounded-md px-2 tabular-nums transition-colors duration-150 hover:bg-surface-selected hover:text-foreground aria-[current=page]:bg-surface-selected aria-[current=page]:font-medium aria-[current=page]:text-foreground"
              >
                {item}
              </button>
            ),
          )}
          <Button
            type="button"
            size="icon-sm"
            variant="ghost"
            disabled={safePage >= totalPages}
            onClick={() => go(safePage + 1)}
            aria-label={t("pagination.next")}
          >
            <ChevronRight />
          </Button>
        </nav>
      )}
    </div>
  );
}

export default Pagination;
