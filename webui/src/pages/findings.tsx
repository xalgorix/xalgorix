import { Link } from "react-router-dom";
import { useEffect, useMemo, useState } from "react";
import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { ExternalLink, RefreshCw, SearchX, ShieldCheck, Trash2 } from "lucide-react";
import { FindingRow } from "@/components/finding-row";
import { FindingSheet } from "@/components/finding-sheet";
import { PageHeader, SearchField } from "@/components/page";
import { DEFAULT_PAGE_SIZE, PAGE_SIZE_OPTIONS, Pagination } from "@/components/Pagination";
import { SelectionBar } from "@/components/selection-bar";
import { SEVERITIES, SEVERITY_SOLID } from "@/components/severity-badge";
import { EmptyState, ErrorState, RowsSkeleton } from "@/components/states";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { MenuItem, MenuSeparator, RowMenu } from "@/components/ui/menu";
import { Segmented } from "@/components/ui/segmented";
import { useFindingDelete } from "@/components/use-finding-delete";
import { qk, useFindingsList, useScansList } from "@/api/queries";
import { useI18n } from "@/i18n";
import type { FindingsSummaryResponse } from "@/types/api";
import { dedupFindings, type FlatFinding } from "@/lib/findings";
import { useArrivals } from "@/lib/motion";
import { cn, normalizeSeverity, timeAgo } from "@/lib/utils";

interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export default function FindingsPage() {
  const { t } = useI18n();
  const qc = useQueryClient();
  const { data: scans } = useScansList();
  const { remove, pending } = useFindingDelete();
  // Scan ids are kept only for the "across N scans" header label and as the
  // refresh-target count. The findings themselves no longer fan out one
  // getScan() request per scan; they come from a single server-side walk.
  const ids = useMemo(() => (scans ?? []).map((s) => s.id), [scans]);

  const findingsQuery = useFindingsList();
  const isLoading = findingsQuery.isLoading;

  const findings = useMemo<FlatFinding[]>(
    // The server already dedups + sorts, but dedupFindings is idempotent and
    // keeps the client resilient if the payload shape ever changes.
    () => dedupFindings(findingsQuery.data ?? []),
    [findingsQuery.data],
  );

  // Stable on-disk totals from /api/findings/summary. Polled every 10s
  // and used both for the totals row and for the "updated Xs ago"
  // indicator (sourced from the response's `as_of` field). The shared
  // qk.findingsSummary key means /overview reads the same cache entry.
  const summary = useQuery<FindingsSummaryResponse>({
    queryKey: qk.findingsSummary,
    queryFn: async () => {
      const res = await fetch("/api/findings/summary", {
        credentials: "same-origin",
        headers: { Accept: "application/json" },
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return (await res.json()) as FindingsSummaryResponse;
    },
    refetchInterval: 10_000,
    staleTime: 5_000,
    placeholderData: keepPreviousData,
  });

  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState<string>("all");
  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set());
  const [openKey, setOpenKey] = useState<string | null>(null);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState<number>(DEFAULT_PAGE_SIZE);

  const filtered = useMemo(() => {
    return findings.filter((f) => {
      if (severity !== "all" && normalizeSeverity(f.severity) !== severity) return false;
      if (!query) return true;
      const q = query.toLowerCase();
      return (
        (f.title || "").toLowerCase().includes(q) ||
        (f.endpoint || "").toLowerCase().includes(q) ||
        (f.scan_target || "").toLowerCase().includes(q) ||
        (f.cve || "").toLowerCase().includes(q) ||
        (f.cwe_id || "").toLowerCase().includes(q) ||
        (f.owasp || "").toLowerCase().includes(q)
      );
    });
  }, [findings, query, severity]);

  // Reset to first page when filters or page size changes so we never
  // strand the user past the new last page. (Page-size changes from
  // the URL hydrator path also pass through here.)
  useEffect(() => {
    setPage(1);
  }, [query, severity, pageSize]);

  // Clamp current page when the underlying list shrinks (e.g. after a
  // delete). Without this, the slice below would silently render empty.
  const totalPages = Math.max(1, Math.ceil(filtered.length / Math.max(1, pageSize)));
  const safePage = Math.min(Math.max(1, page), totalPages);
  useEffect(() => {
    if (safePage !== page) setPage(safePage);
  }, [safePage, page]);

  const paged = useMemo(() => {
    const start = (safePage - 1) * pageSize;
    return filtered.slice(start, start + pageSize);
  }, [filtered, safePage, pageSize]);

  const visibleKeys = useMemo(() => paged.map((f) => `${f.scan_id}:${f.id}`), [paged]);
  const selectedVisibleCount = visibleKeys.filter((k) => selectedIds.has(k)).length;
  const allVisibleSelected = visibleKeys.length > 0 && selectedVisibleCount === visibleKeys.length;

  useEffect(() => {
    const allKeys = new Set(findings.map((f) => `${f.scan_id}:${f.id}`));
    setSelectedIds((current) => {
      const next = new Set([...current].filter((k) => allKeys.has(k)));
      return next.size === current.size ? current : next;
    });
  }, [findings]);

  function setSelected(key: string, checked: boolean) {
    setSelectedIds((current) => {
      const next = new Set(current);
      if (checked) next.add(key);
      else next.delete(key);
      return next;
    });
  }

  function selectAllVisible() {
    setSelectedIds((current) => {
      const next = new Set(current);
      for (const k of visibleKeys) next.add(k);
      return next;
    });
  }

  function clearSelection() {
    setSelectedIds(new Set());
  }

  async function deleteFindings(keys: string[]) {
    const unique = [...new Set(keys)].filter(Boolean);
    const items = unique
      .map((key) => {
        const [scanId, vulnId] = key.split(":");
        return { key, scanId, vulnId };
      })
      .filter((item) => item.scanId && item.vulnId);
    // A bulk delete that fails partway has still removed the findings before
    // the failure: unselect those and refresh, so a retry starts at the rest.
    // Refresh after any failure too: the finding may already be gone.
    const result = await remove(items);
    if (result === null) return;
    const deleted = new Set(result.map((item) => item.key));
    const failed = new Set(items.map((item) => item.key).filter((k) => !deleted.has(k)));
    setSelectedIds((current) => {
      const next = new Set(current);
      for (const k of unique) if (!failed.has(k)) next.delete(k);
      return next;
    });
    refreshAll();
  }

  // Manual refresh: invalidate the findings list plus the summary query so
  // the totals row and the list re-fetch in lockstep.
  function refreshAll() {
    qc.invalidateQueries({ queryKey: qk.findingsList });
    qc.invalidateQueries({ queryKey: qk.findingsSummary });
  }

  // Prefer the stable on-disk totals from /api/findings/summary. Fall
  // back to the in-page tally only on initial load before the summary
  // request resolves, so the totals row is never blank.
  const counts = useMemo<SeverityCounts>(() => {
    if (summary.data?.totals) return summary.data.totals;
    const out: SeverityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    findings.forEach((f) => {
      const sev = normalizeSeverity(f.severity);
      if (sev in out) out[sev as keyof SeverityCounts] += 1;
    });
    return out;
  }, [findings, summary.data]);

  const isRefreshing = summary.isFetching || findingsQuery.isFetching;

  const arrived = useArrivals(
    findings.map((f) => `${f.scan_id}:${f.id}`),
    !isLoading,
  );
  // The panel walks through everything that matches, not only this page.
  const openIndex = filtered.findIndex((f) => `${f.scan_id}:${f.id}` === openKey);
  const total = SEVERITIES.reduce((sum, s) => sum + (counts[s] ?? 0), 0);

  return (
    <div className="space-y-6">
      <PageHeader
        title={t("findings.title")}
        description={
          ids.length === 0
            ? t("findings.subtitleNone")
            : ids.length === 1
              ? t("findings.subtitleOne")
              : t("findings.subtitle", { n: ids.length })
        }
        actions={
          <>
            {summary.data?.as_of && (
              <span className="mr-1 text-[13px] text-muted-foreground">
                {t("findings.updated", { when: timeAgo(summary.data.as_of) })}
              </span>
            )}
            <Button size="sm" variant="outline" onClick={refreshAll} disabled={isRefreshing}>
              <RefreshCw aria-hidden="true" className={cn(isRefreshing && "animate-spin")} />
              {t("findings.refresh")}
            </Button>
          </>
        }
      />

      <div>
        <div className="mb-3 flex flex-col gap-2 xl:flex-row xl:items-center">
          <SearchField
            value={query}
            onChange={setQuery}
            placeholder={t("findings.search")}
            className="xl:max-w-sm"
          />
          <Segmented
            className="xl:ml-auto"
            label={t("findings.filter")}
            value={severity}
            onChange={setSeverity}
            options={[
              { value: "all", label: t("findings.all"), count: total },
              ...SEVERITIES.map((s) => ({
                value: s as string,
                label: (
                  <>
                    <span
                      aria-hidden="true"
                      className={cn("size-1.5 rounded-full", SEVERITY_SOLID[s])}
                    />
                    {t(`severity.${s}`)}
                  </>
                ),
                count: counts[s] ?? 0,
              })),
            ]}
          />
        </div>

        {findingsQuery.error && findings.length === 0 ? (
          <ErrorState
            title={t("findings.loadFailed")}
            description={
              findingsQuery.error instanceof Error
                ? findingsQuery.error.message
                : t("common.unknownError")
            }
            action={
              <Button size="sm" variant="outline" onClick={refreshAll}>
                {t("common.retry")}
              </Button>
            }
          />
        ) : isLoading && findings.length === 0 ? (
          <div className="rounded-xl border border-border bg-card">
            <RowsSkeleton rows={8} />
          </div>
        ) : filtered.length === 0 ? (
          findings.length === 0 ? (
            <EmptyState
              key="none"
              icon={<ShieldCheck />}
              title={t("findings.none")}
              description={t("findings.noneHint")}
            />
          ) : (
            <EmptyState
              key="filtered"
              icon={<SearchX />}
              title={t("findings.noMatch")}
              description={t("findings.noMatchHint")}
              action={
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => {
                    setQuery("");
                    setSeverity("all");
                  }}
                >
                  {t("scans.clearFilters")}
                </Button>
              }
            />
          )
        ) : (
          <>
            <div className="overflow-hidden rounded-xl border border-border bg-card">
              <label className="flex h-10 cursor-pointer items-center gap-3 border-b border-border px-4 text-[13px] text-muted-foreground sm:px-5">
                <Checkbox
                  checked={allVisibleSelected}
                  indeterminate={selectedVisibleCount > 0 && !allVisibleSelected}
                  onChange={(e) => (e.currentTarget.checked ? selectAllVisible() : clearSelection())}
                />
                {t("selection.all")}
              </label>
              <ul className="divide-y divide-border">
                {paged.map((f) => {
                  const key = `${f.scan_id}:${f.id}`;
                  return (
                    <FindingRow
                      key={key}
                      finding={f}
                      arrived={arrived(key)}
                      selected={selectedIds.has(key)}
                      onSelect={(checked) => setSelected(key, checked)}
                      onOpen={() => setOpenKey(key)}
                      aside={
                        <span className="min-w-0 truncate">
                          {f.scan_target}, {timeAgo(f.scan_started_at)}
                        </span>
                      }
                      menu={
                        <RowMenu label={t("selection.actions", { name: f.title })}>
                          <MenuItem asChild>
                            <Link to={`/scans/${f.scan_id}`}>
                              <ExternalLink aria-hidden="true" />
                              {t("finding.openScan")}
                            </Link>
                          </MenuItem>
                          <MenuSeparator />
                          <MenuItem
                            destructive
                            disabled={pending}
                            onSelect={() => void deleteFindings([key])}
                          >
                            <Trash2 aria-hidden="true" />
                            {t("finding.delete")}
                          </MenuItem>
                        </RowMenu>
                      }
                    />
                  );
                })}
              </ul>
              <Pagination
                totalItems={filtered.length}
                page={safePage}
                pageSize={pageSize}
                onPageChange={setPage}
                onPageSizeChange={(size) => {
                  if ((PAGE_SIZE_OPTIONS as readonly number[]).includes(size)) {
                    setPageSize(size);
                  }
                }}
              />
            </div>
            <SelectionBar count={selectedIds.size} onClear={clearSelection}>
              <Button
                size="sm"
                variant="destructive-ghost"
                disabled={pending}
                onClick={() => void deleteFindings([...selectedIds])}
              >
                <Trash2 aria-hidden="true" />
                {t("common.delete")}
              </Button>
            </SelectionBar>
          </>
        )}
      </div>

      <FindingSheet
        findings={filtered}
        index={openIndex === -1 ? null : openIndex}
        onIndexChange={(index) =>
          setOpenKey(index === null ? null : `${filtered[index].scan_id}:${filtered[index].id}`)
        }
        scanLink={(f) => `/scans/${f.scan_id}`}
      />
    </div>
  );
}
