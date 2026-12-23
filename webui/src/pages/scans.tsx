import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { Download, ExternalLink, Plus, SearchX, Target, Trash2 } from "lucide-react";
import { toast } from "sonner";
import { AnimatedNumber } from "@/components/animated-number";
import { PageHeader, SearchField } from "@/components/page";
import { ScanStatusDot } from "@/components/scan-status-pill";
import { SelectionBar } from "@/components/selection-bar";
import { EmptyState, ErrorState, RowsSkeleton } from "@/components/states";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { confirmAction } from "@/components/ui/confirm";
import { MenuItem, MenuSeparator, RowMenu } from "@/components/ui/menu";
import { Segmented } from "@/components/ui/segmented";
import { DEFAULT_PAGE_SIZE, Pagination } from "@/components/Pagination";
import { useDeleteScan, useScansPage } from "@/api/queries";
import { useI18n } from "@/i18n";
import NewScanDialog from "@/components/new-scan-dialog";
import { cn, compactNumber, shortId, timeAgo } from "@/lib/utils";
import { useDebounced } from "@/lib/use-debounced";
import type { ScanListItem } from "@/types/api";

const STATUSES = ["running", "paused", "saved", "finished", "stopped", "failed"];

export default function ScansPage() {
  const { t } = useI18n();
  const [q, setQ] = useState("");
  const [status, setStatus] = useState<string>("all");
  const [newOpen, setNewOpen] = useState(false);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set());
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState<number>(DEFAULT_PAGE_SIZE);
  const debouncedQ = useDebounced(q, 300);

  // Reset to the first page whenever the filters change shape.
  useEffect(() => {
    setPage(1);
  }, [debouncedQ, status, pageSize]);

  const { data, isLoading, isPlaceholderData, error, refetch } = useScansPage({
    page,
    size: pageSize,
    q: debouncedQ,
    status,
  });
  const del = useDeleteScan();

  const scans = data?.items ?? [];
  const totalItems = data?.total ?? 0;

  // A delete can empty the page being shown: the server returns no rows for
  // it. Past page 1 the table and its pager stay on screen (not the empty
  // screens, which have no pager), and the page steps back to the last one
  // with rows. The pager must stay mounted meanwhile, even when the total
  // dropped to zero: it syncs ?page= in the URL, and a remount (for example
  // when a cached page 1 still has rows) would restore the old page from
  // there and loop. Page 1 then shows the empty screen if nothing is left.
  const lastPage = Math.max(1, Math.ceil(totalItems / Math.max(1, pageSize)));
  const pageEmptied = !!data && scans.length === 0 && page > 1;
  useEffect(() => {
    if (pageEmptied && !isPlaceholderData) setPage(Math.min(lastPage, page - 1));
  }, [pageEmptied, isPlaceholderData, lastPage, page]);

  const visibleIds = useMemo(() => scans.map((s) => s.id), [scans]);
  const selectedVisibleCount = visibleIds.filter((id) =>
    selectedIds.has(id),
  ).length;
  const allVisibleSelected =
    visibleIds.length > 0 && selectedVisibleCount === visibleIds.length;

  function setSelected(id: string, checked: boolean) {
    setSelectedIds((current) => {
      const next = new Set(current);
      if (checked) next.add(id);
      else next.delete(id);
      return next;
    });
  }

  const filtered = debouncedQ !== "" || status !== "all";

  function selectAllVisible() {
    setSelectedIds((current) => {
      const next = new Set(current);
      for (const id of visibleIds) next.add(id);
      return next;
    });
  }

  function clearSelection() {
    setSelectedIds(new Set());
  }

  async function deleteScans(ids: string[]) {
    const uniqueIds = [...new Set(ids)].filter(Boolean);
    if (!uniqueIds.length) return;
    const many = uniqueIds.length > 1;
    const ok = await confirmAction({
      title: many ? t("scans.deleteManyTitle", { n: uniqueIds.length }) : t("scans.deleteTitle"),
      description: many ? t("scans.deleteManyBody") : t("scans.deleteBody"),
      action: t("common.delete"),
      destructive: true,
    });
    if (!ok) return;
    try {
      for (const id of uniqueIds) {
        await del.mutateAsync(id);
        setSelected(id, false);
      }
      toast.success(
        many ? t("scans.deletedMany", { n: uniqueIds.length }) : t("scans.deleted"),
      );
    } catch (err) {
      toast.error(t("common.deleteFailed"), {
        description: err instanceof Error ? err.message : undefined,
      });
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader title={t("scans.title")} description={t("scans.subtitle")} />

      <div>
        <div className="mb-3 flex flex-col gap-2 lg:flex-row lg:items-center">
          <SearchField
            value={q}
            onChange={setQ}
            placeholder={t("scans.search")}
            className="lg:max-w-sm"
          />
          <Segmented
            className="lg:ml-auto"
            label={t("scans.filter")}
            value={status}
            onChange={setStatus}
            options={[
              { value: "all", label: t("scans.filterAll") },
              ...STATUSES.map((s) => ({ value: s, label: t(`status.${s}`) })),
            ]}
          />
        </div>

        {error ? (
          <ErrorState
            title={t("scans.loadFailed")}
            description={error instanceof Error ? error.message : t("common.unknownError")}
            action={
              <Button size="sm" variant="outline" onClick={() => refetch()}>
                {t("common.retry")}
              </Button>
            }
          />
        ) : isLoading ? (
          <div className="rounded-xl border border-border bg-card">
            <RowsSkeleton rows={8} />
          </div>
        ) : scans.length === 0 && totalItems === 0 && !pageEmptied ? (
          filtered ? (
            <EmptyState
              key="filtered"
              icon={<SearchX />}
              title={t("scans.noMatch")}
              description={t("scans.noMatchHint")}
              action={
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => {
                    setQ("");
                    setStatus("all");
                  }}
                >
                  {t("scans.clearFilters")}
                </Button>
              }
            />
          ) : (
            <EmptyState
              key="none"
              icon={<Target />}
              title={t("scans.none")}
              description={t("scans.noneHint")}
              action={
                <Button size="sm" onClick={() => setNewOpen(true)}>
                  <Plus aria-hidden="true" />
                  {t("topbar.newScan")}
                </Button>
              }
            />
          )
        ) : (
          <>
            <div className="@container overflow-hidden rounded-xl border border-border bg-card">
              <table
                // Old rows stay, dimmed, while the next page or filter loads.
                className={cn(
                  "w-full table-fixed text-sm transition-opacity duration-200",
                  isPlaceholderData && "opacity-50",
                )}
                aria-busy={isPlaceholderData}
              >
                <thead className="border-b border-border text-[13px] text-muted-foreground">
                  <tr className="h-10">
                    <th scope="col" className="w-12 pl-4 text-left sm:pl-5">
                      <Checkbox
                        checked={allVisibleSelected}
                        indeterminate={selectedVisibleCount > 0 && !allVisibleSelected}
                        onChange={(e) =>
                          e.currentTarget.checked ? selectAllVisible() : clearSelection()
                        }
                        aria-label={t("selection.all")}
                      />
                    </th>
                    <th scope="col" className="text-left font-normal">
                      {t("scans.col.target")}
                    </th>
                    <th scope="col" className="hidden w-32 text-left font-normal @xl:table-cell">
                      {t("scans.col.status")}
                    </th>
                    <th scope="col" className="w-20 text-right font-normal @xl:w-24">
                      {t("scans.col.findings")}
                    </th>
                    <th scope="col" className="hidden w-32 text-right font-normal @4xl:table-cell">
                      {t("scans.col.tokens")}
                    </th>
                    <th scope="col" className="hidden w-28 text-right font-normal @xl:table-cell">
                      {t("scans.col.started")}
                    </th>
                    <th scope="col" className="w-14">
                      <span className="sr-only">{t("scans.col.actions")}</span>
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {scans.map((s) => (
                    <ScanRow
                      key={s.id}
                      scan={s}
                      selected={selectedIds.has(s.id)}
                      deleting={del.isPending}
                      onSelect={(checked) => setSelected(s.id, checked)}
                      onDelete={() => void deleteScans([s.id])}
                    />
                  ))}
                </tbody>
              </table>
              <Pagination
                totalItems={totalItems}
                page={page}
                pageSize={pageSize}
                onPageChange={setPage}
                onPageSizeChange={setPageSize}
              />
            </div>
            <SelectionBar count={selectedIds.size} onClear={clearSelection}>
              <Button
                size="sm"
                variant="destructive-ghost"
                disabled={del.isPending}
                onClick={() => void deleteScans([...selectedIds])}
              >
                <Trash2 aria-hidden="true" />
                {t("common.delete")}
              </Button>
            </SelectionBar>
          </>
        )}
      </div>

      <NewScanDialog open={newOpen} onOpenChange={setNewOpen} />
    </div>
  );
}

function ScanRow({
  scan: s,
  selected,
  deleting,
  onSelect,
  onDelete,
}: {
  scan: ScanListItem;
  selected: boolean;
  deleting: boolean;
  onSelect: (checked: boolean) => void;
  onDelete: () => void;
}) {
  const { t } = useI18n();
  const scheme = s.target.match(/^https?:\/\//)?.[0] ?? "";
  const total = s.sub_scan_total ?? 0;
  const done = s.sub_scan_completed ?? 0;
  return (
    <tr
      data-selected={selected}
      className="relative transition-colors duration-150 hover:bg-surface-hover data-[selected=true]:bg-surface-hover"
    >
      <td className="py-3 pl-4 align-middle sm:pl-5">
        <Checkbox
          // Above the link that covers the row.
          className="z-10 grid"
          checked={selected}
          onChange={(e) => onSelect(e.currentTarget.checked)}
          aria-label={t("selection.row", { name: s.target })}
        />
      </td>
      <td className="py-3 pr-3 align-middle">
        <Link
          to={`/scans/${s.id}`}
          className="block truncate font-medium after:absolute after:inset-0 focus-visible:outline-none focus-visible:after:outline-2 focus-visible:after:-outline-offset-2 focus-visible:after:outline-ring"
        >
          {/* Room is short in a narrow list, and nearly every address starts the same. */}
          {scheme && <span className="@max-xl:sr-only">{scheme}</span>}
          {s.target.slice(scheme.length)}
        </Link>
        <span className="mt-0.5 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[13px] text-muted-foreground">
          <ScanStatusDot status={s.status} className="@xl:hidden" />
          <span className="@xl:hidden">{timeAgo(s.started_at)}</span>
          <span className="hidden font-mono text-xs @xl:inline">{shortId(s.id, 12)}</span>
          {!!s.total_tokens && (
            <span className="hidden tabular-nums @md:inline @4xl:hidden">
              {compactNumber(s.total_tokens)} {t("common.tokens")}
            </span>
          )}
          {total > 0 && (
            <span className="tabular-nums">
              {t("scans.subdomains", { done, total })}
              {!!s.sub_scan_running && (
                <span>
                  {", "}
                  {t("scans.subdomainsRunning", { n: s.sub_scan_running })}
                </span>
              )}
              <span className="hidden @xl:inline">
                {", "}
                {t("scans.subdomainsLeft", { n: s.sub_scan_remaining ?? 0 })}
              </span>
            </span>
          )}
        </span>
      </td>
      <td className="hidden py-3 align-middle @xl:table-cell">
        <ScanStatusDot status={s.status} />
      </td>
      <td className="py-3 text-right align-middle">
        <AnimatedNumber
          value={s.vuln_count ?? 0}
          className={cn(!s.vuln_count && "text-muted-foreground")}
        />
      </td>
      <td className="hidden py-3 text-right align-middle text-[13px] tabular-nums text-muted-foreground @4xl:table-cell">
        {s.total_tokens ? s.total_tokens.toLocaleString() : "–"}
      </td>
      <td className="hidden py-3 text-right align-middle text-[13px] tabular-nums text-muted-foreground @xl:table-cell">
        {timeAgo(s.started_at)}
      </td>
      <td className="py-3 pr-2 text-right align-middle sm:pr-3">
        <span className="relative z-10 inline-flex">
          <RowMenu label={t("selection.actions", { name: s.target })}>
            <MenuItem asChild>
              <Link to={`/scans/${s.id}`}>
                <ExternalLink aria-hidden="true" />
                {t("scans.open")}
              </Link>
            </MenuItem>
            <MenuItem asChild>
              <a href={`/api/report/${s.id}`} target="_blank" rel="noreferrer">
                <Download aria-hidden="true" />
                {t("scans.pdf")}
              </a>
            </MenuItem>
            <MenuSeparator />
            <MenuItem destructive disabled={deleting} onSelect={onDelete}>
              <Trash2 aria-hidden="true" />
              {t("scans.delete")}
            </MenuItem>
          </RowMenu>
        </span>
      </td>
    </tr>
  );
}
