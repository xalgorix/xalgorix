import { Link } from "react-router-dom";
import { useEffect, useMemo, useState } from "react";
import { Download, ExternalLink, FileText, SearchX, Trash2 } from "lucide-react";
import { toast } from "sonner";
import { AnimatedNumber } from "@/components/animated-number";
import { PageHeader, SearchField } from "@/components/page";
import { DEFAULT_PAGE_SIZE, Pagination } from "@/components/Pagination";
import { ScanStatusDot } from "@/components/scan-status-pill";
import { EmptyState, ErrorState, RowsSkeleton } from "@/components/states";
import { Button } from "@/components/ui/button";
import { confirmAction } from "@/components/ui/confirm";
import { MenuItem, MenuSeparator, RowMenu } from "@/components/ui/menu";
import { useDeleteScan, useScansList } from "@/api/queries";
import { compactNumber, timeAgo } from "@/lib/utils";
import { useI18n } from "@/i18n";

export default function ReportsPage() {
  const { t } = useI18n();
  const { data: scans, isLoading, error, refetch } = useScansList();
  const del = useDeleteScan();
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState<number>(DEFAULT_PAGE_SIZE);

  const list = useMemo(() => {
    const q = query.toLowerCase();
    return (scans ?? [])
      .filter((s) =>
        !q ? true : s.target.toLowerCase().includes(q) || s.id.toLowerCase().includes(q),
      )
      .sort((a, b) =>
        new Date(b.started_at).getTime() - new Date(a.started_at).getTime(),
      );
  }, [scans, query]);

  useEffect(() => {
    setPage(1);
  }, [query, pageSize]);
  const totalPages = Math.max(1, Math.ceil(list.length / pageSize));
  const safePage = Math.min(page, totalPages);
  const paged = list.slice((safePage - 1) * pageSize, safePage * pageSize);

  async function askToDelete(id: string) {
    const ok = await confirmAction({
      title: t("scans.deleteTitle"),
      description: t("scans.deleteBody"),
      action: t("common.delete"),
      destructive: true,
    });
    if (!ok) return;
    del.mutate(id, {
      onSuccess: () => toast.success(t("scans.deleted")),
      onError: (err) =>
        toast.error(t("common.deleteFailed"), {
          description: err instanceof Error ? err.message : undefined,
        }),
    });
  }

  return (
    <div className="space-y-6">
      <PageHeader title={t("reports.title")} description={t("reports.subtitle")} />

      <div>
        <SearchField
          value={query}
          onChange={setQuery}
          placeholder={t("reports.searchPlaceholder")}
          className="mb-3 sm:max-w-sm"
        />

        {error && !scans ? (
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
        ) : list.length === 0 ? (
          query ? (
            <EmptyState
              key="filtered"
              icon={<SearchX />}
              title={t("reports.noMatch")}
              description={t("reports.noMatchHint")}
            />
          ) : (
            <EmptyState
              key="none"
              icon={<FileText />}
              title={t("reports.emptyTitle")}
              description={t("reports.emptyDescription")}
            />
          )
        ) : (
          <div className="overflow-hidden rounded-xl border border-border bg-card">
            <ul className="divide-y divide-border">
              {paged.map((s) => (
                <li
                  key={s.id}
                  className="relative flex items-center gap-4 px-4 py-3 transition-colors duration-150 hover:bg-surface-hover sm:px-5"
                >
                  <div className="min-w-0 flex-1">
                    <Link
                      to={`/scans/${s.id}`}
                      className="block truncate text-sm font-medium after:absolute after:inset-0 focus-visible:outline-none focus-visible:after:outline-2 focus-visible:after:-outline-offset-2 focus-visible:after:outline-ring"
                    >
                      {s.target}
                    </Link>
                    <span className="mt-0.5 flex flex-wrap items-center gap-x-3 text-[13px] text-muted-foreground">
                      <span className="font-mono text-xs">{s.id.slice(0, 12)}</span>
                      <ScanStatusDot status={s.status} />
                      <span>{timeAgo(s.started_at)}</span>
                      <span className="sm:hidden">
                        {s.vuln_count ?? 0}{" "}
                        {s.vuln_count === 1 ? t("overview.findingWord") : t("common.findings")}
                      </span>
                    </span>
                  </div>
                  <span className="hidden w-28 text-right text-[13px] text-muted-foreground sm:block">
                    <AnimatedNumber value={s.vuln_count ?? 0} />{" "}
                    {s.vuln_count === 1 ? t("overview.findingWord") : t("common.findings")}
                  </span>
                  <span className="hidden w-28 text-right text-[13px] tabular-nums text-muted-foreground lg:block">
                    {compactNumber(s.total_tokens ?? 0)} {t("common.tokens")}
                  </span>
                  <span className="relative z-10 flex items-center gap-1 sm:-mr-2">
                    <Button asChild size="sm" variant="outline">
                      <a
                        href={`/api/report/${s.id}`}
                        target="_blank"
                        rel="noreferrer"
                        aria-label={t("reports.pdfOf", { name: s.target })}
                      >
                        <Download aria-hidden="true" />
                        PDF
                      </a>
                    </Button>
                    <RowMenu label={t("selection.actions", { name: s.target })}>
                      <MenuItem asChild>
                        <Link to={`/scans/${s.id}`}>
                          <ExternalLink aria-hidden="true" />
                          {t("scans.open")}
                        </Link>
                      </MenuItem>
                      <MenuSeparator />
                      <MenuItem
                        destructive
                        disabled={del.isPending}
                        onSelect={() => void askToDelete(s.id)}
                      >
                        <Trash2 aria-hidden="true" />
                        {t("scans.delete")}
                      </MenuItem>
                    </RowMenu>
                  </span>
                </li>
              ))}
            </ul>
            <Pagination
              totalItems={list.length}
              page={safePage}
              pageSize={pageSize}
              onPageChange={setPage}
              onPageSizeChange={setPageSize}
            />
          </div>
        )}
      </div>
    </div>
  );
}
