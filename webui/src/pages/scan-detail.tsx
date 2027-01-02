import {
  useCallback,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { useNavigate, useParams } from "react-router-dom";
import {
  Ban,
  Bug,
  Check,
  ChevronRight,
  Download,
  Loader2,
  Minus,
  Network,
  Pause,
  Play,
  Send,
  Square,
  Trash2,
} from "lucide-react";
import { toast } from "sonner";
import { AnimatedNumber } from "@/components/animated-number";
import { CopyButton } from "@/components/copy-button";
import { FindingRow } from "@/components/finding-row";
import { FindingSheet } from "@/components/finding-sheet";
import { LiveFeed, type FeedFilter } from "@/components/live-feed";
import { PageHeader, Panel, StatGrid } from "@/components/page";
import { DEFAULT_PAGE_SIZE, Pagination } from "@/components/Pagination";
import { PhaseProgress, PHASES, phaseVisual, type PhaseStatus } from "@/components/phase-progress";
import { ScanStatusDot, ScanStatusPill } from "@/components/scan-status-pill";
import { SelectionBar } from "@/components/selection-bar";
import { SeverityMix } from "@/components/severity-mix";
import { EmptyState, ErrorState } from "@/components/states";
import { TokenUsageTab } from "@/components/token-usage";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { confirmAction } from "@/components/ui/confirm";
import { MenuItem, RowMenu } from "@/components/ui/menu";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { useFindingDelete } from "@/components/use-finding-delete";
import {
  useDeleteScan,
  usePauseInstance,
  useResumeInstance,
  useScan,
  useStartSavedInstance,
  useStopInstance,
} from "@/api/queries";
import { api } from "@/api/client";
import { useI18n } from "@/i18n";
import {
  filterEventsForInstance,
  mergeFeedEvents,
  toFeedEvent,
  useWSStore,
  type FeedEvent,
} from "@/store/ws";
import { isImeComposing } from "@/lib/keyboard";
import { useArrivals } from "@/lib/motion";
import {
  cn,
  compactNumber,
  formatDuration,
  neverRan,
  formatTime,
  normalizeSeverity,
  severityRank,
  shortId,
  timeAgo,
  type Severity,
} from "@/lib/utils";
import type { ScanRecord, SubScanSummary, VulnSummary, WSEvent } from "@/types/api";

export default function ScanDetailPage() {
  const { t } = useI18n();
  const navigate = useNavigate();
  const { scanId } = useParams<{ scanId: string }>();
  const id = scanId ?? "";
  const { data: scan, isLoading, isFetching, error, refetch } = useScan(id);

  // The app shell leaves the title of this route to the page (see app-shell.tsx).
  const pageTitle = `${scan?.target || t("nav.scans")} | Xalgorix`;
  useEffect(() => {
    document.title = pageTitle;
  }, [pageTitle]);

  const stop = useStopInstance();
  const pause = usePauseInstance();
  const resume = useResumeInstance();
  const start = useStartSavedInstance();
  const del = useDeleteScan();
  const subscribe = useWSStore((s) => s.subscribe);
  const unsubscribe = useWSStore((s) => s.unsubscribe);
  const liveEvents = useWSStore((s) => s.events);
  const subscriptionId = scan?.instance_id || scan?.id || id;

  // Lazy-paged older events. The detail response only carries a tail of the
  // event log (scan.events_truncated); these are the earlier events fetched on
  // demand via api.scanEvents, held in ascending order starting at
  // `earliestLoaded`.
  const [olderEvents, setOlderEvents] = useState<WSEvent[]>([]);
  const [earliestLoaded, setEarliestLoaded] = useState<number | null>(null);
  const [loadingOlder, setLoadingOlder] = useState(false);

  useEffect(() => {
    if (!subscriptionId) return;
    subscribe(subscriptionId);
    return () => unsubscribe();
  }, [subscriptionId, subscribe, unsubscribe]);

  // Reset paged events whenever we navigate to a different scan.
  useEffect(() => {
    setOlderEvents([]);
    setEarliestLoaded(null);
    setLoadingOlder(false);
  }, [id]);

  const loadEarlierEvents = useCallback(async () => {
    if (!scan) return;
    const inlineCount = (scan.events ?? []).length;
    const total = scan.events_total ?? inlineCount;
    const tailStart = Math.max(0, total - inlineCount);
    const base = earliestLoaded ?? tailStart;
    if (base <= 0 || loadingOlder) return;
    const pageSize = 300;
    const offset = Math.max(0, base - pageSize);
    const limit = base - offset;
    setLoadingOlder(true);
    try {
      const page = await api.scanEvents(scan.id, offset, limit);
      setOlderEvents((prev) => [...(page.events ?? []), ...prev]);
      setEarliestLoaded(offset);
    } catch {
      /* surfaced via the disabled state resetting; user can retry */
    } finally {
      setLoadingOlder(false);
    }
  }, [scan, earliestLoaded, loadingOlder]);

  if (error)
    return (
      <ErrorState
        title={t("scanDetail.loadFailed")}
        description={error instanceof Error ? error.message : t("common.unknownError")}
        action={
          <Button size="sm" variant="outline" onClick={() => refetch()}>
            {t("common.retry")}
          </Button>
        }
      />
    );
  if (isLoading) return <ScanDetailSkeleton />;
  if (!scan)
    return (
      <EmptyState
        icon={<Loader2 className="animate-spin" />}
        title={t("scanDetail.starting")}
        description={isFetching ? t("scanDetail.startingWaiting") : t("scanDetail.startingHint")}
        action={
          <Button size="sm" variant="outline" onClick={() => refetch()}>
            {t("common.retry")}
          </Button>
        }
      />
    );

  const status = (scan.status || "").toLowerCase();
  const canPause = status === "running";
  const canResume = status === "paused";
  const canStop =
    status === "running" || status === "pending" || status === "paused";
  const canStart =
    status === "saved" ||
    status === "stopped" ||
    status === "failed" ||
    status === "finished";

  // Combine persisted events from the scan record with the live websocket
  // feed for this instance, deduped by content. `olderEvents` are the
  // lazily-paged earlier events; concatenated with the inline tail they form a
  // contiguous run whose first global index is `effectiveEarliest`.
  const eventInstanceId = scan.instance_id || scan.id || id;
  const wsForScan = filterEventsForInstance(liveEvents, eventInstanceId);
  const inlineEvents = scan.events ?? [];
  const eventsTotal = scan.events_total ?? inlineEvents.length;
  const tailStart = Math.max(0, eventsTotal - inlineEvents.length);
  const effectiveEarliest = earliestLoaded ?? tailStart;
  const persistedCombined = [...olderEvents, ...inlineEvents];
  const persistedAsFeed: FeedEvent[] = persistedCombined.map((e, i) =>
    toFeedEvent(e, `scan:${eventInstanceId}`, effectiveEarliest + i),
  );
  const mergedEvents = mergeFeedEvents(persistedAsFeed, wsForScan);

  // Older-event paging is only offered for terminal scans: a live scan's tail
  // updates every poll and streams via WS, so mixing in backward paging would
  // race. `remainingOlder` drives the "Load earlier" affordance.
  const isLiveScan =
    status === "running" || status === "pending" || status === "paused";
  const canLoadEarlier =
    !isLiveScan && !!scan.events_truncated && effectiveEarliest > 0;
  const remainingOlder = effectiveEarliest;

  // Instance-action endpoints key off the instance id, which for wildcard scans
  // differs from the scan record id (scan.id).
  const actionId = scan.instance_id || scan.id;
  const settled = {
    onSuccess: () => void refetch(),
    onError: (err: unknown) =>
      toast.error(t("scanDetail.actionFailed"), {
        description: err instanceof Error ? err.message : undefined,
      }),
  };

  async function askToStop() {
    const ok = await confirmAction({
      title: t("scanDetail.stopTitle"),
      description: t("scanDetail.stopBody"),
      action: t("scanDetail.stop"),
      destructive: true,
    });
    if (ok) stop.mutate(actionId, settled);
  }

  async function askToDelete(scanRecordId: string) {
    const ok = await confirmAction({
      title: t("scans.deleteTitle"),
      description: t("scans.deleteBody"),
      action: t("common.delete"),
      destructive: true,
    });
    if (!ok) return;
    del.mutate(scanRecordId, {
      onSuccess: () => {
        toast.success(t("scans.deleted"));
        navigate("/scans", { replace: true });
      },
      onError: settled.onError,
    });
  }

  const vulns = scan.vulns ?? [];
  const serious = vulns.filter((v) => severityRank(v.severity) >= severityRank("high")).length;
  const waiting = neverRan(scan);

  return (
    <div className="space-y-6">
      <PageHeader
        mono
        back={{ to: "/scans", label: t("scanDetail.back") }}
        title={scan.target}
        titleAction={<CopyButton value={scan.target} name={t("scanDetail.copyTarget")} />}
        meta={
          <>
            <ScanStatusPill status={scan.status} />
            <span>
              {t(waiting ? "scanDetail.saved" : "scanDetail.started", {
                when: timeAgo(scan.started_at),
              })}
            </span>
            {scan.scan_mode && <span>{scanModeLabel(t, scan.scan_mode)}</span>}
            <span className="-my-1 inline-flex items-center gap-0.5">
              <span className="font-mono text-xs" title={scan.id}>
                {shortId(scan.id, 12)}
              </span>
              <CopyButton value={scan.id} name={t("scanDetail.copyId")} />
            </span>
          </>
        }
        actions={
          <>
            {canStart && (
              <Button
                size="sm"
                variant="outline"
                onClick={() =>
                  start.mutate(actionId, {
                    onSuccess: (res) => {
                      if (res.instance_id) navigate(`/scans/${res.instance_id}`);
                      else void refetch();
                    },
                    onError: settled.onError,
                  })
                }
                disabled={start.isPending}
              >
                <Play aria-hidden="true" />
                {t(status === "saved" ? "scanDetail.start" : "scanDetail.runAgain")}
              </Button>
            )}
            {canPause && (
              <Button
                size="sm"
                variant="outline"
                onClick={() => pause.mutate(actionId, settled)}
                disabled={pause.isPending}
              >
                <Pause aria-hidden="true" />
                {t("scanDetail.pause")}
              </Button>
            )}
            {canResume && (
              <Button
                size="sm"
                onClick={() => resume.mutate(actionId, settled)}
                disabled={resume.isPending}
              >
                <Play aria-hidden="true" />
                {t("scanDetail.resume")}
              </Button>
            )}
            {canStop && (
              <Button
                size="sm"
                variant="destructive-outline"
                onClick={() => void askToStop()}
                disabled={stop.isPending}
              >
                <Square aria-hidden="true" />
                {t("scanDetail.stop")}
              </Button>
            )}
            <Button size="sm" variant="outline" asChild>
              <a href={api.reportUrl(scan.id)} target="_blank" rel="noreferrer">
                <Download aria-hidden="true" />
                {t("scanDetail.report")}
              </a>
            </Button>
            <RowMenu label={t("scanDetail.more")}>
              <MenuItem
                destructive
                disabled={del.isPending}
                onSelect={() => void askToDelete(scan.id)}
              >
                <Trash2 aria-hidden="true" />
                {t("scans.delete")}
              </MenuItem>
            </RowMenu>
          </>
        }
      />

      <StatGrid
        className="sm:grid-cols-4"
        items={[
          {
            label: t("nav.findings"),
            value: vulns.length,
            hint: serious > 0 ? t("scanDetail.stat.serious", { n: serious }) : undefined,
          },
          {
            label: t("scanDetail.stat.duration"),
            value: waiting ? "–" : formatDuration(scan.started_at, scan.finished_at),
            live: status === "running",
          },
          {
            label: t("scanDetail.stat.toolCalls"),
            value: scan.tool_calls ?? 0,
            hint: scan.iterations
              ? t("scanDetail.stat.steps", { n: scan.iterations.toLocaleString() })
              : undefined,
          },
          { label: t("scans.col.tokens"), value: compactNumber(scan.total_tokens ?? 0) },
        ]}
      />

      <div className="grid items-start gap-6 lg:grid-cols-3">
        <PhasePanel scan={scan} className="lg:col-span-2" />
        <div className="space-y-6">
          <Panel title={t("scanDetail.riskOverview")} bodyClassName="p-4 sm:p-5">
            <SeverityMix counts={countSeverities(vulns)} />
          </Panel>
          {!!scan.sub_scan_total && (
            <Panel title={t("scanDetail.wildcardCoverage")} bodyClassName="p-4 sm:p-5">
              <SubdomainMix
                done={scan.sub_scan_completed ?? 0}
                running={scan.sub_scan_running ?? 0}
                left={scan.sub_scan_remaining ?? 0}
                total={scan.sub_scan_total}
              />
            </Panel>
          )}
        </div>
      </div>

      <Tabs defaultValue="findings">
        <TabsList>
          <TabsTrigger value="findings">
            {t("scanDetail.tab.findings")}
            <TabCount value={vulns.length} />
          </TabsTrigger>
          <TabsTrigger value="events">{t("scanDetail.tab.events")}</TabsTrigger>
          {!!scan.sub_scan_total && (
            <TabsTrigger value="subdomains">
              {t("scanDetail.tab.subdomains")}
              <TabCount value={scan.sub_scan_total} />
            </TabsTrigger>
          )}
          <TabsTrigger value="tokens">{t("scanDetail.tab.tokens")}</TabsTrigger>
          <TabsTrigger value="config">{t("scanDetail.tab.config")}</TabsTrigger>
        </TabsList>

        <TabsContent value="findings">
          <FindingsTab
            vulns={vulns}
            scanId={scan.id}
            state={waiting ? "waiting" : isLiveScan ? "live" : "ended"}
          />
        </TabsContent>
        <TabsContent value="events">
          <EventsTab
            events={mergedEvents}
            scanId={scan.id}
            instanceId={eventInstanceId}
            status={status}
            target={scan.target}
            canLoadEarlier={canLoadEarlier}
            remainingOlder={remainingOlder}
            loadingOlder={loadingOlder}
            onLoadEarlier={loadEarlierEvents}
          />
        </TabsContent>
        {!!scan.sub_scan_total && (
          <TabsContent value="subdomains">
            <SubdomainsTab subScans={scan.sub_scans ?? []} />
          </TabsContent>
        )}
        <TabsContent value="tokens">
          <TokenUsageTab scanId={scan.id} running={status === "running" || status === "paused"} />
        </TabsContent>
        <TabsContent value="config">
          <ConfigTab scan={scan} />
        </TabsContent>
      </Tabs>
    </div>
  );
}

function scanModeLabel(t: (key: string) => string, mode: string): string {
  return ["single", "wildcard", "dast"].includes(mode) ? t(`scanMode.${mode}`) : mode;
}

function countSeverities(vulns: VulnSummary[]): Record<Severity, number> {
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const v of vulns) counts[normalizeSeverity(v.severity)] += 1;
  return counts;
}

function TabCount({ value }: { value: number }) {
  return (
    <AnimatedNumber
      value={value}
      className="rounded-full bg-tint-neutral px-1.5 py-px text-xs text-muted-foreground"
    />
  );
}

function PhasePanel({ scan, className }: { scan: ScanRecord; className?: string }) {
  const { t } = useI18n();
  const running = scan.status === "running";
  // Open while there is something to follow. It takes a whole screen on a
  // phone, so it starts closed there.
  const [open] = useState(() => running && window.matchMedia("(min-width: 1024px)").matches);
  const selected = scan.phases?.length ? new Set(scan.phases) : null;
  const current = neverRan(scan)
    ? undefined
    : PHASES.find((p) => p.id === scan.current_phase);
  const label = current
    ? t(running ? "scanDetail.phaseNow" : "scanDetail.phaseLast", {
        n: current.id,
        total: PHASES.length,
        name: current.name,
      })
    : t("scanDetail.phaseNone");

  return (
    <Panel title={t("scanDetail.phaseProgress")} className={className}>
      <div className="px-4 pb-4 pt-4 sm:px-5">
        <p key={label} className="motion-swap mb-3 text-sm">
          {label}
        </p>
        <PhaseProgress
          current={current?.id}
          selected={scan.phases}
          status={scan.status}
          phaseStatus={scan.phase_status}
          worked={scan.phases_worked}
        />
      </div>
      <details data-motion open={open} className="group border-t border-border">
        <summary className="flex cursor-pointer list-none items-center gap-2 px-4 py-3 text-[13px] text-muted-foreground transition-colors hover:text-foreground focus-visible:-outline-offset-2 sm:px-5 [&::-webkit-details-marker]:hidden">
          <ChevronRight
            aria-hidden="true"
            className="size-3.5 transition-transform duration-200 ease-enter group-open:rotate-90"
          />
          {t("scanDetail.phaseAll", { total: PHASES.length })}
        </summary>
        <ol className="gap-x-8 px-4 pb-4 text-[13px] sm:columns-2 sm:px-5">
          {PHASES.map((p) => {
            const status: PhaseStatus =
              selected && !selected.has(p.id)
                ? "not_selected"
                : phaseVisual(p.id, {
                    current: current?.id,
                    isRunning: running,
                    phaseStatus: scan.phase_status,
                    worked: scan.phases_worked,
                  }).status;
            return <PhaseRow key={p.id} id={p.id} name={p.name} status={status} />;
          })}
        </ol>
      </details>
    </Panel>
  );
}

function PhaseRow({ id, name, status }: { id: number; name: string; status: PhaseStatus }) {
  const { t } = useI18n();
  const quiet = status === "pending" || status === "not_selected" || status === "not_applicable";
  return (
    <li className="flex h-7 break-inside-avoid items-center gap-2.5">
      <PhaseIcon key={status} status={status} />
      <span className="w-4 shrink-0 text-right font-mono text-xs tabular-nums text-muted-foreground">
        {id}
      </span>
      <span
        className={cn("min-w-0 flex-1 truncate", quiet && "text-muted-foreground")}
        title={name}
      >
        {name}
      </span>
      <span
        className={cn(
          "shrink-0 text-xs",
          status === "active" && "text-ink-run",
          status === "blocked" && "text-ink-critical",
          (status === "not_selected" || status === "not_applicable") && "text-muted-foreground",
          (status === "completed" || status === "pending") && "sr-only",
        )}
      >
        {t(`phase.status.${status}`)}
      </span>
    </li>
  );
}

function PhaseIcon({ status }: { status: PhaseStatus }) {
  const box = "grid size-3.5 shrink-0 place-items-center [&_svg]:size-3.5";
  switch (status) {
    case "completed":
      return (
        <span aria-hidden="true" className={cn(box, "motion-appear text-ink-ok")}>
          <Check strokeWidth={2.25} />
        </span>
      );
    case "active":
      return (
        <span aria-hidden="true" className={cn(box, "motion-appear")}>
          <span className="motion-breathe size-1.5 rounded-full bg-status-run" />
        </span>
      );
    case "blocked":
      return (
        <span aria-hidden="true" className={cn(box, "motion-appear text-ink-critical")}>
          <Ban />
        </span>
      );
    case "pending":
      return (
        <span aria-hidden="true" className={box}>
          <span className="size-2 rounded-full border border-border-strong" />
        </span>
      );
    default:
      return (
        <span aria-hidden="true" className={cn(box, "text-muted-foreground")}>
          <Minus />
        </span>
      );
  }
}

function SubdomainMix({
  done,
  running,
  left,
  total,
}: {
  done: number;
  running: number;
  left: number;
  total: number;
}) {
  const { t } = useI18n();
  const parts = [
    { label: t("scanDetail.sub.done"), value: done, color: "bg-status-ok" },
    { label: t("scanDetail.sub.running"), value: running, color: "bg-status-run" },
    { label: t("scanDetail.sub.left"), value: left, color: "bg-surface-selected" },
  ];
  return (
    <>
      <div aria-hidden="true" className="flex h-2 gap-0.5 overflow-hidden rounded-full">
        {parts.map((p) => (
          <span
            key={p.label}
            className={cn(
              "transition-[flex-grow] duration-500 ease-enter",
              p.color,
              p.value > 0 && "min-w-1",
            )}
            style={{ flexGrow: p.value, flexBasis: 0 }}
          />
        ))}
      </div>
      <dl className="mt-3 grid grid-cols-2 gap-x-6 gap-y-1.5 text-[13px]">
        {[...parts, { label: t("scanDetail.sub.total"), value: total, color: "" }].map((p) => (
          <div key={p.label} className="flex items-center gap-2">
            <span
              aria-hidden="true"
              className={cn(
                "size-1.5 rounded-full",
                p.color === "bg-surface-selected" ? "bg-border-strong" : p.color,
              )}
            />
            <dt className="flex-1 text-muted-foreground">{p.label}</dt>
            <dd>
              <AnimatedNumber value={p.value} />
            </dd>
          </div>
        ))}
      </dl>
    </>
  );
}

function SubdomainsTab({ subScans }: { subScans: SubScanSummary[] }) {
  const { t } = useI18n();
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState<number>(DEFAULT_PAGE_SIZE);

  const total = subScans.length;
  // Clamp the current page when the list shrinks/grows (it grows live during a
  // wildcard scan) so we never strand the user on an empty page.
  const totalPages = Math.max(1, Math.ceil(total / Math.max(1, pageSize)));
  const safePage = Math.min(Math.max(1, page), totalPages);
  useEffect(() => {
    if (safePage !== page) setPage(safePage);
  }, [safePage, page]);

  const paged = useMemo(() => {
    const start = (safePage - 1) * pageSize;
    return subScans.slice(start, start + pageSize);
  }, [subScans, safePage, pageSize]);

  if (subScans.length === 0) {
    return (
      <EmptyState
        icon={<Network />}
        title={t("scanDetail.sub.none")}
        description={t("scanDetail.sub.noneHint")}
      />
    );
  }

  return (
    <div className="overflow-hidden rounded-xl border border-border bg-card">
      <table className="w-full table-fixed text-sm">
        <thead className="border-b border-border text-[13px] text-muted-foreground">
          <tr className="h-10">
            <th scope="col" className="pl-4 text-left font-normal sm:pl-5">
              {t("scanDetail.sub.name")}
            </th>
            <th scope="col" className="w-28 text-left font-normal sm:w-32">
              {t("scans.col.status")}
            </th>
            <th scope="col" className="w-20 pr-4 text-right font-normal sm:w-24 sm:pr-0">
              {t("scans.col.findings")}
            </th>
            <th scope="col" className="hidden w-32 text-right font-normal lg:table-cell">
              {t("scans.col.tokens")}
            </th>
            <th scope="col" className="hidden w-32 pr-5 text-right font-normal sm:table-cell">
              {t("scans.col.started")}
            </th>
          </tr>
        </thead>
        <tbody className="divide-y divide-border">
          {paged.map((sub) => (
            <tr key={sub.id || sub.target}>
              <td className="py-3 pl-4 pr-3 sm:pl-5">
                <div className="truncate font-medium" title={sub.target}>
                  {sub.target}
                </div>
                {sub.id && (
                  <div className="mt-0.5 truncate font-mono text-xs text-muted-foreground">
                    {sub.id}
                  </div>
                )}
                {/* Listed as finished, yet never scanned: say so. */}
                {!sub.id && sub.stop_reason === "target_unreachable" && (
                  <div className="mt-0.5 text-[13px] text-muted-foreground">
                    {t(
                      sub.status === "pending" || sub.status === "running"
                        ? "scanDetail.sub.retryLater"
                        : "scanDetail.sub.noAnswer",
                    )}
                  </div>
                )}
                {/* The columns that do not fit a narrow list. */}
                <div className="mt-0.5 flex flex-wrap gap-x-3 text-[13px] text-muted-foreground lg:hidden">
                  {sub.started_at && <span className="sm:hidden">{timeAgo(sub.started_at)}</span>}
                  {!!sub.total_tokens && (
                    <span className="tabular-nums">
                      {compactNumber(sub.total_tokens)} {t("common.tokens")}
                    </span>
                  )}
                </div>
              </td>
              <td className="py-3">
                <ScanStatusDot status={sub.status} />
              </td>
              <td className="py-3 pr-4 text-right sm:pr-0">
                <AnimatedNumber
                  value={sub.vuln_count ?? 0}
                  className={cn(!sub.vuln_count && "text-muted-foreground")}
                />
              </td>
              <td className="hidden py-3 text-right text-[13px] tabular-nums text-muted-foreground lg:table-cell">
                {sub.total_tokens ? sub.total_tokens.toLocaleString() : "–"}
              </td>
              <td className="hidden py-3 pr-5 text-right text-[13px] tabular-nums text-muted-foreground sm:table-cell">
                {sub.started_at ? timeAgo(sub.started_at) : "–"}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <Pagination
        totalItems={total}
        page={safePage}
        pageSize={pageSize}
        onPageChange={setPage}
        onPageSizeChange={setPageSize}
      />
    </div>
  );
}

function findingKey(scanId: string, finding: VulnSummary): string {
  // source_scan_id disambiguates IDs reused by wildcard child scans. The
  // displayed scan is the safe fallback for responses from older records.
  return JSON.stringify([finding.source_scan_id || scanId, finding.id]);
}

function findingSourceScanId(scanId: string, finding: VulnSummary): string {
  return finding.source_scan_id || scanId;
}

function FindingsTab({
  vulns,
  scanId,
  state,
}: {
  vulns: VulnSummary[];
  scanId: string;
  /** Whether more findings can still arrive. */
  state: "waiting" | "live" | "ended";
}) {
  const { t } = useI18n();
  const { remove, pending } = useFindingDelete();
  const [openKey, setOpenKey] = useState<string | null>(null);
  const [selectedKeys, setSelectedKeys] = useState<Set<string>>(() => new Set());
  const sorted = useMemo(
    () =>
      [...vulns].sort(
        (a, b) => severityRank(b.severity) - severityRank(a.severity),
      ),
    [vulns],
  );
  const findingsByKey = useMemo(
    () => new Map(sorted.map((finding) => [findingKey(scanId, finding), finding])),
    [scanId, sorted],
  );

  const allSelected = sorted.length > 0 && selectedKeys.size === sorted.length;

  useEffect(() => {
    const allKeys = new Set(sorted.map((finding) => findingKey(scanId, finding)));
    setSelectedKeys((current) => {
      const next = new Set([...current].filter((key) => allKeys.has(key)));
      return next.size === current.size ? current : next;
    });
  }, [scanId, sorted]);

  function toggleSelect(key: string, checked: boolean) {
    setSelectedKeys((current) => {
      const next = new Set(current);
      if (checked) next.add(key);
      else next.delete(key);
      return next;
    });
  }

  function selectAll() {
    setSelectedKeys(new Set(sorted.map((finding) => findingKey(scanId, finding))));
  }
  function clearSelection() {
    setSelectedKeys(new Set());
  }

  const arrived = useArrivals(sorted.map((finding) => findingKey(scanId, finding)));

  async function deleteVulns(keys: string[]) {
    const unique = new Map<string, { scanId: string; vulnId: string }>();
    const itemOf = new Map<string, string>(); // selection key -> unique key
    for (const key of keys) {
      const finding = findingsByKey.get(key);
      if (!finding) continue;
      const sourceScanId = findingSourceScanId(scanId, finding);
      const id = JSON.stringify([sourceScanId, finding.id]);
      unique.set(id, { scanId: sourceScanId, vulnId: finding.id });
      itemOf.set(key, id);
    }
    // A bulk delete that fails partway has still removed the findings before
    // the failure: unselect those and keep the rest selected for a retry.
    const deleted = new Set((await remove([...unique.values()])) ?? []);
    if (!deleted.size) return;
    setSelectedKeys((current) => {
      const next = new Set(current);
      for (const key of keys) {
        const id = itemOf.get(key);
        const item = id === undefined ? undefined : unique.get(id);
        if (!item || deleted.has(item)) next.delete(key);
      }
      return next;
    });
  }

  if (sorted.length === 0)
    return (
      <EmptyState
        icon={<Bug />}
        title={t(state === "ended" ? "scanDetail.noFindingsEnded" : "scanDetail.noFindings")}
        description={t(
          {
            waiting: "scanDetail.notStarted",
            live: "scanDetail.noFindingsRunning",
            ended: "scanDetail.noFindingsDone",
          }[state],
        )}
      />
    );

  const openIndex = sorted.findIndex((finding) => findingKey(scanId, finding) === openKey);

  return (
    <>
      <div className="overflow-hidden rounded-xl border border-border bg-card">
        <label className="flex h-10 cursor-pointer items-center gap-3 border-b border-border px-4 text-[13px] text-muted-foreground sm:px-5">
          <Checkbox
            checked={allSelected}
            indeterminate={selectedKeys.size > 0 && !allSelected}
            onChange={(e) => (e.currentTarget.checked ? selectAll() : clearSelection())}
          />
          {t("finding.selectAll")}
        </label>
        <ul className="divide-y divide-border">
          {sorted.map((finding) => {
            const key = findingKey(scanId, finding);
            return (
              <FindingRow
                key={key}
                finding={finding}
                arrived={arrived(key)}
                selected={selectedKeys.has(key)}
                onSelect={(checked) => toggleSelect(key, checked)}
                onOpen={() => setOpenKey(key)}
                menu={
                  <RowMenu label={t("selection.actions", { name: finding.title })}>
                    <MenuItem
                      destructive
                      disabled={pending}
                      onSelect={() => void deleteVulns([key])}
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
      </div>
      <SelectionBar count={selectedKeys.size} onClear={clearSelection}>
        <Button
          size="sm"
          variant="destructive-ghost"
          disabled={pending}
          onClick={() => void deleteVulns([...selectedKeys])}
        >
          <Trash2 aria-hidden="true" />
          {t("common.delete")}
        </Button>
      </SelectionBar>
      <FindingSheet
        findings={sorted}
        index={openIndex === -1 ? null : openIndex}
        onIndexChange={(index) =>
          setOpenKey(index === null ? null : findingKey(scanId, sorted[index]))
        }
      />
    </>
  );
}

function EventsTab({
  events,
  scanId,
  instanceId,
  status,
  target,
  canLoadEarlier,
  remainingOlder,
  loadingOlder,
  onLoadEarlier,
}: {
  events: FeedEvent[];
  scanId: string;
  instanceId: string;
  status: string;
  target: string;
  canLoadEarlier: boolean;
  remainingOlder: number;
  loadingOlder: boolean;
  onLoadEarlier: () => void;
}) {
  const { t } = useI18n();
  const [filter, setFilter] = useState<FeedFilter>("all");
  return (
    <div className="space-y-4">
      {status === "running" && <ScanGuidanceComposer instanceId={instanceId} />}
      {canLoadEarlier && (
        <div className="flex justify-center">
          <Button variant="outline" size="sm" onClick={onLoadEarlier} disabled={loadingOlder}>
            {loadingOlder && <Loader2 className="animate-spin" aria-hidden="true" />}
            {loadingOlder
              ? t("scanDetail.events.loading")
              : t("scanDetail.events.earlier", { n: remainingOlder.toLocaleString() })}
          </Button>
        </div>
      )}
      <LiveFeed
        events={events}
        filter={filter}
        onFilterChange={setFilter}
        exportFilePrefix={`xalgorix-${target || scanId}-events`}
        exportScope={scanId}
      />
    </div>
  );
}

const GUIDANCE_SUGGESTIONS = ["s1", "s2", "s3", "s4"];

function ScanGuidanceComposer({ instanceId }: { instanceId: string }) {
  const { t } = useI18n();
  const [message, setMessage] = useState("");
  const [sending, setSending] = useState(false);
  const [feedback, setFeedback] = useState<{
    kind: "success" | "error";
    text: string;
  } | null>(null);

  const trimmed = message.trim();

  async function sendGuidance() {
    if (!trimmed || sending) return;
    setSending(true);
    setFeedback(null);
    try {
      const result = await api.chat(trimmed, instanceId);
      setMessage("");
      setFeedback({
        kind: "success",
        text: result.response || t("scanDetail.guide.sent"),
      });
    } catch (err) {
      setFeedback({
        kind: "error",
        text: err instanceof Error ? err.message : t("scanDetail.guide.failed"),
      });
    } finally {
      setSending(false);
    }
  }

  return (
    <Panel
      title={t("scanDetail.guideScan")}
      description={t("scanDetail.guideHint")}
      bodyClassName="p-4 sm:p-5"
    >
      {/* The border is around the text and the button, so both read as one field. */}
      <div className="field flex items-end gap-2 p-1.5 focus-within:border-ring focus-within:shadow-[0_0_0_3px_color-mix(in_oklab,var(--ring)_22%,transparent)]">
        <Textarea
          value={message}
          onChange={(event) => {
            setMessage(event.target.value);
            setFeedback(null);
          }}
          onKeyDown={(event) => {
            if (event.key === "Enter" && !event.shiftKey && !isImeComposing(event)) {
              event.preventDefault();
              void sendGuidance();
            }
          }}
          placeholder={t("scanDetail.guide.placeholder")}
          aria-label={t("scanDetail.guide.label")}
          rows={1}
          maxLength={4000}
          disabled={sending}
          className="field-sizing-content max-h-48 min-h-8 flex-1 resize-none border-0 bg-transparent px-2 py-1.5 leading-5 focus-visible:shadow-none"
        />
        <Button
          type="button"
          size="icon-sm"
          onClick={() => void sendGuidance()}
          disabled={!trimmed || sending}
          aria-label={t("scanDetail.guide.send")}
        >
          {sending ? (
            <Loader2 className="animate-spin" aria-hidden="true" />
          ) : (
            <Send aria-hidden="true" />
          )}
        </Button>
      </div>
      <div className="mt-2 flex min-h-5 items-center justify-between gap-3 text-xs text-muted-foreground">
        <span
          aria-live="polite"
          className={cn(
            feedback?.kind === "success" && "text-ink-ok",
            feedback?.kind === "error" && "text-ink-critical",
          )}
        >
          {feedback?.text || t("scanDetail.guide.keys")}
        </span>
        {message.length > 3000 && (
          <span className="shrink-0 tabular-nums">{message.length} / 4000</span>
        )}
      </div>
      <div
        role="group"
        aria-label={t("scanDetail.guide.suggestions")}
        className="mt-3 flex flex-wrap gap-2"
      >
        {GUIDANCE_SUGGESTIONS.map((key) => (
          <button
            key={key}
            type="button"
            disabled={sending}
            onClick={() => {
              setMessage(t(`scanDetail.guide.${key}`));
              setFeedback(null);
            }}
            className="rounded-full border border-input px-3 py-1 text-left text-[13px] text-muted-foreground transition-colors duration-150 hover:border-border-strong hover:text-foreground disabled:opacity-50"
          >
            {t(`scanDetail.guide.${key}`)}
          </button>
        ))}
      </div>
    </Panel>
  );
}

function ConfigTab({ scan }: { scan: ScanRecord }) {
  const { t } = useI18n();
  const activity = (value?: string) =>
    value === "passive" ? t("activity.passive") : t("activity.active");
  const items: [string, ReactNode][] = [
    [t("scanDetail.config.id"), <span className="font-mono text-xs">{scan.id}</span>],
    [t("scanDetail.config.mode"), scan.scan_mode ? scanModeLabel(t, scan.scan_mode) : "–"],
    [t("activity.recon"), activity(scan.recon_mode)],
    [t("activity.testing"), activity(scan.scan_intensity)],
    [
      t("scanDetail.config.severities"),
      (scan.severity_filter ?? []).map((sev) => t(`severity.${normalizeSeverity(sev)}`)).join(", ") ||
        t("scanDetail.config.all"),
    ],
    [t("scanDetail.config.phases"), (scan.phases ?? []).join(", ") || t("scanDetail.config.all")],
    [t("scanDetail.config.steps"), scan.iterations?.toLocaleString() ?? 0],
    [t("scanDetail.stat.toolCalls"), scan.tool_calls?.toLocaleString() ?? 0],
    [t("scans.col.tokens"), scan.total_tokens?.toLocaleString() ?? 0],
    [
      t("scanDetail.config.stopReason"),
      scan.stop_reason ? <span className="font-mono text-xs">{scan.stop_reason}</span> : "–",
    ],
    [t("scanDetail.config.startedAt"), formatTime(scan.started_at)],
    [t("scanDetail.config.finishedAt"), scan.finished_at ? formatTime(scan.finished_at) : "–"],
    [
      t("scanDetail.config.discord"),
      scan.discord_webhook_configured || scan.discord_webhook
        ? t("scanDetail.config.on")
        : t("scanDetail.config.off"),
    ],
  ];
  if (scan.instruction) {
    items.push([
      t("scanDetail.config.instruction"),
      <span className="whitespace-pre-wrap">{scan.instruction}</span>,
    ]);
  }
  return (
    <dl className="divide-y divide-border rounded-xl border border-border bg-card text-sm">
      {items.map(([label, value]) => (
        <div key={label} className="grid gap-x-4 gap-y-0.5 px-4 py-3 sm:grid-cols-3 sm:px-5">
          <dt className="text-muted-foreground">{label}</dt>
          <dd className="min-w-0 tabular-nums [overflow-wrap:anywhere] sm:col-span-2">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

function ScanDetailSkeleton() {
  const { t } = useI18n();
  return (
    <div role="status" className="space-y-6">
      <span className="sr-only">{t("common.loading")}</span>
      <div className="space-y-3">
        <Skeleton className="h-3.5 w-16" />
        <Skeleton className="h-6 w-72 max-w-full" />
        <Skeleton className="h-4 w-56" />
      </div>
      <Skeleton className="h-24 rounded-xl" />
      <div className="grid gap-6 lg:grid-cols-3">
        <Skeleton className="h-96 rounded-xl lg:col-span-2" />
        <Skeleton className="h-40 rounded-xl" />
      </div>
      <Skeleton className="h-64 rounded-xl" />
    </div>
  );
}
