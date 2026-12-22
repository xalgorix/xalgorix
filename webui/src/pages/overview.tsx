import { useMemo, type CSSProperties, type ReactNode } from "react";
import { useI18n } from "@/i18n";
import { Link } from "react-router-dom";
import { keepPreviousData, useQueries, useQuery } from "@tanstack/react-query";
import type {
  FindingsSummaryResponse,
  InstancesResponse,
  ScanInstance,
  ScanRecord,
  VulnSummary,
} from "@/types/api";
import { Plus, ShieldCheck, Target } from "lucide-react";
import { AnimatedNumber } from "@/components/animated-number";
import { PageHeader, Panel, StatGrid } from "@/components/page";
import { PHASES, PhaseProgress } from "@/components/phase-progress";
import { SEVERITIES, SEVERITY_SOLID, SeverityBadge } from "@/components/severity-badge";
import { ScanStatusDot } from "@/components/scan-status-pill";
import { EmptyState, ErrorState, RowsSkeleton } from "@/components/states";
import { Button } from "@/components/ui/button";
import { LiveFeed } from "@/components/live-feed";
import { mergeFeedEvents, toFeedEvent, useWSStore } from "@/store/ws";
import { api } from "@/api/client";
import {
  qk,
  useInstances,
  useQueueStatus,
  useScansList,
} from "@/api/queries";
import {
  cn,
  formatDuration,
  normalizeSeverity,
  severityRank,
  shortId,
  timeAgo,
  type Severity,
} from "@/lib/utils";

export default function OverviewPage() {
  const { t } = useI18n();
  const { data: instances, isLoading: instancesLoading, error: instancesError } =
    useInstances();
  const { data: scanList } = useScansList();
  const { data: queue } = useQueueStatus();
  const events = useWSStore((s) => s.events);
  const scanDetailIds = useMemo(
    () => (scanList ?? []).map((s) => s.id),
    [scanList],
  );
  const scanDetailQueries = useQueries({
    queries: scanDetailIds.map((id) => ({
      queryKey: ["scan", id],
      queryFn: () => api.getScan(id),
      staleTime: 30_000,
      // Retain the previous successful result while a refetch is in
      // flight. Without this the reducer below would see `data ===
      // undefined` for every query that re-enters `isFetching`, causing
      // the totals widget to flicker as scans take turns refetching.
      placeholderData: keepPreviousData,
    })),
  });

  const allInstances = instances?.instances ?? [];
  const runningInstances = allInstances.filter((i) => i.status === "running");
  const activeInstance = runningInstances[0];
  const activeEventInstanceIds = useMemo(
    () =>
      allInstances
        .filter((i) => isActiveStatus(i.status))
        .map((i) => i.id)
        .slice(0, 5),
    [allInstances],
  );
  const eventHistoryQueries = useQueries({
    queries: activeEventInstanceIds.map((id) => ({
      queryKey: qk.instanceEvents(id),
      queryFn: () => api.instanceEvents(id),
      staleTime: 1000,
      refetchInterval: 5000,
    })),
  });
  const hydratedEvents = useMemo(() => {
    const persisted = eventHistoryQueries.flatMap((q, queryIndex) =>
      (q.data ?? []).map((event, eventIndex) =>
        toFeedEvent(
          event,
          `instance:${activeEventInstanceIds[queryIndex] || queryIndex}`,
          eventIndex,
        ),
      ),
    );
    return mergeFeedEvents(persisted, events).slice(-80);
  }, [activeEventInstanceIds, eventHistoryQueries, events]);

  const aggregateVulns = useMemo(() => {
    const map = new Map<string, { vuln: VulnSummary; instanceId: string }>();
    const add = (v: VulnSummary, instanceId: string) => {
      const key = v.id || `${instanceId}:${v.title}:${v.endpoint}:${v.severity}`;
      if (!map.has(key)) map.set(key, { vuln: v, instanceId });
    };
    for (const inst of allInstances) {
      for (const v of inst.vulns || []) {
        add(v, inst.id);
      }
    }
    for (const q of scanDetailQueries) {
      const rec = q.data as ScanRecord | null | undefined;
      // Skip ONLY on initial-load `undefined`. Once a scan has produced
      // any data, `placeholderData: keepPreviousData` keeps `q.data`
      // populated across refetches so the contribution does not drop to
      // zero. An empty `vulns` array is a legitimate value and must not
      // be treated as missing.
      if (!rec) continue;
      const vulns = rec.vulns ?? [];
      for (const v of vulns) {
        add(v, rec.instance_id || rec.id);
      }
    }
    return Array.from(map.values());
  }, [allInstances, scanDetailQueries]);

  // Stable on-disk totals from /api/findings/summary. Polled every 10s
  // and used to drive the Overview totals widget so the count never
  // drops during refetch. Shared qk.findingsSummary key means
  // /findings reads the same cache entry.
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

  const scanListFindings = useMemo(
    () => (scanList ?? []).reduce((sum, s) => sum + (s.vuln_count ?? 0), 0),
    [scanList],
  );
  // Prefer the stable on-disk total from /api/findings/summary when it
  // resolves; fall back to the in-memory tally on initial load so the
  // widget is never blank. Math.max keeps the displayed total from
  // dropping below either source while data is still loading in.
  const summaryTotal = useMemo(() => {
    const t = summary.data?.totals;
    if (!t) return 0;
    return t.critical + t.high + t.medium + t.low + t.info;
  }, [summary.data]);
  const totalFindings = Math.max(
    summaryTotal,
    scanListFindings,
    aggregateVulns.length,
  );
  const criticalHigh = useMemo(() => {
    if (summary.data?.totals) {
      return summary.data.totals.critical + summary.data.totals.high;
    }
    return aggregateVulns.filter((v) => {
      const s = normalizeSeverity(v.vuln.severity);
      return s === "critical" || s === "high";
    }).length;
  }, [aggregateVulns, summary.data]);
  const severityCounts = useMemo(() => {
    // The same source as the totals above, so the bar and the numbers agree.
    if (summary.data?.totals) return summary.data.totals;
    const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const { vuln } of aggregateVulns) {
      counts[normalizeSeverity(vuln.severity)] += 1;
    }
    return counts;
  }, [aggregateVulns, summary.data]);
  const severityLoading =
    totalFindings > 0 &&
    aggregateVulns.length === 0 &&
    scanDetailQueries.some((q) => q.isLoading || q.isFetching);

  // ScanInstance.targets is a comma-separated string; trim each entry so we
  // collapse "a.com, b.com" and "a.com,b.com" to the same logical target.
  const targetsScanned = new Set(
    allInstances.flatMap((i) =>
      i.targets
        .split(",")
        .map((t) => t.trim())
        .filter(Boolean),
    ),
  ).size;

  const recentScans = allInstances.slice(0, 6);

  const recentCritical = useMemo(() => {
    return [...aggregateVulns]
      .sort((a, b) => severityRank(b.vuln.severity) - severityRank(a.vuln.severity))
      .filter((v) => {
        const s = normalizeSeverity(v.vuln.severity);
        return s === "critical" || s === "high";
      })
      .slice(0, 5);
  }, [aggregateVulns]);

  const resources = instances?.resources;
  const queueCount = queue?.available ? queue.total_remaining ?? queue.remaining ?? 0 : 0;
  const completedCount = allInstances.filter((i) => i.status === "finished").length;
  const stoppedCount = allInstances.filter((i) => i.status === "stopped").length;

  if (instancesError) {
    return (
      <ErrorState
        title={t("overview.loadFailed")}
        description={(instancesError as Error).message}
      />
    );
  }

  const header = <PageHeader title={t("overview.title")} description={t("overview.subtitle")} />;
  const queueHint = !queue?.available
    ? t("overview.stat.queueEmpty")
    : queue.paused
      ? t("overview.stat.queuePaused")
      : t("overview.stat.queueReady");

  return (
    <div className="space-y-6">
      {header}

      <StatGrid
        className="lg:grid-cols-6"
        items={[
          {
            label: t("overview.stat.running"),
            value: runningInstances.length,
            live: runningInstances.length > 0,
            hint: activeInstance ? scanName(activeInstance) : t("overview.stat.runningNone"),
            to: activeInstance ? `/scans/${activeInstance.id}` : "/scans",
          },
          {
            label: t("overview.stat.scans"),
            value: scanList?.length ?? allInstances.length,
            hint: t("overview.stat.scansHint", { done: completedCount, stopped: stoppedCount }),
            to: "/scans",
          },
          {
            label: t("overview.stat.findings"),
            value: totalFindings,
            hint: t("overview.stat.findingsHint", { n: scanList?.length ?? 0 }),
            to: "/findings",
          },
          {
            label: t("overview.stat.critical"),
            value: severityLoading ? "…" : criticalHigh,
            tone: criticalHigh > 0 ? "critical" : undefined,
            hint: severityLoading
              ? t("overview.stat.criticalChecking")
              : criticalHigh > 0
                ? t("overview.stat.criticalSome")
                : t("overview.stat.criticalNone"),
            to: "/findings",
          },
          {
            label: t("overview.stat.targets"),
            value: targetsScanned,
            hint: t("overview.stat.targetsHint"),
            to: "/scans",
          },
          {
            label: t("overview.stat.queue"),
            value: queueCount,
            hint: queueHint,
            to: queue?.available ? "/scans" : undefined,
          },
        ]}
      />

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-[minmax(0,2fr)_minmax(0,1fr)] lg:items-start">
        <div className="min-w-0 space-y-6">
          {runningInstances.length > 0 && (
            <Panel title={t("overview.running")} className="motion-appear">
              <ul className="divide-y divide-border">
                {runningInstances.map((scan) => (
                  <RunningScan key={scan.id} scan={scan} />
                ))}
              </ul>
            </Panel>
          )}

          <Panel
            title={t("overview.recentScans")}
            actions={<PanelLink to="/scans">{t("overview.viewAll")}</PanelLink>}
          >
            {instancesLoading ? (
              <RowsSkeleton rows={5} />
            ) : recentScans.length === 0 ? (
              <EmptyState
                flush
                icon={<Target />}
                title={t("overview.noScans")}
                description={t("overview.noScansHint")}
                action={
                  <Button asChild size="sm">
                    <Link to="/scans/new">
                      <Plus aria-hidden="true" />
                      {t("topbar.newScan")}
                    </Link>
                  </Button>
                }
              />
            ) : (
              <ul className="divide-y divide-border">
                {recentScans.map((s, i) => (
                  <li key={s.id} className="motion-stagger" style={{ "--i": i } as CSSProperties}>
                    <Link
                      to={`/scans/${s.id}`}
                      className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-4 gap-y-0.5 px-4 py-3 transition-colors hover:bg-surface-hover focus-visible:-outline-offset-2 sm:grid-cols-[minmax(0,1fr)_7rem_6rem_5rem] sm:px-5"
                    >
                      <span className="min-w-0">
                        <span className="block truncate text-sm font-medium">
                          {scanName(s) || t("overview.untitled")}
                        </span>
                        {s.name && (
                          <span className="block truncate text-[13px] text-muted-foreground">
                            {s.targets}
                          </span>
                        )}
                      </span>
                      <ScanStatusDot status={s.status} className="justify-self-end sm:justify-self-start" />
                      <span className="hidden text-[13px] tabular-nums text-muted-foreground sm:block">
                        {s.vuln_count === 1
                          ? t("overview.findingsCountOne")
                          : t("overview.findingsCount", { n: s.vuln_count })}
                      </span>
                      <span className="hidden text-right text-[13px] tabular-nums text-muted-foreground sm:block">
                        {timeAgo(s.started_at)}
                      </span>
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </Panel>

          <Panel
            title={t("overview.liveActivity")}
            actions={<PanelLink to="/live">{t("overview.openFeed")}</PanelLink>}
          >
            <LiveFeed
              events={hydratedEvents.slice(-50)}
              filter="all"
              onFilterChange={() => {}}
              showControls={false}
              className="rounded-none border-0"
              bodyClassName="max-h-80 min-h-0"
              emptyTitle={t("overview.liveEmpty")}
              emptyDescription={t("overview.liveEmptyHint")}
            />
          </Panel>
        </div>

        <div className="min-w-0 space-y-6">
          <Panel title={t("overview.findingMix")} bodyClassName="p-4 sm:p-5">
            <SeverityMix counts={severityCounts} loading={severityLoading} />
          </Panel>

          <Panel
            title={t("overview.criticalFindings")}
            actions={<PanelLink to="/findings">{t("overview.viewAll")}</PanelLink>}
          >
            {recentCritical.length === 0 ? (
              <EmptyState
                flush
                className="py-10"
                icon={<ShieldCheck />}
                title={t("overview.criticalEmpty")}
                description={t("overview.criticalEmptyHint")}
              />
            ) : (
              <ul className="divide-y divide-border">
                {recentCritical.map(({ vuln, instanceId }) => (
                  <li key={`${instanceId}-${vuln.id}`} className="motion-appear">
                    {/* Findings deep-link route doesn't exist; route to the
                        owning scan, where the Findings tab renders this vuln. */}
                    <Link
                      to={`/scans/${instanceId}`}
                      className="flex items-start gap-3 px-4 py-3 transition-colors hover:bg-surface-hover focus-visible:-outline-offset-2 sm:px-5"
                    >
                      <span className="min-w-0 flex-1">
                        <span className="line-clamp-2 text-pretty text-sm font-medium">
                          {vuln.title}
                        </span>
                        <span className="mt-0.5 block truncate font-mono text-xs text-muted-foreground">
                          {vuln.endpoint || vuln.target || shortId(instanceId)}
                        </span>
                      </span>
                      <SeverityBadge severity={vuln.severity} />
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </Panel>

          <Panel title={t("overview.systemHealth")} bodyClassName="p-4 sm:p-5">
            <SystemHealth resources={resources} />
          </Panel>
        </div>
      </div>
    </div>
  );
}

function scanName(scan: ScanInstance): string {
  return scan.name || scan.targets.split(",")[0] || "";
}

function PanelLink({ to, children }: { to: string; children: ReactNode }) {
  return (
    <Link
      to={to}
      className="rounded-sm text-[13px] text-muted-foreground transition-colors hover:text-foreground"
    >
      {children}
    </Link>
  );
}

function RunningScan({ scan }: { scan: ScanInstance }) {
  const { t } = useI18n();
  const phase = PHASES.find((p) => p.id === scan.current_phase);
  return (
    <li>
      <Link
        to={`/scans/${scan.id}`}
        className="block px-4 py-4 transition-colors hover:bg-surface-hover focus-visible:-outline-offset-2 sm:px-5"
      >
        <span className="flex items-baseline justify-between gap-4">
          <span className="min-w-0 truncate text-sm font-medium">
            {scanName(scan) || t("overview.untitled")}
          </span>
          <span className="shrink-0 text-[13px] tabular-nums text-muted-foreground">
            {formatDuration(scan.started_at)}
          </span>
        </span>
        <PhaseProgress
          className="mt-3"
          current={scan.current_phase}
          selected={scan.phases}
          status={scan.status}
          phaseStatus={scan.phase_status}
          worked={scan.phases_worked}
        />
        <span className="mt-2.5 flex items-baseline justify-between gap-4 text-[13px] text-muted-foreground">
          <span className="min-w-0 truncate">
            {phase ? (
              <span key={phase.id} className="motion-swap inline-block max-w-full truncate align-bottom">
                {t("overview.phase", { n: phase.id })}
                <span className="ml-2 text-foreground">{phase.name}</span>
              </span>
            ) : (
              t("overview.phaseIdle")
            )}
          </span>
          <span className="shrink-0">
            <AnimatedNumber value={scan.vuln_count} />{" "}
            {scan.vuln_count === 1 ? t("overview.findingWord") : t("common.findings")}
          </span>
        </span>
      </Link>
    </li>
  );
}

function SeverityMix({
  counts,
  loading,
}: {
  counts: Record<Severity, number>;
  loading: boolean;
}) {
  const { t } = useI18n();
  const total = SEVERITIES.reduce((sum, s) => sum + counts[s], 0);
  return (
    <>
      <div
        aria-hidden="true"
        className={cn(
          "flex h-2 gap-0.5 overflow-hidden rounded-full",
          total === 0 && "bg-surface-selected",
        )}
      >
        {SEVERITIES.map((s) => (
          <span
            key={s}
            className={cn(
              "transition-[flex-grow] duration-500 ease-enter",
              SEVERITY_SOLID[s],
              counts[s] > 0 && "min-w-1",
            )}
            style={{ flexGrow: counts[s], flexBasis: 0 }}
          />
        ))}
      </div>
      {total === 0 ? (
        <p className="mt-3 text-[13px] text-muted-foreground">
          {loading ? t("overview.mixLoading") : t("overview.mixEmpty")}
        </p>
      ) : (
        <dl className="mt-3 grid grid-cols-2 gap-x-6 gap-y-1.5 text-[13px]">
          {SEVERITIES.map((s) => (
            <div key={s} className="flex items-center gap-2">
              <span aria-hidden="true" className={cn("size-1.5 rounded-full", SEVERITY_SOLID[s])} />
              <dt className="flex-1 text-muted-foreground">{t(`severity.${s}`)}</dt>
              <dd>
                <AnimatedNumber value={counts[s]} />
              </dd>
            </div>
          ))}
        </dl>
      )}
    </>
  );
}

function SystemHealth({ resources }: { resources?: InstancesResponse["resources"] }) {
  const { t } = useI18n();
  const gb = (mb: number) => (mb / 1024).toFixed(1);
  const memoryUsed = resources ? resources.ram_total_mb - resources.ram_available_mb : 0;
  return (
    <div className="space-y-4 text-[13px]">
      <Meter
        label={t("overview.system.cpu")}
        value={
          resources
            ? t("overview.system.cpuValue", {
                load: resources.cpu_load_1m?.toFixed(2) ?? "0",
                cores: resources.cpu_cores,
              })
            : "–"
        }
        fraction={resources ? resources.cpu_load_1m / Math.max(1, resources.cpu_cores) : 0}
      />
      <Meter
        label={t("overview.system.memory")}
        value={
          resources
            ? t("overview.system.memoryValue", {
                used: gb(memoryUsed),
                total: gb(resources.ram_total_mb),
              })
            : "–"
        }
        fraction={resources ? memoryUsed / Math.max(1, resources.ram_total_mb) : 0}
      />
      <dl className="space-y-1.5 border-t border-border pt-4">
        <Fact label={t("overview.system.disk")}>
          {resources ? `${gb(resources.disk_free_mb)} GB` : "–"}
        </Fact>
        <Fact label={t("overview.system.level")}>
          <span className="capitalize">{resources?.level ?? "–"}</span>
        </Fact>
        <Fact label={t("overview.system.capacity")}>
          {resources?.effective_max_instances ?? "–"}
        </Fact>
      </dl>
      {resources && shouldShowResourceReason(resources) && (
        <p className="motion-appear rounded-md bg-tint-medium px-3 py-2 text-ink-medium [overflow-wrap:anywhere]">
          {resources.reason}
        </p>
      )}
    </div>
  );
}

/** A labelled bar. It turns amber, then red, as the machine runs out of room. */
function Meter({ label, value, fraction }: { label: string; value: string; fraction: number }) {
  const share = Math.min(1, Math.max(0, fraction));
  return (
    <div>
      <div className="flex items-baseline justify-between gap-3">
        <span className="text-muted-foreground">{label}</span>
        <span className="tabular-nums">{value}</span>
      </div>
      <div className="mt-2 h-1 overflow-hidden rounded-full bg-surface-selected">
        <div
          className={cn(
            "motion-meter h-full rounded-full transition-[transform,background-color]",
            share >= 0.95 ? "bg-severity-critical" : share >= 0.8 ? "bg-severity-medium" : "bg-foreground",
          )}
          style={{ transform: `scaleX(${share})` }}
        />
      </div>
    </div>
  );
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex items-baseline justify-between gap-3">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="tabular-nums">{children}</dd>
    </div>
  );
}

function isActiveStatus(status?: string): boolean {
  const s = (status || "").toLowerCase();
  return s === "running" || s === "pending" || s === "paused";
}

function shouldShowResourceReason(resources?: { level?: string; reason?: string }): boolean {
  const reason = resources?.reason?.trim();
  if (!reason) return false;
  const level = (resources?.level || "").trim().toLowerCase();
  return level !== "ok" && !reason.toLowerCase().startsWith("ok");
}
