import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import {
  ChevronRight,
  ExternalLink,
  Pause,
  Play,
  RotateCw,
  SearchX,
  Server,
  Square,
  Trash2,
} from "lucide-react";
import { toast } from "sonner";
import { AnimatedNumber } from "@/components/animated-number";
import { PageHeader, SearchField, StatGrid } from "@/components/page";
import { DEFAULT_PAGE_SIZE, Pagination } from "@/components/Pagination";
import { PhaseProgress, PHASES } from "@/components/phase-progress";
import { ScanStatusDot } from "@/components/scan-status-pill";
import { EmptyState, ErrorState, RowsSkeleton } from "@/components/states";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { confirmAction } from "@/components/ui/confirm";
import { MenuItem, MenuSeparator, RowMenu } from "@/components/ui/menu";
import { Segmented } from "@/components/ui/segmented";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import {
  useDeleteScan,
  useInstancesPage,
  usePauseInstance,
  useRestartInstance,
  useResumeInstance,
  useStartSavedInstance,
  useStopInstance,
} from "@/api/queries";
import { useI18n } from "@/i18n";
import { useDebounced } from "@/lib/use-debounced";
import { compactNumber, formatDuration, neverRan, shortId, timeAgo } from "@/lib/utils";
import type { InstancesResponse, ScanInstance } from "@/types/api";

const STATUSES = ["running", "paused", "saved", "finished", "stopped", "failed"];

export default function InstancesPage() {
  const { t } = useI18n();
  const [q, setQ] = useState("");
  const [status, setStatus] = useState<string>("all");
  const [mode, setMode] = useState<string>("all");
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState<number>(DEFAULT_PAGE_SIZE);
  const debouncedQ = useDebounced(q, 300);

  // Reset to the first page whenever the filters change.
  useEffect(() => {
    setPage(1);
  }, [debouncedQ, status, mode, pageSize]);

  const { data, isLoading, error, refetch } = useInstancesPage({
    page,
    size: pageSize,
    q: debouncedQ,
    status,
    mode,
  });

  // Server returns the current page (already filtered), the total match count,
  // and the full distinct-mode list for the dropdown.
  const instances = data?.instances ?? [];
  const total = data?.total ?? 0;
  const modeOptions = data?.modes ?? [];
  const filtersActive = debouncedQ.trim() !== "" || status !== "all" || mode !== "all";
  // Show the filter bar whenever there are matches OR a filter is active (so
  // the user can always relax a filter that returned nothing).
  const showFilterBar = total > 0 || filtersActive;

  return (
    <div className="space-y-6">
      <PageHeader title={t("instances.title")} description={t("instances.subtitle")} />

      {error && !data ? (
        <ErrorState
          title={t("instances.loadError")}
          description={error instanceof Error ? error.message : t("common.unknownError")}
          action={
            <Button size="sm" variant="outline" onClick={() => refetch()}>
              {t("common.retry")}
            </Button>
          }
        />
      ) : isLoading ? (
        <>
          <Skeleton className="h-40 rounded-xl" />
          <div className="rounded-xl border border-border bg-card">
            <RowsSkeleton rows={6} />
          </div>
        </>
      ) : (
        <>
          {data?.resources && <MachinePanel resources={data.resources} />}
          {!showFilterBar ? (
            <EmptyState
              key="none"
              icon={<Server />}
              title={t("instances.none")}
              description={t("instances.noneHint")}
              action={
                <Button asChild size="sm">
                  <Link to="/scans/new">{t("nav.newScan")}</Link>
                </Button>
              }
            />
          ) : (
            <div>
              <div className="mb-3 flex flex-col gap-2 xl:flex-row xl:items-center">
                <div className="flex min-w-0 flex-1 gap-2 xl:max-w-lg">
                  <SearchField value={q} onChange={setQ} placeholder={t("instances.search")} />
                  <Select value={mode} onValueChange={setMode}>
                    <SelectTrigger className="w-34 shrink-0 sm:w-36" aria-label={t("instances.mode")}>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="all">{t("instances.allModes")}</SelectItem>
                      {modeOptions.map((m) => (
                        <SelectItem key={m} value={m}>
                          {modeLabel(t, m)}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
                <Segmented
                  className="xl:ml-auto"
                  label={t("scans.filter")}
                  value={status}
                  onChange={setStatus}
                  options={[
                    { value: "all", label: t("scans.filterAll") },
                    ...STATUSES.map((s) => ({ value: s, label: t(`status.${s}`) })),
                  ]}
                />
              </div>

              {total === 0 ? (
                <EmptyState
                  key="filtered"
                  icon={<SearchX />}
                  title={t("instances.emptyTitle")}
                  description={t("scans.noMatchHint")}
                  action={
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => {
                        setQ("");
                        setStatus("all");
                        setMode("all");
                      }}
                    >
                      {t("scans.clearFilters")}
                    </Button>
                  }
                />
              ) : (
                <div className="overflow-hidden rounded-xl border border-border bg-card">
                  <ul className="divide-y divide-border">
                    {instances.map((inst) => (
                      <InstanceRow key={inst.id} instance={inst} />
                    ))}
                  </ul>
                  <Pagination
                    totalItems={total}
                    page={page}
                    pageSize={pageSize}
                    onPageChange={setPage}
                    onPageSizeChange={setPageSize}
                  />
                </div>
              )}
            </div>
          )}
        </>
      )}
    </div>
  );
}

function modeLabel(t: (key: string) => string, mode: string): string {
  return ["single", "wildcard", "dast"].includes(mode) ? t(`scanMode.${mode}`) : mode;
}

const gigabytes = (mb: number) => (mb / 1024).toFixed(1).replace(/\.0$/, "");

/** Amber when it is getting full, red when it nearly is. */
function pressure(percent: number): "critical" | "medium" | undefined {
  if (percent >= 90) return "critical";
  if (percent >= 75) return "medium";
  return undefined;
}

function MachinePanel({ resources }: { resources: InstancesResponse["resources"] }) {
  const { t } = useI18n();
  const cpu = Math.min(100, Math.round((resources.cpu_load_1m / Math.max(1, resources.cpu_cores)) * 100));
  const ramTotal = resources.ram_total_mb || 1;
  const ramUsed = ramTotal - resources.ram_available_mb;
  const ram = Math.min(100, Math.max(0, Math.round((ramUsed / ramTotal) * 100)));
  const running = resources.running_instances ?? 0;
  const capacity = resources.effective_max_instances;
  const free = resources.available_instance_slots ?? Math.max(0, capacity - running);
  const level = (resources.level || "ok").toLowerCase();
  const tone = level === "critical" ? "destructive" : level === "ok" ? "success" : "warning";
  const heap = resources.go_heap_alloc_mb ?? 0;
  const rss = resources.process_rss_mb ?? 0;

  const facts: [string, string][] = [
    [
      t("instances.heavy"),
      t("instances.runningOf", {
        n: resources.active_heavy_tool_leases ?? 0,
        total: resources.heavy_tool_slots ?? 0,
      }),
    ],
    ...(rss > 0 ? [[t("instances.rss"), `${rss} MB`] as [string, string]] : []),
    ...(heap > 0 ? [[t("instances.heap"), `${heap} MB`] as [string, string]] : []),
    ...((resources.scan_memory_budget_mb ?? 0) > 0
      ? [[t("instances.budget"), `${resources.scan_memory_budget_mb} MB`] as [string, string]]
      : []),
    [
      t("instances.toolLimit"),
      (resources.tool_mem_limit_mb ?? 0) > 0
        ? `${resources.tool_mem_limit_mb} MB`
        : t("instances.noLimit"),
    ],
  ];

  return (
    <section className="overflow-hidden rounded-xl border border-border bg-card">
      <div className="flex min-h-13 items-center justify-between gap-3 border-b border-border px-4 py-2.5 sm:px-5">
        <h2 className="text-sm font-medium">{t("instances.machine")}</h2>
        <Badge variant={tone}>
          {["ok", "caution", "critical"].includes(level)
            ? t(`instances.level.${level}`)
            : resources.level}
        </Badge>
      </div>
      {shouldShowResourceReason(resources) && (
        <p className="motion-swap border-b border-border px-4 py-3 text-[13px] text-muted-foreground sm:px-5">
          {resources.reason}
        </p>
      )}
      <StatGrid
        className="rounded-none border-0 sm:grid-cols-2 xl:grid-cols-4"
        items={[
          {
            label: t("instances.cpu"),
            value: `${cpu}%`,
            meter: cpu,
            tone: pressure(cpu),
            hint: t("instances.cpuHint", {
              load: resources.cpu_load_1m.toFixed(2),
              cores: resources.cpu_cores,
            }),
          },
          {
            label: t("instances.memory"),
            value: `${ram}%`,
            meter: ram,
            tone: pressure(ram),
            hint: t("instances.memoryHint", {
              used: gigabytes(ramUsed),
              total: gigabytes(ramTotal),
            }),
          },
          {
            label: t("instances.running"),
            value: t("instances.runningOf", { n: running, total: capacity }),
            meter: capacity > 0 ? (running / capacity) * 100 : 0,
            hint: t("instances.runningHint", { n: free }),
          },
          {
            label: t("instances.disk"),
            value: `${gigabytes(resources.disk_free_mb)} GB`,
            hint: t("instances.diskHint"),
          },
        ]}
      />
      <details data-motion className="group border-t border-border">
        <summary className="flex h-10 cursor-pointer list-none items-center gap-2 px-4 text-[13px] text-muted-foreground transition-colors hover:text-foreground focus-visible:-outline-offset-2 sm:px-5 [&::-webkit-details-marker]:hidden">
          <ChevronRight
            aria-hidden="true"
            className="size-3.5 transition-transform duration-200 ease-enter group-open:rotate-90"
          />
          {t("instances.details")}
        </summary>
        <dl className="grid gap-x-8 gap-y-2 px-4 pb-4 pt-1 text-[13px] sm:grid-cols-2 sm:px-5 xl:grid-cols-3">
          {facts.map(([label, value]) => (
            <div key={label} className="flex justify-between gap-4">
              <dt className="text-muted-foreground">{label}</dt>
              <dd className="tabular-nums">{value}</dd>
            </div>
          ))}
        </dl>
      </details>
    </section>
  );
}

function shouldShowResourceReason(resources?: { level?: string; reason?: string }): boolean {
  const reason = resources?.reason?.trim();
  if (!reason) return false;
  const level = (resources?.level || "").trim().toLowerCase();
  return level !== "ok" && !reason.toLowerCase().startsWith("ok");
}

function InstanceRow({ instance }: { instance: ScanInstance }) {
  const { t } = useI18n();
  const navigate = useNavigate();
  const stop = useStopInstance();
  const pause = usePauseInstance();
  const resume = useResumeInstance();
  const start = useStartSavedInstance();
  const restart = useRestartInstance();
  const del = useDeleteScan();
  const status = (instance.status || "").toLowerCase();
  const canPause = status === "running";
  const canResume = status === "paused";
  const canStop = status === "running" || status === "pending" || status === "paused";
  const canStart =
    status === "saved" || status === "stopped" || status === "failed" || status === "finished";
  const isActive = canStop;
  const name = instance.name || instance.targets || shortId(instance.id);
  const phase = neverRan(instance)
    ? undefined
    : PHASES.find((p) => p.id === instance.current_phase);

  const onError = (err: unknown) =>
    toast.error(t("scanDetail.actionFailed"), {
      description: err instanceof Error ? err.message : undefined,
    });

  async function askToStop() {
    const ok = await confirmAction({
      title: t("scanDetail.stopTitle"),
      description: t("scanDetail.stopBody"),
      action: t("scanDetail.stop"),
      destructive: true,
    });
    if (ok) stop.mutate(instance.id, { onError });
  }

  async function askToDelete() {
    const ok = await confirmAction({
      title: t("instances.deleteTitle"),
      description: isActive ? t("instances.deleteActiveBody") : t("instances.deleteBody"),
      action: t("common.delete"),
      destructive: true,
    });
    if (!ok) return;
    del.mutate(instance.id, { onSuccess: () => toast.success(t("instances.deleted")), onError });
  }

  return (
    <li className="relative grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-4 gap-y-3 px-4 py-4 transition-colors duration-150 hover:bg-surface-hover sm:px-5 lg:grid-cols-[minmax(0,1fr)_14rem_12rem_auto] lg:gap-x-8">
      <div className="min-w-0">
        <Link
          to={`/scans/${instance.id}`}
          className="block truncate text-sm font-medium after:absolute after:inset-0 focus-visible:outline-none focus-visible:after:outline-2 focus-visible:after:-outline-offset-2 focus-visible:after:outline-ring"
        >
          {name}
        </Link>
        <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[13px] text-muted-foreground">
          <ScanStatusDot status={instance.status} className="text-foreground" />
          <span className="font-mono text-xs">{shortId(instance.id, 12)}</span>
          {instance.scan_mode && <span>{modeLabel(t, instance.scan_mode)}</span>}
          {!neverRan(instance) && (
            <span>{t("scanDetail.started", { when: timeAgo(instance.started_at) })}</span>
          )}
        </div>
      </div>

      <div className="max-lg:col-span-2 max-lg:row-start-2">
        <PhaseProgress
          current={phase?.id}
          selected={instance.phases}
          status={instance.status}
          phaseStatus={instance.phase_status}
          worked={instance.phases_worked}
        />
        <p className="mt-2 truncate text-[13px] text-muted-foreground">
          {phase ? `${phase.id}. ${phase.name}` : t("scanDetail.phaseNone")}
        </p>
      </div>

      <div className="text-[13px] text-muted-foreground max-lg:col-span-2 max-lg:row-start-3 max-lg:flex max-lg:flex-wrap max-lg:justify-between max-lg:gap-x-4">
        <p>
          <span className="text-foreground">
            <AnimatedNumber value={instance.vuln_count ?? 0} />{" "}
            {instance.vuln_count === 1 ? t("overview.findingWord") : t("common.findings")}
          </span>
          , <AnimatedNumber value={instance.iterations ?? 0} /> {t("instances.steps")}
        </p>
        <p className="tabular-nums lg:mt-1">
          {compactNumber(instance.total_tokens ?? 0)} {t("common.tokens")},{" "}
          {neverRan(instance) ? (
            t("scanDetail.saved", { when: timeAgo(instance.started_at) }).toLowerCase()
          ) : (
            formatDuration(instance.started_at, instance.finished_at)
          )}
        </p>
      </div>

      <div className="relative z-10 flex items-center justify-end gap-1 max-lg:col-start-2 max-lg:row-start-1 sm:-mr-2 lg:w-36">
        {canStart && (
          <Button
            size="sm"
            variant="outline"
            disabled={start.isPending}
            onClick={() =>
              start.mutate(instance.id, {
                onSuccess: (res) => {
                  if (res.instance_id) navigate(`/scans/${res.instance_id}`);
                },
                onError,
              })
            }
          >
            <Play aria-hidden="true" />
            {status === "saved" ? t("scanDetail.start") : t("instances.runAgain")}
          </Button>
        )}
        {canPause && (
          <Button
            size="sm"
            variant="outline"
            disabled={pause.isPending}
            onClick={() => pause.mutate(instance.id, { onError })}
          >
            <Pause aria-hidden="true" />
            {t("scanDetail.pause")}
          </Button>
        )}
        {canResume && (
          <Button
            size="sm"
            disabled={resume.isPending}
            onClick={() => resume.mutate(instance.id, { onError })}
          >
            <Play aria-hidden="true" />
            {t("scanDetail.resume")}
          </Button>
        )}
        <RowMenu label={t("selection.actions", { name })}>
          <MenuItem asChild>
            <Link to={`/scans/${instance.id}`}>
              <ExternalLink aria-hidden="true" />
              {t("scans.open")}
            </Link>
          </MenuItem>
          {/* The server refuses a restart while the scan is running. */}
          {canResume && (
            <MenuItem
              disabled={restart.isPending}
              onSelect={() =>
                restart.mutate(instance.id, {
                  onSuccess: () => toast.success(t("instances.newRunStarted")),
                  onError,
                })
              }
            >
              <RotateCw aria-hidden="true" />
              {t("instances.newRun")}
            </MenuItem>
          )}
          <MenuSeparator />
          {canStop && (
            <MenuItem destructive disabled={stop.isPending} onSelect={() => void askToStop()}>
              <Square aria-hidden="true" />
              {t("scanDetail.stop")}
            </MenuItem>
          )}
          <MenuItem destructive disabled={del.isPending} onSelect={() => void askToDelete()}>
            <Trash2 aria-hidden="true" />
            {t("instances.delete")}
          </MenuItem>
        </RowMenu>
      </div>
    </li>
  );
}
