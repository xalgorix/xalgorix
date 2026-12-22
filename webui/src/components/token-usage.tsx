import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent,
  type PointerEvent,
  type ReactNode,
} from "react";
import { Coins } from "lucide-react";
import { Panel, StatGrid } from "@/components/page";
import { EmptyState, ErrorState } from "@/components/states";
import { Segmented } from "@/components/ui/segmented";
import { Skeleton } from "@/components/ui/skeleton";
import { useTokenUsage } from "@/api/queries";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import type {
  TokenAgentBreakdown,
  TokenAgentContextComposition,
  TokenDiagnostics,
  TokenRequestPoint,
  TokenUsageResponse,
} from "@/types/token-usage";

// The agent roles the engine reports. Each keeps its colour whatever the
// filter shows.
const AGENTS: Record<string, { label: string; color: string }> = {
  "coordinator/root": { label: "tokens.agent.root", color: "var(--series-1)" },
  "authz-logic": { label: "tokens.agent.authz", color: "var(--series-2)" },
  "injection-serverside": { label: "tokens.agent.injection", color: "var(--series-3)" },
  "client-source": { label: "tokens.agent.client", color: "var(--series-4)" },
  verifier: { label: "tokens.agent.verifier", color: "var(--series-5)" },
  other: { label: "tokens.agent.other", color: "var(--series-6)" },
};

const agentColor = (type: string) => AGENTS[type]?.color ?? AGENTS.other.color;

function useAgentLabel() {
  const { t } = useI18n();
  return (type: string) => (AGENTS[type] ? t(AGENTS[type].label) : type);
}

/** One decimal, unless it is a zero. */
const short = (n: number) => n.toFixed(1).replace(/\.0$/, "");

function fmtInt(n: number | null | undefined): string {
  if (n === null || n === undefined) return "–";
  if (Math.abs(n) >= 1_000_000) return `${short(n / 1_000_000)}M`;
  if (Math.abs(n) >= 1_000) return `${n >= 100_000 ? Math.round(n / 1_000) : short(n / 1_000)}K`;
  return `${Math.round(n)}`;
}

function fmtBytes(n: number | null | undefined): string {
  if (n === null || n === undefined) return "–";
  if (Math.abs(n) >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  if (Math.abs(n) >= 1024) return `${(n / 1024).toFixed(n >= 512 * 1024 ? 0 : 1)} KB`;
  return `${n} B`;
}

function fmtPct(n: number | null | undefined): string {
  if (n === null || n === undefined) return "–";
  return `${(n * 100).toFixed(1)}%`;
}

function fmtRatio(n: number): string {
  return n ? `${n.toFixed(1)}×` : "–";
}

export function TokenUsageTab({ scanId, running }: { scanId: string; running: boolean }) {
  const { t } = useI18n();
  const { data, isLoading, error } = useTokenUsage(scanId, running);

  if (error) return <ErrorState title={t("scanDetail.token.unavailable")} />;
  if (isLoading || !data) {
    return (
      <div role="status" className="space-y-6">
        <span className="sr-only">{t("scanDetail.token.loading")}</span>
        <Skeleton className="h-24 rounded-xl" />
        <Skeleton className="h-96 rounded-xl" />
      </div>
    );
  }
  return <TokenUsageBody resp={data} />;
}

function TokenUsageBody({ resp }: { resp: TokenUsageResponse }) {
  const { t } = useI18n();
  const agentLabel = useAgentLabel();
  const d: TokenDiagnostics = resp.diagnostics;
  const rec = d.recovery;
  const recoveryTokens =
    rec.retry_tokens + rec.no_tool_tokens + rec.malformed_tool_tokens + rec.finish_rejection_tokens;
  const [filter, setFilter] = useState("all");
  const agentTypes = useMemo(
    () => [...new Set(resp.series.map((p) => p.agent_type))],
    [resp.series],
  );
  const recovered = (n: number, tokens: number) =>
    t("tokens.recoveryValue", { n, tokens: fmtInt(tokens) });

  return (
    <div className="space-y-6">
      <StatGrid
        className="lg:grid-cols-6"
        items={[
          { label: t("tokens.total"), value: fmtInt(d.total_tokens) },
          { label: t("tokens.prompt"), value: fmtInt(d.prompt_tokens) },
          { label: t("tokens.output"), value: fmtInt(d.completion_tokens) },
          {
            label: t("tokens.cached"),
            value: d.cached_input_tokens === null ? "–" : fmtInt(d.cached_input_tokens),
          },
          { label: t("tokens.cacheHit"), value: fmtPct(d.cache_hit_rate) },
          { label: t("tokens.requests"), value: d.total_llm_requests },
        ]}
      />

      <Panel title={t("tokens.context")} description={t("tokens.contextHint")}>
        {resp.series.length === 0 ? (
          <EmptyState flush icon={<Coins />} title={t("tokens.none")} />
        ) : (
          <div className="px-4 pb-4 pt-3 sm:px-5">
            {agentTypes.length > 1 && (
              // The filter names every line, so it is the legend too.
              <Segmented
                className="-ml-1 mb-2"
                label={t("tokens.chart.filter")}
                value={filter}
                onChange={setFilter}
                options={[
                  { value: "all", label: t("tokens.all") },
                  ...agentTypes.map((type) => ({
                    value: type,
                    label: (
                      <>
                        <LineKey color={agentColor(type)} />
                        {agentLabel(type)}
                      </>
                    ),
                  })),
                ]}
              />
            )}
            <PromptChart series={resp.series} filter={filter} />
          </div>
        )}
        <Facts
          className="border-t border-border sm:grid-cols-2 lg:grid-cols-3"
          items={[
            [t("tokens.first"), fmtInt(d.growth.first_prompt_tokens)],
            [t("tokens.last"), fmtInt(d.growth.last_prompt_tokens)],
            [t("tokens.growth"), fmtRatio(d.growth.prompt_growth_ratio)],
            [t("tokens.avgPrompt"), fmtInt(d.average_prompt_tokens_per_request)],
            [t("tokens.median"), fmtInt(d.growth.median_prompt_tokens)],
            [t("tokens.p95"), fmtInt(d.growth.p95_prompt_tokens)],
            [t("tokens.maxPrompt"), fmtInt(d.largest_prompt_tokens)],
            [t("tokens.avgOutput"), fmtInt(d.average_completion_tokens_per_request)],
            [
              t("tokens.uncached"),
              d.uncached_input_tokens === null ? t("tokens.unknown") : fmtInt(d.uncached_input_tokens),
            ],
            [t("tokens.cumulative"), fmtInt(d.growth.cumulative_prompt_tokens)],
            [t("tokens.cacheReported"), `${d.cache_reported_requests} / ${d.total_llm_requests}`],
            [t("tokens.largestConversation"), fmtBytes(d.largest_conversation_bytes)],
            [t("tokens.contextSent"), fmtBytes(d.context.cumulative_context_bytes_sent)],
            [t("tokens.resend"), fmtRatio(d.context.resend_amplification_ratio)],
            [t("tokens.toolBytes"), fmtBytes(d.tool_result_bytes)],
            [t("tokens.skillBytes"), fmtBytes(d.skill_result_bytes)],
          ]}
        />
      </Panel>

      <Panel title={t("tokens.agents")} bodyClassName="overflow-x-auto">
        <AgentTable agents={d.agents} />
      </Panel>

      <div className="grid items-start gap-6 lg:grid-cols-2">
        <Panel title={t("tokens.sources")} description={t("tokens.sourcesHint")}>
          {d.sources.latest.length === 0 ? (
            <p className="px-4 py-8 text-center text-[13px] text-muted-foreground sm:px-5">
              {t("tokens.none")}
            </p>
          ) : (
            <ul className="divide-y divide-border">
              {d.sources.latest.map((c) => (
                <SourceMix key={c.agent_id} c={c} label={agentLabel(c.agent_type)} />
              ))}
            </ul>
          )}
        </Panel>
        <Panel title={t("tokens.recovery")} description={t("tokens.recoveryHint")}>
          <Facts
            items={[
              [t("tokens.retries"), recovered(rec.retry_requests, rec.retry_tokens)],
              [t("tokens.noTool"), recovered(rec.no_tool_requests, rec.no_tool_tokens)],
              [t("tokens.malformed"), recovered(rec.malformed_tool_requests, rec.malformed_tool_tokens)],
              [
                t("tokens.finishRejected"),
                recovered(rec.finish_rejection_requests, rec.finish_rejection_tokens),
              ],
              [t("tokens.recoveryTotal"), fmtInt(recoveryTokens)],
              [
                t("tokens.recoveryShare"),
                d.total_tokens > 0 ? fmtPct(recoveryTokens / d.total_tokens) : "–",
              ],
            ]}
          />
          {Object.keys(d.category_tokens).length > 0 && (
            <>
              <h3 className="border-t border-border px-4 pt-4 text-[13px] font-medium sm:px-5">
                {t("tokens.categories")}
              </h3>
              <Facts
                items={Object.entries(d.category_tokens).map(([name, tokens]) => [
                  name,
                  fmtInt(tokens),
                ])}
              />
            </>
          )}
        </Panel>
      </div>
    </div>
  );
}

function LineKey({ color }: { color: string }) {
  return (
    <span
      aria-hidden="true"
      className="h-0.5 w-3 shrink-0 rounded-full"
      style={{ background: color }}
    />
  );
}

/** Label on the left, value on the right. */
function Facts({ items, className }: { items: [ReactNode, ReactNode][]; className?: string }) {
  return (
    <dl className={cn("grid gap-x-8 gap-y-2 px-4 py-4 text-[13px] sm:px-5", className)}>
      {items.map(([label, value], i) => (
        <div key={i} className="flex min-w-0 items-baseline justify-between gap-3">
          <dt className="min-w-0 truncate text-muted-foreground">{label}</dt>
          <dd className="shrink-0 tabular-nums">{value}</dd>
        </div>
      ))}
    </dl>
  );
}

/** A round number at or above the largest value, and the lines below it. */
function scale(max: number): number[] {
  const rough = Math.max(max, 1) / 3;
  const power = 10 ** Math.floor(Math.log10(rough));
  const step = ([1, 2, 2.5, 5, 10].find((m) => m * power >= rough) ?? 10) * power;
  const count = Math.ceil(max / step);
  return Array.from({ length: Math.max(count, 1) + 1 }, (_, i) => i * step);
}

const CHART_H = 240;
const PAD = { left: 48, right: 8, top: 10, bottom: 24 };

/** Prompt size for every request, one line for each agent. */
function PromptChart({ series, filter }: { series: TokenRequestPoint[]; filter: string }) {
  const { t } = useI18n();
  const agentLabel = useAgentLabel();
  const boxRef = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(0);
  const [at, setAt] = useState<number | null>(null);

  useEffect(() => {
    const el = boxRef.current;
    if (!el) return;
    const observer = new ResizeObserver(([entry]) => setWidth(entry.contentRect.width));
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  const shown = useMemo(
    () =>
      series
        .filter((p) => filter === "all" || p.agent_type === filter)
        .sort((a, b) => a.seq - b.seq),
    [series, filter],
  );
  // The axes cover all requests, so a filtered line stays where it was.
  const [first, last, ticks] = useMemo(() => {
    let lo = Infinity;
    let hi = -Infinity;
    let max = 1;
    for (const p of series) {
      lo = Math.min(lo, p.seq);
      hi = Math.max(hi, p.seq);
      max = Math.max(max, p.prompt);
    }
    return [lo, hi, scale(max)] as const;
  }, [series]);

  const plotW = Math.max(width - PAD.left - PAD.right, 1);
  const plotH = CHART_H - PAD.top - PAD.bottom;
  const top = ticks[ticks.length - 1];
  const x = (seq: number) => PAD.left + ((seq - first) / Math.max(1, last - first)) * plotW;
  const y = (prompt: number) => PAD.top + (1 - prompt / top) * plotH;

  const lines = useMemo(() => {
    const byAgent = new Map<string, TokenRequestPoint[]>();
    for (const p of shown) {
      const points = byAgent.get(p.agent_type);
      if (points) points.push(p);
      else byAgent.set(p.agent_type, [p]);
    }
    return [...byAgent].map(([agent, points]) => ({
      agent,
      d: points
        .map((p, i) => `${i ? "L" : "M"}${x(p.seq).toFixed(1)},${y(p.prompt).toFixed(1)}`)
        .join(""),
    }));
    // x and y follow from these.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [shown, width, first, last, top]);

  const active = at === null ? undefined : shown[Math.min(at, shown.length - 1)];

  function onPointerMove(e: PointerEvent) {
    const rect = boxRef.current?.getBoundingClientRect();
    if (!rect) return;
    const seq = first + ((e.clientX - rect.left - PAD.left) / plotW) * (last - first);
    let lo = 0;
    let hi = shown.length - 1;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (shown[mid].seq < seq) lo = mid + 1;
      else hi = mid;
    }
    const nearer = lo > 0 && seq - shown[lo - 1].seq < shown[lo].seq - seq ? lo - 1 : lo;
    setAt(nearer);
  }

  function onKeyDown(e: KeyboardEvent) {
    const end = shown.length - 1;
    const from = at ?? end;
    const step = e.shiftKey ? 10 : 1;
    const next: Record<string, number> = {
      ArrowLeft: from - step,
      ArrowRight: from + step,
      Home: 0,
      End: end,
    };
    if (e.key === "Escape" && at !== null) setAt(null);
    if (!(e.key in next)) return;
    e.preventDefault();
    setAt(Math.min(Math.max(next[e.key], 0), end));
  }

  const summary = active
    ? `${t("tokens.chart.request", { n: active.seq })}, ${agentLabel(active.agent_type)}: ${active.prompt.toLocaleString()}`
    : "";

  return (
    <div
      ref={boxRef}
      role="group"
      tabIndex={0}
      aria-label={`${t("tokens.chart.label", { n: shown.length, max: fmtInt(top) })}. ${t("tokens.chart.keys")}.`}
      onPointerMove={onPointerMove}
      onPointerLeave={() => setAt(null)}
      onKeyDown={onKeyDown}
      onBlur={() => setAt(null)}
      className="relative rounded-md"
      style={{ height: CHART_H }}
    >
      {width > 0 && (
        <svg width={width} height={CHART_H} aria-hidden="true" className="motion-appear block">
          {ticks.map((v) => (
            <g key={v}>
              <line
                x1={PAD.left}
                x2={width - PAD.right}
                y1={y(v)}
                y2={y(v)}
                stroke="var(--border)"
                shapeRendering="crispEdges"
              />
              <text
                x={PAD.left - 10}
                y={y(v)}
                dy="0.32em"
                textAnchor="end"
                className="fill-muted-foreground text-2xs tabular-nums"
              >
                {fmtInt(v)}
              </text>
            </g>
          ))}
          <text
            x={PAD.left}
            y={CHART_H - 6}
            className="fill-muted-foreground text-2xs tabular-nums"
          >
            {t("tokens.chart.request", { n: first })}
          </text>
          <text
            x={width - PAD.right}
            y={CHART_H - 6}
            textAnchor="end"
            className="fill-muted-foreground text-2xs tabular-nums"
          >
            {last}
          </text>
          {lines.map((line) => (
            <path
              key={line.agent}
              d={line.d}
              fill="none"
              stroke={agentColor(line.agent)}
              strokeWidth={2}
              strokeLinejoin="round"
              strokeLinecap="round"
            />
          ))}
          {active && (
            <g>
              <line
                x1={x(active.seq)}
                x2={x(active.seq)}
                y1={PAD.top}
                y2={PAD.top + plotH}
                stroke="var(--border-strong)"
              />
              <circle
                cx={x(active.seq)}
                cy={y(active.prompt)}
                r={5}
                fill={agentColor(active.agent_type)}
                stroke="var(--card)"
                strokeWidth={2}
              />
            </g>
          )}
        </svg>
      )}
      {active && (
        <div
          className="pointer-events-none absolute top-0 z-10 rounded-lg border border-border bg-popover px-3 py-2 text-xs shadow-float"
          style={
            x(active.seq) > width / 2
              ? { right: width - x(active.seq) + 12 }
              : { left: x(active.seq) + 12 }
          }
        >
          <div className="text-muted-foreground">
            {t("tokens.chart.request", { n: active.seq })}
          </div>
          <div className="mt-1 flex items-center gap-2 whitespace-nowrap">
            <LineKey color={agentColor(active.agent_type)} />
            <strong className="font-medium tabular-nums">{active.prompt.toLocaleString()}</strong>
            <span className="text-muted-foreground">{agentLabel(active.agent_type)}</span>
          </div>
          <div className="mt-1 whitespace-nowrap tabular-nums text-muted-foreground">
            {t("tokens.output")} {active.completion.toLocaleString()}
            {active.cached > 0 && ` · ${t("tokens.cached")} ${active.cached.toLocaleString()}`}
          </div>
        </div>
      )}
      <span className="sr-only" aria-live="polite">
        {summary}
      </span>
    </div>
  );
}

function AgentTable({ agents }: { agents: TokenAgentBreakdown[] }) {
  const { t } = useI18n();
  const agentLabel = useAgentLabel();
  const columns: [string, (a: TokenAgentBreakdown) => ReactNode][] = [
    [t("tokens.requests"), (a) => a.requests.toLocaleString()],
    [t("tokens.prompt"), (a) => fmtInt(a.prompt_tokens)],
    [t("tokens.output"), (a) => fmtInt(a.completion_tokens)],
    [t("tokens.cached"), (a) => fmtInt(a.cached_input_tokens)],
    [t("tokens.uncached"), (a) => fmtInt(a.uncached_input_tokens)],
    [t("tokens.avgPrompt"), (a) => fmtInt(a.average_prompt_tokens)],
    [t("tokens.maxPrompt"), (a) => fmtInt(a.max_prompt_tokens)],
    [t("tokens.toolBytes"), (a) => fmtBytes(a.tool_result_bytes)],
    [t("tokens.skillBytes"), (a) => fmtBytes(a.skill_result_bytes)],
    [t("tokens.steps"), (a) => a.iterations.toLocaleString()],
  ];
  if (agents.length === 0) {
    return (
      <p className="px-4 py-8 text-center text-[13px] text-muted-foreground sm:px-5">
        {t("tokens.none")}
      </p>
    );
  }
  return (
    <table className="w-full min-w-5xl text-[13px]">
      <thead className="border-b border-border text-muted-foreground">
        <tr className="h-10">
          <th scope="col" className="sticky left-0 bg-card pl-4 text-left font-normal sm:pl-5">
            {t("tokens.agent")}
          </th>
          {columns.map(([label]) => (
            <th key={label} scope="col" className="whitespace-nowrap px-3 text-right font-normal last:pr-5">
              {label}
            </th>
          ))}
        </tr>
      </thead>
      <tbody className="divide-y divide-border">
        {agents.map((a) => (
          <tr key={a.agent_type} className="h-11">
            <th scope="row" className="sticky left-0 whitespace-nowrap bg-card pl-4 pr-3 text-left font-medium sm:pl-5">
              <span className="flex items-center gap-2">
                <LineKey color={agentColor(a.agent_type)} />
                {agentLabel(a.agent_type)}
              </span>
            </th>
            {columns.map(([label, value]) => (
              <td key={label} className="px-3 text-right tabular-nums last:pr-5">
                {value(a)}
              </td>
            ))}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function SourceMix({ c, label }: { c: TokenAgentContextComposition; label: string }) {
  const { t } = useI18n();
  const parts = [
    { label: t("tokens.source.system"), bytes: c.system_bytes, color: "var(--series-1)" },
    { label: t("tokens.source.assistant"), bytes: c.assistant_bytes, color: "var(--series-2)" },
    { label: t("tokens.source.tool"), bytes: c.tool_result_bytes, color: "var(--series-3)" },
    { label: t("tokens.source.other"), bytes: c.user_other_bytes, color: "var(--series-4)" },
  ];
  const total = parts.reduce((sum, p) => sum + p.bytes, 0);
  return (
    <li className="px-4 py-4 text-[13px] sm:px-5">
      <div className="flex items-baseline justify-between gap-3">
        <span className="font-medium">
          {label}
          <span className="ml-2 font-normal text-muted-foreground">
            {t("tokens.sourceLine", { step: c.iteration, n: c.message_count })}
          </span>
        </span>
        <span className="tabular-nums">{fmtBytes(total)}</span>
      </div>
      <div
        aria-hidden="true"
        className={cn(
          "mt-2.5 flex h-2 gap-0.5 overflow-hidden rounded-full",
          total === 0 && "bg-surface-selected",
        )}
      >
        {parts.map((p) => (
          <span
            key={p.label}
            className={cn("transition-[flex-grow] duration-500 ease-enter", p.bytes > 0 && "min-w-1")}
            style={{ flexGrow: p.bytes, flexBasis: 0, background: p.color }}
          />
        ))}
      </div>
      <dl className="mt-3 grid gap-x-8 gap-y-1.5 sm:grid-cols-2">
        {parts.map((p) => (
          <div key={p.label} className="flex items-center gap-2">
            <span
              aria-hidden="true"
              className="size-2 shrink-0 rounded-[2px]"
              style={{ background: p.color }}
            />
            <dt className="flex-1 truncate text-muted-foreground">{p.label}</dt>
            <dd className="tabular-nums">{fmtBytes(p.bytes)}</dd>
          </div>
        ))}
        {c.skill_result_bytes > 0 && (
          <div className="flex items-center gap-2 text-muted-foreground">
            <span className="size-2 shrink-0" />
            <dt className="flex-1 truncate">{t("tokens.source.skill")}</dt>
            <dd className="tabular-nums">{fmtBytes(c.skill_result_bytes)}</dd>
          </div>
        )}
      </dl>
    </li>
  );
}
