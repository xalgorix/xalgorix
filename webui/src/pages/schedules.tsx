import { useMemo, useState, type FormEvent } from "react";
import { CalendarClock, Pencil, Play, Plus, SearchX, Trash2, X } from "lucide-react";
import { toast } from "sonner";
import { PageHeader, SearchField } from "@/components/page";
import {
  ActivityFields,
  Field,
  LogoField,
  OptionalSection,
  ScanModeField,
  SeverityPicker,
  type ActivityMode,
} from "@/components/scan-form";
import { EmptyState, ErrorState, RowsSkeleton } from "@/components/states";
import { Button } from "@/components/ui/button";
import { confirmAction } from "@/components/ui/confirm";
import { Input } from "@/components/ui/input";
import { MenuItem, MenuSeparator, RowMenu } from "@/components/ui/menu";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Sheet, SheetClose, SheetDescription, SheetTitle } from "@/components/ui/sheet";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import {
  useAuthProfiles,
  useCreateSchedule,
  useDeleteSchedule,
  useLLMSettings,
  useProviders,
  useSchedulesList,
  useTriggerSchedule,
  useUpdateSchedule,
} from "@/api/queries";
import { api } from "@/api/client";
import { getLanguage, useI18n } from "@/i18n";
import type { ScanSchedule } from "@/types/api";

const INTERVALS = ["hourly", "daily", "weekly", "monthly"];
const MONTH_DAYS = Array.from({ length: 31 }, (_, i) => i + 1);

// Intervals that carry a day component; the others only take a time of day.
function hasDayPicker(interval: string): boolean {
  return interval === "weekly" || interval === "monthly";
}

// Keep the selected day inside the range the interval's picker offers.
function clampRunDay(day: number, interval: string): number {
  if (interval === "weekly") return Math.min(Math.max(day, 0), 6);
  if (interval === "monthly") return Math.min(Math.max(day, 1), 31);
  return day;
}

function detectTimeZone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC";
  } catch {
    return "UTC";
  }
}

// Full IANA list when the browser exposes it (Chrome 99+/FF 93+/Safari 15.4+),
// otherwise just the detected zone so the picker is never empty.
function listTimeZones(detected: string): string[] {
  let all: string[] = [];
  try {
    all = Intl.supportedValuesOf?.("timeZone") ?? [];
  } catch {
    all = [];
  }
  return Array.from(new Set(["UTC", detected, ...all])).sort();
}

// Counts like Go's time.Weekday: 0 is Sunday. 4 January 1970 was one.
function weekdayName(day: number): string {
  return new Intl.DateTimeFormat(getLanguage(), { weekday: "long", timeZone: "UTC" }).format(
    new Date(Date.UTC(1970, 0, 4 + day)),
  );
}

type Translate = (key: string, vars?: Record<string, string | number>) => string;

/** When a schedule fires, in words. */
function describeInterval(s: ScanSchedule, t: Translate): string {
  if (!INTERVALS.includes(s.interval)) return s.interval;
  if (!s.run_at) return t(`schedules.every.${s.interval}`);
  return t(`schedules.at.${s.interval}`, {
    minute: s.run_at.slice(3),
    time: s.run_at,
    day: s.interval === "weekly" ? weekdayName(s.run_day ?? 0) : (s.run_day ?? 1),
  });
}

function formatDate(iso: string): string {
  return new Date(iso).toLocaleString(getLanguage(), { dateStyle: "medium", timeStyle: "short" });
}

export default function SchedulesPage() {
  const { t } = useI18n();
  const { data, isLoading, error, refetch } = useSchedulesList();
  const createMutation = useCreateSchedule();
  const updateMutation = useUpdateSchedule();
  const deleteMutation = useDeleteSchedule();
  const triggerMutation = useTriggerSchedule();
  const llmQuery = useLLMSettings();

  const [q, setQ] = useState("");
  const [dialogOpen, setDialogOpen] = useState(false);
  const [editingSchedule, setEditingSchedule] = useState<ScanSchedule | null>(
    null,
  );

  // Form State
  const [name, setName] = useState("");
  const [interval, setInterval] = useState("daily");
  // Day/time-of-day anchor. `runAt` empty means "run one interval after
  // creation or the last run" — the behavior schedules had before this was
  // configurable — so existing schedules keep working untouched.
  const [runAt, setRunAt] = useState("");
  const [runDay, setRunDay] = useState(1);
  const [timezone, setTimezone] = useState(detectTimeZone);
  const [targetsText, setTargetsText] = useState("");
  const [scanMode, setScanMode] = useState("single");
  const [reconMode, setReconMode] = useState<ActivityMode>("active");
  const [scanIntensity, setScanIntensity] = useState<ActivityMode>("active");
  const [instruction, setInstruction] = useState("");
  const [model, setModel] = useState("");
  // Optional "<provider>:<profileId>" key naming a stored AuthProfile
  // (provider-catalog-and-oauth, R11.1, R14.4). Empty string means
  // "let the server pick" — don't send provider_profile at trigger
  // time and the legacy / catalog-default path applies.
  const [providerProfile, setProviderProfile] = useState("");
  const [companyName, setCompanyName] = useState("");
  const [logoPath, setLogoPath] = useState("");
  const [logoFileName, setLogoFileName] = useState("");
  const [logoUploading, setLogoUploading] = useState(false);
  const [discordWebhook, setDiscordWebhook] = useState("");
  const [severityFilter, setSeverityFilter] = useState<string[]>([]);
  const [formError, setFormError] = useState<string | null>(null);

  const schedules = useMemo<ScanSchedule[]>(() => {
    let list: ScanSchedule[] = data ?? [];
    if (q.trim()) {
      const needle = q.toLowerCase();
      list = list.filter(
        (s) =>
          s.name.toLowerCase().includes(needle) ||
          s.targets.some((target) => target.toLowerCase().includes(needle)),
      );
    }
    return list;
  }, [data, q]);

  // Provider profile picker source. Mirrors new-scan.tsx — we look up
  // each profile's catalog entry to render `displayName · profileId`.
  // When neither query has loaded yet the picker collapses to the
  // single "Server default" option.
  const timeZoneOptions = useMemo(
    () => listTimeZones(detectTimeZone()),
    [],
  );

  const profilesQuery = useAuthProfiles();
  const catalogQuery = useProviders();
  const profileOptions = useMemo(() => {
    const profiles = profilesQuery.data ?? [];
    const catalog = catalogQuery.data ?? [];
    const byID = new Map(catalog.map((e) => [e.id, e]));
    return profiles.map((p) => {
      const entry = byID.get(p.provider);
      const display = entry?.displayName ?? p.provider;
      return {
        value: `${p.provider}:${p.profileId}`,
        label: `${display} · ${p.profileId}`,
      };
    });
  }, [profilesQuery.data, catalogQuery.data]);

  // Open dialog for new schedule
  function handleNewSchedule() {
    setEditingSchedule(null);
    setName("");
    setInterval("daily");
    setRunAt("");
    setRunDay(1);
    setTimezone(detectTimeZone());
    setTargetsText("");
    setScanMode("single");
    setReconMode("active");
    setScanIntensity("active");
    setInstruction("");
    setModel("");
    setCompanyName("");
    setLogoPath("");
    setLogoFileName("");
    setDiscordWebhook("");
    setSeverityFilter([]);
    setProviderProfile("");
    setFormError(null);
    setDialogOpen(true);
  }

  // Open dialog to edit schedule
  function handleEditSchedule(sch: ScanSchedule) {
    setEditingSchedule(sch);
    setName(sch.name);
    setInterval(sch.interval);
    setRunAt(sch.run_at || "");
    setRunDay(clampRunDay(sch.run_day ?? 1, sch.interval));
    setTimezone(sch.timezone || detectTimeZone());
    setTargetsText(sch.targets.join("\n"));
    setScanMode(sch.scan_mode || "single");
    const nextScanIntensity = sch.scan_intensity || "active";
    setScanIntensity(nextScanIntensity);
    setReconMode(
      nextScanIntensity === "passive" ? "passive" : sch.recon_mode || "active",
    );
    setInstruction(sch.instruction || "");
    setModel(sch.model || "");
    setCompanyName(sch.company_name || "");
    setLogoPath(sch.logo_path || "");
    setLogoFileName(sch.logo_path ? t("schedules.logoSaved") : "");
    setDiscordWebhook(sch.discord_webhook || "");
    setSeverityFilter(sch.severity_filter || []);
    setProviderProfile(sch.provider_profile || "");
    setFormError(null);
    setDialogOpen(true);
  }

  // Toggle enabled/disabled inline
  async function handleToggleEnabled(sch: ScanSchedule, enabled: boolean) {
    try {
      await updateMutation.mutateAsync({
        id: sch.id,
        schedule: { ...sch, enabled },
      });
    } catch (err) {
      toast.error(t("schedules.toggleFailed"), {
        description: err instanceof Error ? err.message : undefined,
      });
    }
  }

  // Trigger ad-hoc scan execution
  async function handleTrigger(sch: ScanSchedule) {
    const ok = await confirmAction({
      title: t("schedules.runTitle", { name: sch.name }),
      description: t("schedules.runBody"),
      action: t("schedules.run"),
    });
    if (!ok) return;
    try {
      await triggerMutation.mutateAsync(sch.id);
      toast.success(t("schedules.started"));
    } catch (err) {
      toast.error(t("schedules.runFailed"), {
        description: err instanceof Error ? err.message : undefined,
      });
    }
  }

  // Delete schedule
  async function handleDelete(sch: ScanSchedule) {
    const ok = await confirmAction({
      title: t("schedules.deleteTitle", { name: sch.name }),
      description: t("schedules.deleteBody"),
      action: t("common.delete"),
      destructive: true,
    });
    if (!ok) return;
    try {
      await deleteMutation.mutateAsync(sch.id);
      toast.success(t("schedules.deleted"));
    } catch (err) {
      toast.error(t("common.deleteFailed"), {
        description: err instanceof Error ? err.message : undefined,
      });
    }
  }

  // Logo upload
  async function uploadReportLogo(file?: File) {
    if (!file) return;
    setFormError(null);
    if (!/\.(png|jpe?g)$/i.test(file.name)) {
      setFormError(t("newScan.logo.badType"));
      return;
    }
    setLogoUploading(true);
    try {
      const res = await api.uploadLogo(file);
      setLogoPath(res.path);
      setLogoFileName(res.filename || file.name);
    } catch (err) {
      setFormError(
        err instanceof Error ? err.message : t("newScan.logo.failed"),
      );
    } finally {
      setLogoUploading(false);
    }
  }

  // Form Submit
  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setFormError(null);

    const targets = targetsText
      .split(/[\n,]/)
      .map((entry) => entry.trim())
      .filter(Boolean);

    if (targets.length === 0) {
      setFormError(t("newScan.error.noTarget"));
      return;
    }

    const payload = {
      name: name.trim() || undefined,
      interval,
      run_at: runAt || undefined,
      run_day: hasDayPicker(interval) ? runDay : undefined,
      // Only meaningful alongside a time of day; omit it otherwise so the
      // schedule stays on the legacy relative behavior.
      timezone: runAt ? timezone : undefined,
      targets,
      scan_mode: scanMode,
      recon_mode: reconMode,
      scan_intensity: scanIntensity,
      instruction: instruction.trim() || undefined,
      model: model || undefined,
      provider_profile: providerProfile || undefined,
      company_name: companyName.trim() || undefined,
      logo_path: logoPath || undefined,
      discord_webhook: discordWebhook.trim() || undefined,
      severity_filter: severityFilter.length ? severityFilter : undefined,
      enabled: editingSchedule ? editingSchedule.enabled : true,
    } as any;

    try {
      if (editingSchedule) {
        await updateMutation.mutateAsync({
          id: editingSchedule.id,
          schedule: payload,
        });
      } else {
        await createMutation.mutateAsync(payload);
      }
      setDialogOpen(false);
    } catch (err) {
      setFormError(
        err instanceof Error ? err.message : t("schedules.saveFailed"),
      );
    }
  }

  const saving = createMutation.isPending || updateMutation.isPending;

  return (
    <div className="space-y-6">
      <PageHeader
        title={t("schedules.title")}
        description={t("schedules.subtitle")}
        actions={
          <Button size="sm" onClick={handleNewSchedule}>
            <Plus aria-hidden="true" />
            {t("schedules.new")}
          </Button>
        }
      />

      <div>
        {/* Stays while something is typed, so a search can always be undone. */}
        {((data?.length ?? 0) > 0 || q) && (
          <SearchField
            value={q}
            onChange={setQ}
            placeholder={t("schedules.search")}
            className="mb-3 sm:max-w-sm"
          />
        )}

        {error ? (
          <ErrorState
            title={t("schedules.loadFailed")}
            description={error instanceof Error ? error.message : t("common.unknownError")}
            action={
              <Button size="sm" variant="outline" onClick={() => refetch()}>
                {t("common.retry")}
              </Button>
            }
          />
        ) : isLoading ? (
          <div className="rounded-xl border border-border bg-card">
            <RowsSkeleton rows={4} />
          </div>
        ) : schedules.length === 0 ? (
          q.trim() ? (
            <EmptyState key="filtered" icon={<SearchX />} title={t("schedules.noMatch")} />
          ) : (
            <EmptyState
              key="none"
              icon={<CalendarClock />}
              title={t("schedules.emptyTitle")}
              description={t("schedules.emptyDescription")}
              action={
                <Button size="sm" onClick={handleNewSchedule}>
                  <Plus aria-hidden="true" />
                  {t("schedules.create")}
                </Button>
              }
            />
          )
        ) : (
          <div className="overflow-hidden rounded-xl border border-border bg-card">
            <table className="w-full table-fixed text-sm">
              <thead className="border-b border-border text-[13px] text-muted-foreground">
                <tr className="h-10">
                  <th scope="col" className="pl-4 text-left font-normal sm:pl-5">
                    {t("schedules.label.name")}
                  </th>
                  <th scope="col" className="hidden w-60 text-left font-normal lg:table-cell">
                    {t("schedules.col.when")}
                  </th>
                  <th scope="col" className="hidden w-48 text-left font-normal xl:table-cell">
                    {t("schedules.col.last")}
                  </th>
                  <th scope="col" className="hidden w-48 text-left font-normal xl:table-cell">
                    {t("schedules.col.next")}
                  </th>
                  <th scope="col" className="w-14 text-left font-normal">
                    {t("schedules.col.on")}
                  </th>
                  <th scope="col" className="w-14">
                    <span className="sr-only">{t("scans.col.actions")}</span>
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {schedules.map((s) => (
                  <tr key={s.id}>
                    <td className="py-3 pl-4 pr-4 align-middle sm:pl-5">
                      <div className="truncate font-medium">{s.name}</div>
                      <div
                        className="mt-0.5 truncate font-mono text-xs text-muted-foreground"
                        title={s.targets.join(", ")}
                      >
                        {s.targets.join(", ")}
                      </div>
                      {/* The columns that do not fit a narrow list. */}
                      <div className="mt-1 space-y-0.5 text-[13px] text-muted-foreground xl:hidden">
                        <p className="lg:hidden">
                          {describeInterval(s, t)}
                          {s.run_at && s.timezone && `, ${s.timezone}`}
                        </p>
                        {s.enabled && (
                          <p>{t("schedules.nextAt", { when: formatDate(s.next_run) })}</p>
                        )}
                        <p>
                          {s.last_run
                            ? t("schedules.lastAt", { when: formatDate(s.last_run) })
                            : t("schedules.neverRan")}
                        </p>
                      </div>
                    </td>
                    <td className="hidden py-3 pr-4 align-middle text-[13px] lg:table-cell">
                      <div>{describeInterval(s, t)}</div>
                      {s.run_at && s.timezone && (
                        <div className="mt-0.5 truncate text-muted-foreground">{s.timezone}</div>
                      )}
                    </td>
                    <td className="hidden py-3 pr-4 align-middle text-[13px] text-muted-foreground xl:table-cell">
                      {s.last_run ? formatDate(s.last_run) : t("schedules.never")}
                    </td>
                    <td className="hidden py-3 pr-4 align-middle text-[13px] xl:table-cell">
                      {s.enabled ? (
                        formatDate(s.next_run)
                      ) : (
                        <span className="text-muted-foreground">{t("schedules.off")}</span>
                      )}
                    </td>
                    <td className="py-3 align-middle">
                      <Switch
                        className="block"
                        checked={s.enabled}
                        aria-label={t("schedules.toggle", { name: s.name })}
                        onCheckedChange={(checked) => void handleToggleEnabled(s, checked)}
                      />
                    </td>
                    <td className="py-3 pr-2 text-right align-middle sm:pr-3">
                      <RowMenu label={t("selection.actions", { name: s.name })}>
                        <MenuItem onSelect={() => void handleTrigger(s)}>
                          <Play aria-hidden="true" />
                          {t("schedules.runNow")}
                        </MenuItem>
                        <MenuItem onSelect={() => handleEditSchedule(s)}>
                          <Pencil aria-hidden="true" />
                          {t("schedules.editSettings")}
                        </MenuItem>
                        <MenuSeparator />
                        <MenuItem destructive onSelect={() => void handleDelete(s)}>
                          <Trash2 aria-hidden="true" />
                          {t("schedules.deleteSchedule")}
                        </MenuItem>
                      </RowMenu>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <Sheet open={dialogOpen} onOpenChange={setDialogOpen}>
        <form onSubmit={onSubmit} className="flex min-h-0 flex-1 flex-col">
          <header className="flex shrink-0 items-start justify-between gap-4 border-b border-border px-5 py-4 sm:px-6">
            <div>
              <SheetTitle className="text-base font-medium">
                {editingSchedule ? t("schedules.editTitle") : t("schedules.new")}
              </SheetTitle>
              <SheetDescription className="mt-0.5 text-[13px] text-muted-foreground">
                {t("schedules.formHint")}
              </SheetDescription>
            </div>
            <SheetClose asChild>
              <Button type="button" size="icon-sm" variant="ghost" aria-label={t("common.close")}>
                <X aria-hidden="true" />
              </Button>
            </SheetClose>
          </header>

          <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain">
            <div className="space-y-5 px-5 py-5 sm:px-6">
              <Field label={t("schedules.label.name")} htmlFor="sched-name">
                <Input
                  id="sched-name"
                  required
                  placeholder={t("schedules.name.placeholder")}
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                />
              </Field>
              <Field
                label={t("newScan.label.targets")}
                htmlFor="sched-targets"
                hint={t("newScan.targets.hint")}
              >
                <Textarea
                  id="sched-targets"
                  required
                  rows={3}
                  spellCheck={false}
                  autoCapitalize="none"
                  placeholder={"example.com\napi.example.com"}
                  value={targetsText}
                  onChange={(e) => setTargetsText(e.target.value)}
                  className="font-mono sm:text-[13px]"
                />
              </Field>

              <div>
                <div className="grid gap-4 sm:grid-cols-2">
                  <Field label={t("schedules.label.interval")} htmlFor="sched-interval">
                    <Select
                      value={interval}
                      onValueChange={(v) => {
                        setInterval(v);
                        // Weekdays are 0-6 and days of month 1-31, so carry the
                        // selection into the range the new picker can display.
                        setRunDay((cur) => clampRunDay(cur, v));
                      }}
                    >
                      <SelectTrigger id="sched-interval">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {INTERVALS.map((value) => (
                          <SelectItem key={value} value={value}>
                            {t(`schedules.every.${value}`)}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </Field>
                  {hasDayPicker(interval) && (
                    <Field
                      className="motion-appear"
                      label={
                        interval === "weekly"
                          ? t("schedules.label.weekday")
                          : t("schedules.label.monthday")
                      }
                      htmlFor="sched-run-day"
                    >
                      <Select value={String(runDay)} onValueChange={(v) => setRunDay(Number(v))}>
                        <SelectTrigger id="sched-run-day">
                          <SelectValue />
                        </SelectTrigger>
                        <SelectContent className="max-h-72">
                          {interval === "weekly"
                            ? Array.from({ length: 7 }, (_, day) => (
                                <SelectItem key={day} value={String(day)}>
                                  {weekdayName(day)}
                                </SelectItem>
                              ))
                            : MONTH_DAYS.map((day) => (
                                <SelectItem key={day} value={String(day)}>
                                  {day}
                                </SelectItem>
                              ))}
                        </SelectContent>
                      </Select>
                    </Field>
                  )}
                  <Field label={t("schedules.label.runAt")} htmlFor="sched-run-at">
                    <Input
                      id="sched-run-at"
                      type="time"
                      value={runAt}
                      onChange={(e) => setRunAt(e.target.value)}
                    />
                  </Field>
                  <Field label={t("schedules.label.timezone")} htmlFor="sched-timezone">
                    <Select value={timezone} onValueChange={setTimezone} disabled={!runAt}>
                      <SelectTrigger id="sched-timezone">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent className="max-h-72">
                        {timeZoneOptions.map((tz) => (
                          <SelectItem key={tz} value={tz}>
                            {tz}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </Field>
                </div>
                <p className="mt-1.5 text-pretty text-[13px] text-muted-foreground">
                  {interval === "hourly" && `${t("schedules.hint.hourly")} `}
                  {interval === "monthly" && `${t("schedules.hint.monthly")} `}
                  {t("schedules.hint.blank")}
                </p>
              </div>

              <ScanModeField value={scanMode} onChange={setScanMode} />
            </div>

            <div className="border-t border-border sm:px-1">
              <OptionalSection
                title={t("newScan.section.targetAccess")}
                description={t("newScan.access.description")}
                value={
                  scanIntensity === "passive"
                    ? t("newScan.access.passive")
                    : reconMode === "passive"
                      ? t("newScan.access.mixed")
                      : t("newScan.access.active")
                }
              >
                <ActivityFields
                  recon={reconMode}
                  intensity={scanIntensity}
                  onChange={(next) => {
                    setReconMode(next.recon);
                    setScanIntensity(next.intensity);
                  }}
                />
              </OptionalSection>
              <OptionalSection
                title={t("newScan.section.refinement")}
                description={t("newScan.focus.description")}
                value={
                  [
                    instruction.trim() && t("newScan.instruction.set"),
                    severityFilter.map((sev) => t(`severity.${sev}`)).join(", "),
                  ]
                    .filter(Boolean)
                    .join(" · ") || undefined
                }
              >
                <Field label={t("newScan.label.customInstruction")} htmlFor="sched-instruction">
                  <Textarea
                    id="sched-instruction"
                    rows={3}
                    placeholder={t("newScan.instruction.placeholder")}
                    value={instruction}
                    onChange={(e) => setInstruction(e.target.value)}
                  />
                </Field>
                <SeverityPicker selected={severityFilter} onChange={setSeverityFilter} />
              </OptionalSection>
              <OptionalSection
                title={t("newScan.section.model")}
                description={t("schedules.model.description")}
                value={model.trim() || providerProfile || t("newScan.model.default")}
              >
                <Field
                  label={t("newScan.label.modelOverride")}
                  htmlFor="sched-model"
                  hint={
                    llmQuery.data?.model
                      ? t("newScan.model.hintNamed", { model: llmQuery.data.model })
                      : t("newScan.model.hint")
                  }
                >
                  <Input
                    id="sched-model"
                    spellCheck={false}
                    autoCapitalize="none"
                    placeholder={llmQuery.data?.model || "model-name"}
                    value={model}
                    onChange={(e) => setModel(e.target.value)}
                  />
                </Field>
                <Field label={t("newScan.label.providerProfile")} hint={t("newScan.profile.hint")}>
                  <Select
                    value={providerProfile || "default"}
                    onValueChange={(v) => setProviderProfile(v === "default" ? "" : v)}
                  >
                    <SelectTrigger aria-label={t("newScan.label.providerProfile")}>
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="default">{t("newScan.model.default")}</SelectItem>
                      {profileOptions.map((opt) => (
                        <SelectItem key={opt.value} value={opt.value}>
                          {opt.label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </Field>
              </OptionalSection>
              <OptionalSection
                title={t("schedules.section.report")}
                description={t("schedules.report.description")}
                value={companyName.trim() || logoFileName || undefined}
              >
                <Field label={t("newScan.label.brandName")} htmlFor="sched-company">
                  <Input
                    id="sched-company"
                    placeholder={t("newScan.brand.placeholder")}
                    value={companyName}
                    onChange={(e) => setCompanyName(e.target.value)}
                  />
                </Field>
                <LogoField
                  path={logoPath}
                  fileName={logoFileName}
                  uploading={logoUploading}
                  onUpload={(file) => void uploadReportLogo(file)}
                  onRemove={() => {
                    setLogoPath("");
                    setLogoFileName("");
                  }}
                />
                <Field label={t("schedules.label.discord")} htmlFor="sched-webhook">
                  <Input
                    id="sched-webhook"
                    spellCheck={false}
                    autoCapitalize="none"
                    placeholder="https://discord.com/api/webhooks/…"
                    value={discordWebhook}
                    onChange={(e) => setDiscordWebhook(e.target.value)}
                  />
                </Field>
              </OptionalSection>
            </div>
          </div>

          <footer className="shrink-0 border-t border-border px-5 py-3 sm:px-6">
            {formError && (
              <p
                role="alert"
                className="motion-swap mb-3 rounded-lg border border-ink-critical/25 bg-tint-critical px-3 py-2.5 text-[13px] [overflow-wrap:anywhere]"
              >
                {formError}
              </p>
            )}
            <div className="flex justify-end gap-2">
              <Button type="button" variant="outline" onClick={() => setDialogOpen(false)}>
                {t("common.cancel")}
              </Button>
              <Button type="submit" disabled={saving || !targetsText.trim()}>
                {saving ? t("schedules.saving") : t("schedules.saveSchedule")}
              </Button>
            </div>
          </footer>
        </form>
      </Sheet>
    </div>
  );
}
