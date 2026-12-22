import { useEffect, useMemo, useRef, useState, type ChangeEvent } from "react";
import { Download, Loader2, RotateCw, SearchX, Upload } from "lucide-react";
import { AnimatedNumber } from "@/components/animated-number";
import { SearchField } from "@/components/page";
import { ActionBar, useLastCount } from "@/components/selection-bar";
import { EmptyState } from "@/components/states";
import { Button } from "@/components/ui/button";
import { confirmAction } from "@/components/ui/confirm";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  useEnvironmentSettings,
  useImportSettings,
  useUpdateEnvironmentSettings,
} from "@/api/queries";
import { api } from "@/api/client";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import type {
  EnvironmentSettings,
  EnvironmentVariableSetting,
  SettingsBackup,
  SettingsImportResult,
} from "@/types/api";
import { CodeInput, SaveButton, SettingsHead, SettingsQuery, useSave } from "./parts";

export default function EnvironmentTab() {
  const { t } = useI18n();
  const environment = useEnvironmentSettings();
  const update = useUpdateEnvironmentSettings();
  const [values, setValues] = useState<Record<string, string>>({});
  const [changes, setChanges] = useState<Record<string, string>>({});
  const [filter, setFilter] = useState("");
  const [category, setCategory] = useState("all");
  const [restartRequired, setRestartRequired] = useState(false);

  function reset(data: EnvironmentSettings) {
    setValues(Object.fromEntries(data.variables.map((v) => [v.key, v.value ?? ""])));
    setChanges({});
  }

  useEffect(() => {
    if (environment.data) reset(environment.data);
  }, [environment.data]);

  function change(variable: EnvironmentVariableSetting, value: string) {
    setValues((current) => ({ ...current, [variable.key]: value }));
    setChanges((current) => {
      const next = { ...current };
      if (value === (variable.value ?? "")) delete next[variable.key];
      else next[variable.key] = value;
      return next;
    });
  }

  const { state, save } = useSave(async () => {
    const response = await update.mutateAsync(changes);
    setRestartRequired(Boolean(response.restartRequired));
    setChanges({});
  });

  const changed = Object.keys(changes).length;
  const shownCount = useLastCount(changed);
  const categories = useMemo(
    () => [...new Set((environment.data?.variables ?? []).map((v) => v.category))],
    [environment.data],
  );
  const groups = Object.entries(filterEnvironment(environment.data, filter, category));

  return (
    <SettingsQuery query={environment} errorTitle={t("settings.env.loadFailed")}>
      <div className="space-y-6">
        {restartRequired && (
          <div
            role="status"
            className="motion-swap flex items-start gap-3 rounded-xl border border-ink-medium/25 bg-tint-medium px-4 py-3.5"
          >
            <RotateCw className="mt-0.5 size-4 shrink-0 text-ink-medium" aria-hidden="true" />
            <div>
              <p className="text-sm font-medium">{t("settings.env.restartTitle")}</p>
              <p className="mt-0.5 text-[13px] text-muted-foreground">
                {t("settings.env.restartText")}
              </p>
            </div>
          </div>
        )}

        <BackupPanel onRestartRequired={() => setRestartRequired(true)} />

        <div>
          <div className="mb-4">
            <h2 className="text-base font-medium">{t("settings.env.title")}</h2>
            <p className="mt-1 text-[13px] text-muted-foreground">
              {t("settings.env.text", { file: environment.data?.envFile || "~/.xalgorix.env" })}{" "}
              {t("settings.keepMasked")}
            </p>
          </div>
          <div className="mb-3 flex gap-2">
            <SearchField
              value={filter}
              onChange={setFilter}
              placeholder={t("settings.env.search")}
              className="sm:max-w-sm"
            />
            <Select value={category} onValueChange={setCategory}>
              <SelectTrigger className="w-36 shrink-0 sm:w-44" aria-label={t("settings.env.filter")}>
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">{t("settings.env.all")}</SelectItem>
                {categories.map((name) => (
                  <SelectItem key={name} value={name}>
                    {name}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>

          {groups.length === 0 ? (
            <EmptyState
              icon={<SearchX />}
              title={t("settings.env.none")}
              description={t("settings.env.noneHint")}
              action={
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => {
                    setFilter("");
                    setCategory("all");
                  }}
                >
                  {t("scans.clearFilters")}
                </Button>
              }
            />
          ) : (
            <div className="space-y-4">
              {groups.map(([name, variables]) => (
                <section
                  key={name}
                  className="overflow-hidden rounded-xl border border-border bg-card"
                >
                  <h3 className="border-b border-border px-4 py-3 text-sm font-medium sm:px-6">
                    {name}
                  </h3>
                  <div className="divide-y divide-border">
                    {variables.map((variable) => (
                      <EnvironmentRow
                        key={variable.key}
                        variable={variable}
                        value={values[variable.key] ?? variable.value ?? ""}
                        changed={Object.prototype.hasOwnProperty.call(changes, variable.key)}
                        onChange={(value) => change(variable, value)}
                      />
                    ))}
                  </div>
                </section>
              ))}
            </div>
          )}

          <ActionBar open={changed > 0} label={t("settings.save")}>
            <span className="mr-2 whitespace-nowrap text-[13px]" role="status">
              {shownCount === 1 ? (
                t("settings.env.unsavedOne")
              ) : (
                <AnimatedNumber value={t("settings.env.unsaved", { n: shownCount })} />
              )}
            </span>
            <Button
              size="sm"
              variant="ghost"
              onClick={() => environment.data && reset(environment.data)}
            >
              {t("settings.env.discard")}
            </Button>
            <SaveButton type="button" state={state} onClick={() => void save()} />
          </ActionBar>
        </div>
      </div>
    </SettingsQuery>
  );
}

function filterEnvironment(
  data: EnvironmentSettings | undefined,
  filter: string,
  category: string,
): Record<string, EnvironmentVariableSetting[]> {
  const needle = filter.trim().toLowerCase();
  const groups: Record<string, EnvironmentVariableSetting[]> = {};
  for (const v of data?.variables ?? []) {
    if (category !== "all" && v.category !== category) continue;
    const text = [v.key, v.label, v.category, v.description].join(" ").toLowerCase();
    if (needle && !text.includes(needle)) continue;
    (groups[v.category] ||= []).push(v);
  }
  return groups;
}

function EnvironmentRow({
  variable,
  value,
  changed,
  onChange,
}: {
  variable: EnvironmentVariableSetting;
  value: string;
  changed: boolean;
  onChange: (value: string) => void;
}) {
  const { t } = useI18n();
  const labelId = `env-${variable.key}`;
  return (
    <div className="grid gap-x-10 gap-y-3 px-4 py-4 sm:px-6 lg:grid-cols-[minmax(0,1fr)_20rem] lg:items-center">
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5">
          <p id={labelId} className="text-sm font-medium">
            {variable.label}
          </p>
          {changed && (
            <span className="motion-appear text-xs text-ink-run">{t("settings.env.edited")}</span>
          )}
          {variable.requiresRestart && (
            <span className="text-xs text-muted-foreground">{t("settings.env.restart")}</span>
          )}
        </div>
        <p className="mt-0.5 text-pretty text-[13px] text-muted-foreground">
          {variable.description}
        </p>
        <p className="mt-1 flex flex-wrap gap-x-3 font-mono text-xs text-muted-foreground [overflow-wrap:anywhere]">
          <span>{variable.key}</span>
          {!variable.hasValue && variable.defaultValue && (
            <span>{t("settings.env.defaultValue", { value: variable.defaultValue })}</span>
          )}
        </p>
      </div>
      <EnvironmentControl
        variable={variable}
        labelId={labelId}
        value={value}
        onChange={onChange}
      />
    </div>
  );
}

function EnvironmentControl({
  variable,
  labelId,
  value,
  onChange,
}: {
  variable: EnvironmentVariableSetting;
  labelId: string;
  value: string;
  onChange: (value: string) => void;
}) {
  const { t } = useI18n();

  if (variable.inputType === "boolean" || variable.inputType === "select") {
    const boolean = variable.inputType === "boolean";
    const options = boolean ? ["true", "false"] : (variable.options ?? []).filter(Boolean);
    const text = (option: string) =>
      boolean && (option === "true" || option === "false")
        ? t(option === "true" ? "settings.env.on" : "settings.env.off")
        : option;
    return (
      <Select
        value={value === "" ? "__unset__" : value}
        onValueChange={(next) => onChange(next === "__unset__" ? "" : next)}
      >
        <SelectTrigger aria-labelledby={labelId}>
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value="__unset__">{t("settings.env.default")}</SelectItem>
          {/* A value written by hand in the file may not be one of the options. */}
          {(value === "" || options.includes(value) ? options : [...options, value]).map(
            (option) => (
              <SelectItem key={option} value={option}>
                {text(option)}
              </SelectItem>
            ),
          )}
        </SelectContent>
      </Select>
    );
  }

  if (variable.inputType === "multiselect") {
    const options = variable.options ?? [];
    // Empty value means "all" (the default), so render every option selected.
    const selected =
      value.trim() === ""
        ? options.map((o) => o.toLowerCase())
        : value
            .split(",")
            .map((v) => v.trim().toLowerCase())
            .filter(Boolean);
    const toggle = (option: string) => {
      const lower = option.toLowerCase();
      const set = new Set(selected);
      if (set.has(lower)) {
        if (set.size <= 1) return; // keep at least one selected
        set.delete(lower);
      } else {
        set.add(lower);
      }
      const next = options.map((o) => o.toLowerCase()).filter((o) => set.has(o));
      // All selected == default → persist as empty (unset).
      onChange(next.length === options.length ? "" : next.join(","));
    };
    return (
      <div role="group" aria-labelledby={labelId} className="flex flex-wrap gap-1.5">
        {options.map((option) => (
          <button
            key={option}
            type="button"
            aria-pressed={selected.includes(option.toLowerCase())}
            onClick={() => toggle(option)}
            className={cn(
              "h-8 rounded-md border border-input bg-card px-2.5 font-mono text-xs text-muted-foreground transition-colors duration-150",
              "hover:border-border-strong hover:text-foreground aria-pressed:border-foreground aria-pressed:text-foreground",
            )}
          >
            {option}
          </button>
        ))}
      </div>
    );
  }

  return (
    <CodeInput
      type={variable.inputType === "number" ? "number" : "text"}
      aria-labelledby={labelId}
      value={value}
      onChange={(e) => onChange(e.target.value)}
      placeholder={variable.placeholder || variable.defaultValue || ""}
    />
  );
}

// Export the full configuration (environment variables, saved sign-ins and
// provider keys, all in plain text) to a JSON file, or merge an earlier backup
// into this install. Import never removes anything the file does not mention.
function BackupPanel({ onRestartRequired }: { onRestartRequired: () => void }) {
  const { t } = useI18n();
  const importSettings = useImportSettings();
  const fileRef = useRef<HTMLInputElement>(null);
  const [summary, setSummary] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);

  async function onExport() {
    setError(null);
    setSummary([]);
    try {
      const blob = await api.exportSettings();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "xalgorix-settings-backup.json";
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (e) {
      setError(e instanceof Error ? e.message : t("settings.backup.exportFailed"));
    }
  }

  async function onImportFile(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    e.target.value = "";
    setError(null);
    setSummary([]);
    if (!file) return;
    try {
      const backup = JSON.parse(await file.text()) as SettingsBackup;
      const ok = await confirmAction({
        title: t("settings.backup.confirm"),
        description: t("settings.backup.confirmBody", {
          env: Object.keys(backup.env ?? {}).length,
          profiles: backup.profiles?.length ?? 0,
          keys: backup.llm_keys?.length ?? 0,
        }),
        action: t("settings.backup.import"),
      });
      if (!ok) return;
      const res: SettingsImportResult = await importSettings.mutateAsync(backup);
      const lines = [
        t("settings.backup.done", {
          env: res.env_applied,
          profiles: res.profiles_applied,
          keys: res.llm_keys_applied,
        }),
      ];
      if (res.env_skipped?.length) {
        lines.push(t("settings.backup.skipped", { names: res.env_skipped.join(", ") }));
      }
      lines.push(
        ...(res.profile_warnings ?? []),
        ...(res.llm_key_warnings ?? []),
        ...(res.general_warnings ?? []),
      );
      if (res.restart_required) onRestartRequired();
      setSummary(lines);
    } catch (err) {
      setError(err instanceof Error ? err.message : t("settings.backup.importFailed"));
    }
  }

  return (
    <section className="overflow-hidden rounded-xl border border-border bg-card">
      <SettingsHead title={t("settings.backup.title")} description={t("settings.backup.desc")}>
        <Button variant="outline" size="sm" onClick={() => void onExport()}>
          <Download aria-hidden="true" />
          {t("settings.backup.export")}
        </Button>
        <Button
          variant="outline"
          size="sm"
          onClick={() => fileRef.current?.click()}
          disabled={importSettings.isPending}
        >
          {importSettings.isPending ? (
            <Loader2 className="animate-spin" aria-hidden="true" />
          ) : (
            <Upload aria-hidden="true" />
          )}
          {importSettings.isPending ? t("settings.backup.importing") : t("settings.backup.import")}
        </Button>
        <input
          ref={fileRef}
          type="file"
          accept="application/json,.json"
          tabIndex={-1}
          aria-hidden="true"
          className="hidden"
          onChange={(e) => void onImportFile(e)}
        />
      </SettingsHead>
      {(summary.length > 0 || error) && (
        <div
          role={error ? "alert" : "status"}
          className={cn(
            "motion-swap space-y-1 border-t border-border px-4 py-3 text-[13px] [overflow-wrap:anywhere] sm:px-6",
            error && "text-ink-critical",
          )}
        >
          {error ? <p>{error}</p> : summary.map((line) => <p key={line}>{line}</p>)}
        </div>
      )}
    </section>
  );
}
