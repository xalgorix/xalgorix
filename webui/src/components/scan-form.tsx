// The parts the New scan page and the schedule editor have in common.
import { useId, useRef, type ReactNode } from "react";
import { ChevronRight, ImageIcon, Loader2, Upload, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { PHASES } from "@/components/phase-progress";
import { SEVERITIES, SEVERITY_SOLID } from "@/components/severity-badge";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";

export type ActivityMode = "active" | "passive";

/** Label, control, and a line of help under it. */
export function Field({
  label,
  htmlFor,
  hint,
  children,
  className,
}: {
  label: ReactNode;
  htmlFor?: string;
  hint?: ReactNode;
  children: ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("min-w-0 space-y-1.5", className)}>
      <Label htmlFor={htmlFor}>{label}</Label>
      {children}
      {hint && <p className="text-pretty text-[13px] text-muted-foreground">{hint}</p>}
    </div>
  );
}

/** Optional settings behind a row that says what they are set to. */
export function OptionalSection({
  title,
  description,
  value,
  children,
}: {
  title: string;
  description: string;
  /** What is set now, shown at the end of the row. */
  value?: ReactNode;
  children: ReactNode;
}) {
  return (
    <details data-motion className="group border-b border-border last:border-0">
      <summary className="flex cursor-pointer list-none items-center gap-3 px-4 py-3.5 transition-colors hover:bg-surface-hover focus-visible:-outline-offset-2 sm:px-5 [&::-webkit-details-marker]:hidden">
        <ChevronRight
          aria-hidden="true"
          className="size-4 shrink-0 text-muted-foreground transition-transform duration-200 ease-enter group-open:rotate-90"
        />
        <span className="min-w-0 flex-1">
          <span className="block text-sm font-medium">{title}</span>
          <span className="block text-pretty text-[13px] text-muted-foreground">{description}</span>
        </span>
        {value && (
          <span className="motion-appear max-w-[40%] shrink-0 truncate text-[13px] text-muted-foreground">
            {value}
          </span>
        )}
      </summary>
      <div className="space-y-5 px-4 pb-5 pt-1 sm:pl-12 sm:pr-5">{children}</div>
    </details>
  );
}

/** One answer out of a few, each with a line of explanation. Real radio
 * buttons, so the arrow keys work. */
export function ChoiceGroup<T extends string>({
  label,
  value,
  onChange,
  options,
  className,
}: {
  label: string;
  value: T;
  onChange: (value: T) => void;
  options: { value: T; label: string; hint: string; disabled?: boolean }[];
  className?: string;
}) {
  const name = useId();
  return (
    <fieldset className="min-w-0">
      <legend className="mb-1.5 text-[13px] font-medium">{label}</legend>
      <div className={cn("grid gap-2", className)}>
        {options.map((o) => (
          <label
            key={o.value}
            className={cn(
              "relative flex cursor-pointer gap-3 rounded-lg border border-input bg-card p-3 transition-colors duration-150 hover:border-border-strong",
              "has-[:checked]:border-foreground has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-offset-2 has-[:focus-visible]:outline-ring",
              o.disabled && "cursor-not-allowed opacity-50",
            )}
          >
            <input
              type="radio"
              name={name}
              value={o.value}
              checked={value === o.value}
              disabled={o.disabled}
              onChange={() => onChange(o.value)}
              className="peer sr-only"
            />
            <span
              aria-hidden="true"
              className="mt-0.5 grid size-4 shrink-0 place-items-center rounded-full border border-border-strong transition-colors duration-150 after:size-1.5 after:scale-0 after:rounded-full after:bg-primary-foreground after:transition-transform after:duration-200 after:ease-enter peer-checked:border-primary peer-checked:bg-primary peer-checked:after:scale-100"
            />
            <span className="min-w-0">
              <span className="block text-sm font-medium">{o.label}</span>
              <span className="mt-0.5 block text-pretty text-[13px] text-muted-foreground">
                {o.hint}
              </span>
            </span>
          </label>
        ))}
      </div>
    </fieldset>
  );
}

export function ScanModeField({
  value,
  onChange,
}: {
  value: string;
  onChange: (value: string) => void;
}) {
  const { t } = useI18n();
  return (
    <ChoiceGroup
      label={t("newScan.section.scanMode")}
      value={value}
      onChange={onChange}
      className="sm:grid-cols-3"
      options={["single", "wildcard", "dast"].map((mode) => ({
        value: mode,
        label: t(`scanMode.${mode}`),
        hint: t(`scanMode.${mode}.hint`),
      }))}
    />
  );
}

/** What the scan may send. Passive testing always means passive recon too. */
export function ActivityFields({
  recon,
  intensity,
  onChange,
}: {
  recon: ActivityMode;
  intensity: ActivityMode;
  onChange: (next: { recon: ActivityMode; intensity: ActivityMode }) => void;
}) {
  const { t } = useI18n();
  const option = (value: ActivityMode, disabled = false) => ({
    value,
    label: t(`activity.${value}`),
    hint: t(`activity.${value}.hint`),
    disabled,
  });
  return (
    <div className="grid gap-5 sm:grid-cols-2">
      <ChoiceGroup
        label={t("activity.recon")}
        value={recon}
        onChange={(next) => onChange({ recon: next, intensity })}
        options={[option("active", intensity === "passive"), option("passive")]}
      />
      <ChoiceGroup
        label={t("activity.testing")}
        value={intensity}
        onChange={(next) =>
          onChange({ recon: next === "passive" ? "passive" : recon, intensity: next })
        }
        options={[option("active"), option("passive")]}
      />
    </div>
  );
}

const CHIP_CLASS =
  "inline-flex min-w-0 items-center gap-2 rounded-md border border-input bg-card text-left text-[13px] text-muted-foreground transition-colors duration-150 hover:border-border-strong hover:text-foreground aria-pressed:border-foreground aria-pressed:text-foreground";

/** Nothing picked means every phase. */
export function PhasePicker({
  selected,
  onChange,
}: {
  selected: number[];
  onChange: (phases: number[]) => void;
}) {
  const { t } = useI18n();
  return (
    <div className="space-y-3">
      <div role="group" aria-label={t("newScan.section.phases")} className="grid gap-1.5 sm:grid-cols-2">
        {PHASES.map((p) => {
          const on = selected.includes(p.id);
          return (
            <button
              key={p.id}
              type="button"
              aria-pressed={on}
              onClick={() =>
                onChange(
                  on
                    ? selected.filter((id) => id !== p.id)
                    : [...selected, p.id].sort((a, b) => a - b),
                )
              }
              className={cn(CHIP_CLASS, "h-9 px-2.5")}
            >
              <span className="w-5 shrink-0 text-right font-mono text-xs tabular-nums">{p.id}</span>
              <span className="truncate" title={p.name}>
                {p.name}
              </span>
            </button>
          );
        })}
      </div>
      <div className="flex flex-wrap gap-2">
        <Button type="button" size="sm" variant="outline" onClick={() => onChange([])}>
          {t("newScan.phases.all")}
        </Button>
        <Button type="button" size="sm" variant="outline" onClick={() => onChange([1, 22])}>
          {t("newScan.phases.recon")}
        </Button>
      </div>
    </div>
  );
}

export function SeverityPicker({
  selected,
  onChange,
}: {
  selected: string[];
  onChange: (severities: string[]) => void;
}) {
  const { t } = useI18n();
  return (
    <fieldset className="min-w-0">
      <legend className="mb-1.5 text-[13px] font-medium">{t("newScan.label.severityFilter")}</legend>
      <div className="flex flex-wrap gap-1.5">
        {SEVERITIES.map((s) => {
          const on = selected.includes(s);
          return (
            <button
              key={s}
              type="button"
              aria-pressed={on}
              onClick={() => onChange(on ? selected.filter((x) => x !== s) : [...selected, s])}
              className={cn(CHIP_CLASS, "h-8 px-3")}
            >
              <span aria-hidden="true" className={cn("size-1.5 rounded-full", SEVERITY_SOLID[s])} />
              {t(`severity.${s}`)}
            </button>
          );
        })}
      </div>
      <p className="mt-1.5 text-[13px] text-muted-foreground">{t("newScan.severity.hint")}</p>
    </fieldset>
  );
}

/** A button that opens the file picker and shows when it is busy. */
export function FileButton({
  children,
  accept,
  multiple,
  busy = false,
  onFiles,
}: {
  children: ReactNode;
  accept: string;
  multiple?: boolean;
  busy?: boolean;
  onFiles: (files: FileList) => void;
}) {
  const ref = useRef<HTMLInputElement>(null);
  return (
    <>
      <Button
        type="button"
        size="sm"
        variant="outline"
        disabled={busy}
        onClick={() => ref.current?.click()}
      >
        {busy ? (
          <Loader2 className="animate-spin" aria-hidden="true" />
        ) : (
          <Upload aria-hidden="true" />
        )}
        {children}
      </Button>
      <input
        ref={ref}
        type="file"
        tabIndex={-1}
        aria-hidden="true"
        accept={accept}
        multiple={multiple}
        className="hidden"
        onChange={(e) => {
          // Copied, because clearing the input empties its live file list.
          const data = new DataTransfer();
          for (const file of e.currentTarget.files ?? []) data.items.add(file);
          e.currentTarget.value = "";
          if (data.files.length) onFiles(data.files);
        }}
      />
    </>
  );
}

export function LogoField({
  path,
  fileName,
  uploading,
  onUpload,
  onRemove,
}: {
  path: string;
  fileName: string;
  uploading: boolean;
  onUpload: (file: File) => void;
  onRemove: () => void;
}) {
  const { t } = useI18n();
  return (
    <Field label={t("newScan.label.brandLogo")}>
      <div className="flex items-center gap-3">
        <div className="grid size-9 shrink-0 place-items-center overflow-hidden rounded-md border border-border bg-background">
          {path ? (
            <img src={path} alt="" className="motion-appear size-full object-contain" />
          ) : (
            <ImageIcon className="size-4 text-muted-foreground" aria-hidden="true" />
          )}
        </div>
        <FileButton
          accept="image/png,image/jpeg"
          busy={uploading}
          onFiles={(files) => onUpload(files[0])}
        >
          {t("newScan.logo.upload")}
        </FileButton>
        {fileName && (
          <span className="min-w-0 truncate text-[13px] text-muted-foreground">{fileName}</span>
        )}
        {path && (
          <Button
            type="button"
            size="icon-sm"
            variant="ghost"
            onClick={onRemove}
            aria-label={t("newScan.logo.remove")}
          >
            <X aria-hidden="true" />
          </Button>
        )}
      </div>
    </Field>
  );
}
