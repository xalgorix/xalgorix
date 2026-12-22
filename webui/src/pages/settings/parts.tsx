// What the settings tabs have in common.
import {
  useEffect,
  useRef,
  useState,
  type ComponentProps,
  type FormEvent,
  type ReactNode,
} from "react";
import { Check, Loader2 } from "lucide-react";
import { toast } from "sonner";
import { ErrorState } from "@/components/states";
import { SEVERITIES } from "@/components/severity-badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";

/** The server sends a saved secret as "****", with or without its last letters. */
export function isMasked(value: string): boolean {
  const trimmed = value.trim();
  return trimmed.startsWith("****") || trimmed.includes("••••");
}

/** A field for an address, a name or a key: typed exactly, never corrected. */
export function CodeInput({ className, ...props }: ComponentProps<typeof Input>) {
  return (
    <Input
      spellCheck={false}
      autoComplete="off"
      autoCapitalize="none"
      autoCorrect="off"
      className={cn("font-mono sm:text-[13px]", className)}
      // Typing over a masked value replaces it as a whole.
      onFocus={(e) => {
        if (isMasked(e.currentTarget.value)) e.currentTarget.select();
      }}
      {...props}
    />
  );
}

type SaveState = "idle" | "saving" | "saved";

/** Runs a save, shows it on the button, and says so when it did not work. */
export function useSave(action: () => Promise<unknown>) {
  const { t } = useI18n();
  const [state, setState] = useState<SaveState>("idle");
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(timer.current), []);

  async function save() {
    window.clearTimeout(timer.current);
    setState("saving");
    try {
      await action();
      setState("saved");
      timer.current = window.setTimeout(() => setState("idle"), 2500);
    } catch (err) {
      setState("idle");
      toast.error(t("settings.saveFailed"), {
        description: err instanceof Error ? err.message : undefined,
      });
    }
  }

  return { state, save };
}

export function SaveButton({
  state,
  label,
  disabled,
  ...props
}: { state: SaveState; label?: string } & Omit<ComponentProps<typeof Button>, "children">) {
  const { t } = useI18n();
  return (
    <Button size="sm" disabled={disabled || state === "saving"} {...props}>
      <span key={state} className="motion-appear inline-flex items-center gap-2" aria-live="polite">
        {state === "saving" && <Loader2 className="animate-spin" aria-hidden="true" />}
        {state === "saved" && <Check aria-hidden="true" />}
        {state === "saving"
          ? t("settings.saving")
          : state === "saved"
            ? t("settings.savedIndicator")
            : (label ?? t("settings.save"))}
      </span>
    </Button>
  );
}

/** One group of settings that is saved together. */
export function SettingsForm({
  title,
  description,
  children,
  saveState,
  onSave,
  disabled,
  note,
}: {
  title: string;
  description?: ReactNode;
  children: ReactNode;
  saveState: SaveState;
  onSave: () => void;
  disabled?: boolean;
  /** A line next to the button. */
  note?: ReactNode;
}) {
  return (
    <form
      // The server puts numbers into its own range. The browser must not refuse the
      // whole form because of one field that was set outside it before.
      noValidate
      onSubmit={(e: FormEvent) => {
        e.preventDefault();
        if (!disabled && saveState !== "saving") onSave();
      }}
      className="overflow-hidden rounded-xl border border-border bg-card"
    >
      <SettingsHead title={title} description={description} />
      <div className="space-y-5 px-4 pb-6 sm:px-6">{children}</div>
      <div className="flex min-h-14 items-center justify-between gap-4 border-t border-border bg-background px-4 py-2.5 sm:px-6">
        <p className="text-pretty text-[13px] text-muted-foreground">{note}</p>
        <SaveButton type="submit" state={saveState} disabled={disabled} className="shrink-0" />
      </div>
    </form>
  );
}

export function SettingsHead({
  title,
  description,
  children,
}: {
  title: string;
  description?: ReactNode;
  children?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3 px-4 py-5 sm:px-6">
      <div className="min-w-0 flex-1 basis-64">
        <h2 className="text-base font-medium">{title}</h2>
        {description && (
          <p className="mt-1 max-w-2xl text-pretty text-[13px] text-muted-foreground [overflow-wrap:anywhere]">
            {description}
          </p>
        )}
      </div>
      {children && <div className="flex shrink-0 flex-wrap items-center gap-2">{children}</div>}
    </div>
  );
}

/** Loading, failed, or the settings themselves. */
export function SettingsQuery({
  query,
  errorTitle,
  children,
}: {
  query: { isLoading: boolean; error: unknown; refetch: () => unknown };
  errorTitle: string;
  children: ReactNode;
}) {
  const { t } = useI18n();
  if (query.isLoading) {
    return (
      <div role="status">
        <span className="sr-only">{t("common.loading")}</span>
        <Skeleton className="h-72 rounded-xl" />
      </div>
    );
  }
  if (query.error) {
    return (
      <ErrorState
        title={errorTitle}
        description={query.error instanceof Error ? query.error.message : t("common.unknownError")}
        action={
          <Button size="sm" variant="outline" onClick={() => query.refetch()}>
            {t("common.retry")}
          </Button>
        }
      />
    );
  }
  return children;
}

export function SeveritySelect({
  id,
  value,
  onChange,
}: {
  id: string;
  /** Empty means the scanner's default. */
  value: string;
  onChange: (value: string) => void;
}) {
  const { t } = useI18n();
  return (
    <Select
      value={value || "__unset__"}
      onValueChange={(next) => onChange(next === "__unset__" ? "" : next)}
    >
      <SelectTrigger id={id}>
        <SelectValue />
      </SelectTrigger>
      <SelectContent>
        <SelectItem value="__unset__">{t("settings.minSeverity.default")}</SelectItem>
        {[...SEVERITIES].reverse().map((s) => (
          <SelectItem key={s} value={s}>
            {t(`severity.${s}`)}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}
