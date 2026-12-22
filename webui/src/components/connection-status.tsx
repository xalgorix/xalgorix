import { useWSStore } from "@/store/ws";
import { cn } from "@/lib/utils";
import { useI18n } from "@/i18n";
import { Tooltip } from "@/components/ui/tooltip";

const DOT: Record<string, string> = {
  idle: "bg-muted-foreground",
  connecting: "bg-severity-medium",
  connected: "bg-status-ok",
  disconnected: "bg-severity-critical",
  reconnecting: "bg-severity-medium",
};

/** The live connection. The word is hidden when all is well and space is short. */
export function ConnectionStatus({ compact }: { compact?: boolean }) {
  const { t } = useI18n();
  const status = useWSStore((s) => s.status);
  const label = DOT[status] ? t(`connection.${status}`) : status;
  return (
    <Tooltip label={t("connection.tooltip", { status: label })}>
      <span className="inline-flex items-center gap-2 whitespace-nowrap text-[13px] text-muted-foreground">
        <span
          aria-hidden="true"
          className={cn(
            "size-1.5 rounded-full transition-colors duration-300",
            DOT[status] || "bg-muted-foreground",
            (status === "connecting" || status === "reconnecting") && "motion-breathe",
          )}
        />
        <span className={cn(compact && "sr-only")}>{label}</span>
      </span>
    </Tooltip>
  );
}

export function ConnectionBanner() {
  const { t } = useI18n();
  const status = useWSStore((s) => s.status);
  const err = useWSStore((s) => s.lastError);
  const down = !(status === "connected" || status === "idle" || status === "connecting");
  return (
    <>
      {/* Always mounted so screen readers announce the change. Its text only
          changes when live updates stop or resume: the visible banner below
          flips between "reconnecting" and "disconnected" on every retry, and
          announcing each flip would be noise. */}
      <div role="status" className="sr-only">
        {down ? t("connection.paused") : ""}
      </div>
      {down && (
        <div className="motion-appear border-b border-border bg-tint-medium px-4 py-2 text-[13px] text-ink-medium sm:px-6">
          {status === "reconnecting"
            ? t("connection.bannerReconnecting")
            : t("connection.bannerDisconnected")}
          {err ? ` (${err})` : ""}
        </div>
      )}
    </>
  );
}
