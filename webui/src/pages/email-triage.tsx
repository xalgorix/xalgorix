import { useMemo } from "react";
import { Link } from "react-router-dom";
import { Mail } from "lucide-react";
import { PageHeader, Panel } from "@/components/page";
import { EmptyState } from "@/components/states";
import { Button } from "@/components/ui/button";
import { useAgentMail } from "@/api/queries";
import { useWSStore, type FeedEvent } from "@/store/ws";
import { useI18n } from "@/i18n";
import { useArrivals } from "@/lib/motion";
import { cn, timeAgo } from "@/lib/utils";

const AGENTMAIL_EVENT_TYPES = new Set([
  "agentmail",
  "agentmail_event",
  "agentmail_message",
  "agentmail_received",
  "email_received",
]);

const AGENTMAIL_ACTIONS = new Set([
  "create_inbox",
  "list_inboxes",
  "get_inbox",
  "list_messages",
  "get_message",
  "wait_for_email",
]);

function isAgentMailEvent(event: FeedEvent): boolean {
  const type = (event.type || "").trim().toLowerCase();
  const toolName = (event.tool_name || "").trim().toLowerCase();
  const action = (event.tool_args?.action || "").trim().toLowerCase();

  if (toolName === "agentmail") return true;
  if (AGENTMAIL_EVENT_TYPES.has(type)) return true;
  return type.startsWith("agentmail_") || AGENTMAIL_ACTIONS.has(action);
}

function eventTitle(event: FeedEvent): string {
  const action = event.tool_args?.action;
  if (event.tool_name === "agentmail" && action) {
    return action.replaceAll("_", " ");
  }
  return event.type || "event";
}

export default function EmailTriagePage() {
  const { t } = useI18n();
  const { data: mail } = useAgentMail();
  const events = useWSStore((s) => s.events);

  const emailEvents = useMemo<FeedEvent[]>(
    () => events.filter((e: FeedEvent) => isAgentMailEvent(e)),
    [events],
  );

  const configured = !!mail?.pod && !!mail?.hasApiKey;
  const shown = emailEvents.slice(0, 60);
  const arrived = useArrivals(
    shown.map((e) => e._key),
    true,
  );

  const facts = [
    { label: t("email.status"), value: configured ? t("email.listening") : t("email.setupRequired"), dot: true },
    { label: t("email.pod"), value: mail?.pod || t("email.notConfigured"), muted: !mail?.pod, mono: !!mail?.pod },
    { label: t("email.apiKey"), value: mail?.hasApiKey ? t("email.set") : t("email.missing"), muted: !mail?.hasApiKey },
  ];

  return (
    <div className="space-y-6">
      <PageHeader
        title={t("email.title")}
        description={t("email.subtitle")}
        actions={
          <Button asChild size="sm" variant="outline">
            <Link to="/settings?tab=email">{t("email.configure")}</Link>
          </Button>
        }
      />

      <dl className="grid gap-px overflow-hidden rounded-xl border border-border bg-border sm:grid-cols-3">
        {facts.map((fact) => (
          <div
            key={fact.label}
            className="flex items-center justify-between gap-4 bg-card px-4 py-3 sm:block sm:px-5 sm:py-4"
          >
            <dt className="text-[13px] text-muted-foreground">{fact.label}</dt>
            <dd
              className={cn(
                "flex min-w-0 items-center gap-2 text-sm sm:mt-1",
                fact.muted && "text-muted-foreground",
                fact.mono && "font-mono text-[13px]",
              )}
            >
              {fact.dot && (
                <span
                  aria-hidden="true"
                  className={cn(
                    "size-1.5 shrink-0 rounded-full",
                    configured ? "motion-breathe bg-status-ok" : "bg-severity-medium",
                  )}
                />
              )}
              <span className="truncate">{fact.value}</span>
            </dd>
          </div>
        ))}
      </dl>

      <Panel title={t("email.events")}>
        {shown.length === 0 ? (
          <EmptyState
            flush
            icon={<Mail />}
            title={t("email.none")}
            description={configured ? t("email.noneReady") : t("email.noneSetup")}
            action={
              !configured ? (
                <Button asChild size="sm">
                  <Link to="/settings?tab=email">{t("email.setUp")}</Link>
                </Button>
              ) : undefined
            }
          />
        ) : (
          <ul className="divide-y divide-border">
            {shown.map((evt: FeedEvent) => {
              const text = evt.content || evt.output || evt.tool_name || "";
              return (
                <li
                  key={evt._key}
                  className={cn(
                    "flex flex-wrap items-baseline gap-x-4 gap-y-1 px-4 py-2.5 text-[13px] sm:flex-nowrap sm:px-5",
                    arrived(evt._key) && "motion-arrive",
                  )}
                >
                  <span className="w-32 shrink-0 font-medium first-letter:uppercase">
                    {eventTitle(evt)}
                  </span>
                  <span className="min-w-0 flex-1 truncate font-mono text-xs text-muted-foreground max-sm:order-last max-sm:basis-full">
                    {text}
                  </span>
                  <span className="ml-auto shrink-0 tabular-nums text-muted-foreground">
                    {timeAgo(evt.timestamp)}
                  </span>
                </li>
              );
            })}
          </ul>
        )}
      </Panel>
    </div>
  );
}
