import { Link } from "react-router-dom";
import { ArrowUpRight, Cpu, Gauge, Mail, MessageSquare, Send, type LucideIcon } from "lucide-react";
import { PageHeader } from "@/components/page";
import { Button } from "@/components/ui/button";
import { useAgentMail, useEnvironmentSettings, useRateLimit, useVersion } from "@/api/queries";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";

type Integration = {
  key: string;
  name: string;
  description: string;
  icon: LucideIcon;
  configurePath: string;
  external?: string;
  /** Undefined while the answer is still on its way. */
  isConfigured?: boolean;
  /** Something that is on or off instead of connected. */
  toggle?: boolean;
  detail?: string;
};

export default function IntegrationsPage() {
  const { t } = useI18n();
  const mail = useAgentMail();
  const rate = useRateLimit();
  const version = useVersion();
  const environment = useEnvironmentSettings();
  const ai = version.data?.ai;
  const usesVercelGateway = ai?.gateway === "vercel";
  const hasVariable = (key: string) =>
    environment.data &&
    Boolean(environment.data.variables.find((variable) => variable.key === key)?.hasValue);
  const discord = hasVariable("XALGORIX_DISCORD_WEBHOOK");
  const telegram = hasVariable("XALGORIX_TELEGRAM_BOT_TOKEN");

  const groups: { category: string; items: Integration[] }[] = [
    {
      category: "AI",
      items: [
        {
          key: "llm-provider",
          name: usesVercelGateway ? "Vercel AI Gateway" : t("integrations.llm.name"),
          description: usesVercelGateway
            ? t("integrations.gateway.text")
            : t("integrations.llm.text"),
          icon: Cpu,
          configurePath: "/settings?tab=llm",
          external: usesVercelGateway ? "https://vercel.com/docs/ai-gateway" : undefined,
          isConfigured: version.data && Boolean(ai?.configured),
          detail: ai ? [ai.provider, ai.model].filter(Boolean).join(" · ") : undefined,
        },
      ],
    },
    {
      category: "Notifications",
      items: [
        {
          key: "discord",
          name: t("integrations.discord.name"),
          description: t("integrations.discord.text"),
          icon: MessageSquare,
          configurePath: "/settings?tab=notifications",
          external: "https://discord.com/developers/docs/resources/webhook",
          isConfigured: discord,
          detail: discord ? t("integrations.discord.on") : t("integrations.discord.off"),
        },
        {
          key: "telegram",
          name: t("integrations.telegram.name"),
          description: t("integrations.telegram.text"),
          icon: Send,
          configurePath: "/settings?tab=notifications",
          external: "https://core.telegram.org/bots/api",
          isConfigured: telegram,
          detail: telegram ? t("integrations.telegram.on") : t("integrations.telegram.off"),
        },
      ],
    },
    {
      category: "Email",
      items: [
        {
          key: "agentmail",
          name: "AgentMail",
          description: t("integrations.mail.text"),
          icon: Mail,
          configurePath: "/settings?tab=email",
          external: "https://agentmail.to",
          isConfigured: mail.data && Boolean(mail.data.hasApiKey && mail.data.pod),
          detail: mail.data?.pod ? t("integrations.mail.pod", { pod: mail.data.pod }) : undefined,
        },
      ],
    },
    {
      category: "Engagement",
      items: [
        {
          key: "rate-limit",
          name: t("integrations.rate.name"),
          description: t("integrations.rate.text"),
          icon: Gauge,
          configurePath: "/settings?tab=engagement",
          isConfigured: rate.data && Boolean(rate.data.requests),
          toggle: true,
          detail: rate.data
            ? t("integrations.rate.value", {
                requests: rate.data.requests,
                window: rate.data.window,
              })
            : undefined,
        },
      ],
    },
  ];

  return (
    <div className="space-y-8">
      <PageHeader title={t("integrations.title")} description={t("integrations.subtitle")} />
      {groups.map(({ category, items }) => (
        <section key={category}>
          <h2 className="mb-3 text-sm font-medium">{t(`integrations.category.${category}`)}</h2>
          <ul className="divide-y divide-border overflow-hidden rounded-xl border border-border bg-card">
            {items.map((item) => (
              <IntegrationRow key={item.key} integration={item} />
            ))}
          </ul>
        </section>
      ))}
    </div>
  );
}

function IntegrationRow({ integration }: { integration: Integration }) {
  const { t } = useI18n();
  const { icon: Icon, name, isConfigured: on, toggle } = integration;
  const state =
    on === undefined
      ? t("integrations.loading")
      : on
        ? t(toggle ? "integrations.on" : "integrations.connected")
        : t(toggle ? "integrations.off" : "integrations.notConnected");
  return (
    <li className="flex flex-wrap items-center gap-x-4 gap-y-3 px-4 py-4 sm:flex-nowrap sm:px-5">
      <span
        aria-hidden="true"
        className="grid size-9 shrink-0 place-items-center self-start rounded-lg border border-border text-muted-foreground"
      >
        <Icon className="size-4" />
      </span>
      <div className="min-w-0 flex-1 basis-52">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5">
          <h3 className="text-sm font-medium">{name}</h3>
          <span
            className={cn(
              "inline-flex items-center gap-1.5 text-[13px] transition-colors duration-300",
              on ? "text-ink-ok" : "text-muted-foreground",
            )}
          >
            <span
              aria-hidden="true"
              className={cn(
                "size-1.5 rounded-full transition-colors duration-300",
                on ? "bg-status-ok" : "bg-border-strong",
              )}
            />
            {state}
          </span>
        </div>
        <p className="mt-0.5 text-pretty text-[13px] text-muted-foreground">
          {integration.description}
        </p>
        {integration.detail && (
          <p className="mt-1 text-[13px] [overflow-wrap:anywhere]">{integration.detail}</p>
        )}
      </div>
      <div className="flex shrink-0 items-center gap-1 max-sm:w-full max-sm:pl-13">
        {integration.external && (
          <Button asChild size="sm" variant="ghost" className="max-sm:order-last">
            <a
              href={integration.external}
              target="_blank"
              rel="noreferrer"
              aria-label={t("integrations.docsOf", { name })}
            >
              {t("integrations.docs")}
              <ArrowUpRight aria-hidden="true" />
            </a>
          </Button>
        )}
        <Button asChild size="sm" variant="outline">
          <Link to={integration.configurePath} aria-label={t("integrations.configureOf", { name })}>
            {t("integrations.configure")}
          </Link>
        </Button>
      </div>
    </li>
  );
}
