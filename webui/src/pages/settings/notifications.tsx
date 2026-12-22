import { useEffect, useState, type ReactNode } from "react";
import { Field } from "@/components/scan-form";
import { Switch } from "@/components/ui/switch";
import { useEnvironmentSettings, useUpdateEnvironmentSettings } from "@/api/queries";
import { useI18n } from "@/i18n";
import type { EnvironmentSettings } from "@/types/api";
import { CodeInput, SettingsForm, SettingsQuery, SeveritySelect, useSave } from "./parts";

export function envValue(data: EnvironmentSettings | undefined, key: string) {
  return data?.variables.find((variable) => variable.key === key)?.value ?? "";
}

export default function NotificationSettings() {
  const { t } = useI18n();
  const environment = useEnvironmentSettings();
  const update = useUpdateEnvironmentSettings();
  const [form, setForm] = useState({
    webhook: "",
    minSeverity: "",
    telegramBotToken: "",
    telegramChatId: "",
    telegramMinSeverity: "",
    notifyScanComplete: false,
  });

  useEffect(() => {
    setForm({
      webhook: envValue(environment.data, "XALGORIX_DISCORD_WEBHOOK"),
      minSeverity: envValue(environment.data, "XALGORIX_DISCORD_MIN_SEVERITY"),
      telegramBotToken: envValue(environment.data, "XALGORIX_TELEGRAM_BOT_TOKEN"),
      telegramChatId: envValue(environment.data, "XALGORIX_TELEGRAM_CHAT_ID"),
      telegramMinSeverity: envValue(environment.data, "XALGORIX_TELEGRAM_MIN_SEVERITY"),
      notifyScanComplete: envValue(environment.data, "XALGORIX_NOTIFY_SCAN_COMPLETE") === "true",
    });
  }, [environment.data]);

  const { state, save } = useSave(() =>
    update.mutateAsync({
      XALGORIX_DISCORD_WEBHOOK: form.webhook,
      XALGORIX_DISCORD_MIN_SEVERITY: form.minSeverity,
      XALGORIX_TELEGRAM_BOT_TOKEN: form.telegramBotToken,
      XALGORIX_TELEGRAM_CHAT_ID: form.telegramChatId,
      XALGORIX_TELEGRAM_MIN_SEVERITY: form.telegramMinSeverity,
      XALGORIX_NOTIFY_SCAN_COMPLETE: form.notifyScanComplete ? "true" : "false",
    }),
  );

  return (
    <SettingsQuery query={environment} errorTitle={t("settings.notify.loadFailed")}>
      <SettingsForm
        title={t("settings.tab.notifications")}
        saveState={state}
        onSave={() => void save()}
        note={t("settings.keepMasked")}
      >
        <Group title="Discord" description={t("settings.discord.text")}>
          <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_14rem]">
            <Field label={t("settings.discord.webhook")} htmlFor="discord-webhook">
              <CodeInput
                id="discord-webhook"
                value={form.webhook}
                onChange={(e) => setForm({ ...form, webhook: e.target.value })}
                placeholder="https://discord.com/api/webhooks/…"
              />
            </Field>
            <Field label={t("settings.minSeverity")} htmlFor="discord-severity">
              <SeveritySelect
                id="discord-severity"
                value={form.minSeverity}
                onChange={(minSeverity) => setForm({ ...form, minSeverity })}
              />
            </Field>
          </div>
        </Group>

        <Group title="Telegram" description={t("settings.telegram.text")}>
          <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_14rem]">
            <Field label={t("settings.telegram.token")} htmlFor="telegram-bot-token">
              <CodeInput
                id="telegram-bot-token"
                value={form.telegramBotToken}
                onChange={(e) => setForm({ ...form, telegramBotToken: e.target.value })}
                placeholder="123456789:ABC-DEF…"
              />
            </Field>
            <Field label={t("settings.telegram.chat")} htmlFor="telegram-chat-id">
              <CodeInput
                id="telegram-chat-id"
                value={form.telegramChatId}
                onChange={(e) => setForm({ ...form, telegramChatId: e.target.value })}
                placeholder={t("settings.telegram.chat.placeholder")}
              />
            </Field>
            <Field label={t("settings.minSeverity")} htmlFor="telegram-severity">
              <SeveritySelect
                id="telegram-severity"
                value={form.telegramMinSeverity}
                onChange={(telegramMinSeverity) => setForm({ ...form, telegramMinSeverity })}
              />
            </Field>
          </div>
        </Group>

        <Group title={t("settings.complete.title")}>
          <div className="flex items-start justify-between gap-6">
            <label htmlFor="notify-scan-complete" className="cursor-pointer">
              <span className="block text-sm">{t("settings.complete.label")}</span>
              <span className="mt-0.5 block text-[13px] text-muted-foreground">
                {t("settings.complete.hint")}
              </span>
            </label>
            <Switch
              id="notify-scan-complete"
              className="mt-0.5"
              checked={form.notifyScanComplete}
              onCheckedChange={(notifyScanComplete) => setForm({ ...form, notifyScanComplete })}
            />
          </div>
        </Group>
      </SettingsForm>
    </SettingsQuery>
  );
}

function Group({
  title,
  description,
  children,
}: {
  title: string;
  description?: string;
  children: ReactNode;
}) {
  return (
    <section className="space-y-4 border-t border-border pt-5 first:border-0 first:pt-0">
      <div>
        <h3 className="text-sm font-medium">{title}</h3>
        {description && (
          <p className="mt-0.5 text-pretty text-[13px] text-muted-foreground">{description}</p>
        )}
      </div>
      {children}
    </section>
  );
}
