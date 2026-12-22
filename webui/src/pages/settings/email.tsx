import { useEffect, useState } from "react";
import { Field } from "@/components/scan-form";
import { useAgentMail, useUpdateAgentMail } from "@/api/queries";
import { useI18n } from "@/i18n";
import { CodeInput, SettingsForm, SettingsQuery, useSave } from "./parts";

export default function EmailSettings() {
  const { t } = useI18n();
  const mail = useAgentMail();
  const update = useUpdateAgentMail();
  const [form, setForm] = useState({ pod: "", apiKey: "" });

  useEffect(() => {
    if (mail.data) setForm({ pod: mail.data.pod ?? "", apiKey: mail.data.apiKey ?? "" });
  }, [mail.data]);

  const { state, save } = useSave(() => update.mutateAsync(form));

  return (
    <SettingsQuery query={mail} errorTitle={t("settings.mail.loadFailed")}>
      <SettingsForm
        title={t("settings.card.agentMail")}
        description={t("settings.mail.text")}
        saveState={state}
        onSave={() => void save()}
        note={t("settings.keepMasked")}
      >
        <div className="grid gap-4 lg:grid-cols-2">
          <Field label={t("settings.mail.pod")} htmlFor="pod">
            <CodeInput
              id="pod"
              value={form.pod}
              onChange={(e) => setForm({ ...form, pod: e.target.value })}
              placeholder="my-pod"
            />
          </Field>
          <Field label={t("settings.llm.apiKey")} htmlFor="apikey">
            <CodeInput
              id="apikey"
              value={form.apiKey}
              onChange={(e) => setForm({ ...form, apiKey: e.target.value })}
              placeholder={mail.data?.hasApiKey ? t("settings.savedValue") : "ak_…"}
            />
          </Field>
        </div>
      </SettingsForm>
    </SettingsQuery>
  );
}
