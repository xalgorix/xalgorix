import { useEffect, useState } from "react";
import { Field } from "@/components/scan-form";
import { Input } from "@/components/ui/input";
import { useRateLimit, useUpdateRateLimit } from "@/api/queries";
import { useI18n } from "@/i18n";
import { SettingsForm, SettingsQuery, useSave } from "./parts";

export default function RateLimitSettings() {
  const { t } = useI18n();
  const rate = useRateLimit();
  const update = useUpdateRateLimit();
  const [form, setForm] = useState({ requests: 10, window: 1 });

  useEffect(() => {
    if (rate.data) {
      setForm({ requests: rate.data.requests ?? 10, window: rate.data.window ?? 1 });
    }
  }, [rate.data]);

  const { state, save } = useSave(() => update.mutateAsync(form));
  const perSecond = form.requests / form.window;

  return (
    <SettingsQuery query={rate} errorTitle={t("settings.rate.loadFailed")}>
      <SettingsForm
        title={t("settings.tab.engagement")}
        description={t("settings.rate.text")}
        saveState={state}
        onSave={() => void save()}
        note={
          Number.isFinite(perSecond) && perSecond > 0
            ? t("settings.rate.sum", {
                n: perSecond.toLocaleString(undefined, { maximumFractionDigits: 2 }),
              })
            : undefined
        }
      >
        <div className="grid max-w-xl gap-4 sm:grid-cols-2">
          <Field label={t("settings.rate.requests")} htmlFor="requests">
            <Input
              id="requests"
              type="number"
              min={1}
              max={1000}
              value={form.requests}
              onChange={(e) => setForm({ ...form, requests: Number(e.target.value) })}
            />
          </Field>
          <Field label={t("settings.rate.window")} htmlFor="window">
            <Input
              id="window"
              type="number"
              min={10}
              max={3600}
              value={form.window}
              onChange={(e) => setForm({ ...form, window: Number(e.target.value) })}
            />
          </Field>
        </div>
      </SettingsForm>
    </SettingsQuery>
  );
}
