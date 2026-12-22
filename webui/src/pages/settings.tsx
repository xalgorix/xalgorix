import { useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { PageHeader } from "@/components/page";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useEnvironmentSettings } from "@/api/queries";
import { syncLanguageFromServer, useI18n } from "@/i18n";
import AccountSettings from "./settings/account";
import EmailSettings from "./settings/email";
import EnvironmentTab from "./settings/environment";
import ModelSettings from "./settings/model";
import NotificationSettings, { envValue } from "./settings/notifications";
import RateLimitSettings from "./settings/rate-limit";

const TABS = {
  llm: ModelSettings,
  engagement: RateLimitSettings,
  notifications: NotificationSettings,
  email: EmailSettings,
  environment: EnvironmentTab,
  account: AccountSettings,
};

type SettingsTab = keyof typeof TABS;
const TAB_NAMES = Object.keys(TABS) as SettingsTab[];

export default function SettingsPage() {
  const { t } = useI18n();
  const [searchParams, setSearchParams] = useSearchParams();
  const requested = searchParams.get("tab") as SettingsTab;
  const activeTab = TAB_NAMES.includes(requested) ? requested : "llm";

  // A tab stays mounted once it was opened, so edits that are not saved yet
  // survive a look at another tab.
  const [opened, setOpened] = useState<ReadonlySet<SettingsTab>>(() => new Set([activeTab]));
  if (!opened.has(activeTab)) setOpened(new Set([...opened, activeTab]));

  // Adopt the operator's configured output language as the dashboard UI
  // language when this browser has no explicit preference yet, so a fresh
  // install honors XALGORIX_LANGUAGE. An explicit in-browser choice wins.
  const environment = useEnvironmentSettings();
  useEffect(() => {
    const configured = envValue(environment.data, "XALGORIX_LANGUAGE");
    if (configured) syncLanguageFromServer(configured);
  }, [environment.data]);

  function changeTab(value: string) {
    const next = new URLSearchParams(searchParams);
    next.set("tab", value);
    setSearchParams(next, { replace: true });
  }

  return (
    <div className="space-y-6">
      <PageHeader title={t("settings.title")} description={t("settings.subtitle")} />
      <Tabs value={activeTab} onValueChange={changeTab}>
        <TabsList>
          {TAB_NAMES.map((name) => (
            <TabsTrigger key={name} value={name}>
              {t(`settings.tab.${name}`)}
            </TabsTrigger>
          ))}
        </TabsList>
        {TAB_NAMES.map((name) => {
          const Tab = TABS[name];
          return (
            <TabsContent
              key={name}
              value={name}
              forceMount={opened.has(name) || undefined}
              className="max-w-5xl data-[state=inactive]:hidden"
            >
              <Tab />
            </TabsContent>
          );
        })}
      </Tabs>
    </div>
  );
}
