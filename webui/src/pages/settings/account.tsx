import { useNavigate } from "react-router-dom";
import { LogOut } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useAuthStatus } from "@/api/queries";
import { useI18n } from "@/i18n";
import { useAuth } from "@/store/auth";
import { SettingsHead } from "./parts";

export default function AccountSettings() {
  const { t } = useI18n();
  const auth = useAuthStatus();
  const logout = useAuth((s) => s.logout);
  const navigate = useNavigate();
  const enabled = auth.data?.auth_enabled;

  return (
    <section className="overflow-hidden rounded-xl border border-border bg-card">
      <SettingsHead title={t("settings.tab.account")} description={t("settings.account.desc")}>
        {enabled && (
          <Button
            size="sm"
            variant="outline"
            onClick={async () => {
              await logout();
              navigate("/login", { replace: true });
            }}
          >
            <LogOut aria-hidden="true" />
            {t("settings.account.signOut")}
          </Button>
        )}
      </SettingsHead>
      <dl className="divide-y divide-border border-t border-border text-sm">
        <div className="flex flex-wrap justify-between gap-x-6 gap-y-1 px-4 py-3 sm:px-6">
          <dt className="text-muted-foreground">{t("settings.account.auth")}</dt>
          <dd>
            {!auth.data
              ? "–"
              : enabled
                ? t("settings.account.auth.on")
                : t("settings.account.auth.off")}
          </dd>
        </div>
        <div className="flex flex-wrap justify-between gap-x-6 gap-y-1 px-4 py-3 sm:px-6">
          <dt className="text-muted-foreground">{t("settings.account.session")}</dt>
          <dd>
            {auth.data?.authenticated
              ? t("settings.account.signedIn")
              : t("settings.account.signedOut")}
          </dd>
        </div>
      </dl>
    </section>
  );
}
