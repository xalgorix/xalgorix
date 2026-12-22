import { useState } from "react";
import { RotateCw, Unplug } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useI18n } from "@/i18n";
import { useAuth } from "@/store/auth";

const FIXES = [
  { key: "unreachable.fix.start", command: "go run ./cmd/xalgorix serve" },
  { key: "unreachable.fix.mock", command: "node webui/mock-backend.mjs" },
  { key: "unreachable.fix.target", command: "VITE_API_TARGET=http://<host>:<port>" },
];

/**
 * Rendered by `AuthBootstrap` when `/api/auth/status` returns either a
 * network-level failure (HttpError.status === 0) or 404 — i.e. there is
 * no Xalgorix backend on the other side of `/api/*`. The login screen
 * would be misleading here (signing in would just produce another 404),
 * so we replace the entire app with a remediation page that:
 *
 *   - Names the cause in plain English.
 *   - Shows the raw probe error so a developer can copy/paste it.
 *   - Offers a "Retry" button that re-probes `/api/auth/status` without
 *     a full page reload, so an operator who just started the Go server
 *     in another shell can recover instantly.
 *   - Lists the two most common fixes (run `xalgorix serve` /
 *     run the mock backend).
 */
export function BackendUnreachable() {
  const refresh = useAuth((s) => s.refresh);
  const probeError = useAuth((s) => s.probeError);
  const { t } = useI18n();
  const [retrying, setRetrying] = useState(false);

  async function onRetry() {
    setRetrying(true);
    try {
      await refresh();
    } finally {
      setRetrying(false);
    }
  }

  return (
    <main className="flex h-dvh w-full overflow-y-auto bg-background p-6">
      <div className="motion-swap m-auto w-full max-w-lg">
        <span
          aria-hidden="true"
          className="grid size-10 place-items-center rounded-lg border border-border text-muted-foreground"
        >
          <Unplug className="size-5" />
        </span>
        <h1 className="mt-5 text-title">{t("unreachable.title")}</h1>
        <p className="mt-1 text-pretty text-sm text-muted-foreground">{t("unreachable.body")}</p>

        {probeError && (
          <div className="mt-6">
            <h2 className="text-[13px] font-medium">{t("unreachable.error")}</h2>
            <pre className="mt-1.5 whitespace-pre-wrap rounded-lg border border-border bg-card p-3 font-mono text-xs [overflow-wrap:anywhere]">
              {probeError}
            </pre>
          </div>
        )}

        <h2 className="mt-6 text-[13px] font-medium">{t("unreachable.fixes")}</h2>
        <ul className="mt-1.5 divide-y divide-border rounded-lg border border-border bg-card">
          {FIXES.map((fix) => (
            <li key={fix.key} className="px-4 py-3 text-[13px]">
              <span className="text-muted-foreground">{t(fix.key)}</span>
              <code className="mt-1 block overflow-x-auto font-mono text-xs">{fix.command}</code>
            </li>
          ))}
        </ul>

        <Button onClick={onRetry} disabled={retrying} className="mt-6">
          <RotateCw className={retrying ? "animate-spin" : undefined} aria-hidden="true" />
          {retrying ? t("unreachable.retrying") : t("unreachable.retry")}
        </Button>
      </div>
    </main>
  );
}
