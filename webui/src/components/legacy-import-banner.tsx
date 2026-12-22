import { Link } from "react-router-dom";
import {
  useDismissLegacyImport,
  useLegacyImportStatus,
} from "@/api/queries";
import { Button } from "@/components/ui/button";
import { useI18n } from "@/i18n";

/**
 * One-time banner surfaced after the server has migrated scan records
 * from the pre-migration `~/xalgorix-data/` directory into the active
 * data dir. The count comes from `GET /api/legacy-import/status` which
 * exposes the in-memory counter populated by `importLegacyDataDir()`
 * at startup. Dismissal hits `POST /api/legacy-import/status` which
 * flips the in-memory `dismissed` flag for the remainder of the server
 * process; restart re-shows once.
 *
 * Suppressed when count == 0 (no work was done) or when the server
 * already reported `dismissed: true` (the user dismissed it earlier
 * in this process lifetime). See findings-consistency-and-pagination
 * spec, Property 6 (legacy-import idempotence).
 */
export function LegacyImportBanner() {
  const { data, isLoading } = useLegacyImportStatus();
  const dismiss = useDismissLegacyImport();
  const { t } = useI18n();

  if (isLoading || !data) return null;
  if (data.count === 0) return null;
  if (data.dismissed) return null;

  return (
    <div
      role="status"
      className="motion-appear flex flex-wrap items-center justify-between gap-x-6 gap-y-2 border-b border-border bg-card px-4 py-2 text-[13px] text-muted-foreground sm:px-6"
    >
      <span>
        {t(data.count === 1 ? "legacy.importedOne" : "legacy.importedMany", { n: data.count })}{" "}
        <code className="font-mono text-xs text-foreground">~/xalgorix-data/</code>
      </span>
      <span className="flex items-center gap-1">
        <Button asChild size="sm" variant="link">
          <Link to="/findings">{t("legacy.review")}</Link>
        </Button>
        <Button
          type="button"
          size="sm"
          variant="ghost"
          onClick={() => dismiss.mutate()}
          disabled={dismiss.isPending}
        >
          {t("legacy.dismiss")}
        </Button>
      </span>
    </div>
  );
}
