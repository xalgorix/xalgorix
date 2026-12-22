import { Link } from "react-router-dom";
import { Menu, Plus, Search, Square } from "lucide-react";
import { Button } from "@/components/ui/button";
import { confirmAction } from "@/components/ui/confirm";
import { useStatus, useInstances, useStopAll } from "@/api/queries";
import { useCommandPalette } from "@/components/command-palette";
import { useScrolledTitle } from "@/components/page";
import { useI18n } from "@/i18n";

export function Topbar({
  onMenuToggle,
  menuOpen = false,
  menuControls,
}: {
  onMenuToggle?: () => void;
  menuOpen?: boolean;
  menuControls?: string;
}) {
  const { t } = useI18n();
  const { data: status } = useStatus();
  const { data: instances } = useInstances();
  const stopAll = useStopAll();
  const openPalette = useCommandPalette((s) => s.setOpen);
  const scrolledTitle = useScrolledTitle((s) => s.title);

  const running = status?.running_instances ?? (status?.running ? 1 : 0);
  const activeInst = instances?.instances?.find((i) => i.id === status?.instance_id);

  async function onStopAll() {
    const ok = await confirmAction({
      title: t("topbar.stopAllTitle"),
      description: t(running === 1 ? "topbar.stopAllOne" : "topbar.stopAllMany", { n: running }),
      action: t("topbar.stopAll"),
      destructive: true,
    });
    if (ok) stopAll.mutate();
  }

  return (
    <header className="flex h-14 shrink-0 items-center gap-2 border-b border-border bg-background px-3 sm:px-6">
      <Button
        type="button"
        variant="ghost"
        size="icon-sm"
        onClick={onMenuToggle}
        className="md:hidden"
        aria-label={t("topbar.toggleMenu")}
        aria-expanded={menuOpen}
        aria-controls={menuControls}
      >
        <Menu aria-hidden="true" />
      </Button>

      {/* The page's own heading, once it has scrolled away. */}
      <div className="min-w-0 flex-1">
        {scrolledTitle ? (
          <span
            key={scrolledTitle}
            aria-hidden="true"
            className="motion-swap block truncate text-sm font-medium"
          >
            {scrolledTitle}
          </span>
        ) : (
          <Link to="/" aria-label="Xalgorix" className="inline-block rounded-md md:hidden">
            <img src="/logo.png" alt="" className="size-6 rounded-md" />
          </Link>
        )}
      </div>

      <div className="flex shrink-0 items-center gap-2">
        {running > 0 && (
          <div className="motion-appear hidden min-w-0 items-center lg:flex">
            {activeInst ? (
              <Link
                to={`/scans/${activeInst.id}`}
                className="flex h-8 min-w-0 items-center gap-2.5 rounded-md px-2.5 text-[13px] text-muted-foreground transition-colors hover:bg-surface-selected hover:text-foreground"
              >
                <span
                  aria-hidden="true"
                  className="motion-breathe size-1.5 shrink-0 rounded-full bg-status-run"
                />
                <span className="max-w-[28ch] truncate">
                  {t("topbar.scanning")}{" "}
                  <span className="text-foreground">
                    {activeInst.name || activeInst.targets.split(",")[0]}
                  </span>
                </span>
              </Link>
            ) : (
              <span className="flex items-center gap-2.5 px-2.5 text-[13px] text-muted-foreground">
                <span
                  aria-hidden="true"
                  className="motion-breathe size-1.5 rounded-full bg-status-run"
                />
                {running} {running > 1 ? t("topbar.activeScans") : t("topbar.activeScan")}
              </span>
            )}
          </div>
        )}
        {running > 0 && (
          <Button
            type="button"
            variant="destructive-outline"
            size="sm"
            onClick={onStopAll}
            disabled={stopAll.isPending}
            className="motion-appear hidden sm:inline-flex"
          >
            <Square aria-hidden="true" />
            {t("topbar.stopAll")}
          </Button>
        )}
        <Button
          type="button"
          variant="ghost"
          size="icon-sm"
          onClick={() => openPalette(true)}
          className="md:hidden"
          aria-label={t("topbar.openPalette")}
        >
          <Search aria-hidden="true" />
        </Button>
        <Button asChild size="sm">
          <Link to="/scans/new">
            <Plus aria-hidden="true" />
            {t("topbar.newScan")}
          </Link>
        </Button>
      </div>
    </header>
  );
}
