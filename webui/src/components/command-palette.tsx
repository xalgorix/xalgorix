import { useEffect, useMemo } from "react";
import { Command } from "cmdk";
import { useNavigate } from "react-router-dom";
import { create } from "zustand";
import {
  Clock,
  FileText,
  LayoutGrid,
  Mail,
  Monitor,
  Moon,
  Plug,
  Plus,
  Radio,
  Server,
  Settings,
  ShieldAlert,
  Sun,
  Target,
  type LucideIcon,
} from "lucide-react";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogTitle,
} from "@/components/ui/dialog";
import { useInstances, useScansList } from "@/api/queries";
import { useI18n } from "@/i18n";
import { setTheme, type ThemeMode } from "@/store/theme";

type PaletteState = {
  open: boolean;
  setOpen: (open: boolean) => void;
  toggle: () => void;
};

export const useCommandPalette = create<PaletteState>((set) => ({
  open: false,
  setOpen: (open) => set({ open }),
  toggle: () => set((s) => ({ open: !s.open })),
}));

const NAV_ITEMS: { labelKey: string; to: string; icon: LucideIcon }[] = [
  { labelKey: "nav.newScan", to: "/scans/new", icon: Plus },
  { labelKey: "nav.overview", to: "/", icon: LayoutGrid },
  { labelKey: "nav.scans", to: "/scans", icon: Target },
  { labelKey: "nav.findings", to: "/findings", icon: ShieldAlert },
  { labelKey: "nav.live", to: "/live", icon: Radio },
  { labelKey: "nav.reports", to: "/reports", icon: FileText },
  { labelKey: "nav.instances", to: "/instances", icon: Server },
  { labelKey: "nav.schedules", to: "/schedules", icon: Clock },
  { labelKey: "nav.email", to: "/email", icon: Mail },
  { labelKey: "nav.integrations", to: "/integrations", icon: Plug },
  { labelKey: "nav.settings", to: "/settings", icon: Settings },
];

const THEMES: { labelKey: string; value: ThemeMode; icon: LucideIcon }[] = [
  { labelKey: "theme.light", value: "light", icon: Sun },
  { labelKey: "theme.dark", value: "dark", icon: Moon },
  { labelKey: "theme.system", value: "system", icon: Monitor },
];

const groupClass =
  "[&_[cmdk-group-heading]]:px-3 [&_[cmdk-group-heading]]:pb-1 [&_[cmdk-group-heading]]:pt-3 [&_[cmdk-group-heading]]:text-xs [&_[cmdk-group-heading]]:text-muted-foreground";
const itemClass =
  "flex h-10 cursor-pointer select-none items-center gap-3 rounded-md px-3 text-sm data-[selected=true]:bg-surface-selected [&>svg]:size-4 [&>svg]:shrink-0 [&>svg]:text-muted-foreground";

export function CommandPalette() {
  const open = useCommandPalette((s) => s.open);
  const setOpen = useCommandPalette((s) => s.setOpen);
  const navigate = useNavigate();
  const { t } = useI18n();
  const { data: instances } = useInstances();
  const { data: scans } = useScansList();

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.key === "k" || e.key === "K") && (e.metaKey || e.ctrlKey)) {
        e.preventDefault();
        setOpen(!open);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, setOpen]);

  const go = (path: string) => {
    setOpen(false);
    navigate(path);
  };

  const scanItems = useMemo(() => {
    const map = new Map<string, { id: string; label: string }>();
    instances?.instances?.forEach((i) =>
      map.set(i.id, {
        id: i.id,
        label: i.name || i.targets || i.id,
      }),
    );
    scans?.forEach((s) => {
      if (!map.has(s.id)) {
        map.set(s.id, { id: s.id, label: s.target || s.id });
      }
    });
    return Array.from(map.values()).slice(0, 12);
  }, [instances, scans]);

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogContent
        hideClose
        className="top-[12vh] max-w-xl translate-y-0 gap-0 overflow-hidden p-0"
      >
        <DialogTitle className="sr-only">{t("palette.title")}</DialogTitle>
        <DialogDescription className="sr-only">{t("palette.description")}</DialogDescription>
        <Command label={t("palette.title")} className="flex min-h-0 flex-col">
          <div className="flex items-center gap-3 border-b border-border px-4">
            <Command.Input
              placeholder={t("palette.placeholder")}
              className="h-13 w-full bg-transparent text-base outline-none placeholder:text-muted-foreground"
            />
            <kbd className="shrink-0 rounded-sm border border-border px-1.5 font-sans text-2xs text-muted-foreground">
              Esc
            </kbd>
          </div>
          <Command.List className="max-h-[min(26rem,60vh)] overflow-y-auto overscroll-contain px-2 pb-2">
            <div data-glide>
              <Command.Empty className="px-3 py-10 text-center text-sm text-muted-foreground">
                {t("palette.empty")}
              </Command.Empty>
              <Command.Group heading={t("palette.pages")} className={groupClass}>
                {NAV_ITEMS.map(({ labelKey, to, icon: Icon }) => (
                  <Command.Item
                    key={to}
                    value={`${t(labelKey)} ${to}`}
                    onSelect={() => go(to)}
                    className={itemClass}
                  >
                    <Icon aria-hidden="true" />
                    {t(labelKey)}
                  </Command.Item>
                ))}
              </Command.Group>
              {scanItems.length > 0 && (
                <Command.Group heading={t("nav.scans")} className={groupClass}>
                  {scanItems.map((s) => (
                    <Command.Item
                      key={s.id}
                      value={`scan ${s.label} ${s.id}`}
                      onSelect={() => go(`/scans/${s.id}`)}
                      className={itemClass}
                    >
                      <Target aria-hidden="true" />
                      <span className="truncate">{s.label}</span>
                      <span className="ml-auto shrink-0 font-mono text-xs text-muted-foreground">
                        {s.id.slice(0, 7)}
                      </span>
                    </Command.Item>
                  ))}
                </Command.Group>
              )}
              <Command.Group heading={t("topbar.theme")} className={groupClass}>
                {THEMES.map(({ labelKey, value, icon: Icon }) => (
                  <Command.Item
                    key={value}
                    value={`${t("topbar.theme")} ${t(labelKey)}`}
                    onSelect={() => {
                      setOpen(false);
                      setTheme(value);
                    }}
                    className={itemClass}
                  >
                    <Icon aria-hidden="true" />
                    {t(labelKey)}
                  </Command.Item>
                ))}
              </Command.Group>
            </div>
          </Command.List>
        </Command>
      </DialogContent>
    </Dialog>
  );
}
