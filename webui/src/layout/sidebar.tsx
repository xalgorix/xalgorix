import { NavLink } from "react-router-dom";
import {
  ArrowUpRight,
  Clock,
  FileText,
  LayoutGrid,
  Mail,
  Plug,
  Radio,
  Search,
  Server,
  Settings,
  ShieldAlert,
  Target,
  type LucideIcon,
} from "lucide-react";
import { useVersion } from "@/api/queries";
import { useCommandPalette } from "@/components/command-palette";
import { ConnectionStatus } from "@/components/connection-status";
import { LanguageSwitcher } from "@/components/language-switcher";
import { ThemeToggle } from "@/components/theme-toggle";
import { useI18n } from "@/i18n";
import { preloadRoute } from "@/lib/route-preload";

const GITHUB_REPO = "xalgorix/xalgorix";

type NavItem = { to: string; labelKey: string; icon: LucideIcon; end?: boolean };

// Three groups: what was found, how it runs, and how it is set up. New scan is
// the button in the top bar, so /scans/new lights up Scans and nothing else.
const NAV: NavItem[][] = [
  [
    { to: "/", labelKey: "nav.overview", icon: LayoutGrid, end: true },
    { to: "/scans", labelKey: "nav.scans", icon: Target },
    { to: "/findings", labelKey: "nav.findings", icon: ShieldAlert },
    { to: "/live", labelKey: "nav.live", icon: Radio },
    { to: "/reports", labelKey: "nav.reports", icon: FileText },
  ],
  [
    { to: "/instances", labelKey: "nav.instances", icon: Server },
    { to: "/schedules", labelKey: "nav.schedules", icon: Clock },
    { to: "/email", labelKey: "nav.email", icon: Mail },
  ],
  [
    { to: "/integrations", labelKey: "nav.integrations", icon: Plug },
    { to: "/settings", labelKey: "nav.settings", icon: Settings },
  ],
];

export function Sidebar({ onNavigate }: { onNavigate?: () => void }) {
  const { t } = useI18n();
  const { data: version } = useVersion();
  const openPalette = useCommandPalette((s) => s.setOpen);
  return (
    <aside className="flex h-full w-60 shrink-0 flex-col border-r border-border bg-background">
      <div className="flex h-14 shrink-0 items-center gap-2.5 px-4">
        <img src="/logo.png" alt="" className="size-6 rounded-md" />
        <span className="text-sm font-medium tracking-[-0.01em]">Xalgorix</span>
        {version?.version && (
          <span className="ml-auto text-xs tabular-nums text-muted-foreground">
            v{version.version}
          </span>
        )}
      </div>

      <div className="px-3 pb-3">
        <button
          type="button"
          onClick={() => {
            onNavigate?.();
            openPalette(true);
          }}
          aria-label={t("topbar.openPalette")}
          className="field flex h-9 w-full items-center gap-2 px-2.5 text-[13px] text-muted-foreground"
        >
          <Search className="size-4 shrink-0" aria-hidden="true" />
          <span className="truncate">{t("topbar.searchShort")}</span>
          <kbd className="ml-auto rounded-sm border border-border px-1.5 font-sans text-2xs">
            Ctrl K
          </kbd>
        </button>
      </div>

      <nav className="min-h-0 flex-1 overflow-y-auto px-3 pb-3" aria-label={t("sidebar.navigation")}>
        <div data-glide="nav" className="space-y-3">
          {NAV.map((group, i) => (
            <ul key={i} className="space-y-px">
              {group.map(({ to, labelKey, icon: Icon, end }) => (
                <li key={to}>
                  <NavLink
                    to={to}
                    end={end}
                    onClick={onNavigate}
                    onPointerEnter={() => preloadRoute(to)}
                    onFocus={() => preloadRoute(to)}
                    className="group flex h-8 items-center gap-2.5 rounded-md px-2.5 text-sm text-muted-foreground transition-colors duration-150 hover:text-foreground focus-visible:-outline-offset-2 aria-[current=page]:bg-surface-selected aria-[current=page]:text-foreground pointer-coarse:h-11"
                  >
                    <Icon className="size-4 shrink-0" aria-hidden="true" />
                    <span className="truncate">{t(labelKey)}</span>
                  </NavLink>
                </li>
              ))}
            </ul>
          ))}
        </div>
      </nav>

      <div className="shrink-0 border-t border-border p-3">
        <div className="flex h-8 items-center justify-between px-2">
          <ConnectionStatus />
          <a
            href={`https://github.com/${GITHUB_REPO}`}
            target="_blank"
            rel="noreferrer"
            onClick={onNavigate}
            title={t("sidebar.githubTitle")}
            className="group inline-flex items-center gap-1 rounded-sm text-[13px] text-muted-foreground transition-colors hover:text-foreground"
          >
            {t("sidebar.github")}
            <ArrowUpRight
              aria-hidden="true"
              className="size-3.5 transition-transform duration-200 ease-enter group-hover:-translate-y-px group-hover:translate-x-px"
            />
          </a>
        </div>
        <div className="mt-1 flex items-center justify-between">
          <LanguageSwitcher />
          <ThemeToggle />
        </div>
      </div>
    </aside>
  );
}
