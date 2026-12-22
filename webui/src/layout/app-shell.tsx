import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { Outlet, useLocation, useNavigationType } from "react-router-dom";
import * as DialogPrimitive from "@radix-ui/react-dialog";
import { Sidebar } from "./sidebar";
import { Topbar } from "./topbar";
import { ConnectionBanner } from "@/components/connection-status";
import { LegacyImportBanner } from "@/components/legacy-import-banner";
import { CommandPalette } from "@/components/command-palette";
import { useWSStore } from "@/store/ws";
import { useI18n } from "@/i18n";

const MOBILE_NAV_ID = "mobile-nav";
const MAIN_CONTENT_ID = "main-content";
const SCAN_DETAIL_PATH = /^\/scans\/(?!new\/?$)[^/]+\/?$/;

const ROUTE_TITLE_KEYS: Array<{ match: (p: string) => boolean; key: string }> = [
  { match: (p) => p === "/", key: "nav.overview" },
  { match: (p) => p === "/scans/new", key: "nav.newScan" },
  { match: (p) => p === "/scans", key: "nav.scans" },
  { match: (p) => p === "/schedules", key: "nav.schedules" },
  { match: (p) => p === "/instances", key: "nav.instances" },
  { match: (p) => p === "/findings", key: "nav.findings" },
  { match: (p) => p === "/live", key: "nav.live" },
  { match: (p) => p === "/email", key: "nav.email" },
  { match: (p) => p === "/reports", key: "nav.reports" },
  { match: (p) => p === "/integrations", key: "nav.integrations" },
  { match: (p) => p === "/settings", key: "nav.settings" },
];

export function AppShell() {
  const { t } = useI18n();
  const connect = useWSStore((s) => s.connect);
  const disconnect = useWSStore((s) => s.disconnect);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const location = useLocation();
  const mainRef = useRef<HTMLElement>(null);

  // <main> is the scroll container and stays mounted, so the browser's own
  // scroll handling does not apply: open a new page at the top, and go back to
  // where a page was left.
  const navigationType = useNavigationType();
  const scrollPositions = useRef(new Map<string, number>());
  useLayoutEffect(() => {
    const saved = navigationType === "POP" ? scrollPositions.current.get(location.key) : 0;
    mainRef.current?.scrollTo({ top: saved ?? 0 });
    // Only a change of page moves the scroll, not a filter or a tab in the URL.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [location.pathname]);
  useEffect(() => {
    const el = mainRef.current;
    if (!el) return;
    const positions = scrollPositions.current;
    const save = () => positions.set(location.key, el.scrollTop);
    save();
    el.addEventListener("scroll", save, { passive: true });
    return () => el.removeEventListener("scroll", save);
  }, [location.key]);

  useEffect(() => {
    connect();
    return () => disconnect();
  }, [connect, disconnect]);

  // Keep <title> unique per SPA route so browser tabs and screen readers
  // identify the active view (WCAG 2.4.2). The text is computed during render
  // so the effect runs only when it changes (useI18n returns a new t() on
  // every render).
  const path = location.pathname.replace(/\/+$/, "") || "/";
  // A scan's detail page titles itself with the scan target. React runs the
  // page's effects before this one, so setting a title here would overwrite it.
  const routeEntry = ROUTE_TITLE_KEYS.find((r) => r.match(path));
  const shellTitle = SCAN_DETAIL_PATH.test(path)
    ? null
    : routeEntry
      ? `${t(routeEntry.key)} | Xalgorix`
      : "Xalgorix — Security Scanner";
  useEffect(() => {
    if (shellTitle !== null) document.title = shellTitle;
  }, [shellTitle]);

  // Close mobile sidebar on navigation
  useEffect(() => {
    setSidebarOpen(false);
  }, [location.pathname]);

  // The drawer only exists below `md`. If the viewport grows past the
  // breakpoint while it is open, the panel is hidden by `md:hidden` but the
  // dialog stays mounted, which would leave focus trapped inside an invisible
  // element. Close it as soon as the desktop sidebar takes over.
  useEffect(() => {
    const desktop = window.matchMedia("(min-width: 768px)");
    const sync = () => {
      if (desktop.matches) setSidebarOpen(false);
    };
    sync();
    desktop.addEventListener("change", sync);
    return () => desktop.removeEventListener("change", sync);
  }, []);

  const handleSidebarToggle = useCallback(() => setSidebarOpen((o) => !o), []);
  const handleSidebarClose = useCallback(() => setSidebarOpen(false), []);

  return (
    <div className="flex h-dvh overflow-hidden bg-background text-foreground">
      <a
        href={`#${MAIN_CONTENT_ID}`}
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-3 focus:z-[100] focus:rounded-md focus:border focus:border-border focus:bg-popover focus:px-3 focus:py-2 focus:text-sm focus:font-medium focus:shadow-float"
      >
        {t("nav.skipToContent")}
      </a>
      {/* Desktop sidebar */}
      <div className="hidden md:block">
        <Sidebar />
      </div>

      {/* Mobile sidebar drawer. Built on the Radix dialog primitive so it gets
          focus trapping, Escape-to-close and `aria-modal` semantics rather than
          re-implementing them on a bare div. */}
      <DialogPrimitive.Root open={sidebarOpen} onOpenChange={setSidebarOpen}>
        <DialogPrimitive.Portal>
          <DialogPrimitive.Overlay className="motion-backdrop fixed inset-0 z-40 bg-backdrop md:hidden" />
          <DialogPrimitive.Content
            id={MOBILE_NAV_ID}
            aria-describedby={undefined}
            className="motion-panel fixed inset-y-0 left-0 z-50 w-60 outline-none md:hidden"
          >
            <DialogPrimitive.Title className="sr-only">
              {t("sidebar.navigation")}
            </DialogPrimitive.Title>
            <Sidebar onNavigate={handleSidebarClose} />
          </DialogPrimitive.Content>
        </DialogPrimitive.Portal>
      </DialogPrimitive.Root>

      <div className="flex min-h-0 min-w-0 flex-1 flex-col">
        <Topbar
          onMenuToggle={handleSidebarToggle}
          menuOpen={sidebarOpen}
          menuControls={MOBILE_NAV_ID}
        />
        <ConnectionBanner />
        <LegacyImportBanner />
        <main
          ref={mainRef}
          id={MAIN_CONTENT_ID}
          tabIndex={-1}
          className="min-h-0 flex-1 overflow-y-auto outline-none [scrollbar-gutter:stable]"
        >
          <div className="mx-auto max-w-[75rem] px-4 py-6 sm:px-6 sm:py-8">
            <Outlet />
          </div>
        </main>
      </div>
      <CommandPalette />
    </div>
  );
}
