import { Component, lazy, Suspense, useRef, type ComponentType, type ErrorInfo, type ReactNode } from "react"
import { createBrowserRouter, Navigate, useLocation, type RouteObject } from "react-router-dom"
import { AuthBootstrap, RequireAuth, RedirectIfAuthed } from "@/app"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import { ErrorState } from "@/components/states"
import { useI18n } from "@/i18n"
import { useEnterOn } from "@/lib/motion"
import { registerRoutePreload } from "@/lib/route-preload"
import OverviewPage from "@/pages/overview"
import LoginPage from "@/pages/login"

const CHUNK_RELOAD_KEY = "xalgorix.chunk-reload"
// A guard entry older than this is from an earlier failure and must not block
// the automatic reload after a later upgrade in the same tab.
const CHUNK_RELOAD_TTL_MS = 60_000

function isChunkLoadError(err: unknown): boolean {
  if (!(err instanceof Error)) return false
  const msg = `${err.name}: ${err.message}`.toLowerCase()
  return (
    // Chromium "Failed to fetch dynamically imported module",
    // Firefox "error loading dynamically imported module"
    msg.includes("dynamically imported module") ||
    // Safari
    msg.includes("importing a module script failed") ||
    msg.includes("not a valid javascript mime type") ||
    // Vite's preload helper for a lazy chunk's CSS
    msg.includes("unable to preload css")
  )
}

function recentlyReloadedFor(target: string): boolean {
  const raw = window.sessionStorage.getItem(CHUNK_RELOAD_KEY)
  if (!raw) return false
  try {
    const v = JSON.parse(raw) as { target?: unknown; at?: unknown }
    return v.target === target && typeof v.at === "number" && Date.now() - v.at < CHUNK_RELOAD_TTL_MS
  } catch {
    return false
  }
}

// Reloading only helps when the server answers. While it is down (for example
// restarting into the new version) a reload lands on the browser's
// "can't reach this site" page; the in-app error with its reload button is
// better.
async function serverReachable(): Promise<boolean> {
  // A proxy's 502/503 or a 429 is not "back up" either. Bound the wait so a
  // host that drops packets doesn't add a second full connect timeout.
  const ctrl = new AbortController()
  const timer = window.setTimeout(() => ctrl.abort(), 5000)
  try {
    const res = await fetch("/", { method: "HEAD", cache: "no-store", signal: ctrl.signal })
    return res.ok
  } catch {
    return false
  } finally {
    window.clearTimeout(timer)
  }
}

/**
 * Wrap a dynamic route import so a tab kept open across a backend upgrade
 * recovers automatically instead of stranding the user on a blank page when
 * old content-hashed chunks 404. Reloads once per pathname + search (guarded
 * in sessionStorage to avoid a reload loop), then lets RouteErrorBoundary
 * surface a clear reload action if the failure persists.
 */
function lazyRoute<T extends ComponentType<unknown>>(
  importer: () => Promise<{ default: T }>,
  path?: string,
) {
  if (path) registerRoutePreload(path, importer)
  return lazy(async () => {
    try {
      const mod = await importer()
      try {
        window.sessionStorage.removeItem(CHUNK_RELOAD_KEY)
      } catch {
        /* ignore storage restrictions */
      }
      return mod
    } catch (err) {
      if (typeof window !== "undefined" && isChunkLoadError(err)) {
        const target = window.location.pathname + window.location.search
        let alreadyReloaded = true
        try {
          alreadyReloaded = recentlyReloadedFor(target)
        } catch {
          /* storage unavailable: no guard, so no automatic reload */
        }
        if (!alreadyReloaded && (await serverReachable())) {
          let guarded = false
          try {
            window.sessionStorage.setItem(
              CHUNK_RELOAD_KEY,
              JSON.stringify({ target, at: Date.now() }),
            )
            guarded = true
          } catch {
            /* can't record the attempt: don't risk a reload loop */
          }
          if (guarded) {
            window.location.reload()
            // Keep Suspense fallback visible until navigation unloads the document.
            return new Promise<{ default: T }>(() => {})
          }
        }
      }
      throw err
    }
  })
}

const ScansPage = lazyRoute(() => import("@/pages/scans"), "/scans")
const ScanDetailPage = lazyRoute(() => import("@/pages/scan-detail"))
const NewScanPage = lazyRoute(() => import("@/pages/new-scan"), "/scans/new")
const FindingsPage = lazyRoute(() => import("@/pages/findings"), "/findings")
const ReportsPage = lazyRoute(() => import("@/pages/reports"), "/reports")
const IntegrationsPage = lazyRoute(() => import("@/pages/integrations"), "/integrations")
const LivePage = lazyRoute(() => import("@/pages/live"), "/live")
const InstancesPage = lazyRoute(() => import("@/pages/instances"), "/instances")
const EmailTriagePage = lazyRoute(() => import("@/pages/email-triage"), "/email")
const SettingsPage = lazyRoute(() => import("@/pages/settings"), "/settings")
const NotFoundPage = lazyRoute(() => import("@/pages/not-found"))
const SchedulesPage = lazyRoute(() => import("@/pages/schedules"), "/schedules")

type RouteErrorBoundaryProps = { children: ReactNode; resetKey: string }
type RouteErrorBoundaryState = { error: Error | null; resetKey: string }

class RouteErrorBoundary extends Component<RouteErrorBoundaryProps, RouteErrorBoundaryState> {
  state: RouteErrorBoundaryState = { error: null, resetKey: this.props.resetKey }

  static getDerivedStateFromError(error: Error) {
    return { error }
  }

  // The same route element serves every /scans/:scanId, so an error on one
  // scan must not stick when the user moves to another path. Reset in the
  // same render (not in componentDidUpdate): a commit with the stale error
  // followed by a remount would announce the alert twice.
  static getDerivedStateFromProps(
    props: RouteErrorBoundaryProps,
    state: RouteErrorBoundaryState,
  ): Partial<RouteErrorBoundaryState> | null {
    if (props.resetKey !== state.resetKey) {
      return { error: null, resetKey: props.resetKey }
    }
    return null
  }

  componentDidCatch(_error: Error, _info: ErrorInfo) {
    // Error is rendered in the UI below.
  }

  render() {
    if (this.state.error) {
      return <RouteLoadError error={this.state.error} />
    }
    return this.props.children
  }
}

function RouteLoadError({ error }: { error: Error }) {
  const { t } = useI18n()
  const stale = isChunkLoadError(error)
  return (
    <ErrorState
      // Rendered once per failed route load, not under a polling query.
      announce
      title={stale ? t("route.updatedTitle") : t("route.loadFailed")}
      description={stale ? t("route.updatedDescription") : error.message}
      action={
        <Button
          type="button"
          size="sm"
          variant="outline"
          onClick={() => window.location.reload()}
        >
          {t("route.reload")}
        </Button>
      }
    />
  )
}

function PageFallback() {
  const { t } = useI18n()
  return (
    <div role="status">
      <span className="sr-only">{t("common.loading")}</span>
      <Skeleton className="h-7 w-40" />
      <Skeleton className="mt-3 h-4 w-72 max-w-full" />
      <Skeleton className="mt-8 h-64 rounded-xl" />
    </div>
  )
}

/** Settles a page into place when it opens. The shell around it stays still. */
function PageEnter({ children }: { children: ReactNode }) {
  const { pathname } = useLocation()
  const ref = useRef<HTMLDivElement>(null)
  useEnterOn(ref, pathname)
  return <div ref={ref}>{children}</div>
}

function LazyPage({ children }: { children: ReactNode }) {
  const { pathname } = useLocation()
  return (
    <RouteErrorBoundary resetKey={pathname}>
      <Suspense fallback={<PageFallback />}>
        <PageEnter>{children}</PageEnter>
      </Suspense>
    </RouteErrorBoundary>
  )
}

function Root({ children }: { children: ReactNode }) {
  return <AuthBootstrap>{children}</AuthBootstrap>
}

const routes: RouteObject[] = [
  {
    path: "/login",
    element: (
      <Root>
        <RedirectIfAuthed>
          <LoginPage />
        </RedirectIfAuthed>
      </Root>
    ),
  },
  {
    path: "/",
    element: (
      <Root>
        <RequireAuth />
      </Root>
    ),
    children: [
      // Overview is not loaded on demand, but sharing the boundary lets it stay on
      // screen until the first other page is ready, instead of a placeholder.
      { index: true, element: <LazyPage><OverviewPage /></LazyPage> },
      { path: "scans", element: <LazyPage><ScansPage /></LazyPage> },
      { path: "scans/new", element: <LazyPage><NewScanPage /></LazyPage> },
      { path: "scans/:scanId", element: <LazyPage><ScanDetailPage /></LazyPage> },
      { path: "schedules", element: <LazyPage><SchedulesPage /></LazyPage> },
      { path: "findings", element: <LazyPage><FindingsPage /></LazyPage> },
      { path: "reports", element: <LazyPage><ReportsPage /></LazyPage> },
      { path: "integrations", element: <LazyPage><IntegrationsPage /></LazyPage> },
      { path: "live", element: <LazyPage><LivePage /></LazyPage> },
      { path: "instances", element: <LazyPage><InstancesPage /></LazyPage> },
      { path: "email", element: <LazyPage><EmailTriagePage /></LazyPage> },
      { path: "settings", element: <LazyPage><SettingsPage /></LazyPage> },
      { path: "404", element: <LazyPage><NotFoundPage /></LazyPage> },
      { path: "*", element: <Navigate to="/404" replace /> },
    ],
  },
]

export const router: ReturnType<typeof createBrowserRouter> = createBrowserRouter(routes)
