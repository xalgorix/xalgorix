import { Component, lazy, Suspense, type ComponentType, type ErrorInfo, type ReactNode } from "react"
import { createBrowserRouter, Navigate, type RouteObject } from "react-router-dom"
import { AuthBootstrap, RequireAuth, RedirectIfAuthed } from "@/app"
import { Button } from "@/components/ui/button"
import { ErrorState } from "@/components/states"
import OverviewPage from "@/pages/overview"
import LoginPage from "@/pages/login"

const CHUNK_RELOAD_KEY = "xalgorix.chunk-reload"

function isChunkLoadError(err: unknown): boolean {
  if (!(err instanceof Error)) return false
  const msg = `${err.name}: ${err.message}`.toLowerCase()
  return (
    msg.includes("dynamically imported module") ||
    msg.includes("loading chunk") ||
    msg.includes("failed to fetch") ||
    msg.includes("importing a module script failed")
  )
}

/**
 * Wrap a dynamic route import so a tab kept open across a backend upgrade
 * recovers automatically instead of stranding the user on a blank page when
 * old content-hashed chunks 404. Reloads once per pathname (guarded in
 * sessionStorage to avoid a reload loop), then lets RouteErrorBoundary surface
 * a clear reload action if the failure persists.
 */
function lazyRoute<T extends ComponentType<unknown>>(
  importer: () => Promise<{ default: T }>,
) {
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
        let alreadyReloaded = false
        try {
          alreadyReloaded = window.sessionStorage.getItem(CHUNK_RELOAD_KEY) === target
          if (!alreadyReloaded) {
            window.sessionStorage.setItem(CHUNK_RELOAD_KEY, target)
          }
        } catch {
          alreadyReloaded = true
        }
        if (!alreadyReloaded) {
          window.location.reload()
          // Keep Suspense fallback visible until navigation unloads the document.
          return new Promise<{ default: T }>(() => {})
        }
      }
      throw err
    }
  })
}

const ScansPage = lazyRoute(() => import("@/pages/scans"))
const ScanDetailPage = lazyRoute(() => import("@/pages/scan-detail"))
const NewScanPage = lazyRoute(() => import("@/pages/new-scan"))
const FindingsPage = lazyRoute(() => import("@/pages/findings"))
const ReportsPage = lazyRoute(() => import("@/pages/reports"))
const IntegrationsPage = lazyRoute(() => import("@/pages/integrations"))
const LivePage = lazyRoute(() => import("@/pages/live"))
const InstancesPage = lazyRoute(() => import("@/pages/instances"))
const EmailTriagePage = lazyRoute(() => import("@/pages/email-triage"))
const SettingsPage = lazyRoute(() => import("@/pages/settings"))
const NotFoundPage = lazyRoute(() => import("@/pages/not-found"))
const SchedulesPage = lazyRoute(() => import("@/pages/schedules"))

class RouteErrorBoundary extends Component<
  { children: ReactNode },
  { error: Error | null }
> {
  state: { error: Error | null } = { error: null }

  static getDerivedStateFromError(error: Error) {
    return { error }
  }

  componentDidCatch(_error: Error, _info: ErrorInfo) {
    // Error is rendered in the UI below.
  }

  render() {
    if (this.state.error) {
      const stale = isChunkLoadError(this.state.error)
      return (
        <ErrorState
          title={stale ? "Dashboard updated — reload required" : "Failed to load page"}
          description={
            stale
              ? "This page's bundle changed after a server upgrade, or the server became unreachable. Reload to fetch the latest assets."
              : this.state.error.message
          }
          action={
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => window.location.reload()}
            >
              Reload page
            </Button>
          }
        />
      )
    }
    return this.props.children
  }
}

function PageFallback() {
  return (
    <div
      role="status"
      className="py-12 text-center font-mono text-xs uppercase tracking-wider text-muted-foreground"
    >
      Loading…
    </div>
  )
}

function LazyPage({ children }: { children: ReactNode }) {
  return (
    <RouteErrorBoundary>
      <Suspense fallback={<PageFallback />}>{children}</Suspense>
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
      { index: true, element: <OverviewPage /> },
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
