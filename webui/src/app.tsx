import { useEffect, type ReactNode } from "react";
import { Navigate, useLocation } from "react-router-dom";
import { useAuth, type AuthState } from "@/store/auth";
import { AppShell } from "@/layout/app-shell";
import { getLanguage, translate } from "@/i18n";
import { BackendUnreachable } from "@/pages/backend-unreachable";

export function AuthBootstrap({ children }: { children: ReactNode }) {
  const refresh = useAuth((s: AuthState) => s.refresh);
  const status = useAuth((s: AuthState) => s.status);
  useEffect(() => {
    void refresh();
  }, [refresh]);
  if (status === "loading") {
    return (
      <div role="status" className="grid h-dvh place-items-center bg-background">
        <img src="/logo.png" alt="" className="size-8 animate-pulse rounded-lg" />
        <span className="sr-only">{translate(getLanguage(), "common.loading")}</span>
      </div>
    );
  }
  // When the API isn't reachable at all, render a remediation page in
  // place of every route — the login form would be misleading because
  // submitting it would just produce another 404. We render this above
  // the router so it covers /, /login, and every protected page alike.
  if (status === "no-backend") {
    return <BackendUnreachable />;
  }
  return <>{children}</>;
}

export function RequireAuth() {
  const status = useAuth((s: AuthState) => s.status);
  const location = useLocation();

  if (status === "anon") {
    return (
      <Navigate
        to="/login"
        state={{ from: location.pathname + location.search }}
        replace
      />
    );
  }
  return <AppShell />;
}

export function RedirectIfAuthed({ children }: { children: ReactNode }) {
  const status = useAuth((s: AuthState) => s.status);
  if (status === "authed" || status === "disabled") {
    return <Navigate to="/" replace />;
  }
  return <>{children}</>;
}
