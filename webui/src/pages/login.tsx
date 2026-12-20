import { useEffect, useState, type FormEvent } from "react"
import { useNavigate, useLocation } from "react-router-dom"
import { Card, CardContent, CardHeader, CardTitle, CardDescription } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Button } from "@/components/ui/button"
import { useAuth } from "@/store/auth"
import { HttpError } from "@/api/client"
import { AlertCircle, Eye, EyeOff } from "lucide-react"

/**
 * Map a thrown error from `useAuth.login()` to a user-facing string.
 * The api client now throws an `HttpError` with status + parsed body, so
 * we can pick a friendly message per status code instead of leaking the
 * raw `HTTP 401 Unauthorized: {"error":"…"}` envelope.
 */
function describeLoginError(err: unknown): string {
  if (err instanceof HttpError) {
    const serverMsg =
      err.data && typeof err.data === "object" && "error" in (err.data as Record<string, unknown>)
        ? String((err.data as { error?: unknown }).error ?? "")
        : ""
    switch (err.status) {
      case 0:
        return "Cannot reach the server. Check your network or that the Xalgorix service is running."
      case 400:
        return serverMsg || "Invalid request. Please try again."
      case 401:
        return "Invalid username or password."
      case 403:
        return serverMsg || "Request blocked by the server (CSRF check failed)."
      case 404:
        // The login endpoint is missing on the server. This is almost
        // always a stale Go binary — the SPA was rebuilt with the
        // /api/auth/login client but the embedded server wasn't.
        return "Login endpoint not found on this server. The backend appears to be out of date — rebuild and redeploy the Xalgorix server."
      case 405:
        return "This server doesn't accept the login request shape. Try refreshing the page."
      case 429: {
        const wait = err.retryAfter ?? 0
        return wait > 0
          ? `Too many failed attempts. Try again in ${wait}s.`
          : serverMsg || "Too many failed attempts. Please wait a moment and try again."
      }
      case 500:
      case 502:
      case 503:
      case 504:
        return "Server error. Please try again in a moment."
      default:
        return serverMsg || `Sign in failed (HTTP ${err.status}).`
    }
  }
  if (err instanceof Error) return err.message
  return "Sign in failed"
}

export default function LoginPage() {
  const navigate = useNavigate()
  const location = useLocation()
  const login = useAuth((s) => s.login)
  const [username, setUsername] = useState("")
  const [password, setPassword] = useState("")
  const [showPassword, setShowPassword] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)

  const from = (location.state as { from?: string } | null)?.from ?? "/"

  useEffect(() => {
    document.title = "Sign in | Xalgorix"
  }, [])

  async function onSubmit(e: FormEvent) {
    e.preventDefault()
    // Back to type=password before the form goes away, so the browser treats
    // the value as a password (save/update prompt, no autocomplete history).
    setShowPassword(false)
    setError(null)
    setLoading(true)
    try {
      await login(username, password)
      navigate(from, { replace: true })
    } catch (err) {
      setError(describeLoginError(err))
    } finally {
      setLoading(false)
    }
  }

  return (
    <main className="grid min-h-screen w-full bg-background lg:grid-cols-2">
      <div className="hidden flex-col justify-between border-r border-border bg-muted/30 p-12 lg:flex">
        <div className="flex items-center gap-3">
          <img src="/logo.png" alt="Xalgorix" className="h-8 w-8 rounded-md" />
          <span className="font-mono text-sm font-semibold tracking-tight">XALGORIX</span>
        </div>
        <div className="space-y-6">
          <div className="space-y-2">
            <h1 className="font-sans text-4xl font-semibold tracking-tight text-foreground text-balance">
              The autonomous offensive AI platform.
            </h1>
            <p className="max-w-md text-sm leading-relaxed text-muted-foreground">
              Continuous reconnaissance, multi-phase exploitation, and AI-driven triage — orchestrated from a single
              console.
            </p>
          </div>
          <dl className="grid grid-cols-2 gap-6 border-t border-border pt-6">
            <Stat label="Active scans" value="12" />
            <Stat label="Findings (7d)" value="2,431" />
            <Stat label="Mean time to detect" value="42s" />
            <Stat label="Coverage" value="98.4%" />
          </dl>
        </div>
        <p className="text-xs text-muted-foreground">© Xalgorix · Internal use only</p>
      </div>

      <div className="flex items-center justify-center p-6 sm:p-12">
        <div className="w-full max-w-sm">
          <div className="mb-8 flex items-center gap-3 lg:hidden">
            <img src="/logo.png" alt="Xalgorix" className="h-8 w-8 rounded-md" />
            <span className="font-mono text-sm font-semibold tracking-tight">XALGORIX</span>
          </div>
          <Card>
            <CardHeader>
              <CardTitle>Sign in</CardTitle>
              <CardDescription>Operator console access</CardDescription>
            </CardHeader>
            <CardContent>
              <form onSubmit={onSubmit} className="space-y-4">
                <div className="space-y-2">
                  <Label htmlFor="username">Username</Label>
                  <Input
                    id="username"
                    name="username"
                    autoComplete="username"
                    autoCorrect="off"
                    autoCapitalize="none"
                    spellCheck={false}
                    enterKeyHint="next"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    required
                    autoFocus
                  />
                </div>
                <div className="space-y-2">
                  <Label htmlFor="password">Password</Label>
                  <div className="relative">
                    <Input
                      id="password"
                      name="password"
                      type={showPassword ? "text" : "password"}
                      autoComplete="current-password"
                      enterKeyHint="done"
                      className="pr-10"
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      required
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((v) => !v)}
                      aria-label="Show password"
                      aria-pressed={showPassword}
                      className="absolute inset-y-0 right-0 inline-flex min-w-9 items-center justify-center rounded-r-md text-muted-foreground hover:text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                    >
                      {showPassword ? (
                        <EyeOff className="h-4 w-4" aria-hidden="true" />
                      ) : (
                        <Eye className="h-4 w-4" aria-hidden="true" />
                      )}
                    </button>
                  </div>
                </div>
                {error && (
                  <div
                    role="alert"
                    className="flex items-start gap-2 rounded-md border border-destructive/30 bg-destructive/10 p-3 text-sm text-destructive"
                  >
                    <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                    <span>{error}</span>
                  </div>
                )}
                <Button type="submit" className="w-full" disabled={loading}>
                  {loading ? "Signing in…" : "Sign in"}
                </Button>
              </form>
            </CardContent>
          </Card>
          <p className="mt-6 text-center text-xs text-muted-foreground">
            Protected by CSRF · Session cookies are HTTP-only
          </p>
        </div>
      </div>
    </main>
  )
}

function Stat({ label, value }: { label: string; value: string }) {
  return (
    <div>
      <dt className="text-xs uppercase tracking-wider text-muted-foreground">{label}</dt>
      <dd className="mt-1 font-mono text-2xl font-semibold tracking-tight">{value}</dd>
    </div>
  )
}
