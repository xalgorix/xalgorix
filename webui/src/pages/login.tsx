import { useEffect, useRef, useState, type FormEvent } from "react"
import { useNavigate, useLocation } from "react-router-dom"
import { AlertCircle, Eye, EyeOff } from "lucide-react"
import { Input } from "@/components/ui/input"
import { Label } from "@/components/ui/label"
import { Button } from "@/components/ui/button"
import { LanguageSwitcher } from "@/components/language-switcher"
import { ThemeToggle } from "@/components/theme-toggle"
import { useAuth } from "@/store/auth"
import { HttpError } from "@/api/client"
import { useI18n } from "@/i18n"
import { useEnterOn } from "@/lib/motion"

type Translate = ReturnType<typeof useI18n>["t"]

/**
 * Map a thrown error from `useAuth.login()` to a user-facing string.
 * The api client throws an `HttpError` with status + parsed body, so we can
 * pick a friendly message per status code instead of leaking the raw
 * `HTTP 401 Unauthorized: {"error":"…"}` envelope.
 */
function describeLoginError(err: unknown, t: Translate): string {
  if (err instanceof HttpError) {
    const serverMsg =
      err.data && typeof err.data === "object" && "error" in (err.data as Record<string, unknown>)
        ? String((err.data as { error?: unknown }).error ?? "")
        : ""
    switch (err.status) {
      case 0:
        return t("login.error.network")
      case 400:
        return serverMsg || t("login.error.badRequest")
      case 401:
        return t("login.error.credentials")
      case 403:
        return serverMsg || t("login.error.blocked")
      case 404:
        // The login endpoint is missing on the server. This is almost
        // always a stale Go binary — the SPA was rebuilt with the
        // /api/auth/login client but the embedded server wasn't.
        return t("login.error.missing")
      case 405:
        return t("login.error.method")
      case 429: {
        const wait = err.retryAfter ?? 0
        return wait > 0 ? t("login.error.waitFor", { n: wait }) : t("login.error.wait")
      }
      case 500:
      case 502:
      case 503:
      case 504:
        return t("login.error.server")
      default:
        return serverMsg || t("login.error.other", { n: err.status })
    }
  }
  if (err instanceof Error) return err.message
  return t("login.error.unknown")
}

export default function LoginPage() {
  const navigate = useNavigate()
  const location = useLocation()
  const login = useAuth((s) => s.login)
  const { t } = useI18n()
  const formRef = useRef<HTMLDivElement>(null)
  useEnterOn(formRef, "login")
  const [username, setUsername] = useState("")
  const [password, setPassword] = useState("")
  const [showPassword, setShowPassword] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)

  const from = (location.state as { from?: string } | null)?.from ?? "/"

  useEffect(() => {
    document.title = `${t("login.submit")} | Xalgorix`
  }, [t])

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
      setError(describeLoginError(err, t))
    } finally {
      setLoading(false)
    }
  }

  return (
    <main className="flex h-dvh flex-col overflow-y-auto bg-background">
      <div className="flex shrink-0 items-center justify-end gap-1 p-3">
        <LanguageSwitcher />
        <ThemeToggle />
      </div>
      <div className="m-auto w-full max-w-sm px-6 pb-24 pt-6">
        <div ref={formRef}>
          <img src="/logo.png" alt="" className="mx-auto size-10 rounded-lg" />
          <h1 className="mt-5 text-center text-title">{t("login.title")}</h1>
          <p className="mt-1 text-pretty text-center text-sm text-muted-foreground">
            {t("login.subtitle")}
          </p>

          <form onSubmit={onSubmit} className="mt-8 space-y-4">
            <div className="space-y-1.5">
              <Label htmlFor="username">{t("login.username")}</Label>
              <Input
                id="username"
                name="username"
                autoComplete="username"
                autoCorrect="off"
                autoCapitalize="none"
                spellCheck={false}
                enterKeyHint="next"
                className="h-10"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                aria-invalid={error ? true : undefined}
                aria-describedby={error ? "login-error" : undefined}
                required
                autoFocus
              />
            </div>
            <div className="space-y-1.5">
              <Label htmlFor="password">{t("login.password")}</Label>
              <div className="relative">
                <Input
                  id="password"
                  name="password"
                  type={showPassword ? "text" : "password"}
                  autoComplete="current-password"
                  enterKeyHint="done"
                  className="h-10 pr-11"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  aria-invalid={error ? true : undefined}
                  aria-describedby={error ? "login-error" : undefined}
                  required
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((v) => !v)}
                  aria-label={t("login.showPassword")}
                  aria-pressed={showPassword}
                  className="tap-target absolute right-1.5 top-1/2 inline-flex size-7 -translate-y-1/2 items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-surface-selected hover:text-foreground"
                >
                  {showPassword ? (
                    <EyeOff className="size-4" aria-hidden="true" />
                  ) : (
                    <Eye className="size-4" aria-hidden="true" />
                  )}
                </button>
              </div>
            </div>
            {error && (
              <div
                id="login-error"
                role="alert"
                className="motion-swap flex items-start gap-2.5 rounded-lg border border-ink-critical/25 bg-tint-critical px-3 py-2.5 text-[13px]"
              >
                <AlertCircle
                  className="mt-0.5 size-4 shrink-0 text-ink-critical"
                  aria-hidden="true"
                />
                <span>{error}</span>
              </div>
            )}
            <Button type="submit" size="lg" className="w-full" disabled={loading}>
              {loading ? t("login.submitting") : t("login.submit")}
            </Button>
          </form>
        </div>
      </div>
    </main>
  )
}
