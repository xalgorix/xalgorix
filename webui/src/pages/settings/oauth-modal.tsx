// OAuthModal — handles all three `mode` shapes returned by
// POST /api/auth/profiles/oauth/start (loopback / device / paste)
// for the provider-catalog-and-oauth feature.
//
// The component opens, immediately calls the start endpoint with
// the provider's id, then renders the matching mode-specific UI:
//
//   • loopback — opens authURL in a new tab and polls
//     /api/auth/profiles, completing when a new OAuth profile
//     for this provider appears (the loopback callback handler
//     in internal/auth/driver_pkce.go finalizes the flow on the
//     server side).
//
//   • device — shows the user_code + verification_uri (with a
//     clickable link). The device-code driver's background poller
//     finalizes the profile; the dashboard observes the same
//     /api/auth/profiles endpoint and closes the modal when the
//     new profile shows up.
//
//   • paste — shows authURL plus a textarea where the operator
//     pastes the authorization code returned by the browser.
//     Submitting the textarea posts to
//     POST /api/auth/profiles/oauth/complete with the flowId,
//     code, and state from the start response.
//
// Validates: Requirements 5.1, 5.2, 14.1, 14.2, 14.5.
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { ArrowUpRight, ChevronRight, Loader2 } from "lucide-react";
import { CopyButton } from "@/components/copy-button";
import { Field } from "@/components/scan-form";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Textarea } from "@/components/ui/textarea";
import { HttpError } from "@/api/client";
import { useAuthProfiles, useOAuthComplete, useOAuthStart } from "@/api/queries";
import { getLanguage, useI18n } from "@/i18n";
import type { AuthProfile, OAuthStartResponse } from "@/types/api";
import { CodeInput } from "./parts";

interface OAuthModalProps {
  open: boolean;
  provider: string;
  displayName: string;
  // The profiles stored when the modal opens. The polling loop watches
  // for one of this provider that is new, or was written again since, so
  // a finished sign-in closes the modal.
  existing: AuthProfile[];
  onClose: () => void;
}

function errorMessage(err: unknown, fallback: string): string {
  if (err instanceof HttpError) {
    const data = err.data as { error?: string } | null | undefined;
    if (data?.error) return data.error;
    return err.message;
  }
  if (err instanceof Error) return err.message;
  return fallback;
}

/** Changes when a profile is added and when it is signed in to again. */
const profileMark = (p: AuthProfile) => `${p.provider}:${p.profileId}@${p.updatedAt ?? ""}`;

export default function OAuthModal({
  open,
  provider,
  displayName,
  existing,
  onClose,
}: OAuthModalProps) {
  const { t } = useI18n();
  const start = useOAuthStart();
  const complete = useOAuthComplete();
  const profiles = useAuthProfiles();

  const failure = (err: unknown) => errorMessage(err, t("common.unknownError"));

  const [startResult, setStartResult] = useState<OAuthStartResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [profileId, setProfileId] = useState("default");
  const [code, setCode] = useState("");
  const [state, setState] = useState("");
  // Snapshot of the stored profiles at modal open. Captured in a ref
  // so the polling effect doesn't restart every time the parent
  // passes a new array.
  const baselineRef = useRef<Set<string>>(new Set(existing.map(profileMark)));

  // Reset transient state every time the modal opens so the previous
  // session's start result and inputs don't bleed into the next one.
  useEffect(() => {
    if (!open) return;
    setStartResult(null);
    setError(null);
    setCode("");
    setState("");
    setProfileId("default");
    baselineRef.current = new Set(existing.map(profileMark));
    // Only when it opens: the new profile also arrives in `existing`, and
    // taking it into the snapshot would hide it from the check below.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  // Kick off the flow as soon as the modal becomes visible. Using a
  // ref guard prevents StrictMode double-invocation in dev from
  // firing two start calls at once (we only want one ephemeral
  // listener / one device-code request per modal open).
  const startedRef = useRef(false);
  useEffect(() => {
    if (!open) {
      startedRef.current = false;
      return;
    }
    if (startedRef.current) return;
    startedRef.current = true;
    setError(null);
    start
      .mutateAsync({ provider, profileId, preferPaste: false })
      .then((res) => setStartResult(res))
      .catch((err) => setError(failure(err)));
    // We deliberately omit `start` and `profileId` from the deps —
    // the start call is keyed off `open` + `provider` only. The
    // operator-tweakable profileId is sent with the initial start
    // and the result already encodes whatever flowId the server
    // generated, so further changes to the input shouldn't refire.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, provider]);

  // Poll the profile list for completion. The PKCE loopback callback
  // and the device-code background poller both eventually persist
  // the new profile — when it shows up in the list we close.
  // H10: enforce the server-supplied expiresAt deadline so the
  // modal stops polling and surfaces a "flow expired" state
  // instead of running forever when the operator never completes
  // the flow.
  const [expired, setExpired] = useState(false);
  useEffect(() => {
    if (!open) return;
    if (!startResult) return;
    if (startResult.mode === "paste") return; // paste flow finalizes via mutateComplete

    const deadline = startResult.expiresAt
      ? new Date(startResult.expiresAt).getTime()
      : Number.POSITIVE_INFINITY;

    let stopped = false;
    let timeoutId: number | undefined;
    const tick = () => {
      if (stopped) return;
      if (Date.now() > deadline) {
        setExpired(true);
        return;
      }
      profiles.refetch();
      timeoutId = window.setTimeout(tick, 2500);
    };
    timeoutId = window.setTimeout(tick, 2500);
    return () => {
      stopped = true;
      if (timeoutId !== undefined) {
        window.clearTimeout(timeoutId);
      }
    };
  }, [open, startResult, profiles]);

  // Reset the expired flag when the modal opens or the start
  // result changes (e.g., the operator clicked "Try again").
  useEffect(() => {
    if (!open) return;
    setExpired(false);
  }, [open, startResult]);

  // Retry the start flow when the operator clicks the retry
  // button on the expired-state UI.
  function onRetryStart() {
    setError(null);
    setExpired(false);
    setStartResult(null);
    startedRef.current = false;
    start
      .mutateAsync({ provider, profileId, preferPaste: false })
      .then((res) => setStartResult(res))
      .catch((err) => setError(failure(err)));
  }

  // Detect the newly persisted profile. Once this provider has one that
  // was not there, or not in this state, at modal open, close the modal.
  useEffect(() => {
    if (!open) return;
    if (!startResult) return;
    if (startResult.mode === "paste") return;
    const list = profiles.data ?? [];
    const baseline = baselineRef.current;
    if (list.some((p) => p.provider === provider && !baseline.has(profileMark(p)))) {
      onClose();
    }
  }, [open, startResult, profiles.data, provider, onClose]);

  // The operator's answer goes to the server together with the flow it belongs
  // to. A plain import sends no answer: the driver reads the file on disk.
  async function finish(answer: { code?: string; state?: string; setupToken?: string } = {}) {
    if (!startResult) return;
    setError(null);
    try {
      await complete.mutateAsync({ provider, flowId: startResult.flowId, ...answer });
      onClose();
    } catch (err) {
      setError(failure(err));
    }
  }

  // H9: dispatch the paste-mode body on submode so the dashboard never has to
  // infer the flow from (mode, authURL). Older servers omit submode: with an
  // authURL that is the paste-a-code flow, without one it is a credential file
  // already on disk that only needs to be imported.
  const result = expired ? null : startResult;
  const paste = result?.mode === "paste";
  const wantsToken = paste && result.submode === "setup_token";
  const wantsCode =
    paste && (result.submode === "paste_code" || (!result.submode && !!result.authURL));
  const wantsImport = paste && !result.submode && !result.authURL;
  const finishing = complete.isPending;

  function onSubmit(e: FormEvent) {
    e.preventDefault();
    if (wantsToken) void finish({ setupToken: code.trim() });
    else if (wantsCode) void finish({ code: code.trim(), state: state.trim() || undefined });
    else if (wantsImport) void finish();
  }

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (!next) onClose();
      }}
    >
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{t("oauth.title", { name: displayName })}</DialogTitle>
          <DialogDescription>
            {t("oauth.stored", { key: `${provider}:${profileId || "default"}` })}
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={onSubmit} className="grid gap-5">
          {!startResult && !error && (
            <Waiting>{t("oauth.starting")}</Waiting>
          )}

          {error && (
            <div
              role="alert"
              className="motion-swap space-y-1 rounded-lg border border-ink-critical/25 bg-tint-critical px-3 py-2.5 text-[13px] [overflow-wrap:anywhere]"
            >
              <p>{error}</p>
              {provider === "codex" && error === "codex cli credentials not found" && (
                <p className="text-muted-foreground">{t("oauth.codexHint")}</p>
              )}
            </div>
          )}

          {expired && (
            <div role="status" className="motion-swap">
              <p className="text-sm font-medium">{t("oauth.expired")}</p>
              <p className="mt-1 text-[13px] text-muted-foreground">{t("oauth.expiredText")}</p>
            </div>
          )}

          {result?.mode === "loopback" && <LoopbackBody startResult={result} />}
          {result?.mode === "device" && <DeviceBody startResult={result} />}

          {wantsCode && (
            <div className="motion-swap space-y-5">
              {result.authURL && (
                <ol className="space-y-3 text-sm">
                  <li className="text-pretty">{t("oauth.paste.step1")}</li>
                  <li>
                    <SignInLink href={result.authURL} />
                  </li>
                  <li>{t("oauth.paste.step2")}</li>
                </ol>
              )}
              <Field label={t("oauth.paste.label")} htmlFor="oauth-paste-code">
                <Textarea
                  id="oauth-paste-code"
                  value={code}
                  onChange={(e) => setCode(e.target.value)}
                  rows={3}
                  required
                  spellCheck={false}
                  placeholder="http://localhost:1455/auth/callback?code=…"
                  className="font-mono sm:text-xs"
                />
              </Field>
              <details data-motion className="group">
                <summary className="flex w-fit cursor-pointer list-none items-center gap-2 rounded-sm text-[13px] text-muted-foreground transition-colors hover:text-foreground [&::-webkit-details-marker]:hidden">
                  <ChevronRight
                    aria-hidden="true"
                    className="size-3.5 transition-transform duration-200 ease-enter group-open:rotate-90"
                  />
                  {t("oauth.paste.advanced")}
                </summary>
                <div className="pt-3">
                  <Field
                    label={t("oauth.paste.state")}
                    htmlFor="oauth-paste-state"
                    hint={t("oauth.paste.stateHint")}
                  >
                    <CodeInput
                      id="oauth-paste-state"
                      value={state}
                      onChange={(e) => setState(e.target.value)}
                    />
                  </Field>
                </div>
              </details>
            </div>
          )}

          {wantsToken && (
            <Field
              className="motion-swap"
              label={t("oauth.setup.label")}
              htmlFor="oauth-setup-token"
              hint={t("oauth.setup.hint")}
            >
              <Textarea
                id="oauth-setup-token"
                value={code}
                onChange={(e) => setCode(e.target.value)}
                rows={3}
                required
                spellCheck={false}
                className="font-mono sm:text-xs"
              />
            </Field>
          )}

          {wantsImport && (
            <div className="motion-swap space-y-2 text-sm">
              <p className="text-pretty">{t("oauth.import.text")}</p>
              {provider === "codex" && (
                <p className="text-pretty text-[13px] text-muted-foreground">
                  {t("oauth.import.codex")}
                </p>
              )}
            </div>
          )}

          <DialogFooter>
            <Button type="button" size="sm" variant="outline" onClick={onClose}>
              {paste ? t("common.cancel") : t("common.close")}
            </Button>
            {expired && (
              <Button type="button" size="sm" onClick={onRetryStart} disabled={start.isPending}>
                {t("common.retry")}
              </Button>
            )}
            {(wantsCode || wantsToken) && (
              <Button type="submit" size="sm" disabled={finishing || code.trim() === ""}>
                {finishing ? t("oauth.finishing") : t("oauth.finish")}
              </Button>
            )}
            {wantsImport && (
              <Button type="submit" size="sm" disabled={finishing}>
                {finishing ? t("oauth.import.busy") : t("oauth.import.button")}
              </Button>
            )}
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

function Waiting({ children }: { children: ReactNode }) {
  return (
    <p role="status" className="flex items-center gap-2.5 text-[13px] text-muted-foreground">
      <Loader2 className="size-4 animate-spin" aria-hidden="true" />
      {children}
    </p>
  );
}

function SignInLink({ href }: { href: string }) {
  const { t } = useI18n();
  return (
    <Button asChild size="sm" variant="outline">
      <a href={href} target="_blank" rel="noopener noreferrer">
        {t("oauth.openPage")}
        <ArrowUpRight aria-hidden="true" />
      </a>
    </Button>
  );
}

function LoopbackBody({ startResult }: { startResult: OAuthStartResponse }) {
  const { t } = useI18n();
  // Open the authorization URL in a new tab on first render. Doing
  // it lazily inside a useEffect avoids triggering the popup blocker
  // on the very first render before React commits.
  useEffect(() => {
    if (!startResult.authURL) return;
    window.open(startResult.authURL, "_blank", "noopener,noreferrer");
  }, [startResult.authURL]);

  return (
    <div className="motion-swap space-y-4 text-sm">
      <p className="text-pretty">{t("oauth.loopback")}</p>
      {startResult.authURL && <SignInLink href={startResult.authURL} />}
      <Waiting>{t("oauth.waiting")}</Waiting>
    </div>
  );
}

function DeviceBody({ startResult }: { startResult: OAuthStartResponse }) {
  const { t } = useI18n();
  return (
    <div className="motion-swap space-y-4 text-sm">
      <p className="text-pretty">{t("oauth.device")}</p>
      <dl className="divide-y divide-border rounded-lg border border-border">
        <div className="px-4 py-3">
          <dt className="text-[13px] text-muted-foreground">{t("oauth.deviceCode")}</dt>
          <dd className="mt-1 flex items-center justify-between gap-3">
            <code className="font-mono text-xl tracking-[0.12em]">
              {startResult.userCode || "–"}
            </code>
            {startResult.userCode && <CopyButton value={startResult.userCode} />}
          </dd>
        </div>
        {startResult.verificationURI && (
          <div className="px-4 py-3">
            <dt className="text-[13px] text-muted-foreground">{t("oauth.devicePage")}</dt>
            <dd className="mt-1">
              <a
                href={startResult.verificationURI}
                target="_blank"
                rel="noopener noreferrer"
                className="break-all rounded-sm text-link underline-offset-4 hover:underline"
              >
                {startResult.verificationURI}
              </a>
            </dd>
          </div>
        )}
      </dl>
      <Waiting>
        {t("oauth.waiting")}
        {startResult.expiresAt &&
          `. ${t("oauth.codeExpires", {
            when: new Date(startResult.expiresAt).toLocaleTimeString(getLanguage(), {
              timeStyle: "short",
            }),
          })}`}
      </Waiting>
    </div>
  );
}
