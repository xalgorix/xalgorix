import { useEffect, useMemo, useState } from "react";
import { Check, KeyRound, RefreshCw, RotateCw, Trash2 } from "lucide-react";
import { toast } from "sonner";
import { Field } from "@/components/scan-form";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { confirmAction } from "@/components/ui/confirm";
import { Input } from "@/components/ui/input";
import { MenuItem, MenuSeparator, RowMenu } from "@/components/ui/menu";
import { Segmented } from "@/components/ui/segmented";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import {
  useAuthProfiles,
  useDeleteAuthProfile,
  useDiscoverProviderModels,
  useLLMSettings,
  useProviders,
  useRefreshAuthProfile,
  useUpdateLLMSettings,
} from "@/api/queries";
import { getLanguage, useI18n } from "@/i18n";
import { cn } from "@/lib/utils";
import type { AuthProfile, CatalogEntry, LLMSettingsRequest } from "@/types/api";
import OAuthModal from "./oauth-modal";
import { CodeInput, isMasked, SettingsForm, SettingsHead, SettingsQuery, useSave } from "./parts";

// LLMFormState mirrors the catalog-aware POST shape. We keep the
// numeric / Gemini fields here too so they continue to live on the
// same tab. Empty string sentinels make the diff against the loaded
// settings state explicit.
interface LLMFormState {
  provider: string;
  authMethod: "" | "api_key" | "oauth" | "none";
  profileId: string;
  apiKey: string;
  apiBase: string;
  apiBaseOverride: string;
  model: string;
  reasoningEffort: string;
  ollamaCompatible: boolean;
  llmMaxRetries: number;
  memoryCompressorTimeout: number;
  maxIterations: number;
  geminiApiKey: string;
  hasApiKey: boolean;
  hasGeminiApiKey: boolean;
  envFile: string;
  activeProfileKey: string;
}

const emptyForm: LLMFormState = {
  provider: "",
  authMethod: "",
  profileId: "default",
  apiKey: "",
  apiBase: "",
  apiBaseOverride: "",
  model: "",
  reasoningEffort: "high",
  ollamaCompatible: false,
  llmMaxRetries: 5,
  memoryCompressorTimeout: 30,
  maxIterations: 0,
  geminiApiKey: "",
  hasApiKey: false,
  hasGeminiApiKey: false,
  envFile: "",
  activeProfileKey: "",
};

const profileKey = (p: AuthProfile) => p.key ?? `${p.provider}:${p.profileId}`;

export default function ModelSettings() {
  const { t } = useI18n();
  const llm = useLLMSettings();
  const updateLLM = useUpdateLLMSettings();
  const providers = useProviders();
  const profiles = useAuthProfiles();
  const [form, setForm] = useState<LLMFormState>(emptyForm);
  const [oauthOpen, setOAuthOpen] = useState(false);
  const patch = (next: Partial<LLMFormState>) => setForm((current) => ({ ...current, ...next }));

  useEffect(() => {
    if (!llm.data) return;
    // Derive the form state from the settings response. We keep
    // both the legacy fields (model/apiBase/apiKey) and the new
    // catalog fields (provider/authMethod/activeProfileKey) so a
    // user who picks a provider but doesn't change anything else
    // still sees the saved values in the lower-row inputs.
    setForm({
      provider: llm.data.provider ?? "",
      authMethod: (llm.data.authMethod as LLMFormState["authMethod"]) ?? "",
      profileId: "default",
      apiKey: llm.data.apiKey ?? "",
      apiBase: llm.data.apiBase ?? "",
      apiBaseOverride: "",
      model: bareModelForProvider(llm.data.model ?? "", llm.data.provider ?? ""),
      reasoningEffort: llm.data.reasoningEffort || "high",
      ollamaCompatible: llm.data.ollamaCompatible ?? false,
      llmMaxRetries: llm.data.llmMaxRetries ?? 5,
      memoryCompressorTimeout: llm.data.memoryCompressorTimeout ?? 30,
      maxIterations: llm.data.maxIterations ?? 0,
      geminiApiKey: llm.data.geminiApiKey ?? "",
      hasApiKey: llm.data.hasApiKey ?? false,
      hasGeminiApiKey: llm.data.hasGeminiApiKey ?? false,
      envFile: llm.data.envFile ?? "",
      activeProfileKey: llm.data.activeProfileKey ?? "",
    });
  }, [llm.data]);

  // Sort providers alphabetically by displayName, with the
  // "custom" sentinel pinned last because it represents free-form
  // user-supplied endpoints rather than a discrete provider.
  const sortedProviders = useMemo<CatalogEntry[]>(() => {
    const list = providers.data ?? [];
    return [...list].sort((a, b) => {
      if (a.id === "custom") return 1;
      if (b.id === "custom") return -1;
      return a.displayName.localeCompare(b.displayName);
    });
  }, [providers.data]);

  const provider = useMemo<CatalogEntry | undefined>(() => {
    if (!form.provider) return undefined;
    return sortedProviders.find((p) => p.id === form.provider);
  }, [sortedProviders, form.provider]);

  const ollamaPortDetected = useMemo(() => hasOllamaPort(form.apiBase), [form.apiBase]);
  const ollamaMode = form.provider === "ollama" || ollamaPortDetected || form.ollamaCompatible;

  // Local runtimes (Ollama, LM Studio) default to a loopback endpoint that
  // a container cannot reach, so their base URL must be editable the same
  // way a custom provider's is. Without this the operator has no way to
  // point Xalgorix at a non-default host/port (e.g. llama.cpp on
  // 172.17.0.1:8080).
  const isCustomProvider = provider?.id === "custom";
  const isLocalRuntime = (provider?.authMethods ?? []).includes("none");
  const baseURLEditable = !!provider && (isCustomProvider || isLocalRuntime);

  // Auth methods come straight from the catalog entry. Custom
  // provider always supports api_key (it's just a free-form base
  // URL + key); local-runtime providers (Ollama, LM Studio) only
  // expose "none". The default selection is the first method in
  // AuthMethods, falling back to api_key.
  const availableAuthMethods = useMemo<string[]>(() => {
    if (!provider) return [];
    return provider.id === "custom" ? ["api_key"] : (provider.authMethods ?? ["api_key"]);
  }, [provider]);

  const providerProfiles = useMemo<AuthProfile[]>(() => {
    if (!form.provider) return [];
    return (profiles.data ?? []).filter((p) => p.provider === form.provider);
  }, [profiles.data, form.provider]);

  function changeProvider(providerId: string) {
    const entry = sortedProviders.find((p) => p.id === providerId);
    const methods = entry?.authMethods ?? ["api_key"];
    setForm((current) => ({
      ...current,
      provider: providerId,
      authMethod: (methods[0] as LLMFormState["authMethod"]) ?? "api_key",
      // Never carry a model across providers. The selected provider is
      // discovered automatically when possible; otherwise the operator
      // enters the model explicitly.
      model: "",
      activeProfileKey: "",
      apiKey: "",
      hasApiKey: false,
      apiBaseOverride: "",
      ollamaCompatible: false,
      // Ollama supports none/low/medium/high, while the Responses API also
      // exposes xhigh. Keep the current value when valid and normalize only
      // the provider-specific values during a switch.
      reasoningEffort: normalizeReasoningEffort(current.reasoningEffort, providerId === "ollama"),
      // apiBase resets to the catalog default; "custom" leaves the
      // current free-text base intact.
      apiBase: entry?.id === "custom" ? current.apiBase : (entry?.baseURL ?? ""),
    }));
  }

  function changeBaseURL(apiBase: string) {
    patch({
      apiBase,
      reasoningEffort: normalizeReasoningEffort(
        form.reasoningEffort,
        hasOllamaPort(apiBase) || form.ollamaCompatible,
      ),
    });
  }

  const { state, save } = useSave(async () => {
    const profileId = form.profileId || "default";
    const req: LLMSettingsRequest = {
      provider: form.provider,
      authMethod: (form.authMethod || "api_key") as "api_key" | "oauth" | "none",
      profileId,
      model: form.model,
      reasoningEffort: form.reasoningEffort,
      llmMaxRetries: form.llmMaxRetries,
      memoryCompressorTimeout: form.memoryCompressorTimeout,
      maxIterations: form.maxIterations,
    };
    // The Ollama-compatible switch is only rendered for custom providers,
    // so only send it there — echoing it elsewhere would overwrite a saved
    // value the operator never saw. Provider ids that are themselves local
    // runtimes already get Ollama semantics server-side.
    if (isCustomProvider) {
      req.ollamaCompatible = form.ollamaCompatible;
    }
    // Echo the base URL for every provider whose endpoint is editable.
    // Omitting it makes the server fall back to the catalog default (a
    // loopback URL for local runtimes) and clobber a working endpoint.
    if (baseURLEditable && form.apiBase) {
      req.apiBase = form.apiBase;
    }
    if (form.authMethod === "api_key") {
      // Only send the apiKey when the user actually typed
      // something — the masked **** value means "leave the
      // saved key alone" (matches the legacy POST contract).
      if (!isMasked(form.apiKey)) {
        req.apiKey = form.apiKey;
      }
      if (form.apiBaseOverride) {
        req.apiBaseOverride = form.apiBaseOverride;
      }
    }
    if (form.authMethod === "oauth" && form.provider) {
      // OAuth providers finish their sign-in through the OAuth modal, which
      // persists a profile keyed "<provider>:<profileId>". Saving the LLM
      // tab must point the active credential pointer (XALGORIX_LLM_PROFILE)
      // at that profile — otherwise the backend keeps the previous (legacy)
      // provider and only the model changes. Prefer an explicitly-selected
      // profile key.
      req.activeProfileKey = form.activeProfileKey || `${form.provider}:${profileId}`;
    }
    if (form.authMethod === "none") {
      req.activeProfileKey = "";
    }
    if (!isMasked(form.geminiApiKey)) {
      req.geminiApiKey = form.geminiApiKey;
    }
    await updateLLM.mutateAsync(req);
  });

  const efforts = ollamaMode
    ? ["none", "low", "medium", "high"]
    : ["low", "medium", "high", "xhigh"];

  return (
    <SettingsQuery
      query={{
        isLoading: llm.isLoading || providers.isLoading,
        error: llm.error,
        refetch: llm.refetch,
      }}
      errorTitle={t("settings.llm.loadFailed")}
    >
      <div className="space-y-6">
        <SettingsForm
          title={t("settings.llm.title")}
          description={t("settings.storedIn", { file: form.envFile || "~/.xalgorix.env" })}
          saveState={state}
          onSave={() => void save()}
          disabled={!form.provider}
          note={t("settings.keepMasked")}
        >
          <div className="grid gap-4 lg:grid-cols-2">
            <Field label={t("settings.llm.provider")} htmlFor="llm-provider">
              <Select
                value={form.provider || "__unset__"}
                onValueChange={(value) => changeProvider(value === "__unset__" ? "" : value)}
              >
                <SelectTrigger id="llm-provider">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="__unset__">{t("settings.llm.noProvider")}</SelectItem>
                  {sortedProviders.map((p) => (
                    <SelectItem key={p.id} value={p.id}>
                      {p.displayName}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </Field>
            {provider && availableAuthMethods.length > 1 && (
              <Field label={t("settings.llm.auth")} className="motion-appear">
                <Segmented
                  label={t("settings.llm.auth")}
                  value={form.authMethod}
                  onChange={(authMethod) => patch({ authMethod })}
                  options={availableAuthMethods.map((method) => ({
                    value: method as LLMFormState["authMethod"],
                    label: authMethodLabel(t, method),
                  }))}
                />
              </Field>
            )}
          </div>

          {provider?.notes && (
            <p
              key={provider.id}
              className="motion-swap rounded-lg border border-border bg-background px-3 py-2.5 text-pretty text-[13px] text-muted-foreground"
            >
              {provider.notes}
            </p>
          )}

          {provider && form.authMethod === "api_key" && (
            <div key={`${provider.id}-key`} className="motion-swap grid gap-4 lg:grid-cols-2">
              <Field label={t("settings.llm.apiKey")} htmlFor="llm-api-key">
                <CodeInput
                  id="llm-api-key"
                  value={form.apiKey}
                  onChange={(e) => patch({ apiKey: e.target.value })}
                  placeholder={form.hasApiKey ? t("settings.savedValue") : "sk-…"}
                />
              </Field>
              {isCustomProvider ? (
                <>
                  <Field label={t("settings.llm.baseUrl")} htmlFor="llm-api-base">
                    <CodeInput
                      id="llm-api-base"
                      value={form.apiBase}
                      onChange={(e) => changeBaseURL(e.target.value)}
                      placeholder="https://api.example.com/v1"
                    />
                  </Field>
                  <Field
                    label={t("settings.llm.headerStyle")}
                    htmlFor="llm-header-style"
                    hint={t("settings.llm.headerStyle.hint")}
                  >
                    <Input id="llm-header-style" value="openai" readOnly disabled />
                  </Field>
                  <div className="flex items-start justify-between gap-6 self-center">
                    <label htmlFor="llm-ollama-compatible" className="cursor-pointer">
                      <span className="block text-sm">{t("settings.llm.ollama")}</span>
                      <span className="mt-0.5 block text-[13px] text-muted-foreground">
                        {ollamaPortDetected
                          ? t("settings.llm.ollama.auto")
                          : t("settings.llm.ollama.hint")}
                      </span>
                    </label>
                    <Switch
                      id="llm-ollama-compatible"
                      className="mt-0.5"
                      checked={ollamaPortDetected || form.ollamaCompatible}
                      disabled={ollamaPortDetected}
                      onCheckedChange={(checked) =>
                        patch({
                          ollamaCompatible: checked,
                          reasoningEffort: normalizeReasoningEffort(
                            form.reasoningEffort,
                            checked || ollamaPortDetected,
                          ),
                        })
                      }
                    />
                  </div>
                </>
              ) : (
                <Field
                  label={t("settings.llm.override")}
                  htmlFor="llm-api-base-override"
                  hint={t("settings.llm.override.hint")}
                >
                  <CodeInput
                    id="llm-api-base-override"
                    value={form.apiBaseOverride}
                    onChange={(e) => patch({ apiBaseOverride: e.target.value })}
                    placeholder={provider.baseURL}
                  />
                </Field>
              )}
            </div>
          )}

          {provider && form.authMethod === "oauth" && (
            <div
              key={`${provider.id}-oauth`}
              className="motion-swap flex flex-wrap items-center justify-between gap-x-6 gap-y-3 rounded-lg border border-border bg-background px-4 py-3.5"
            >
              <p className="min-w-0 flex-1 basis-64 text-pretty text-sm">
                {provider.flow
                  ? t("settings.llm.oauth.text", { name: provider.displayName })
                  : t("settings.llm.oauth.missing")}
              </p>
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() => setOAuthOpen(true)}
                disabled={!provider.flow}
              >
                <KeyRound aria-hidden="true" />
                {t("settings.llm.oauth.button")}
              </Button>
            </div>
          )}

          {provider && form.authMethod === "none" && (
            <Field
              key={`${provider.id}-local`}
              className="motion-swap"
              label={t("settings.llm.baseUrl")}
              htmlFor="llm-local-api-base"
              hint={t("settings.llm.local.hint")}
            >
              <CodeInput
                id="llm-local-api-base"
                value={form.apiBase}
                onChange={(e) => changeBaseURL(e.target.value)}
                placeholder={provider.baseURL || "http://localhost:11434/v1"}
              />
            </Field>
          )}

          {provider && (
            <CatalogModelField
              provider={provider}
              value={form.model}
              profileKey={
                form.authMethod === "none"
                  ? ""
                  : form.activeProfileKey.startsWith(`${provider.id}:`)
                    ? form.activeProfileKey
                    : providerProfiles[0]
                      ? profileKey(providerProfiles[0])
                      : ""
              }
              autoDiscover={
                form.authMethod === "none" ||
                providerProfiles.length > 0 ||
                llm.data?.provider === provider.id
              }
              onChange={(model) => patch({ model })}
            />
          )}

          <fieldset className="border-t border-border pt-5">
            <legend className="float-left mb-4 w-full text-sm font-medium">
              {t("settings.llm.behaviour")}
            </legend>
            <div className="clear-both grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
              <Field label={t("settings.llm.effort")} htmlFor="llm-effort">
                <Select
                  value={form.reasoningEffort || "high"}
                  onValueChange={(reasoningEffort) => patch({ reasoningEffort })}
                >
                  <SelectTrigger id="llm-effort">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {efforts.map((value) => (
                      <SelectItem key={value} value={value}>
                        {t(`settings.llm.effort.${value}`)}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </Field>
              <Field
                label={t("settings.llm.iterations")}
                htmlFor="llm-max-iterations"
                hint={t("settings.llm.iterations.hint")}
              >
                <Input
                  id="llm-max-iterations"
                  type="number"
                  min={0}
                  max={1000}
                  value={form.maxIterations}
                  onChange={(e) => patch({ maxIterations: Number(e.target.value) })}
                />
              </Field>
              <Field label={t("settings.llm.retries")} htmlFor="llm-retries">
                <Input
                  id="llm-retries"
                  type="number"
                  min={0}
                  max={20}
                  value={form.llmMaxRetries}
                  onChange={(e) => patch({ llmMaxRetries: Number(e.target.value) })}
                />
              </Field>
              <Field label={t("settings.llm.memoryTimeout")} htmlFor="llm-memory-timeout">
                <Input
                  id="llm-memory-timeout"
                  type="number"
                  min={5}
                  max={600}
                  value={form.memoryCompressorTimeout}
                  onChange={(e) => patch({ memoryCompressorTimeout: Number(e.target.value) })}
                />
              </Field>
              <Field label={t("settings.llm.gemini")} htmlFor="gemini-api-key">
                <CodeInput
                  id="gemini-api-key"
                  value={form.geminiApiKey}
                  onChange={(e) => patch({ geminiApiKey: e.target.value })}
                  placeholder={form.hasGeminiApiKey ? t("settings.savedValue") : "AIza…"}
                />
              </Field>
            </div>
          </fieldset>
        </SettingsForm>

        <SavedKeys
          profiles={profiles.data ?? []}
          providers={providers.data ?? []}
          // What the server uses, not what is being tried out in the form.
          activeKey={llm.data?.activeProfileKey ?? ""}
          provider={form.provider}
        />
      </div>

      {provider && (
        <OAuthModal
          open={oauthOpen}
          provider={provider.id}
          displayName={provider.displayName}
          existing={profiles.data ?? []}
          onClose={() => setOAuthOpen(false)}
        />
      )}
    </SettingsQuery>
  );
}

function authMethodLabel(t: (key: string) => string, method: string): string {
  return ["api_key", "oauth", "none"].includes(method)
    ? t(`settings.llm.auth.${method}`)
    : method;
}

/** Every stored key and sign-in, of all providers. The same list the scan and
 * schedule forms choose from. */
function SavedKeys({
  profiles,
  providers,
  activeKey,
  provider,
}: {
  profiles: AuthProfile[];
  providers: CatalogEntry[];
  activeKey: string;
  /** The provider chosen in the form above. */
  provider: string;
}) {
  const { t } = useI18n();
  const updateLLM = useUpdateLLMSettings();
  const refresh = useRefreshAuthProfile();
  const del = useDeleteAuthProfile();
  if (profiles.length === 0) return null;

  const names = new Map(providers.map((p) => [p.id, p.displayName]));
  const onError = (err: unknown) =>
    toast.error(t("scanDetail.actionFailed"), {
      description: err instanceof Error ? err.message : undefined,
    });

  async function askToDelete(key: string, name: string) {
    const ok = await confirmAction({
      title: t("settings.keys.deleteTitle", { name }),
      description: t("settings.keys.deleteBody"),
      action: t("common.delete"),
      destructive: true,
    });
    if (ok) {
      del.mutate(key, { onSuccess: () => toast.success(t("settings.keys.deleted")), onError });
    }
  }

  return (
    <section className="overflow-hidden rounded-xl border border-border bg-card">
      <SettingsHead title={t("settings.keys.title")} description={t("settings.keys.text")} />
      <ul className="divide-y divide-border border-t border-border">
        {profiles.map((profile) => {
          const key = profileKey(profile);
          const active = key === activeKey;
          // Another provider would be asked for this provider's model.
          const usable = !active && profile.provider === provider;
          const name = `${names.get(profile.provider) ?? profile.provider}, ${profile.profileId}`;
          const secret = profile.type === "oauth" ? profile.accessToken : profile.apiKey;
          return (
            <li key={key} className="flex items-center gap-4 px-4 py-3 sm:px-6">
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
                  <span className="text-sm font-medium [overflow-wrap:anywhere]">{name}</span>
                  {active && (
                    <Badge variant="success" className="motion-appear">
                      <Check aria-hidden="true" />
                      {t("settings.keys.inUse")}
                    </Badge>
                  )}
                  {profile.requiresReauth && (
                    <Badge variant="warning">{t("settings.keys.reauth")}</Badge>
                  )}
                </div>
                <div className="mt-0.5 flex flex-wrap gap-x-3 text-[13px] text-muted-foreground">
                  <span>{t(`settings.keys.type.${profile.type}`)}</span>
                  <span className="font-mono text-xs leading-5">
                    {secret || t("settings.keys.noValue")}
                  </span>
                  {profile.expiresAt && (
                    <span>{t("settings.keys.expires", { when: formatDate(profile.expiresAt) })}</span>
                  )}
                </div>
              </div>
              {usable && (
                <Button
                  size="sm"
                  variant="outline"
                  className="max-sm:hidden"
                  disabled={updateLLM.isPending}
                  onClick={() => updateLLM.mutate({ activeProfileKey: key }, { onError })}
                >
                  {t("settings.keys.use")}
                </Button>
              )}
              <RowMenu label={t("selection.actions", { name })}>
                {usable && (
                  <MenuItem
                    disabled={updateLLM.isPending}
                    onSelect={() => updateLLM.mutate({ activeProfileKey: key }, { onError })}
                  >
                    <Check aria-hidden="true" />
                    {t("settings.keys.use")}
                  </MenuItem>
                )}
                {profile.type === "oauth" && (
                  <MenuItem
                    disabled={refresh.isPending}
                    onSelect={() =>
                      refresh.mutate(key, {
                        onSuccess: () => toast.success(t("settings.keys.refreshed")),
                        onError,
                      })
                    }
                  >
                    <RotateCw aria-hidden="true" />
                    {t("settings.keys.refresh")}
                  </MenuItem>
                )}
                {(usable || profile.type === "oauth") && <MenuSeparator />}
                <MenuItem
                  destructive
                  disabled={del.isPending}
                  onSelect={() => void askToDelete(key, name)}
                >
                  <Trash2 aria-hidden="true" />
                  {t("settings.keys.delete")}
                </MenuItem>
              </RowMenu>
            </li>
          );
        })}
      </ul>
    </section>
  );
}

function formatDate(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime())
    ? value
    : date.toLocaleString(getLanguage(), { dateStyle: "medium", timeStyle: "short" });
}

function CatalogModelField({
  provider,
  value,
  profileKey,
  autoDiscover,
  onChange,
}: {
  provider: CatalogEntry;
  value: string;
  profileKey: string;
  autoDiscover: boolean;
  onChange: (value: string) => void;
}) {
  const { t } = useI18n();
  const discovery = useDiscoverProviderModels();
  const [models, setModels] = useState<string[]>([]);
  const [manualEntry, setManualEntry] = useState(false);

  function discover() {
    discovery.mutate(
      { provider: provider.id, profile: profileKey || undefined },
      {
        onSuccess: (result) => {
          setModels(result.models);
          setManualEntry(false);
          if (result.models.length > 0 && !result.models.includes(value)) {
            onChange(result.models[0]);
          }
        },
      },
    );
  }

  useEffect(() => {
    setModels([]);
    setManualEntry(false);
    discovery.reset();
    if (autoDiscover && provider.id !== "custom" && provider.baseURL) discover();
    // The provider/profile pair is the discovery identity. Mutation methods
    // are intentionally excluded so query state updates do not rescan.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [provider.id, profileKey, autoDiscover]);

  const choosing = models.length > 0 && !manualEntry;

  return (
    <Field
      label={t("settings.llm.model")}
      htmlFor="llm-model"
      hint={
        discovery.isError ? (
          <span className="text-ink-critical">
            {discovery.error instanceof Error
              ? discovery.error.message
              : t("settings.llm.model.failed")}
          </span>
        ) : discovery.isSuccess ? (
          <span role="status">{t("settings.llm.model.found", { n: models.length })}</span>
        ) : (
          t("settings.llm.model.hint")
        )
      }
    >
      <div className="flex flex-wrap gap-2">
        <div className="min-w-0 flex-1 basis-60">
          {choosing ? (
            <Select
              value={models.includes(value) ? value : models[0]}
              onValueChange={(next) => {
                if (next === "__custom__") {
                  setManualEntry(true);
                  onChange("");
                } else {
                  onChange(next);
                }
              }}
            >
              <SelectTrigger id="llm-model" className="font-mono text-[13px]">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {models.map((model) => (
                  <SelectItem key={model} value={model} className="font-mono text-[13px]">
                    {model}
                  </SelectItem>
                ))}
                <SelectItem value="__custom__">{t("settings.llm.model.custom")}</SelectItem>
              </SelectContent>
            </Select>
          ) : (
            <CodeInput
              id="llm-model"
              autoFocus={manualEntry}
              value={value}
              onChange={(e) => onChange(e.target.value)}
              placeholder="model-name"
              aria-label={t("settings.llm.model.customFor", { name: provider.displayName })}
            />
          )}
        </div>
        {manualEntry && models.length > 0 && (
          <Button
            type="button"
            variant="outline"
            onClick={() => {
              setManualEntry(false);
              onChange(models[0]);
            }}
          >
            {t("settings.llm.model.back")}
          </Button>
        )}
        {provider.id !== "custom" && provider.baseURL && (
          <Button type="button" variant="outline" disabled={discovery.isPending} onClick={discover}>
            <RefreshCw className={cn(discovery.isPending && "animate-spin")} aria-hidden="true" />
            {discovery.isPending ? t("settings.llm.model.scanning") : t("settings.llm.model.scan")}
          </Button>
        )}
      </div>
    </Field>
  );
}

function bareModelForProvider(model: string, provider: string): string {
  const prefix = `${provider.toLowerCase()}/`;
  return model.toLowerCase().startsWith(prefix) ? model.slice(prefix.length) : model;
}

function hasOllamaPort(value: string): boolean {
  try {
    return new URL(value).port === "11434";
  } catch {
    return false;
  }
}

function normalizeReasoningEffort(value: string, ollamaMode: boolean): string {
  if (ollamaMode && value === "xhigh") return "high";
  if (!ollamaMode && value === "none") return "high";
  return value;
}
