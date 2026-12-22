import { useNavigate } from "react-router-dom";
import { useMemo, useState, type FormEvent } from "react";
import { AlertCircle, FileText, Loader2, X } from "lucide-react";
import { PageHeader, Panel } from "@/components/page";
import {
  ActivityFields,
  Field,
  FileButton,
  LogoField,
  OptionalSection,
  PhasePicker,
  ScanModeField,
  SeverityPicker,
  type ActivityMode,
} from "@/components/scan-form";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { api } from "@/api/client";
import { useAuthProfiles, useLLMSettings, useProviders, useStartScan } from "@/api/queries";
import { useI18n } from "@/i18n";

export default function NewScanPage() {
  const { t } = useI18n();
  const nav = useNavigate();
  const startScan = useStartScan();
  const llmQuery = useLLMSettings();

  const [targetsText, setTargetsText] = useState("");
  const [name, setName] = useState("");
  const [scanMode, setScanMode] = useState("single");
  const [reconMode, setReconMode] = useState<ActivityMode>("active");
  const [scanIntensity, setScanIntensity] = useState<ActivityMode>("active");
  const [instruction, setInstruction] = useState("");
  const [selectedPhases, setSelectedPhases] = useState<number[]>([]);
  const [severityFilter, setSeverityFilter] = useState<string[]>([]);
  const [model, setModel] = useState("");
  // Optional "<provider>:<profileId>" key naming a stored AuthProfile
  // (provider-catalog-and-oauth, R11.1, R14.4). Empty string ("default"
  // option) means "let the server pick" — don't send provider_profile
  // and the legacy / catalog-default path resolves the credentials.
  const [providerProfile, setProviderProfile] = useState("");
  const [companyName, setCompanyName] = useState("");
  const [logoPath, setLogoPath] = useState("");
  const [logoFileName, setLogoFileName] = useState("");
  const [logoUploading, setLogoUploading] = useState(false);
  const [contextPath, setContextPath] = useState("");
  const [contextInfo, setContextInfo] = useState<string>("");
  const [contextUploading, setContextUploading] = useState(false);
  const [targetAuth, setTargetAuth] = useState("");
  const [targetAuthB, setTargetAuthB] = useState("");
  const [error, setError] = useState<string | null>(null);
  // Which of the two buttons is busy.
  const [saving, setSaving] = useState(false);

  const targets = useMemo(
    () =>
      targetsText
        .split(/[\n,]/)
        .map((s) => s.trim())
        .filter(Boolean),
    [targetsText],
  );

  // Profile picker source. Profiles drive the picker; the catalog
  // (separate query) supplies the human-readable displayName per
  // entry. Both queries fail open: when neither has loaded yet (or
  // the user has no profiles configured) the picker collapses to
  // the single "Server default" option.
  const profilesQuery = useAuthProfiles();
  const catalogQuery = useProviders();
  const profileOptions = useMemo(() => {
    const profiles = profilesQuery.data ?? [];
    const catalog = catalogQuery.data ?? [];
    const byID = new Map(catalog.map((e) => [e.id, e]));
    return profiles.map((p) => {
      const entry = byID.get(p.provider);
      const display = entry?.displayName ?? p.provider;
      return {
        value: `${p.provider}:${p.profileId}`,
        label: `${display} · ${p.profileId}`,
      };
    });
  }, [profilesQuery.data, catalogQuery.data]);

  async function uploadReportLogo(file?: File) {
    if (!file) return;
    setError(null);
    if (!/\.(png|jpe?g)$/i.test(file.name)) {
      setError(t("newScan.logo.badType"));
      return;
    }
    setLogoUploading(true);
    try {
      const res = await api.uploadLogo(file);
      setLogoPath(res.path);
      setLogoFileName(res.filename || file.name);
    } catch (err) {
      setError(err instanceof Error ? err.message : t("newScan.logo.failed"));
    } finally {
      setLogoUploading(false);
    }
  }

  async function uploadScanContext(fileList?: FileList | null) {
    const files = fileList ? Array.from(fileList) : [];
    if (!files.length) return;
    setError(null);
    const bad = files.find(
      (f) => !/\.(json|ya?ml|har|xml|apk|apks|xapk|aab|txt)$/i.test(f.name),
    );
    if (bad) {
      setError(t("newScan.context.badType"));
      return;
    }
    setContextUploading(true);
    try {
      const res = await api.uploadContext(files);
      setContextPath(res.path);
      const source =
        files.length === 1 ? files[0].name : t("newScan.context.files", { n: files.length });
      setContextInfo(
        [
          source,
          res.endpoints === 1
            ? t("newScan.context.endpointsOne")
            : t("newScan.context.endpoints", { n: res.endpoints }),
          (res.formats || []).join(", "),
          res.has_auth ? t("newScan.context.auth") : "",
        ]
          .filter(Boolean)
          .join(" · "),
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : t("newScan.context.failed"));
    } finally {
      setContextUploading(false);
    }
  }

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    await submitScan(false);
  }

  async function submitScan(saveOnly: boolean) {
    setError(null);
    setSaving(saveOnly);
    if (!targets.length) {
      setError(t("newScan.error.noTarget"));
      return;
    }
    try {
      const res = await startScan.mutateAsync({
        targets,
        name: name.trim() || undefined,
        scan_mode: scanMode,
        instruction: instruction.trim() || undefined,
        phases: selectedPhases.length ? selectedPhases : undefined,
        recon_mode: reconMode,
        scan_intensity: scanIntensity,
        severity_filter: severityFilter.length ? severityFilter : undefined,
        model: model.trim() || undefined,
        provider_profile: providerProfile || undefined,
        company_name: companyName.trim() || undefined,
        logo_path: logoPath || undefined,
        scan_context: contextPath || undefined,
        target_auth: targetAuth.trim() || undefined,
        target_auth_b: targetAuthB.trim() || undefined,
        save_only: saveOnly || undefined,
      });
      const id =
        (res as { id?: string; instance_id?: string })?.instance_id ||
        (res as { id?: string })?.id;
      if (id) nav(`/scans/${id}`);
      else nav("/scans");
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : saveOnly
            ? t("newScan.error.save")
            : t("newScan.error.start"),
      );
    }
  }

  const busy = startScan.isPending;
  const accounts = [targetAuth, targetAuthB].filter((s) => s.trim()).length;
  const targetCount =
    targets.length === 0
      ? t("newScan.targets.countNone")
      : targets.length === 1
        ? t("newScan.targets.countOne")
        : t("newScan.targets.count", { n: targets.length });

  return (
    <div className="mx-auto max-w-3xl">
      <PageHeader
        back={{ to: "/scans", label: t("nav.scans") }}
        title={t("newScan.heading")}
        description={t("newScan.subtitle")}
      />

      <form onSubmit={onSubmit} className="mt-6">
        <div className="space-y-6">
          <Panel bodyClassName="space-y-5 p-4 sm:p-5">
            <Field
              label={t("newScan.label.targets")}
              htmlFor="targets"
              hint={t("newScan.targets.hint")}
            >
              <Textarea
                id="targets"
                required
                // Not on touch screens, where it would open the keyboard.
                autoFocus={window.matchMedia("(hover: hover)").matches}
                spellCheck={false}
                autoCapitalize="none"
                placeholder={"example.com\nhttps://app.example.com"}
                value={targetsText}
                onChange={(e) => setTargetsText(e.target.value)}
                rows={3}
                className="font-mono sm:text-[13px]"
              />
            </Field>
            <ScanModeField value={scanMode} onChange={setScanMode} />
            <Field label={t("newScan.label.displayName")} htmlFor="name">
              <Input
                id="name"
                placeholder={t("newScan.name.placeholder")}
                value={name}
                onChange={(e) => setName(e.target.value)}
              />
            </Field>
          </Panel>

          <Panel
            title={t("newScan.section.optional")}
            description={t("newScan.section.optionalHint")}
          >
            <OptionalSection
              title={t("newScan.section.securityContext")}
              description={t("newScan.context.description")}
              value={contextPath ? contextInfo : undefined}
            >
              <p className="text-pretty text-[13px] text-muted-foreground">
                {t("newScan.context.body")}
              </p>
              <div className="flex min-w-0 flex-wrap items-center gap-3">
                <FileButton
                  multiple
                  accept=".json,.yaml,.yml,.har,.xml,.apk,.apks,.xapk,.aab,.txt"
                  busy={contextUploading}
                  onFiles={(files) => void uploadScanContext(files)}
                >
                  {t("newScan.context.attach")}
                </FileButton>
                {contextPath && (
                  <span className="motion-appear inline-flex min-w-0 items-center gap-1 text-[13px]">
                    <FileText className="size-4 shrink-0 text-ink-ok" aria-hidden="true" />
                    <span className="ml-1 truncate">{contextInfo}</span>
                    <Button
                      type="button"
                      size="icon-sm"
                      variant="ghost"
                      onClick={() => {
                        setContextPath("");
                        setContextInfo("");
                      }}
                      aria-label={t("newScan.context.remove")}
                    >
                      <X aria-hidden="true" />
                    </Button>
                  </span>
                )}
              </div>
            </OptionalSection>

            <OptionalSection
              title={t("newScan.section.authAccess")}
              description={t("newScan.auth.description")}
              value={
                accounts === 0
                  ? undefined
                  : accounts === 1
                    ? t("newScan.auth.one")
                    : t("newScan.auth.two")
              }
            >
              <Field
                label={t("newScan.label.authSession")}
                htmlFor="targetAuth"
                hint={t("newScan.auth.hint")}
              >
                <Textarea
                  id="targetAuth"
                  spellCheck={false}
                  autoCapitalize="none"
                  autoComplete="off"
                  placeholder={"Cookie: session=abc123; Authorization: Bearer eyJ…"}
                  value={targetAuth}
                  onChange={(e) => setTargetAuth(e.target.value)}
                  rows={2}
                  className="font-mono sm:text-[13px]"
                />
              </Field>
              <Field
                label={t("newScan.label.secondAccount")}
                htmlFor="targetAuthB"
                hint={t("newScan.auth.hintB")}
              >
                <Textarea
                  id="targetAuthB"
                  spellCheck={false}
                  autoCapitalize="none"
                  autoComplete="off"
                  placeholder={"Cookie: session=DIFFERENT_USER…"}
                  value={targetAuthB}
                  onChange={(e) => setTargetAuthB(e.target.value)}
                  rows={2}
                  className="font-mono sm:text-[13px]"
                />
              </Field>
            </OptionalSection>

            <OptionalSection
              title={t("newScan.section.targetAccess")}
              description={t("newScan.access.description")}
              value={
                scanIntensity === "passive"
                  ? t("newScan.access.passive")
                  : reconMode === "passive"
                    ? t("newScan.access.mixed")
                    : t("newScan.access.active")
              }
            >
              <ActivityFields
                recon={reconMode}
                intensity={scanIntensity}
                onChange={(next) => {
                  setReconMode(next.recon);
                  setScanIntensity(next.intensity);
                }}
              />
            </OptionalSection>

            <OptionalSection
              title={t("newScan.section.phases")}
              description={t("newScan.phases.description")}
              value={
                selectedPhases.length
                  ? t("newScan.phases.count", { n: selectedPhases.length })
                  : t("newScan.phases.all")
              }
            >
              <PhasePicker selected={selectedPhases} onChange={setSelectedPhases} />
            </OptionalSection>

            <OptionalSection
              title={t("newScan.section.refinement")}
              description={t("newScan.focus.description")}
              value={
                [
                  instruction.trim() && t("newScan.instruction.set"),
                  severityFilter.map((s) => t(`severity.${s}`)).join(", "),
                ]
                  .filter(Boolean)
                  .join(" · ") || undefined
              }
            >
              <Field label={t("newScan.label.customInstruction")} htmlFor="instr">
                <Textarea
                  id="instr"
                  placeholder={t("newScan.instruction.placeholder")}
                  value={instruction}
                  onChange={(e) => setInstruction(e.target.value)}
                  rows={3}
                />
              </Field>
              <SeverityPicker selected={severityFilter} onChange={setSeverityFilter} />
            </OptionalSection>

            <OptionalSection
              title={t("newScan.section.model")}
              description={t("newScan.model.description")}
              value={model.trim() || providerProfile || t("newScan.model.default")}
            >
              <Field
                label={t("newScan.label.modelOverride")}
                htmlFor="model"
                hint={
                  llmQuery.data?.model
                    ? t("newScan.model.hintNamed", { model: llmQuery.data.model })
                    : t("newScan.model.hint")
                }
              >
                <Input
                  id="model"
                  spellCheck={false}
                  autoCapitalize="none"
                  placeholder={llmQuery.data?.model || "model-name"}
                  value={model}
                  onChange={(e) => setModel(e.target.value)}
                />
              </Field>
              <Field label={t("newScan.label.providerProfile")} hint={t("newScan.profile.hint")}>
                <Select
                  value={providerProfile || "default"}
                  onValueChange={(v) => setProviderProfile(v === "default" ? "" : v)}
                >
                  <SelectTrigger aria-label={t("newScan.label.providerProfile")}>
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="default">{t("newScan.model.default")}</SelectItem>
                    {profileOptions.map((opt) => (
                      <SelectItem key={opt.value} value={opt.value}>
                        {opt.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </Field>
            </OptionalSection>

            <OptionalSection
              title={t("newScan.section.reportBranding")}
              description={t("newScan.report.description")}
              value={companyName.trim() || logoFileName || undefined}
            >
              <div className="grid gap-5 sm:grid-cols-2">
                <Field label={t("newScan.label.brandName")} htmlFor="companyName">
                  <Input
                    id="companyName"
                    placeholder={t("newScan.brand.placeholder")}
                    value={companyName}
                    onChange={(e) => setCompanyName(e.target.value)}
                  />
                </Field>
                <LogoField
                  path={logoPath}
                  fileName={logoFileName}
                  uploading={logoUploading}
                  onUpload={(file) => void uploadReportLogo(file)}
                  onRemove={() => {
                    setLogoPath("");
                    setLogoFileName("");
                  }}
                />
              </div>
            </OptionalSection>
          </Panel>
        </div>

        {/* Stays in reach however long the form gets. */}
        <div className="sticky bottom-0 z-10 -mx-4 mt-6 border-t border-border bg-background px-4 py-3 sm:-mx-6 sm:px-6">
          {error && (
            <div
              role="alert"
              className="motion-swap mb-3 flex items-start gap-2.5 rounded-lg border border-ink-critical/25 bg-tint-critical px-3 py-2.5 text-[13px]"
            >
              <AlertCircle
                className="mt-0.5 size-4 shrink-0 text-ink-critical"
                aria-hidden="true"
              />
              <span className="min-w-0 [overflow-wrap:anywhere]">{error}</span>
            </div>
          )}
          <div className="flex items-center gap-2">
            <p
              className="mr-auto hidden min-w-0 truncate text-[13px] text-muted-foreground sm:block"
              title={targets.join("\n")}
            >
              {targetCount}
            </p>
            <Button type="button" variant="ghost" onClick={() => nav(-1)}>
              {t("common.cancel")}
            </Button>
            <Button
              type="button"
              variant="outline"
              className="ml-auto sm:ml-0"
              disabled={!targets.length || busy}
              onClick={() => void submitScan(true)}
            >
              {busy && saving && <Loader2 className="animate-spin" aria-hidden="true" />}
              {t("newScan.btn.saveForLater")}
            </Button>
            <Button type="submit" disabled={!targets.length || busy}>
              {busy && !saving && <Loader2 className="animate-spin" aria-hidden="true" />}
              {busy && !saving ? t("newScan.btn.starting") : t("newScan.btn.startScan")}
            </Button>
          </div>
        </div>
      </form>
    </div>
  );
}
