import { useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { ActivityFields, Field, ScanModeField, type ActivityMode } from "@/components/scan-form";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import { useStartScan } from "@/api/queries";
import { useI18n } from "@/i18n";

export default function NewScanDialog({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (v: boolean) => void;
}) {
  const navigate = useNavigate();
  const [targets, setTargets] = useState("");
  const [scanMode, setScanMode] = useState("single");
  const [reconMode, setReconMode] = useState<ActivityMode>("active");
  const [scanIntensity, setScanIntensity] = useState<ActivityMode>("active");
  const [instruction, setInstruction] = useState("");
  const [name, setName] = useState("");
  const [error, setError] = useState<string | null>(null);
  const mutation = useStartScan();
  const { t } = useI18n();

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    const list = targets
      .split(/[\n,]/)
      .map((entry) => entry.trim())
      .filter(Boolean);
    if (list.length === 0) {
      setError(t("newScan.error.noTarget"));
      return;
    }
    try {
      const res = await mutation.mutateAsync({
        targets: list,
        scan_mode: scanMode,
        recon_mode: reconMode,
        scan_intensity: scanIntensity,
        instruction: instruction.trim() || undefined,
        name: name.trim() || undefined,
      });
      onOpenChange(false);
      setTargets("");
      setInstruction("");
      setName("");
      setReconMode("active");
      setScanIntensity("active");
      if (res?.instance_id) navigate(`/instances`);
    } catch (err) {
      setError(err instanceof Error ? err.message : t("newScan.error.start"));
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-2xl">
        <DialogHeader>
          <DialogTitle>{t("newScan.heading")}</DialogTitle>
          <DialogDescription>{t("newScan.subtitle")}</DialogDescription>
        </DialogHeader>
        <form onSubmit={onSubmit} className="space-y-5">
          <Field
            label={t("newScan.label.targets")}
            htmlFor="targets"
            hint={t("newScan.targets.hint")}
          >
            <Textarea
              id="targets"
              value={targets}
              onChange={(e) => setTargets(e.target.value)}
              placeholder={"example.com\n10.0.0.0/24\nhttps://api.example.com"}
              required
              spellCheck={false}
              autoCapitalize="none"
              rows={3}
              className="font-mono sm:text-[13px]"
            />
          </Field>
          <ScanModeField value={scanMode} onChange={setScanMode} />
          <Field label={t("newScan.label.displayName")} htmlFor="name">
            <Input
              id="name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={t("newScan.name.placeholder")}
            />
          </Field>
          <ActivityFields
            recon={reconMode}
            intensity={scanIntensity}
            onChange={(next) => {
              setReconMode(next.recon);
              setScanIntensity(next.intensity);
            }}
          />
          <Field label={t("newScan.label.customInstruction")} htmlFor="instruction">
            <Textarea
              id="instruction"
              value={instruction}
              onChange={(e) => setInstruction(e.target.value)}
              rows={3}
              placeholder={t("newScan.instruction.placeholder")}
            />
          </Field>
          {error && (
            <p
              role="alert"
              className="motion-swap rounded-lg border border-ink-critical/25 bg-tint-critical px-3 py-2.5 text-[13px]"
            >
              {error}
            </p>
          )}
          <DialogFooter>
            <Button asChild variant="ghost" className="sm:mr-auto">
              <Link to="/scans/new">{t("newScan.allOptions")}</Link>
            </Button>
            <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
              {t("common.cancel")}
            </Button>
            <Button type="submit" disabled={mutation.isPending || !targets.trim()}>
              {mutation.isPending ? t("newScan.btn.starting") : t("newScan.btn.startScan")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
