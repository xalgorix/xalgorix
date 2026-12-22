import { useState } from "react";
import { Check, Copy } from "lucide-react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { useI18n } from "@/i18n";
import { copyToClipboard, cn } from "@/lib/utils";

export function CopyButton({
  value,
  className,
  size = "icon",
  label,
  name,
}: {
  value: string;
  className?: string;
  size?: "icon" | "sm";
  label?: string;
  /** What is copied, for the accessible name of an icon. */
  name?: string;
}) {
  const [copied, setCopied] = useState(false);
  const { t } = useI18n();
  return (
    <Button
      type="button"
      size={size === "icon" ? "icon-sm" : size}
      variant="ghost"
      className={className}
      aria-label={label ? undefined : copied ? t("common.copied") : (name ?? t("common.copy"))}
      onClick={async (e) => {
        e.stopPropagation();
        const ok = await copyToClipboard(value);
        if (ok) {
          setCopied(true);
          setTimeout(() => setCopied(false), 1200);
        } else {
          toast.error(t("common.copyFailed"));
        }
      }}
    >
      {/* Both icons share one cell, so the tick grows where the copy icon was. */}
      <span className="grid size-3.5 place-items-center" aria-hidden="true">
        <Copy
          className={cn(
            "col-start-1 row-start-1 transition-[opacity,scale] duration-150",
            copied && "scale-50 opacity-0",
          )}
        />
        <Check
          className={cn(
            "col-start-1 row-start-1 text-status-ok transition-[opacity,scale] duration-150",
            !copied && "scale-50 opacity-0",
          )}
        />
      </span>
      {label && <span>{copied ? t("common.copied") : label}</span>}
    </Button>
  );
}
