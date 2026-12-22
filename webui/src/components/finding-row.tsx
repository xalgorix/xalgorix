import type { CSSProperties, ReactNode } from "react";
import { SeverityBadge } from "@/components/severity-badge";
import { Checkbox } from "@/components/ui/checkbox";
import { VerificationBadge } from "@/components/verification-badge";
import { useI18n } from "@/i18n";
import { cn, normalizeSeverity } from "@/lib/utils";
import type { VulnSummary } from "@/types/api";

/** One finding in a list. The whole row opens it. */
export function FindingRow({
  finding: f,
  selected,
  arrived = false,
  onSelect,
  onOpen,
  aside,
  menu,
}: {
  finding: VulnSummary;
  selected: boolean;
  /** It came in while the list was open. */
  arrived?: boolean;
  onSelect: (checked: boolean) => void;
  onOpen: () => void;
  /** More about it on the second line, such as the scan it belongs to. */
  aside?: ReactNode;
  menu: ReactNode;
}) {
  const { t } = useI18n();
  const hasCvss = f.cvss != null && f.cvss > 0;
  return (
    <li
      data-selected={selected}
      style={{ "--arrive-tint": `var(--tint-${normalizeSeverity(f.severity)})` } as CSSProperties}
      className={cn(
        "relative flex items-start gap-3 px-4 py-3 transition-colors duration-150 hover:bg-surface-hover data-[selected=true]:bg-surface-hover sm:px-5",
        arrived && "motion-arrive",
      )}
    >
      <Checkbox
        // Above the button that covers the row.
        className="z-10 mt-0.5"
        checked={selected}
        onChange={(e) => onSelect(e.currentTarget.checked)}
        aria-label={t("finding.select", { name: f.title })}
      />
      <span className="hidden w-18 shrink-0 sm:block">
        <SeverityBadge severity={f.severity} />
      </span>
      <div className="min-w-0 flex-1">
        <button
          type="button"
          onClick={onOpen}
          className="block w-full text-left text-sm font-medium after:absolute after:inset-0 focus-visible:outline-none focus-visible:after:outline-2 focus-visible:after:-outline-offset-2 focus-visible:after:outline-ring"
        >
          <span className="line-clamp-2 text-pretty">{f.title}</span>
        </button>
        <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1.5 text-[13px] text-muted-foreground">
          <SeverityBadge severity={f.severity} className="sm:hidden" />
          {(f.endpoint || f.target) && (
            <span className="max-w-full truncate font-mono text-xs">
              {f.method && `${f.method} `}
              {f.endpoint || f.target}
            </span>
          )}
          {f.cve && <span className="font-mono text-xs">{f.cve}</span>}
          {f.cwe_id && <span className="font-mono text-xs">{f.cwe_id}</span>}
          {f.owasp && <span className="text-xs max-sm:hidden">{f.owasp}</span>}
          {hasCvss && <span className="tabular-nums sm:hidden">CVSS {f.cvss.toFixed(1)}</span>}
          <VerificationBadge verified={f.verified} tags={f.tags} />
          {aside}
        </div>
      </div>
      {hasCvss && (
        <span
          className="hidden shrink-0 pt-px text-[13px] tabular-nums text-muted-foreground sm:block"
          title="CVSS"
        >
          {f.cvss.toFixed(1)}
        </span>
      )}
      <span className="relative z-10 -my-1.5 -mr-2 shrink-0">{menu}</span>
    </li>
  );
}
