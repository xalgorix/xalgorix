import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { ArrowDown, ArrowUp, X } from "lucide-react";
import { CopyButton } from "@/components/copy-button";
import { Markdown } from "@/components/markdown";
import { SeverityBadge } from "@/components/severity-badge";
import { Button } from "@/components/ui/button";
import { Sheet, SheetClose, SheetDescription, SheetTitle } from "@/components/ui/sheet";
import { VerificationBadge } from "@/components/verification-badge";
import { useI18n } from "@/i18n";
import type { VulnSummary } from "@/types/api";

/** Everything recorded about one finding, with a way to walk through the list
 * it was opened from. */
export function FindingSheet<T extends VulnSummary>({
  findings,
  index,
  onIndexChange,
  scanLink,
}: {
  findings: T[];
  /** The open one, or null when closed. */
  index: number | null;
  onIndexChange: (index: number | null) => void;
  /** Where "Open scan" leads. Left out on the scan's own page. */
  scanLink?: (finding: T) => string;
}) {
  const { t } = useI18n();
  const current = index === null ? undefined : findings[index];
  // Stays on screen while the panel leaves.
  const [shown, setShown] = useState(current);
  useEffect(() => {
    if (current) setShown(current);
  }, [current]);
  const finding = current ?? shown;

  const bodyRef = useRef<HTMLDivElement>(null);
  useLayoutEffect(() => {
    bodyRef.current?.scrollTo({ top: 0 });
  }, [finding?.id]);

  return (
    <Sheet open={!!current} onOpenChange={(open) => !open && onIndexChange(null)}>
      {finding && (
        <>
          <div className="flex h-14 shrink-0 items-center gap-1 border-b border-border pl-5 pr-3 sm:pl-6">
            {index !== null && findings.length > 1 && (
              <>
                <span className="mr-2 text-[13px] tabular-nums text-muted-foreground">
                  {t("finding.position", { n: index + 1, total: findings.length })}
                </span>
                <Button
                  size="icon-sm"
                  variant="ghost"
                  aria-label={t("finding.previous")}
                  aria-disabled={index === 0}
                  onClick={() => index > 0 && onIndexChange(index - 1)}
                >
                  <ArrowUp aria-hidden="true" />
                </Button>
                <Button
                  size="icon-sm"
                  variant="ghost"
                  aria-label={t("finding.next")}
                  aria-disabled={index === findings.length - 1}
                  onClick={() => index < findings.length - 1 && onIndexChange(index + 1)}
                >
                  <ArrowDown aria-hidden="true" />
                </Button>
              </>
            )}
            <span className="flex-1" />
            {scanLink && (
              <Button asChild size="sm" variant="outline" className="mr-1">
                <Link to={scanLink(finding)}>{t("finding.openScan")}</Link>
              </Button>
            )}
            <SheetClose asChild>
              <Button size="icon-sm" variant="ghost" aria-label={t("common.close")}>
                <X aria-hidden="true" />
              </Button>
            </SheetClose>
          </div>
          <div ref={bodyRef} className="min-h-0 flex-1 overflow-y-auto overscroll-contain">
            <article key={finding.id} className="motion-swap space-y-7 px-5 py-6 sm:px-6">
              <header>
                <div className="flex flex-wrap items-center gap-2">
                  <SeverityBadge severity={finding.severity} />
                  <VerificationBadge verified={finding.verified} tags={finding.tags} />
                  {finding.cvss != null && finding.cvss > 0 && (
                    <span className="text-[13px] tabular-nums text-muted-foreground">
                      CVSS {finding.cvss.toFixed(1)}
                    </span>
                  )}
                </div>
                <SheetTitle className="mt-3 text-pretty text-xl font-medium tracking-[-0.02em] [overflow-wrap:anywhere]">
                  {finding.title}
                </SheetTitle>
                <SheetDescription className="sr-only">{t("finding.sheet")}</SheetDescription>
              </header>

              <dl className="grid gap-x-6 gap-y-4 border-y border-border py-5 text-[13px] sm:grid-cols-2">
                <Fact label={t("finding.endpoint")} value={finding.endpoint} mono copy wide />
                <Fact label={t("finding.target")} value={finding.target} mono />
                <Fact label={t("finding.method")} value={finding.method} mono />
                <Fact label="CVE" value={finding.cve} mono />
                <Fact label={t("finding.cwe")} value={finding.cwe_id} mono />
                <Fact label={t("finding.owasp")} value={finding.owasp} />
                <Fact label={t("finding.cvssVector")} value={finding.cvss_vector} mono />
                <Fact label={t("finding.verifiedBy")} value={finding.verification_method} />
                <Fact label={t("finding.id")} value={finding.id} mono />
              </dl>

              <Section title={t("finding.description")} text={finding.description} />
              <Section title={t("finding.impact")} text={finding.impact} />
              <Section title={t("finding.analysis")} text={finding.technical_analysis} />
              <Section title={t("finding.poc")} text={finding.poc_description} />
              <CodeSection title={t("finding.pocScript")} code={finding.poc_script} />
              <CodeSection title={t("finding.proof")} code={finding.exploitation_proof} />
              <Section title={t("finding.remediation")} text={finding.remediation} />
              <CodeSection title={t("finding.fix")} code={finding.fix} />
            </article>
          </div>
        </>
      )}
    </Sheet>
  );
}

function Fact({
  label,
  value,
  mono = false,
  copy = false,
  wide = false,
}: {
  label: string;
  value?: string;
  mono?: boolean;
  copy?: boolean;
  wide?: boolean;
}) {
  if (!value) return null;
  return (
    <div className={wide ? "min-w-0 sm:col-span-2" : "min-w-0"}>
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="mt-0.5 flex items-start gap-1">
        <span className={mono ? "min-w-0 font-mono text-xs leading-5 [overflow-wrap:anywhere]" : "min-w-0 [overflow-wrap:anywhere]"}>
          {value}
        </span>
        {copy && <CopyButton value={value} className="-my-1.5 shrink-0" />}
      </dd>
    </div>
  );
}

function SectionFrame({
  title,
  action,
  children,
}: {
  title: string;
  action?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section className="min-w-0">
      <div className="mb-2 flex min-h-7 items-center justify-between">
        <h3 className="text-sm font-medium">{title}</h3>
        {action}
      </div>
      {children}
    </section>
  );
}

function Section({ title, text }: { title: string; text?: string }) {
  if (!text?.trim()) return null;
  return (
    <SectionFrame title={title}>
      <Markdown source={text} />
    </SectionFrame>
  );
}

function CodeSection({ title, code }: { title: string; code?: string }) {
  if (!code) return null;
  return (
    <SectionFrame title={title} action={<CopyButton value={code} />}>
      <pre className="max-h-80 overflow-auto whitespace-pre-wrap rounded-lg border border-border bg-background p-3 font-mono text-xs leading-relaxed [overflow-wrap:anywhere]">
        <code>{code}</code>
      </pre>
    </SectionFrame>
  );
}
