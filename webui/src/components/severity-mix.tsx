import { AnimatedNumber } from "@/components/animated-number";
import { SEVERITIES, SEVERITY_SOLID } from "@/components/severity-badge";
import { useI18n } from "@/i18n";
import { cn, type Severity } from "@/lib/utils";

/** How many findings of each severity: one bar, and the numbers under it. */
export function SeverityMix({
  counts,
  loading = false,
}: {
  counts: Record<Severity, number>;
  loading?: boolean;
}) {
  const { t } = useI18n();
  const total = SEVERITIES.reduce((sum, s) => sum + counts[s], 0);
  return (
    <>
      <div
        aria-hidden="true"
        className={cn(
          "flex h-2 gap-0.5 overflow-hidden rounded-full",
          total === 0 && "bg-surface-selected",
        )}
      >
        {SEVERITIES.map((s) => (
          <span
            key={s}
            className={cn(
              "transition-[flex-grow] duration-500 ease-enter",
              SEVERITY_SOLID[s],
              counts[s] > 0 && "min-w-1",
            )}
            style={{ flexGrow: counts[s], flexBasis: 0 }}
          />
        ))}
      </div>
      {total === 0 ? (
        <p className="mt-3 text-[13px] text-muted-foreground">
          {loading ? t("overview.mixLoading") : t("overview.mixEmpty")}
        </p>
      ) : (
        <dl className="mt-3 grid grid-cols-2 gap-x-6 gap-y-1.5 text-[13px]">
          {SEVERITIES.map((s) => (
            <div key={s} className="flex items-center gap-2">
              <span aria-hidden="true" className={cn("size-1.5 rounded-full", SEVERITY_SOLID[s])} />
              <dt className="flex-1 text-muted-foreground">{t(`severity.${s}`)}</dt>
              <dd>
                <AnimatedNumber value={counts[s]} />
              </dd>
            </div>
          ))}
        </dl>
      )}
    </>
  );
}
