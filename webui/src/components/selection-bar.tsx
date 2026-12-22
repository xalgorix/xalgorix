import { useEffect, useState, type ReactNode } from "react";
import { X } from "lucide-react";
import { AnimatedNumber } from "@/components/animated-number";
import { Button } from "@/components/ui/button";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";

/**
 * Actions that only make sense for a moment, on a bar that rises from the
 * bottom of the page and sinks away again, so the page itself never moves.
 */
export function ActionBar({
  open,
  label,
  children,
}: {
  open: boolean;
  label: string;
  children: ReactNode;
}) {
  return (
    <div
      className="pointer-events-none sticky bottom-4 z-20 mt-4 flex h-11 justify-center"
      inert={!open}
    >
      <div
        role="toolbar"
        aria-label={label}
        className={cn(
          "flex h-11 items-center gap-1 rounded-xl border border-border bg-popover pl-4 pr-1.5 shadow-float transition-[opacity,translate] ease-enter",
          open
            ? "pointer-events-auto duration-[260ms]"
            : "translate-y-3 opacity-0 duration-150 ease-exit",
        )}
      >
        {children}
      </div>
    </div>
  );
}

/** The last count that was not zero, so a bar can leave with it on screen. */
export function useLastCount(count: number): number {
  const [shown, setShown] = useState(count);
  useEffect(() => {
    if (count > 0) setShown(count);
  }, [count]);
  return shown;
}

/** What to do with the ticked rows of a list. */
export function SelectionBar({
  count,
  onClear,
  children,
}: {
  count: number;
  onClear: () => void;
  children: ReactNode;
}) {
  const { t } = useI18n();
  const shown = useLastCount(count);
  return (
    <ActionBar open={count > 0} label={t("selection.label")}>
      <span className="mr-2 text-[13px] text-muted-foreground" role="status">
        <AnimatedNumber value={shown} className="text-foreground" /> {t("selection.selected")}
      </span>
      {children}
      <Button size="icon-sm" variant="ghost" onClick={onClear} aria-label={t("selection.clear")}>
        <X aria-hidden="true" />
      </Button>
    </ActionBar>
  );
}
