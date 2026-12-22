import { useEffect, useState, type ReactNode } from "react";
import { X } from "lucide-react";
import { AnimatedNumber } from "@/components/animated-number";
import { Button } from "@/components/ui/button";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/utils";

/**
 * What to do with the ticked rows. It rises from the bottom of the list with
 * the first tick and sinks away with the last, so the list itself never moves.
 */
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
  // Keeps the last number on screen while the bar leaves.
  const [shown, setShown] = useState(count);
  const open = count > 0;
  useEffect(() => {
    if (count > 0) setShown(count);
  }, [count]);

  return (
    <div
      className="pointer-events-none sticky bottom-4 z-20 mt-4 flex h-11 justify-center"
      inert={!open}
    >
      <div
        role="toolbar"
        aria-label={t("selection.label")}
        className={cn(
          "flex h-11 items-center gap-1 rounded-xl border border-border bg-popover pl-4 pr-1.5 shadow-float transition-[opacity,translate] ease-enter",
          open
            ? "pointer-events-auto duration-[260ms]"
            : "translate-y-3 opacity-0 duration-150 ease-exit",
        )}
      >
        <span className="mr-2 text-[13px] text-muted-foreground" role="status">
          <AnimatedNumber value={shown} className="text-foreground" />{" "}
          {t("selection.selected")}
        </span>
        {children}
        <Button size="icon-sm" variant="ghost" onClick={onClear} aria-label={t("selection.clear")}>
          <X aria-hidden="true" />
        </Button>
      </div>
    </div>
  );
}
