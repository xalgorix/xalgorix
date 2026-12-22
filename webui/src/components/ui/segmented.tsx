import { cn } from "@/lib/utils";
import type { ReactNode } from "react";

/**
 * A row of filters where one is on. The highlight slides to the chosen one.
 * Buttons with aria-pressed, because they filter the list below rather than
 * switch between panels.
 */
export function Segmented<T extends string>({
  value,
  onChange,
  options,
  label,
  className,
}: {
  value: T;
  onChange: (value: T) => void;
  options: { value: T; label: ReactNode; count?: number }[];
  label: string;
  className?: string;
}) {
  return (
    <div className={cn("max-w-full overflow-x-auto p-0.5 [scrollbar-width:none]", className)}>
      <div role="group" aria-label={label} data-segments className="flex w-max items-center gap-0.5">
        {options.map((o) => (
          <button
            key={o.value}
            type="button"
            aria-pressed={o.value === value}
            onClick={() => onChange(o.value)}
            className="inline-flex h-8 items-center gap-1.5 whitespace-nowrap rounded-md px-3 text-[13px] font-medium text-muted-foreground transition-colors duration-150 hover:text-foreground focus-visible:outline-offset-0 aria-pressed:bg-surface-selected aria-pressed:text-foreground"
          >
            {o.label}
            {o.count !== undefined && (
              <span className="tabular-nums text-muted-foreground">{o.count.toLocaleString()}</span>
            )}
          </button>
        ))}
      </div>
    </div>
  );
}
