import { useEffect, useRef } from "react";
import { cn } from "@/lib/utils";

/**
 * A number that rolls when it changes: only the digits that differ move, up
 * for a rise and down for a fall. It stands still on first paint. Screen
 * readers get the plain value.
 */
export function AnimatedNumber({
  value,
  className,
}: {
  value: number | string;
  className?: string;
}) {
  const text = typeof value === "number" ? value.toLocaleString() : value;
  const shown = useRef<string | null>(null);
  const before = shown.current;
  useEffect(() => {
    shown.current = text;
  }, [text]);

  const changed = before !== null && before !== text;
  const falling =
    changed && Number(text.replace(/[^\d.]/g, "")) < Number(before.replace(/[^\d.]/g, ""));

  return (
    <span className={cn("tabular-nums", className)}>
      <span className="sr-only">{text}</span>
      <span aria-hidden="true" className="whitespace-nowrap">
        {[...text].map((char, i, all) => {
          // Counted from the right, so 99 → 100 keeps units under units.
          const place = all.length - i;
          return (
            <span
              key={`${place}:${char}`}
              className={cn("inline-block whitespace-pre", before !== null && "motion-digit")}
              style={falling ? ({ "--digit-y": "-45%" } as React.CSSProperties) : undefined}
            >
              {char}
            </span>
          );
        })}
      </span>
    </span>
  );
}
