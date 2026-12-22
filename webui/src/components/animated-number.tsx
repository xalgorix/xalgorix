import { useEffect, useRef, useState, type CSSProperties } from "react";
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
            <Digit key={`${place}:${char}`} char={char} roll={before !== null} falling={falling} />
          );
        })}
      </span>
    </span>
  );
}

/** Rolls only if it came in after the number was first drawn. This is settled
 * once, as a later render must not start the motion on a digit that stayed. */
function Digit({ char, roll, falling }: { char: string; roll: boolean; falling: boolean }) {
  const [style] = useState<CSSProperties | null>(() =>
    roll ? (falling ? ({ "--digit-y": "-45%" } as CSSProperties) : {}) : null,
  );
  return (
    <span
      className={cn("inline-block whitespace-pre", style && "motion-digit")}
      style={style ?? undefined}
    >
      {char}
    </span>
  );
}
