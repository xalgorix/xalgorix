import * as React from "react";
import { cn } from "@/lib/utils";

/**
 * A native checkbox drawn in the dashboard's style, so forms, labels and the
 * keyboard work without extra code. Set `indeterminate` for "some selected".
 */
export const Checkbox = React.forwardRef<
  HTMLInputElement,
  Omit<React.InputHTMLAttributes<HTMLInputElement>, "type"> & { indeterminate?: boolean }
>(({ className, indeterminate = false, ...props }, forwarded) => {
  const inner = React.useRef<HTMLInputElement>(null);
  React.useImperativeHandle(forwarded, () => inner.current as HTMLInputElement);
  React.useEffect(() => {
    if (inner.current) inner.current.indeterminate = indeterminate;
  }, [indeterminate]);
  return (
    <span className={cn("relative inline-grid size-4 shrink-0", className)}>
      <input
        ref={inner}
        type="checkbox"
        className="tap-target peer relative z-10 size-4 cursor-pointer appearance-none rounded-sm border border-border-strong bg-card transition-colors duration-150 checked:border-primary checked:bg-primary indeterminate:border-primary indeterminate:bg-primary hover:border-muted-foreground disabled:cursor-not-allowed disabled:opacity-50"
        {...props}
      />
      <svg
        viewBox="0 0 16 16"
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 z-20 size-4 scale-75 text-primary-foreground opacity-0 transition-[opacity,scale] duration-150 ease-enter peer-checked:scale-100 peer-checked:opacity-100 peer-indeterminate:hidden"
      >
        <path
          d="m4.5 8.25 2.25 2.25 4.75-5"
          fill="none"
          stroke="currentColor"
          strokeWidth="1.75"
          strokeLinecap="round"
          strokeLinejoin="round"
        />
      </svg>
      <span
        aria-hidden="true"
        className="pointer-events-none absolute inset-x-1 top-[7px] z-20 hidden h-0.5 rounded-full bg-primary-foreground peer-indeterminate:block"
      />
    </span>
  );
});
Checkbox.displayName = "Checkbox";
