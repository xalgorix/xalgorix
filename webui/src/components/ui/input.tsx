import * as React from "react";
import { cn } from "@/lib/utils";

export const Input = React.forwardRef<
  HTMLInputElement,
  React.InputHTMLAttributes<HTMLInputElement>
>(({ className, type, ...props }, ref) => (
  <input
    type={type}
    ref={ref}
    // 16px on phones keeps iOS from zooming in on focus.
    className={cn("field flex h-9 w-full px-3 text-base sm:text-sm", className)}
    {...props}
  />
));
Input.displayName = "Input";

export { Textarea } from "./textarea";
