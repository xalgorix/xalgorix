import type { ReactNode } from "react";
import * as DialogPrimitive from "@radix-ui/react-dialog";
import { DialogOverlay, useReturnFocus } from "@/components/ui/dialog";
import { cn } from "@/lib/utils";

/**
 * A panel that comes in from the right, for reading one item without leaving
 * the list behind it. It fills the screen on phones.
 */
export function Sheet({
  open,
  onOpenChange,
  children,
  className,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  children: ReactNode;
  className?: string;
}) {
  const returnFocus = useReturnFocus();
  return (
    <DialogPrimitive.Root open={open} onOpenChange={onOpenChange}>
      <DialogPrimitive.Portal>
        <DialogOverlay />
        <DialogPrimitive.Content
          {...returnFocus}
          className={cn(
            "motion-panel fixed inset-y-0 right-0 z-50 flex w-full max-w-2xl flex-col border-border bg-popover text-popover-foreground outline-none [--panel-x:100%] sm:border-l",
            className,
          )}
        >
          {children}
        </DialogPrimitive.Content>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  );
}

export const SheetTitle = DialogPrimitive.Title;
export const SheetDescription = DialogPrimitive.Description;
export const SheetClose = DialogPrimitive.Close;
