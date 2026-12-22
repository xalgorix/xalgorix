import { useRef } from "react";
import { create } from "zustand";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { useI18n } from "@/i18n";

export type ConfirmOptions = {
  title: string;
  description?: string;
  /** The verb on the button. Defaults to "Confirm". */
  action?: string;
  destructive?: boolean;
};

type ConfirmState = {
  open: boolean;
  options: ConfirmOptions;
  resolve: ((answer: boolean) => void) | null;
};

const useConfirmStore = create<ConfirmState>(() => ({
  open: false,
  options: { title: "" },
  resolve: null,
}));

function answer(value: boolean) {
  const { resolve } = useConfirmStore.getState();
  // The options stay, so the words don't vanish while the dialog closes.
  useConfirmStore.setState({ open: false, resolve: null });
  resolve?.(value);
}

let opener: HTMLElement | null = null;

/** Where the focus goes back to. A menu that asked is gone by then, so its own
 * button stands in for it. */
function findOpener(): HTMLElement | null {
  const active = document.activeElement;
  const menu = active?.closest<HTMLElement>("[role=menu]");
  const button = menu?.getAttribute("aria-labelledby");
  return button ? document.getElementById(button) : (active as HTMLElement | null);
}

/** Ask before something that can't be undone. Resolves to the answer. */
export function confirmAction(options: ConfirmOptions): Promise<boolean> {
  opener = findOpener();
  useConfirmStore.getState().resolve?.(false);
  return new Promise((resolve) => {
    useConfirmStore.setState({ open: true, options, resolve });
  });
}

/** Rendered once, next to the router. */
export function ConfirmHost() {
  const { t } = useI18n();
  const open = useConfirmStore((s) => s.open);
  const options = useConfirmStore((s) => s.options);
  const cancelRef = useRef<HTMLButtonElement>(null);
  return (
    <Dialog open={open} onOpenChange={(next) => !next && answer(false)}>
      <DialogContent
        role="alertdialog"
        hideClose
        className="max-w-md"
        {...(options.description ? {} : { "aria-describedby": undefined })}
        // The safe answer gets the focus.
        onOpenAutoFocus={(e) => {
          e.preventDefault();
          cancelRef.current?.focus();
        }}
        onCloseAutoFocus={(e) => {
          e.preventDefault();
          if (opener?.isConnected) opener.focus();
        }}
        onPointerDownOutside={(e) => e.preventDefault()}
      >
        <DialogHeader className="pr-0">
          <DialogTitle>{options.title}</DialogTitle>
          {options.description && (
            <DialogDescription className="whitespace-pre-line">
              {options.description}
            </DialogDescription>
          )}
        </DialogHeader>
        <DialogFooter>
          <Button ref={cancelRef} variant="outline" onClick={() => answer(false)}>
            {t("common.cancel")}
          </Button>
          <Button
            variant={options.destructive ? "destructive" : "default"}
            onClick={() => answer(true)}
          >
            {options.action ?? t("common.confirm")}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
