import { Check, Globe } from "lucide-react";
import * as DropdownMenu from "@radix-ui/react-dropdown-menu";
import { cn, menuContentClass, menuItemClass } from "@/lib/utils";
import { useI18n, LANGUAGES } from "@/i18n";
import { Button } from "@/components/ui/button";

// Switches the dashboard UI language immediately (client-side, persisted to
// localStorage). The AI output language is a separate server setting
// (XALGORIX_LANGUAGE) configurable under Settings → Environment.
export function LanguageSwitcher() {
  const { lang, setLanguage, t } = useI18n();
  const active = LANGUAGES.find((l) => l.code === lang) ?? LANGUAGES[0];

  return (
    <DropdownMenu.Root>
      <DropdownMenu.Trigger asChild>
        <Button
          type="button"
          variant="ghost"
          size="sm"
          className="px-2"
          aria-label={`${t("topbar.language")}: ${active.nativeLabel}`}
        >
          <Globe aria-hidden="true" />
          {active.nativeLabel}
        </Button>
      </DropdownMenu.Trigger>
      <DropdownMenu.Portal>
        <DropdownMenu.Content align="start" sideOffset={6} className={menuContentClass}>
          <DropdownMenu.Label className="px-2 py-1.5 text-xs text-muted-foreground">
            {t("topbar.language")}
          </DropdownMenu.Label>
          <DropdownMenu.RadioGroup value={lang} onValueChange={setLanguage}>
            {LANGUAGES.map((l) => (
              <DropdownMenu.RadioItem
                key={l.code}
                value={l.code}
                lang={l.code}
                className={cn(menuItemClass, "justify-between")}
              >
                {l.nativeLabel}
                <DropdownMenu.ItemIndicator>
                  <Check aria-hidden="true" />
                </DropdownMenu.ItemIndicator>
              </DropdownMenu.RadioItem>
            ))}
          </DropdownMenu.RadioGroup>
        </DropdownMenu.Content>
      </DropdownMenu.Portal>
    </DropdownMenu.Root>
  );
}
