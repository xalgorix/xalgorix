import { Check, Monitor, Moon, Sun, type LucideIcon } from "lucide-react";
import * as DropdownMenu from "@radix-ui/react-dropdown-menu";
import { cn, menuContentClass, menuItemClass } from "@/lib/utils";
import { useI18n } from "@/i18n";
import { useTheme, type ThemeMode } from "@/store/theme";
import { Button } from "@/components/ui/button";

// Switches between light, dark and system (follows the OS) immediately,
// persisted to localStorage.
export function ThemeToggle() {
  const { mode, resolved, setTheme } = useTheme();
  const { t } = useI18n();

  const options: { value: ThemeMode; label: string; icon: LucideIcon }[] = [
    { value: "light", label: t("theme.light"), icon: Sun },
    { value: "dark", label: t("theme.dark"), icon: Moon },
    { value: "system", label: t("theme.system"), icon: Monitor },
  ];
  const TriggerIcon = mode === "system" ? Monitor : resolved === "dark" ? Moon : Sun;

  return (
    <DropdownMenu.Root>
      <DropdownMenu.Trigger asChild>
        <Button type="button" variant="ghost" size="icon-sm" aria-label={t("topbar.theme")}>
          <TriggerIcon key={mode} className="motion-appear" aria-hidden="true" />
        </Button>
      </DropdownMenu.Trigger>
      <DropdownMenu.Portal>
        <DropdownMenu.Content align="end" sideOffset={6} className={menuContentClass}>
          <DropdownMenu.Label className="px-2 py-1.5 text-xs text-muted-foreground">
            {t("topbar.theme")}
          </DropdownMenu.Label>
          <DropdownMenu.RadioGroup
            value={mode}
            onValueChange={(value) => setTheme(value as ThemeMode)}
          >
            {options.map(({ value, label, icon: Icon }) => (
              <DropdownMenu.RadioItem
                key={value}
                value={value}
                className={cn(menuItemClass, "justify-between")}
              >
                <span className="flex items-center gap-2">
                  <Icon aria-hidden="true" />
                  {label}
                </span>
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
