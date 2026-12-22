import { toast } from "sonner";
import { useDeleteVuln } from "@/api/queries";
import { confirmAction } from "@/components/ui/confirm";
import { useI18n } from "@/i18n";

/** Ask, delete one after the other, and say how it went. Resolves to whether
 * they are gone. */
export function useFindingDelete() {
  const { t } = useI18n();
  const del = useDeleteVuln();

  async function remove(items: { scanId: string; vulnId: string }[]): Promise<boolean> {
    if (!items.length) return false;
    const many = items.length > 1;
    const ok = await confirmAction({
      title: many
        ? t("finding.deleteManyTitle", { n: items.length })
        : t("finding.deleteTitle"),
      description: many ? t("finding.deleteManyBody") : t("finding.deleteBody"),
      action: t("common.delete"),
      destructive: true,
    });
    if (!ok) return false;
    try {
      for (const item of items) await del.mutateAsync(item);
    } catch (err) {
      toast.error(t("common.deleteFailed"), {
        description: err instanceof Error ? err.message : undefined,
      });
      return false;
    }
    toast.success(
      many ? t("finding.deletedMany", { n: items.length }) : t("finding.deleted"),
    );
    return true;
  }

  return { remove, pending: del.isPending };
}
