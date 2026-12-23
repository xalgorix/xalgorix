import { toast } from "sonner";
import { useDeleteVuln } from "@/api/queries";
import { confirmAction } from "@/components/ui/confirm";
import { useI18n } from "@/i18n";

type FindingRef = { scanId: string; vulnId: string };

/** Ask, delete one after the other, and say how it went. Resolves to null
 * when nothing was attempted (no items, or the user cancelled). Otherwise it
 * resolves to the items that are gone (the same objects it was given): all
 * of them, or those deleted before one failed, which can be none. */
export function useFindingDelete() {
  const { t } = useI18n();
  const del = useDeleteVuln();

  async function remove<T extends FindingRef>(items: T[]): Promise<T[] | null> {
    if (!items.length) return null;
    const many = items.length > 1;
    const ok = await confirmAction({
      title: many
        ? t("finding.deleteManyTitle", { n: items.length })
        : t("finding.deleteTitle"),
      description: many ? t("finding.deleteManyBody") : t("finding.deleteBody"),
      action: t("common.delete"),
      destructive: true,
    });
    if (!ok) return null;
    const deleted: T[] = [];
    try {
      for (const item of items) {
        await del.mutateAsync(item);
        deleted.push(item);
      }
    } catch (err) {
      toast.error(t("common.deleteFailed"), {
        description: err instanceof Error ? err.message : undefined,
      });
      return deleted;
    }
    toast.success(
      many ? t("finding.deletedMany", { n: items.length }) : t("finding.deleted"),
    );
    return deleted;
  }

  return { remove, pending: del.isPending };
}
