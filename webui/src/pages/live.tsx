import { useMemo, useState } from "react"
import { useI18n } from "@/i18n"
import { useQueries } from "@tanstack/react-query"
import {
  eventOrderMs,
  mergeFeedEvents,
  toFeedEvent,
  useWSStore,
} from "@/store/ws"
import { LiveFeed, type FeedFilter } from "@/components/live-feed"
import { PageHeader } from "@/components/page"
import { api } from "@/api/client"
import { qk, useInstances } from "@/api/queries"

export default function LivePage() {
  const { t } = useI18n()
  const events = useWSStore((s) => s.events)
  const clearEvents = useWSStore((s) => s.clearEvents)
  const { data: instances } = useInstances()
  const [filter, setFilter] = useState<FeedFilter>("all")
  const [clearedAt, setClearedAt] = useState<number | null>(null)
  const activeInstanceIds = useMemo(
    () =>
      (instances?.instances ?? [])
        .filter((i) => isActiveStatus(i.status))
        .map((i) => i.id)
        .slice(0, 8),
    [instances],
  )
  const historyQueries = useQueries({
    queries: activeInstanceIds.map((id) => ({
      queryKey: qk.instanceEvents(id),
      queryFn: () => api.instanceEvents(id),
      staleTime: 1000,
      refetchInterval: 5000,
    })),
  })
  const feedEvents = useMemo(() => {
    const persisted = historyQueries.flatMap((q, queryIndex) =>
      (q.data ?? []).map((event, eventIndex) =>
        toFeedEvent(
          event,
          `live:${activeInstanceIds[queryIndex] || queryIndex}`,
          eventIndex,
        ),
      ),
    )
    const merged = mergeFeedEvents(persisted, events)
    if (!clearedAt) return merged
    return merged.filter((event) => eventOrderMs(event) > clearedAt)
  }, [activeInstanceIds, clearedAt, events, historyQueries])

  return (
    <div className="space-y-6">
      <PageHeader title={t("live.title")} description={t("live.subtitle")} />
      <LiveFeed
        events={feedEvents}
        filter={filter}
        onFilterChange={setFilter}
        exportFilePrefix="xalgorix-live-feed"
        exportScope="active scans"
        onClearEvents={() => {
          setClearedAt(Date.now())
          clearEvents()
        }}
        emptyTitle={t("live.empty")}
        emptyDescription={t("live.emptyHint")}
        // Fills the window, so the feed scrolls and the page does not.
        bodyClassName="h-[calc(100dvh-16.5rem)] max-h-none min-h-80"
      />
    </div>
  )
}

function isActiveStatus(status?: string): boolean {
  const s = (status || "").toLowerCase()
  return s === "running" || s === "pending" || s === "paused"
}
