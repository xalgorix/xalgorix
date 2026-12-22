import { Link } from "react-router-dom"
import { Button } from "@/components/ui/button"
import { useI18n } from "@/i18n"

export default function NotFoundPage() {
  const { t } = useI18n()
  return (
    <div className="flex min-h-[60vh] flex-col items-center justify-center text-center">
      <p className="font-mono text-sm text-muted-foreground">404</p>
      <h1 className="mt-2 text-title">{t("notFound.title")}</h1>
      <p className="mt-1 max-w-sm text-sm text-muted-foreground">{t("notFound.body")}</p>
      <Button asChild variant="outline" className="mt-6">
        <Link to="/">{t("notFound.action")}</Link>
      </Button>
    </div>
  )
}
