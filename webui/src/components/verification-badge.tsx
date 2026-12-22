import { ShieldCheck, ShieldAlert } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { useI18n } from "@/i18n";

export const TAG_VERIFIED = "verified";
export const TAG_MANUAL_REVIEW = "needs-manual-verification";

// VerificationBadge shows, at a glance, whether a finding was independently
// reproduced by the Verifier ("Verified") or preserved but still needs a human
// to confirm it ("Manual verification needed"). It reads the machine tags the
// backend attaches, falling back to the boolean `verified` flag.
export function VerificationBadge({
  verified,
  tags,
  className,
}: {
  verified?: boolean;
  tags?: string[];
  className?: string;
}) {
  const { t } = useI18n();
  // When tags are present they are authoritative (the backend sets exactly one
  // verification tag). Only fall back to the boolean `verified` for legacy
  // records that predate tags — otherwise a first-party-proof finding
  // (verified=true but tagged manual-review) would wrongly show as Verified.
  const hasTags = (tags?.length ?? 0) > 0;
  const isVerified = hasTags
    ? tags!.includes(TAG_VERIFIED)
    : verified === true;
  const needsReview = hasTags
    ? tags!.includes(TAG_MANUAL_REVIEW)
    : verified === false;

  if (isVerified) {
    return (
      <Badge variant="success" className={className} title={t("verification.verifiedHint")}>
        <ShieldCheck aria-hidden="true" />
        {t("verification.verified")}
      </Badge>
    );
  }
  if (needsReview) {
    return (
      <Badge variant="warning" className={className} title={t("verification.manualHint")}>
        <ShieldAlert aria-hidden="true" />
        {t("verification.manual")}
      </Badge>
    );
  }
  return null;
}
