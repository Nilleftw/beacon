import KevTag from "./KevTag";
import { SeverityTag } from "./AdvisoryTags";
import "./filter-controls.scss";

const severityRank: Record<string, number> = {
  NONE: 0, LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4,
};

export function highestSeverity(scores: { severity: string }[] | undefined): string | null {
  const known = scores?.map((score) => score.severity)
    .filter((severity) => Object.hasOwn(severityRank, severity)) ?? [];
  return known.length ? known.reduce((highest, severity) =>
    severityRank[severity] > severityRank[highest] ? severity : highest) : null;
}

export default function SeverityBadge({ severity }: { severity: string | null | undefined; compact?: boolean }) {
  if (!severity || (severity !== "UNSCORED" && !Object.hasOwn(severityRank, severity))) return null;
  return <span className="beacon-carbon-kev-theme">
    <SeverityTag severity={severity} accessibleLabel={`Vendor CVSS severity ${severity}`} />
  </span>;
}

// Operational priority, not a vendor CVSS severity.
function KnownExploitedBadge({ severity }: { severity: string | null | undefined }) {
  const title = "Known exploited" + (severity && Object.hasOwn(severityRank, severity)
    ? " · Vendor CVSS: " + severity : "");
  return <KevTag detail={title} />;
}

/** The work-queue priority is not the same as the vendor's severity rating. */
export function PriorityBadge({ knownExploited, severity }: {
  knownExploited: boolean; severity: string | null | undefined;
}) {
  return knownExploited ? <KnownExploitedBadge severity={severity} /> : <SeverityBadge severity={severity ?? "UNSCORED"} compact />;
}
