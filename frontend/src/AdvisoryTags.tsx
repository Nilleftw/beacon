import React from "react";
import { Tag } from "@carbon/react";
import { Security } from "@carbon/react/icons";
import "./advisory-tags.scss";

const KEV_TAG = { label: "KEV", type: "cool-gray", size: "md" } as const;
const Shield = () => <Security size={16} aria-hidden="true" />;

export function KevTag({ detail }: { detail?: string }) {
  const { label, ...variant } = KEV_TAG;
  return <Tag {...variant} className="advisory-kev-tag" renderIcon={Shield} title={detail}>
    <span className="cds--assistive-text advisory-tag-assistive">CISA </span><span>{label}</span>
    {detail && <span className="cds--assistive-text advisory-tag-assistive">. {detail}</span>}
  </Tag>;
}

const severityTypes = { Critical: "red", High: "gray", Medium: "gray", Low: "gray", Unscored: "gray", None: "gray" } as const;
const hasScore = (score: number | null | undefined): score is number =>
  typeof score === "number" && Number.isFinite(score) && score >= 0 && score <= 10;

export function SeverityTag({ severity, score, accessibleLabel, title, scenarioScore = false }: {
  severity: string; score?: number | null; accessibleLabel?: string; title?: string; scenarioScore?: boolean;
}) {
  const label = severity.charAt(0).toUpperCase() + severity.slice(1).toLowerCase();
  const type = severityTypes[label as keyof typeof severityTypes] ?? "gray";
  const tone = label === "High" ? " severity-pill-high" : "";
  return <Tag type={type} size="md" className={"advisory-severity severity-pill" + tone} aria-label={accessibleLabel}>
    <span title={title}>{label}{hasScore(score) && <>{" "}<span className="advisory-cvss-score"><span className="cds--assistive-text advisory-tag-assistive">CVSS </span>{score.toFixed(1)}{scenarioScore && <span aria-hidden="true">*</span>}</span></>}</span>
  </Tag>;
}
