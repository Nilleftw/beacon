import { RowChevron } from "./RowOpening";

export type SiteImpact = {
  site_id: string;
  site_name: string;
  affected_assets: number;
  uncertain_assets: number;
  open_devices?: number;
};

export type AssetImpact = {
  affected_assets: number;
  unresolved_assets: number;
  pending_recheck: number;
  no_product_status_assets: number;
  not_affected_assets: number;
  open_decisions?: number;
  completed_decisions?: number;
  site_impact?: SiteImpact[];
};

type Description = { cve: string | null; text: string };

export function AdvisoryIdentity({ advisoryId, cves, title, expanded, controls, onToggle }: {
  advisoryId: string; cves?: string[]; title: string | null;
  expanded: boolean; controls: string; onToggle: () => void;
}) {
  return <button type="button" className="overview-advisory-button row-identity"
    aria-expanded={expanded} aria-controls={controls} onClick={onToggle}>
    <span className="overview-title">{title ?? "Advisory details unavailable"}</span>
    <span className="overview-id"><span className="overview-vendor-id">{advisoryId}</span>{cves?.length ? <>{" "}<span className="overview-cves">{cves.join(", ")}</span></> : null}</span>
    <RowChevron expanded={expanded} />
    <span className="visually-hidden">{expanded ? "Hide advisory" : "View advisory"}</span>
  </button>;
}

export function AssetImpactSummary({ impact }: { impact: AssetImpact | null }) {
  if (!impact) return <>No recorded assessments</>;
  const uncertain = impact.unresolved_assets + impact.pending_recheck + impact.no_product_status_assets;
  if (!impact.affected_assets && !uncertain) {
    return <>{impact.not_affected_assets
      ? `${impact.not_affected_assets} vendor not affected` : "No recorded assessments"}</>;
  }
  return <div className="asset-impact-summary"><strong data-zero={impact.affected_assets === 0 || undefined}>{impact.affected_assets} affected</strong>
    {impact.open_decisions !== undefined && impact.affected_assets > 0 &&
      <><span className="workflow-summary" data-attention={impact.open_decisions > 0 || undefined}>{impact.open_decisions} need follow-up</span>
      {(impact.completed_decisions ?? 0) > 0 && <span className="workflow-summary">{impact.completed_decisions} decisions complete</span>}</>}
    {uncertain > 0 && <span className="workflow-summary" data-attention>{uncertain} uncertain</span>}</div>;
}

export function SiteImpactList({ sites, showHeading = true }: { sites?: SiteImpact[]; showHeading?: boolean }) {
  if (!sites?.length) return null;
  return <div className="overview-site-impact">
    {showHeading && <h4>By site</h4>}
    <ul>{sites.map((site) => <li key={site.site_id}>
      <strong>{site.site_name}</strong><span>{site.affected_assets} affected, {site.uncertain_assets} uncertain</span>
    </li>)}</ul>
  </div>;
}

export function AdvisorySourceDescription({ descriptions, fallback, cves }: {
  descriptions?: Description[]; fallback?: string | null; cves?: string[];
}) {
  return <div className="overview-description"><h3>Description</h3>
    {descriptions?.length ? descriptions.map((description, index) =>
      <p key={`${description.cve}-${index}`}>{description.cve &&
        ((cves?.length ?? 0) > 1 || descriptions.length > 1) &&
        <strong>{description.cve}: </strong>}{description.text}</p>)
      : <p>{fallback ?? "Description unavailable in imported source."}</p>}
  </div>;
}

export function officialFortinetAdvisoryUrl(advisoryId: string): string | null {
  return /^FG-IR-\d{2}-\d{3,4}$/.test(advisoryId)
    ? `https://fortiguard.fortinet.com/psirt/${advisoryId}` : null;
}
