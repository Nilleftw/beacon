import DiagnosticDetails from "./DiagnosticDetails";
import { formatTime } from "./displayTime";
import { workspaceFetch } from "./workspace";
import { useCallback, useEffect, useState, type ReactNode } from "react";
import type { AdvisoryDescriptionData } from "./AdvisoryDescription";


type VendorRemediation = {
  vulnerability_index: number;
  cve?: string | null;
  pointer: string;
  product_ids: string[];
  details: string;
};

function remediationDisplay(details: string, products: string[]): string {
  // Presentation only. Strip an unambiguous exact product prefix before a
  // numbered branch and colon, never infer products or alter the advice.
  if (products.length !== 1 || !products[0]) return details;
  const prefix = `${products[0]} `;
  return details.split("\n").map(line => {
    const candidate = line.startsWith(prefix) ? line.slice(prefix.length) : "";
    return /^\d+(?:\.\d+)+(?:[a-zA-Z0-9._-]*)\s*:/u.test(candidate) ? candidate : line;
  }).join("\n");
}

function AdvisoryRemediations({ items, incomplete }: { items: VendorRemediation[]; incomplete: boolean }) {
  // Coalesce identical vendor wording for the same source products, not similar
  // fixes, different product scopes or different version requirements.
  type Fix = { products: string[]; details: string; cves: Set<string> };
  const groups = new Map<string, Fix>();
  for (const item of items) {
    const products = [...new Set(item.product_ids)].sort();
    const key = JSON.stringify([products, item.details]);
    const entry = groups.get(key) ?? { products, details: item.details, cves: new Set<string>() };
    if (item.cve) entry.cves.add(item.cve);
    groups.set(key, entry);
  }
  const byProduct = new Map<string, { products: string[]; fixes: Fix[] }>();
  for (const fix of groups.values()) {
    const key = JSON.stringify(fix.products);
    const group = byProduct.get(key) ?? { products: fix.products, fixes: [] };
    group.fixes.push(fix);
    byProduct.set(key, group);
  }
  return <section className="advisory-remediation" aria-label="Vendor remediation">
    <h3>Vendor remediation</h3>
    {byProduct.size ? <ul>{[...byProduct].map(([key, group]) => <li key={key}>
      <DiagnosticDetails label={group.products.join(", ") || "Product not specified by vendor"}>
        {group.fixes.map(fix => <div key={fix.details}>
          {!!fix.cves.size && <p className="remediation-scope">{[...fix.cves].sort().join(", ")}</p>}
          <p className="remediation-text">{remediationDisplay(fix.details, fix.products)}</p>
        </div>)}
      </DiagnosticDetails>
    </li>)}</ul> : <p>No vendor fix guidance is available in this imported revision.</p>}
    {incomplete && <p>Some vendor remediation text could not be displayed.</p>}
  </section>;
}

type Revision = {
  advisory_description?: AdvisoryDescriptionData | null;
  content_sha256: string;
  parse_status: string;
  imported_at: string;
  issues: string[];
  issues_truncated?: boolean;
  imported_issue_count?: number;
  current_parser?: {
    revision: string;
    status: "INCOMPLETE" | "PARSE_FAILED";
    issues: string[];
    issue_count: number;
    issues_truncated: boolean;
  };
  fortinet_remediations?: {
    items: VendorRemediation[];
    incomplete: boolean;
  };
  cisa_kev?: {
    status: "NO_SNAPSHOT" | "SNAPSHOT_LOADED";
    cves: string[];
    cves_readable: boolean;
    matches: { cve: string; date_added: string; ransomware_use: string }[];
    snapshot?: { sha256: string; source_url: string; catalog_version: string; released_at: string };
  };
  first_epss?: {
    status: "SCORES_AVAILABLE" | "NO_SCORES_IMPORTED" | "UNSUPPORTED_CVE_COUNT";
    scores: { cve: string; epss: string; percentile: string; score_date: string;
      sha256: string; source_url: string }[];
  };
};

export default function AdvisoryRevision({ vendor, advisoryId, revisionSha256,
  evidencePointers, matchState, matchedCves = [], showAssetContext = true, inline = false, technicalEvidence, afterGuidance, sharedRevision = false, afterRemediation, showFullGuidance = false,
  presentation, includeMatchedRemediation = false }: {
  vendor: string;
  advisoryId: string;
  revisionSha256: string;
  evidencePointers: string[];
  matchState: string;
  matchedCves?: string[];
  showAssetContext?: boolean;
  inline?: boolean;
  technicalEvidence?: ReactNode;
  afterGuidance?: ReactNode;
  sharedRevision?: boolean;
  afterRemediation?: ReactNode;
  showFullGuidance?: boolean;
  presentation?: "device-evidence";
  includeMatchedRemediation?: boolean;
}) {
  const [revision, setRevision] = useState<Revision | null>(null);
  const [error, setError] = useState(false);
  const [showAllIssues, setShowAllIssues] = useState(false);
  const current = revision?.current_parser;
  const issues = current?.status === "INCOMPLETE" ? current.issues : (revision?.issues ?? []);
  const issueCount = current?.status === "INCOMPLETE" ? current.issue_count
    : (revision?.imported_issue_count ?? issues.length);
  const issuesTruncated = current?.status === "INCOMPLETE" ? current.issues_truncated
    : Boolean(revision?.issues_truncated);
  const matchedEntries = new Set(evidencePointers.map((pointer) =>
    /^\/vulnerabilities\/(\d+)\//.exec(pointer)?.[1]).filter((value) => value !== undefined));
  const vendorRemediations = revision?.fortinet_remediations?.items ?? [];
  const deviceEvidence = presentation === "device-evidence";
  const remediations = (!inline || includeMatchedRemediation) && matchState === "AFFECTED" ? vendorRemediations.filter(
    (item) => matchedEntries.has(String(item.vulnerability_index))) : [];
  const selectedCves = new Set(matchedCves);
  const kevMatches = revision?.cisa_kev?.matches.filter((item) =>
    !showAssetContext || matchState === "AFFECTED" && selectedCves.has(item.cve)) ?? [];
  const epssScores = revision?.first_epss?.scores.filter((item) =>
    !showAssetContext || matchState === "AFFECTED" && selectedCves.has(item.cve)) ?? [];
  const path = `/api/advisories/${encodeURIComponent(vendor)}/${encodeURIComponent(advisoryId)}`
    + `/revisions/${encodeURIComponent(revisionSha256)}`;

  const load = useCallback(async () => {
    try {
      const response = await workspaceFetch(path, { credentials: "same-origin" });
      if (!response.ok) throw new Error();
      setRevision(await response.json() as Revision);
      setError(false);
    } catch {
      setError(true);
    }
  }, [path]);

  useEffect(() => {
    if (!inline) return;
    const controller = new AbortController();
    workspaceFetch(path, { credentials: "same-origin", signal: controller.signal })
      .then(async (response) => {
        if (!response.ok) throw new Error();
        return await response.json() as Revision;
      })
      .then((data) => { setRevision(data); setError(false); })
      .catch(() => { if (!controller.signal.aborted) setError(true); });
    return () => controller.abort();
  }, [inline, path]);

  const technicalDetails = (revision || technicalEvidence) ? (
    <DiagnosticDetails className="parser-detail" label={<>Source diagnostics{!sharedRevision && issueCount > 0 ? ` (${issueCount} ${inline && technicalEvidence ? "parser " : ""}${issueCount === 1 ? "issue" : "issues"})` : ""}</>}>
      {technicalEvidence && <>{technicalEvidence}</>}
      {sharedRevision && <p className="shared-revision-note">Source and parser details for this revision are listed under the advisory.</p>}
      {!sharedRevision && revision && <>
        <p><strong>Parse status:</strong> {revision.parse_status}</p>
        {current && <p><strong>Current parser:</strong> {current.revision} ({current.status})</p>}
        {current?.status === "PARSE_FAILED" && <p role="alert">Current parser could not read this revision. Import-time issues are shown.</p>}
        <p><strong>Imported:</strong> {formatTime(revision.imported_at)} (Europe/Stockholm)</p>
        <p><strong>Exact SHA-256:</strong> <code>{revision.content_sha256}</code></p>
        {revision.advisory_description && <p><strong>PSIRT HTML evidence:</strong>
          <code>{revision.advisory_description.sha256}</code>, fetched
          <time dateTime={revision.advisory_description.fetched_at}> {formatTime(revision.advisory_description.fetched_at)} (Stockholm)</time></p>}
        {current?.status === "INCOMPLETE" && revision.imported_issue_count !== undefined
          && revision.imported_issue_count !== issueCount &&
          <p>At import: {revision.imported_issue_count} parser issues. Current parser: {issueCount}.</p>}
        {issueCount > 0 && <><p>Unparsed rules can leave applicability UNKNOWN.</p>
          <ul>{(showAllIssues ? issues : issues.slice(0, 5)).map((issue, index) =>
            <li key={index}>{issue}</li>)}</ul>
          {issues.length > 5 && <button type="button" className="secondary"
            onClick={() => setShowAllIssues((value) => !value)}>
            {showAllIssues ? "Show fewer issues" : `Show all ${issueCount} issues`}
          </button>}</>}
        {issuesTruncated && <p>Additional issues are not shown here.</p>}
      </>}
    </DiagnosticDetails>
  ) : null;

  const content = <>
    {inline && showAssetContext && !revision && !error && <p role="status">Loading device source details…</p>}
    {error && (showAssetContext || vendor !== "fortinet") && <p role="alert">Revision details could not be loaded.</p>}
    {revision && <div className="revision-detail">
      {showAssetContext && !deviceEvidence && matchState === "UNKNOWN" && <p>This advisory does not establish whether this device is affected.</p>}
      {showAssetContext && !deviceEvidence && matchState === "NOT_AFFECTED" && <p>The vendor explicitly lists this software version as not affected by this advisory.</p>}
      {remediations.length > 0 && <section aria-label="Vendor remediation">
        {(!inline || deviceEvidence) && <h4>Vendor remediation text</h4>}
        {remediations.map((item) => <div key={item.pointer}>
          <p><strong>{item.product_ids.join(", ")}</strong></p>
          <p className="remediation-text">{remediationDisplay(item.details, item.product_ids)}</p>
        </div>)}
        {revision.fortinet_remediations?.incomplete &&
          <p>Some vendor remediation text could not be displayed.</p>}
      </section>}
      {(!inline || includeMatchedRemediation) && showAssetContext && matchState === "AFFECTED" && remediations.length === 0 &&
        <p>No matching vendor remediation text could be read from this imported revision.</p>}
      {revision.cisa_kev && kevMatches.length > 0 && <section aria-label="CISA KEV enrichment">
        <h4>CISA KEV</h4>
            <p>Catalog {revision.cisa_kev.snapshot?.catalog_version}, released <time dateTime={revision.cisa_kev.snapshot?.released_at}>
              {revision.cisa_kev.snapshot?.released_at
                ? formatTime(revision.cisa_kev.snapshot.released_at) : "unknown"}</time> (Stockholm)</p>
            <p><a href={revision.cisa_kev.snapshot?.source_url} target="_blank" rel="noopener noreferrer">Open CISA KEV source</a></p>
            {!revision.cisa_kev.cves_readable && <p>Some advisory CVEs could not be read; KEV coverage for this revision is incomplete.</p>}
            <ul>{kevMatches.map((entry) =>
              <li key={entry.cve}>{entry.cve}, listed {entry.date_added}
                {entry.ransomware_use === "Known" ? ", ransomware campaign use reported" : ""}</li>
            )}</ul>
      </section>}
      {revision.first_epss && epssScores.length > 0 && <section aria-label="FIRST EPSS enrichment">
        <h4>FIRST EPSS</h4>
            <ul>{epssScores.map((entry) => <li key={entry.cve}>
              {entry.cve} ({entry.score_date}), 30-day exploitation probability {entry.epss}
              ; percentile {entry.percentile}. <a href={entry.source_url}
                target="_blank" rel="noopener noreferrer">FIRST source</a>
            </li>)}</ul>
      </section>}
    </div>}
  </>;

  if (inline && !showAssetContext) return <>
    {vendor === "fortinet" && (revision ? <AdvisoryRemediations items={vendorRemediations}
      incomplete={Boolean(revision.fortinet_remediations?.incomplete)} />
      : error ? <p className="overview-note">Vendor fix guidance could not be loaded. See the official advisory.</p>
        : <p className="overview-note" role="status">Loading vendor remediation…</p>)}
    {afterRemediation}
    <section className="catalog-source-details" aria-label="Source and parser details">
      {content}
      {technicalDetails}
    </section>
  </>;

  if (deviceEvidence) return <>{content}{technicalDetails}</>;

  const guidance = showFullGuidance || !revision || error || matchState !== "AFFECTED" || kevMatches.length || epssScores.length
    ? <section className="inline-guidance" aria-label="Device source details">
      <h4>Device source details</h4>{content}
    </section> : null;

  return inline ? <>
    {afterGuidance ? <div className="device-action-layout">{guidance}{afterGuidance}</div> : guidance}
    {technicalDetails}
  </> : <>
    <DiagnosticDetails label="Vulnerability details and vendor guidance" onToggle={(event) => {
      if (event.currentTarget.open && !revision && !error) void load();
    }}>{content}</DiagnosticDetails>
    {afterGuidance}
    {technicalDetails}
  </>;
}
