import { formatTime } from "./displayTime";
import WorkflowPanel from "./WorkflowPanel";
import AdvisoryRevision from "./AdvisoryRevision";
import AdvisoryDescription, { type AdvisoryDescriptionData, type SourceDescriptionData } from "./AdvisoryDescription";
import SeverityBadge, { highestSeverity } from "./SeverityBadge";
import WorkflowStatus from "./WorkflowStatus";
import DiagnosticDetails from "./DiagnosticDetails";
import SoftwareIdentity from "./SoftwareIdentity";

export type Finding = {
  asset_id: string;
  site_id: string;
  vendor: string;
  vendor_advisory_id: string;
  latest_revision_sha256: string;
  latest_asset_fingerprint: string;
  match_state: "AFFECTED" | "NOT_AFFECTED" | "UNKNOWN";
  exposure_state: string;
  reason: string;
  evidence_pointers: string[];
  evaluated_at: string;
  hostname: string;
  responsible_team?: string | null;
  customer_name?: string | null;
  retired_at?: string | null;
  product: string;
  version: string;
  source_url: string;
  advisory_title?: string | null;
  advisory_description?: AdvisoryDescriptionData | null;
  source_descriptions?: SourceDescriptionData[];
  matched_cves?: string[];
  matched_impacts?: string[];
  matched_kev?: { cve: string; date_added: string; ransomware_use: string;
    source_url: string; released_at: string }[];
  matched_cvss_scores?: { cve: string | null; severity: string; cvss_version: string;
    source_pointer: string }[];
  evaluation_stale: boolean;
  recheck_reason?: "ASSET" | "ADVISORY" | "ASSET_AND_ADVISORY" | null;
  source_incomplete?: boolean;
  workflow_state?: string;
};


const NO_FORTIOS_STATUS_REASON = "advisory has no FortiOS product status";

export function sourceLink(url: string): string | null {
  try {
    const parsed = new URL(url);
    if (
      parsed.protocol === "https:" &&
      !parsed.username && !parsed.password && !parsed.port && !parsed.search && !parsed.hash &&
      (["filestore.fortinet.com", "fortiguard.fortinet.com"].includes(parsed.hostname) ||
        (parsed.hostname === "www.cisco.com" && !parsed.pathname.includes("..") &&
          /^\/\.well-known\/csaf\/20\d{2}\/cisco-[a-z0-9._-]+\.json$/.test(parsed.pathname)))
    ) return parsed.href;
  } catch {
    return null;
  }
  return null;
}




function recheckText(finding: Finding): string {
  if (finding.recheck_reason === "ASSET") return "The device version changed. The previous assessment needs to be checked again.";
  if (finding.recheck_reason === "ADVISORY") return "The vendor advisory changed. This device needs a new assessment.";
  if (finding.recheck_reason === "ASSET_AND_ADVISORY") return "The device version and vendor advisory changed. A new assessment is pending.";
  return "This assessment needs to be checked again.";
}


const readableReasons = new Map([
  ["explicit known_affected rule matches installed product and version",
    "The vendor rule includes this installed product and version."],
  ["explicit reviewed CVRF affected status matches installed release",
    "The reviewed vendor advisory lists this installed release as affected."],
  ["exact Cisco Secure Firewall version and hardware relationship is known_affected",
    "The vendor rule includes this installed version on this hardware."],
  ["exact Cisco IOS version is explicitly known_affected",
    "The vendor lists this exact IOS version as affected."],
  ["exact Cisco IOS XE version is explicitly known_affected",
    "The vendor lists this exact IOS XE version as affected."],
  ["explicit known_not_affected rules cover installed product and version",
    "The vendor lists this installed version as not affected by this advisory."],
  ["unsupported installed version or build",
    "Beacon could not interpret the recorded version or build."],
  ["no complete affected or unaffected conclusion for this asset",
    "The advisory does not provide enough evidence to classify this device."],
  ["unresolved advisory notes or status",
    "Advisory notes or product status need review before this device can be classified."],
  [NO_FORTIOS_STATUS_REASON,
    "The advisory has no FortiOS product status. It does not confirm whether this device is affected."],
]);

function matchReason(finding: Finding): string {
  if (finding.evaluation_stale) return recheckText(finding);
  const reason = readableReasons.get(finding.reason);
  if (reason) return reason;
  const raw = finding.reason?.trim();
  return raw ? raw[0].toUpperCase() + raw.slice(1).replace(/([a-z0-9])$/i, "$1.") :
    "No match reason was recorded.";
}

function exposureSummary(finding: Finding): [string, string] {
  if (finding.evaluation_stale) return ["Not reassessed", "The previous assessment is out of date."];
  switch (finding.exposure_state) {
    case "CONFIRMED": return ["Confirmed", ""];
    case "NOT_EXPOSED_BY_KNOWN_CONDITION": return ["Not exposed under the known condition", ""];
    case "NOT_REQUIRED": return ["Not required", ""];
    default: return ["Unknown", "Configuration exposure was not verified."];
  }
}

function applicabilityLabel(finding: Finding): string {
  return finding.evaluation_stale ? "Recheck pending" : finding.match_state === "AFFECTED" ? "Affected"
    : finding.match_state === "NOT_AFFECTED" ? "Vendor not affected" : "Unknown";
}

export function FindingAssessment({ finding }: { finding: Finding }) {
  const matchLabel = applicabilityLabel(finding);
  const [exposure, explanation] = exposureSummary(finding);
  return <dl className="finding-assessment" aria-label="Finding assessment">
    <div><dt>Software applicability</dt><dd>
      <span className={`state ${finding.evaluation_stale ? "stale" : finding.match_state.toLowerCase()}`}>{matchLabel}</span>
      <span className={finding.evaluation_stale ? "assessment-reason verdict" : "assessment-reason"}>
        {matchReason(finding)}
        {!finding.evaluation_stale && finding.match_state === "UNKNOWN" && finding.source_incomplete &&
          <> The official structured advisory has no vulnerability entries.</>}
      </span>
    </dd></div>
    <div><dt>Configuration exposure</dt><dd>
      <strong className="assessment-exposure-state">{exposure}</strong>
      {explanation && <span className="assessment-reason">{explanation}</span>}
    </dd></div>
  </dl>;
}


type ParentAdvisory = {
  revision_sha256?: string;
  descriptions?: { cve: string | null; text: string }[];
  advisory_description?: string | null;
  source_url?: string | null;
  source_export_url?: string | null;
};

function FindingSource({ finding, inline = false, onDecisionSaved, parentAdvisory, readOnly = false,
  guidanceOnly = false }: {
  finding: Finding; inline?: boolean; onDecisionSaved?: () => void; parentAdvisory?: ParentAdvisory;
  readOnly?: boolean; guidanceOnly?: boolean;
}) {
  const sharedRevision = inline && Boolean(parentAdvisory?.revision_sha256) &&
    parentAdvisory?.revision_sha256 === finding.latest_revision_sha256;
  const parentDescriptions = parentAdvisory?.descriptions ?? [];
  const parentFallback = parentDescriptions.length ? null : parentAdvisory?.advisory_description;
  const distinctDescriptions = (finding.source_descriptions ?? []).filter((item) =>
    !sharedRevision || !(parentDescriptions.some((parent) => parent.cve === item.cve && parent.text === item.text)
      || parentFallback === item.text));
  const distinctFallback = !finding.source_descriptions?.length && finding.advisory_description &&
    (!sharedRevision || !(parentDescriptions.some((parent) => parent.text === finding.advisory_description?.text)
      || parentFallback === finding.advisory_description.text)) ? finding.advisory_description : null;
  const findingSource = sourceLink(finding.source_url);
  const sharedSource = sharedRevision && findingSource !== null &&
    [parentAdvisory?.source_url, parentAdvisory?.source_export_url].some((url) => url && sourceLink(url) === findingSource);
  const evidence = <><dl className="evidence">
        <dt>Recorded vendor / product</dt><dd><code>{finding.vendor}</code> / <code>{finding.product}</code></dd>
        <dt>Recorded software version</dt><dd><code>{finding.version}</code></dd>
        <dt>{finding.evaluation_stale ? "Previous match reason" : "Recorded match reason"}</dt><dd>{finding.reason}</dd>
        <dt>Revision SHA-256</dt><dd><code>{finding.latest_revision_sha256}</code></dd>
        <dt>Rule pointers</dt><dd>{finding.evidence_pointers.length ? finding.evidence_pointers.map((pointer) =>
          <code className="pointer" key={pointer}>{pointer}</code>) : "No parsed rule"}</dd>
        {(finding.matched_cvss_scores?.length ?? 0) > 0 && <><dt>Vendor score pointers</dt><dd>
          {finding.matched_cvss_scores?.map((score) =>
            <code className="pointer" key={score.source_pointer}>{score.source_pointer}</code>)}
        </dd></>}
        <dt>Recorded exposure status</dt><dd>{finding.exposure_state}</dd>
        <dt>Evaluated</dt><dd>{formatTime(finding.evaluated_at)} (Stockholm)</dd>
        <dt>Evaluation state</dt><dd>{finding.evaluation_stale
          ? `${recheckText(finding)} Prior result was ${finding.match_state}.`
          : "Matches evaluated inventory"}</dd>
        <dt>Vendor source</dt><dd>{(sharedSource || (guidanceOnly && finding.vendor !== "fortinet" && findingSource)) ? "See source links above" : findingSource
          ? <a href={findingSource} target="_blank" rel="noopener noreferrer">Open official CSAF export</a>
          : "Source URL unavailable"}</dd>
      </dl>
      {!guidanceOnly && inline && finding.vendor === "fortinet" && (distinctDescriptions.length > 0 || distinctFallback) &&
        <div className="device-source-evidence">
          <h4>Additional source description</h4>
          <AdvisoryDescription advisoryId={finding.vendor_advisory_id} description={distinctFallback}
            sourceDescriptions={distinctDescriptions} matched={finding.match_state === "AFFECTED"} />
        </div>}
      </>;

  return <>
    {guidanceOnly && (finding.vendor === "fortinet" ? <AdvisoryDescription
      advisoryId={finding.vendor_advisory_id} description={distinctFallback}
      sourceDescriptions={distinctDescriptions} matched={finding.match_state === "AFFECTED"} />
      : findingSource && <p><a href={findingSource} target="_blank" rel="noopener noreferrer">
        Open official CSAF export</a></p>)}
    {(finding.matched_cves?.length ?? 0) > 0 &&
      ((inline && !guidanceOnly) || !(finding.vendor === "fortinet" && (finding.source_descriptions?.length ?? 0) > 0)) &&
      <p className="matched-cves">
      {finding.evaluation_stale ? "Previously matched source CVE: " : "Matched source CVE: "}
      {finding.matched_cves?.join(", ")}</p>}
    {(finding.matched_kev?.length ?? 0) > 0 && <p className="matched-kev">
      {finding.evaluation_stale ? "Previous match in CISA Known Exploited Vulnerabilities: "
        : "CISA Known Exploited Vulnerabilities: "}
      {finding.matched_kev?.map((entry) => entry.cve).join(", ")}
      {finding.matched_kev?.[0]?.source_url ===
        "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"
        && <>, <a href={finding.matched_kev[0].source_url} target="_blank"
          rel="noopener noreferrer">Official CISA catalog</a></>}
    </p>}
    <AdvisoryRevision vendor={finding.vendor} advisoryId={finding.vendor_advisory_id}
      revisionSha256={finding.latest_revision_sha256}
      evidencePointers={finding.evidence_pointers} matchState={finding.match_state}
      matchedCves={finding.matched_cves} inline={inline}
      technicalEvidence={evidence} showFullGuidance={readOnly}
      sharedRevision={sharedRevision} presentation={guidanceOnly ? "device-evidence" : undefined}
      includeMatchedRemediation={guidanceOnly && !finding.evaluation_stale}
      afterGuidance={!readOnly && !finding.retired_at ? <WorkflowPanel finding={finding} onSaved={onDecisionSaved} /> : undefined} />
  </>;
}

export function FindingGuidance({ finding }: { finding: Finding }) {
  return <div className="finding-guidance-content">
    <FindingSource finding={finding} inline readOnly guidanceOnly />
  </div>;
}

export default function FindingCard({ finding, hidden = false, inline = false, deviceScoped = false, onDecisionSaved, parentAdvisory, readOnly = false, historyBody = false }: {
  finding: Finding; hidden?: boolean; inline?: boolean; deviceScoped?: boolean; onDecisionSaved?: () => void;
  parentAdvisory?: ParentAdvisory; readOnly?: boolean; historyBody?: boolean;
}) {
  return <article className={`finding${inline ? " inline-finding" : ""}`} hidden={hidden}>
    {inline && <div className="device-finding-context">
      <h4 className="inline-finding-title">Details for {finding.hostname}</h4>
    </div>}
    {!inline && !historyBody && <div className="finding-main">
      {!deviceScoped && <div>
        <h3>{finding.hostname}</h3>
        <p><SoftwareIdentity vendor={finding.vendor} product={finding.product} version={finding.version} /></p>
      </div>}
      <div className="finding-advisory">
        {deviceScoped ? <h3 className="advisory-id">{finding.vendor_advisory_id}</h3>
          : <div className="advisory-id">{finding.vendor_advisory_id}</div>}
        {finding.advisory_title && <p className="advisory-title">{finding.advisory_title}</p>}
        {deviceScoped && <p><SoftwareIdentity vendor={finding.vendor} product={finding.product} version={finding.version} /></p>}
      </div>
    </div>}
    {!inline && !historyBody && !finding.evaluation_stale && finding.match_state === "AFFECTED" &&
      <SeverityBadge severity={highestSeverity(finding.matched_cvss_scores)} />}
    {finding.customer_name && !inline && <p className="finding-responsible-team">Customer: {finding.customer_name}</p>}
    <p className="finding-responsible-team">Responsible team: {finding.responsible_team ?? "Unassigned"}</p>
    {(finding.matched_impacts?.length ?? 0) > 0 && <p><strong>Vendor impact:</strong>{" "}
          {finding.matched_impacts?.join("; ")}</p>}
    {finding.retired_at && <p>Retired asset. Historical assessment, not an active finding.</p>}
    <FindingAssessment finding={finding} />
    {!inline && !historyBody && <p className="finding-decision">Decision: <WorkflowStatus state={finding.workflow_state} /></p>}
    {!inline && finding.vendor === "fortinet" && <AdvisoryDescription
      advisoryId={finding.vendor_advisory_id}
      description={finding.advisory_description}
      sourceDescriptions={finding.source_descriptions} matched={finding.match_state === "AFFECTED"} />}
    <FindingSource finding={finding} inline={inline} onDecisionSaved={onDecisionSaved}
      parentAdvisory={parentAdvisory} readOnly={readOnly} />
  </article>;
}

export function AssessmentHistoryRecord({ finding, onDecisionSaved }: {
  finding: Finding; onDecisionSaved: () => void;
}) {
  const vendorLink = sourceLink(finding.source_url);
  return <DiagnosticDetails className="assessment-history-record" label={<>
    <span className="assessment-history-identity">
      <strong>{finding.advisory_title ?? finding.vendor_advisory_id}</strong>
      {finding.advisory_title && <span>{finding.vendor_advisory_id}</span>}
    </span>
    <span>{!finding.evaluation_stale && finding.match_state === "AFFECTED"
      ? <SeverityBadge severity={highestSeverity(finding.matched_cvss_scores)} /> : "—"}</span>
    <span><span className="assessment-history-label">Software applicability</span>{applicabilityLabel(finding)}</span>
    <span><span className="assessment-history-label">Configuration exposure</span>{exposureSummary(finding)[0]}</span>
    <span><span className="assessment-history-label">Decision</span><WorkflowStatus state={finding.workflow_state} /></span>
  </>}>
    <div className="assessment-history-content">
      {vendorLink && <p><a href={vendorLink} target="_blank" rel="noopener noreferrer">Open vendor advisory source</a></p>}
      <FindingCard finding={finding} historyBody onDecisionSaved={onDecisionSaved} />
    </div>
  </DiagnosticDetails>;
}
