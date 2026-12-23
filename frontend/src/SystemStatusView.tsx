import { formatTime } from "./displayTime";
import DiagnosticDetails from "./DiagnosticDetails";
import NotificationView from "./NotificationView";
import StatusRow from "./StatusRow";

type FortinetHistoryRun = {
  status: "COMPLETE" | "PARTIAL" | "FAILED" | "PENDING";
  catalog_total: number | null;
  products: string[];
  checked: number;
  confirmed: number;
  gaps: number;
  failed: number;
  finished: boolean;
  recorded_at: string;
};

export type Context = {
  technician_workqueue?: boolean;
  approved_workqueue?: boolean;
  tenant_id?: string;
  name: string;
  can_assign_team?: boolean;
  can_remove_inventory?: boolean;
  can_create_site?: boolean;
  can_manage_sites?: boolean;
  coverage: string;
  applicability_limit: string;
  last_complete_sync?: string | null;
  fortinet_history?: { latest: FortinetHistoryRun; last_finished: FortinetHistoryRun | null } | null;
  advisory_description_coverage?: { available: number; total: number };
  fortinet_scope_review?: { total: number; items: { advisory_id: string; reason: string }[] };
  source_health?: SourceRun | null;
  source_health_by_vendor?: Partial<Record<"fortinet" | "cisco", {
    latest_run: SourceRun | null; last_complete_sync: string | null;
  }>>;
};

type SourceRun = {
  status: string;
  discovered: number;
  attempted: number;
  imported: number;
  failure_count: number;
  pending_count?: number | null;
  completed_at: string;
};



function FortinetHistoryCoverage({ history }: { history: Context["fortinet_history"] }) {
  if (!history) return <StatusRow label="Fortinet historical catalog" value="Not checked" tone="warning" />;
  const { latest, last_finished: previous } = history;
  const total = latest.catalog_total;
  const value = total === null ? latest.status === "FAILED" ? "Discovery failed" : "Discovery in progress"
    : `${latest.confirmed} of ${total} usable exports`;
  const tone = latest.status === "FAILED" ? "error" : latest.status !== "COMPLETE" ||
    latest.gaps > 0 || latest.failed > 0 || total === null || latest.confirmed < total ? "warning" : "neutral";
  return <StatusRow label="Fortinet historical catalog" value={value} tone={tone}>
    {total !== null && <span>Default filter: {latest.products.length} products.</span>}
    {latest.gaps > 0 && <span>{latest.gaps} {latest.gaps === 1 ? "advisory needs" : "advisories need"} source review.</span>}
    {latest.failed > 0 && <span>{latest.failed} source {latest.failed === 1 ? "check" : "checks"} failed.</span>}
    {latest.finished ? <span>Sweep finished {formatTime(latest.recorded_at)} (Stockholm).</span>
      : previous && <span>Previous sweep: {previous.confirmed}/{previous.catalog_total ?? "unknown"} with usable exports, {formatTime(previous.recorded_at)} (Stockholm).</span>}
  </StatusRow>;
}

// Informational age notice, not a feed schedule or an operational alarm.
const AGE_NOTICE_MS = 24 * 60 * 60 * 1000;

type VendorStatus = { latest_run: SourceRun | null; last_complete_sync: string | null };

function currentStatus(context: Context | null, vendor: "fortinet" | "cisco"): VendorStatus {
  return context?.source_health_by_vendor?.[vendor] ?? {
    latest_run: vendor === "fortinet" ? context?.source_health ?? null : null,
    last_complete_sync: vendor === "fortinet" ? context?.last_complete_sync ?? null : null,
  };
}

function timestamp(value: string | null | undefined): string | null {
  return value && Number.isFinite(Date.parse(value)) ? formatTime(value) : null;
}

function sourceIsOld(value: string | null, now: number): boolean {
  return value !== null && now - Date.parse(value) > AGE_NOTICE_MS;
}

function runLabel(run: SourceRun | null, vendor: "fortinet" | "cisco"): string {
  if (!run) return "Not recorded";
  if (run.status === "FAILED") return "Failed";
  if (run.status === "PARTIAL" || run.failure_count > 0) return "Partial";
  if (run.status === "PENDING" || (run.pending_count ?? 0) > 0) return "Pending";
  if (run.status !== "COMPLETE") return "Unknown";
  if (vendor === "fortinet" && (run.discovered === 0 || run.attempted < run.discovered ||
      run.imported < run.attempted)) return "Limited";
  return "Complete";
}

export function sourceAttentionNeeded(context: Context | null, now: number): boolean {
  return (["fortinet", "cisco"] as const).some((vendor) => {
    const status = currentStatus(context, vendor);
    return !timestamp(status.last_complete_sync) || sourceIsOld(status.last_complete_sync, now) ||
      runLabel(status.latest_run, vendor) !== "Complete";
  });
}

function FeedStatus({ title, vendor, status, now }: {
  title: string; vendor: "fortinet" | "cisco"; status: VendorStatus; now: number;
}) {
  const { latest_run: run, last_complete_sync: complete } = status;
  const lastSuccess = timestamp(complete);
  const lastAttempt = timestamp(run?.completed_at);
  const label = runLabel(run, vendor);
  const old = sourceIsOld(complete, now);
  return <section className="system-feed" aria-labelledby={vendor + "-source-title"}>
    <h3 id={vendor + "-source-title"}>{title}</h3>
    <dl className="source-status-list">
      <StatusRow label="Last successful sync" value={lastSuccess ?? "No complete sync"}
        tone={!lastSuccess || old ? "warning" : "neutral"}>
        {old && <span>Last successful sync was over 24 hours ago.</span>}
      </StatusRow>
      <StatusRow label="Latest attempt" value={label}
        tone={label === "Failed" ? "error" : label !== "Complete" || !lastAttempt ? "warning" : "neutral"}>
        <span>{lastAttempt ?? "No attempt time recorded"}</span>
        {run && (run.failure_count > 0 || (run.pending_count ?? 0) > 0) &&
          <span>{run.failure_count} failed{typeof run.pending_count === "number" ? ` · ${run.pending_count} pending` : ""}.</span>}
      </StatusRow>
    </dl>
  </section>;
}

export default function SystemStatusView({ context, checkedAt }: { context: Context | null; checkedAt: number }) {
  const descriptionCoverage = context?.advisory_description_coverage;

  return <section className="system-status-page" aria-labelledby="system-status-title">
    <div className="page-heading"><h1 id="system-status-title">System status</h1></div>
    <section aria-labelledby="source-status-title">
      <h2 id="source-status-title">Source status</h2>
      <p className="system-status-note">Advisory feeds are shared across sites. Times are shown in Stockholm time.</p>
      <div className="system-feed-grid">
        <FeedStatus title="Fortinet current feed" vendor="fortinet" now={checkedAt}
          status={currentStatus(context, "fortinet")} />
        <FeedStatus title="Cisco incremental feed" vendor="cisco" now={checkedAt}
          status={currentStatus(context, "cisco")} />
      </div>
      <DiagnosticDetails className="system-coverage" label="Coverage details">
        <dl className="source-status-list" aria-label="Advisory coverage details">
          <FortinetHistoryCoverage history={context?.fortinet_history} />
          {context?.fortinet_scope_review && <StatusRow label="Fortinet source review"
            value={context.fortinet_scope_review.total === 1 ? "1 advisory"
              : `${context.fortinet_scope_review.total} advisories`}
            tone={context.fortinet_scope_review.total ? "warning" : "neutral"}>
            <span>Product scope is incomplete. Unknown source scope is not a device safety decision.</span>
            {!!context.fortinet_scope_review.items.length && <DiagnosticDetails label={`Review advisories (${context.fortinet_scope_review.items.length} of ${context.fortinet_scope_review.total})`}>
              <ul className="source-review-links">{context.fortinet_scope_review.items.map(({ advisory_id: id, reason }) => <li key={id}>
              <a href={`https://fortiguard.fortinet.com/psirt/${encodeURIComponent(id)}`}
                target="_blank" rel="noreferrer">{id}</a>
              {" · "}{reason === "NO_PRODUCT_EVIDENCE" ? "No usable product status"
                : reason === "PRODUCT_SCOPE_INCOMPLETE" ? "Incomplete product scope" : "Source needs review"}
            </li>)}</ul>
            </DiagnosticDetails>}
          </StatusRow>}
          <StatusRow label="Cisco advisory coverage" value="Limited" tone="warning">
            <span>Bounded IOS XE coverage and reviewed ASA/FTD advisories when imported.</span>
          </StatusRow>
          {descriptionCoverage && <StatusRow label="Fortinet PSIRT descriptions"
            value={`${descriptionCoverage.available} of ${descriptionCoverage.total} available`}
            tone={descriptionCoverage.available < descriptionCoverage.total ? "warning" : "neutral"}>
            <span>Archived PSIRT page summaries for latest imported Fortinet advisories. Missing descriptions remain unavailable in their cards.</span>
          </StatusRow>}
        </dl>
      </DiagnosticDetails>
    </section>
    {context && <NotificationView workspaceName={context.name} />}
  </section>;
}
