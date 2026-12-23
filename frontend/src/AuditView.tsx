import { ExpandableRecord } from "./RowOpening";
import QueueNotice from "./QueueNotice";
import QueueFilterSummary from "./QueueFilterSummary";
import { formatTime, defaultAuditDates } from "./displayTime";
import { useState } from "react";
import { useHistoryPage } from "./useHistoryPage";
import QueuePager from "./QueuePager";
import ColumnFilters, { FilterableLabel, type FilterField, type FilterOption } from "./ColumnFilters";

type AuditEvent = {
  id: string;
  actor_id: string;
  action: string;
  object_id: string;
  created_at: string;
};


const actionLabels: Record<string, string> = {
  SITE_CREATED: "Site created", SITE_RENAMED: "Site renamed",
  SITE_RETIRED: "Site retired", SITE_RESTORED: "Site restored", ASSET_CREATED: "Asset created",
  SITE_REMOVED: "Site permanently removed", ASSET_REMOVED: "Asset permanently removed",
  ASSET_RETIRED: "Asset retired", ASSET_RESTORED: "Asset restored",
  ASSET_IDENTITY_CHANGED: "Asset identity changed",
  ASSET_VERSION_CHANGED: "Asset version changed", WORKFLOW_CHANGED: "Decision changed",
  ASSET_SOFTWARE_CORRECTED: "Asset software fields corrected",
  ASSET_CUSTOMER_CHANGED: "Asset customer changed",
  ASSET_TEAM_CHANGED: "Asset responsible team changed",
  LOGIN_SUCCEEDED: "Signed in", LOGOUT_SUCCEEDED: "Signed out",
  FINDINGS_EXPORTED: "Findings exported", NOTIFICATION_DELIVERED: "Notification delivered",
  NOTIFICATION_FAILED: "Notification failed",
};

export default function AuditView() {
  const [actions, setActions] = useState<FilterOption[]>([]);
  const [{ from, to }, setDates] = useState(defaultAuditDates);
  const setFrom = (value: string) => setDates(current => ({ ...current, from: value }));
  const setTo = (value: string) => setDates(current => ({ ...current, to: value }));
  const [retry, setRetry] = useState(0);
  const valid = !from || !to || from <= to;
  const params = new URLSearchParams();
  for (const value of actions.map(option => option.value).sort()) params.append("actions", value);
  if (from) params.set("date_from", from);
  if (to) params.set("date_to", to);
  const { items: events, page, loading, error, stale, next, onPrevious, onNext, resetPages, pageSize, setPageSize } =
    useHistoryPage<AuditEvent>("/api/audit", params.toString(), {
      forbidden: "Audit history requires an analyst grant.",
      unavailable: "Audit history could not be loaded.",
    }, valid, retry);

  const eventField: FilterField = {
    key: "event", label: "Audit event", values: actions,
    options: Object.entries(actionLabels).map(([value, label]) => ({ value, label })),
    apply(values) { resetPages(); setActions(values); },
  };
  const dateFields: FilterField[] = [
    { key: "from", label: "From date (Stockholm)", mode: "date", values: from ? [{ value: from, label: from }] : [],
      apply(values) { resetPages(); setFrom(values[0]?.value ?? ""); } },
    { key: "to", label: "To date (Stockholm)", mode: "date", values: to ? [{ value: to, label: to }] : [],
      apply(values) { resetPages(); setTo(values[0]?.value ?? ""); } },
  ];
  return <section className="workspace-list-page" aria-labelledby="audit-title">
    <div className="page-heading"><h1 id="audit-title">Audit history</h1></div>
    <p className="system-status-note">Audit events for this workspace, across all sites.</p>
    <div className="workqueue-surface workspace-list-surface">
    <div className="workqueue-toolbar audit-toolbar column-filter-only-toolbar" role="group" aria-label="Audit filters (Stockholm dates)">
      <ColumnFilters label="Audit" compact fields={[...dateFields, eventField]} />
    </div>
    <QueueFilterSummary filters={actions.map(item => item.label)}
      onClear={() => { eventField.apply([]); }} />
    {!valid && <QueueNotice state="error">The start date must be on or before the end date.</QueueNotice>}
    {loading && <QueueNotice state="loading">Loading audit history…</QueueNotice>}
    {error && <QueueNotice state="error" onRetry={() => setRetry((value) => value + 1)}>{error}</QueueNotice>}
    {stale && <QueueNotice state="stale">Automatic update failed. Audit history may be stale.</QueueNotice>}
    {valid && !loading && !error && !events.length && <QueueNotice state="empty">{actions.length || from || to
      ? "No audit events match these filters." : "No audit events recorded in this workspace."}</QueueNotice>}
    <div className="table-scroll audit-table"><table aria-busy={loading}>
      <thead><tr><th scope="col"><FilterableLabel label="Time (Europe/Stockholm)" filterLabel="Date range" fields={dateFields} /></th><th scope="col"><FilterableLabel label="Event" fields={[eventField]} /></th>
        </tr></thead>
      <tbody>{valid && !error && events.map((entry) => <ExpandableRecord key={entry.id} columns={2}
        label={actionLabels[entry.action] ?? entry.action.replaceAll("_", " ").toLowerCase()}
        renderCells={control => <>
          <td data-label="Time"><time dateTime={entry.created_at}>{formatTime(entry.created_at, true)}</time></td>
          <td data-label="Event">{control}</td>
        </>}>
        <dl className="record-facts" aria-label="Identifiers">
          <div><dt>Object ID</dt><dd><code>{entry.object_id}</code></dd></div>
          <div><dt>Actor ID</dt><dd><code>{entry.actor_id}</code></dd></div>
        </dl>
      </ExpandableRecord>)}</tbody>
    </table></div>
    {valid && !error && <QueuePager label="Audit pagination" count={`Page ${page + 1}`}
      previousDisabled={loading || page === 0} nextDisabled={loading || !next}
      pageSize={pageSize} onPageSize={setPageSize} singlePage={!loading && page === 0 && !next}
      onPrevious={onPrevious} onNext={onNext} />}
    </div>
  </section>;
}
