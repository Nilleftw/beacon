import { ExpandableRecord } from "./RowOpening";
import QueueNotice from "./QueueNotice";
import QueueFilterSummary from "./QueueFilterSummary";
import { formatTime } from "./displayTime";
import { useEffect, useState } from "react";
import QueuePager from "./QueuePager";
import QueueSearch from "./QueueSearch";
import ColumnFilters, { FilterableLabel, type FilterField, type FilterOption } from "./ColumnFilters";
import { useHistoryPage } from "./useHistoryPage";


const eventLabels: Record<string, string> = {
  NEW_AFFECTED: "New affected finding",
  REOPENED_AFFECTED: "Affected finding reopened",
  SEVERITY_ESCALATED: "Vendor severity increased",
  VENDOR_GUIDANCE_CHANGED: "Vendor guidance changed",
};

const statusLabels: Record<string, string> = {
  PENDING: "Pending delivery", RUNNING: "Sending", DELIVERED: "Delivered", FAILED: "Failed",
};

type Notification = {
  id: string;
  asset_id: string;
  asset_hostname?: string | null;
  vendor_advisory_id: string;
  event_type: string;
  status: string;
  attempts: number;
  last_error_type: string | null;
  created_at: string;
};

export default function NotificationView({ workspaceName }: { workspaceName: string }) {
  const [input, setInput] = useState("");
  const [search, setSearch] = useState("");
  const [statusFilter, setStatusFilter] = useState<FilterOption[]>([]);
  useEffect(() => {
    const timer = window.setTimeout(() => setSearch(input.trim()), 250);
    return () => window.clearTimeout(timer);
  }, [input]);
  const filters = new URLSearchParams();
  if (search) filters.set("search", search);
  for (const value of statusFilter.map(option => option.value).sort()) filters.append("statuses", value);
  const { items, loading, error, stale, next, page, onPrevious, onNext, resetPages, pageSize, setPageSize } =
    useHistoryPage<Notification>("/api/notifications", filters.toString(), {
      forbidden: "Notification status requires analyst access.",
      unavailable: "Notification status could not be loaded. Retrying when idle.",
    });
  const statusField: FilterField = {
    key: "status", label: "Delivery status", values: statusFilter,
    options: Object.entries(statusLabels).map(([value, label]) => ({ value, label })),
    apply(values) { resetPages(); setStatusFilter(values); },
  };
  const count = `Page ${page + 1}`;

  return <section className="workspace-list-page" aria-labelledby="notifications-title">
    <h2 id="notifications-title">Notification delivery</h2>
    <p className="system-status-note">Delivery records for {workspaceName}. Feed health is shown above.</p>
    <div className="workqueue-surface workspace-list-surface">
    <div className="workqueue-toolbar operational-action-toolbar notification-toolbar" role="group" aria-label="Notification filters">
      <QueueSearch label="Search notification history" placeholder="Device or advisory" maxLength={253} value={input} onValueChange={(value) => { resetPages(); setInput(value); }} />
      <ColumnFilters label="Notification delivery" compact fields={[statusField]} />
    </div>
    <QueueFilterSummary filters={statusFilter.map(item => item.label)}
      onClear={() => statusField.apply([])} />
    {loading && <QueueNotice state="loading">Loading notification delivery…</QueueNotice>}
    {!loading && error && <QueueNotice state="error">{error}</QueueNotice>}
    {stale && !error && <QueueNotice state="stale">Automatic update failed. Delivery records may be stale.</QueueNotice>}
    {!loading && !error && items.length === 0 && <QueueNotice state="empty">{search || statusFilter.length
      ? "No delivery records match these filters." : "No notification deliveries recorded in this workspace."}</QueueNotice>}
    <div className="table-scroll notification-table"><table aria-busy={loading}>
      <thead><tr><th scope="col" className="notification-device-column">Device</th><th scope="col" className="notification-advisory-column">Advisory</th><th scope="col">Event</th><th scope="col"><FilterableLabel label="Status" fields={[statusField]} /></th>
        <th scope="col">Created (Stockholm)</th></tr></thead>
      <tbody>{!loading && !error && items.map((item) => <ExpandableRecord key={item.id} columns={5}
        label={item.asset_hostname ?? "Unavailable"} renderCells={control => <>
        <th scope="row">{control}</th>
        <td data-label="Advisory">{item.vendor_advisory_id}</td>
        <td data-label="Event">{eventLabels[item.event_type] ?? item.event_type.replaceAll("_", " ").toLowerCase()}</td>
        <td data-label="Status" className={item.status === "FAILED" ? "status-error" : item.status === "DELIVERED" ? "status-success" : undefined}>{statusLabels[item.status] ?? item.status}</td>
        <td data-label="Created"><time dateTime={item.created_at}>{formatTime(item.created_at)}</time></td>
        </>}>
        <dl className="record-facts" aria-label="Delivery diagnostics">
          <div><dt>Attempts</dt><dd>{item.attempts}</dd></div>
          <div><dt>Last error</dt><dd>{item.last_error_type ?? "None recorded"}</dd></div>
        </dl>
      </ExpandableRecord>)}</tbody>
    </table></div>
    <QueuePager label="Notification pagination" count={loading ? "Loading page…" : error ? `Page ${page + 1}` : count}
      previousDisabled={loading || page === 0} nextDisabled={loading || !!error || !next}
      pageSize={pageSize} onPageSize={setPageSize} singlePage={!loading && page === 0 && !next}
      onPrevious={onPrevious} onNext={onNext} />
    </div>
  </section>;
}
