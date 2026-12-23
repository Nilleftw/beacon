import { openFromRow, RowNavigation } from "./RowOpening";
import { useEffect, useState, type ReactNode } from "react";
import ColumnFilters, { FilterableLabel, type FilterField, type FilterOption } from "./ColumnFilters";
import { siteDirectorySearch, type SiteOption } from "./siteDirectory";
import QueueNotice from "./QueueNotice";
import QueuePager, { DEFAULT_PAGE_SIZE, resultCount } from "./QueuePager";
import QueueSearch from "./QueueSearch";
import { formatTime } from "./displayTime";
import { appendTeamScope } from "./teamScope";
import { workspaceFetch } from "./workspace";

export type ReviewItem = { asset_id: string; hostname: string; site_id: string; site_name: string; vendor: string; advisory_id: string;
  product: string; version: string; evidence: string | null; next_step?: string; outcome: string;
  customer: string | null; team: string | null; date: string; expires_at?: string | null; ticket?: string | null };
type Result = { items: ReviewItem[]; total: number; source_gap_advisories: number; customers: string[];
  customers_truncated: boolean };

export const reviewOutcomes: Record<string, string> = {
  VERIFIED_FIXED: "Verified fixed",
  RESOLVED: "Resolution recorded",
  ACCEPTED_RISK: "Risk accepted",
  NOT_APPLICABLE: "Not applicable",
};

export default function TechnicianReview({ queue, siteId, team, siteControl, teamControl, assetId, customer, onCustomer, sites = [], tableSites = [], onTableSites, refresh,
  onAsset, onFinding, onSystem }: {
  queue: "verification" | "handled"; siteId: string; team: string; siteControl?: ReactNode;
  teamControl?: ReactNode; assetId?: string; onFinding?: (row: ReviewItem) => void;
  customer: string; onCustomer: (value: string) => void; refresh: number;
  sites?: SiteOption[]; tableSites?: FilterOption[]; onTableSites?: (value: FilterOption[]) => void;
  onAsset?: (id: string) => void; onSystem: () => void;
}) {
  const [size, setSize] = useState(DEFAULT_PAGE_SIZE);
  const [offset, setOffset] = useState(0);
  const [input, setInput] = useState("");
  const [search, setSearch] = useState("");
  const [data, setData] = useState<Result | null>(null);
  const [settled, setSettled] = useState("");
  const [error, setError] = useState(false);
  const [retry, setRetry] = useState(0);
  useEffect(() => {
    const timer = window.setTimeout(() => { setSearch(input.trim()); setOffset(0); }, 250);
    return () => clearTimeout(timer);
  }, [input]);

  const params = new URLSearchParams({ queue, limit: String(size), offset: String(offset) });
  appendTeamScope(params, team);
  if (siteId) params.set("site_id", siteId);
  else for (const value of tableSites.map(option => option.value).sort()) params.append("site_ids", value);
  if (assetId) params.set("asset_id", assetId);
  if (search) params.set("search", search);
  if (customer) params.set("customer", customer);
  const path = "/api/findings/technician-items?" + params.toString();
  useEffect(() => {
    const controller = new AbortController();
    workspaceFetch(path, { credentials: "same-origin", signal: controller.signal }).then((response) => {
      if (!response.ok) throw new Error();
      return response.json() as Promise<Result>;
    }).then((result) => {
      if (!controller.signal.aborted) { setData(result); setSettled(path); setError(false); }
    }).catch(() => {
      if (!controller.signal.aborted) { setError(true); setSettled(path); }
    });
    return () => controller.abort();
  }, [path, retry, refresh]);

  const current = settled === path && !error ? data : null;
  const deviceFields: FilterField[] = [
    ...(!siteId && !assetId && onTableSites ? [{
      key: "site", label: "Site", values: tableSites, search: siteDirectorySearch.find,
      options: sites.map(site => ({ value: site.id, label: site.name })),
      apply(values: FilterOption[]) { setOffset(0); onTableSites(values); },
    }] : []),
    ...(!assetId ? [{
      key: "customer", label: "Customer", mode: "single" as const,
      values: customer ? [{ value: customer, label: customer }] : [],
      options: (data?.customers ?? []).map(value => ({ value, label: value })),
      apply(values: FilterOption[]) { setOffset(0); onCustomer(values[0]?.value ?? ""); },
    }] : []),
  ];
  const verify = queue === "verification";
  return <div className="workqueue-surface">
    <div className="workqueue-toolbar operational-action-toolbar" role="group" aria-label="Findings controls">
      <QueueSearch label={verify ? "Search verification" : "Search handled findings"} placeholder="Hostname, advisory or customer"
        maxLength={120} value={input} onValueChange={setInput} />
      {teamControl}
      {siteId && siteControl}
      {deviceFields.length > 0 && <ColumnFilters label="Findings" compact fields={deviceFields} />}
    </div>
    {settled !== path && <QueueNotice state="loading">Loading work items…</QueueNotice>}
    {settled === path && error && <QueueNotice state="error" onRetry={() => setRetry((value) => value + 1)}>
      Work items could not be loaded.
    </QueueNotice>}
    {current && <>
      {current.customers_truncated && <p className="overview-note">The selector lists the first 100 customer labels. Search can find the others.</p>}
      {verify && !!current.source_gap_advisories && <p className="overview-note">
        {current.source_gap_advisories} advisories have shared vendor evidence gaps. Unknown does not mean cleared.{" "}
        <button type="button" className="source-status-link" onClick={onSystem}>View System status</button>
      </p>}
      {!current.items.length && <QueueNotice state="empty">{verify
        ? "No device checks match this scope. This is not a safety clearance." : "No handled findings match this scope."}</QueueNotice>}
      </>}
      <div className="table-scroll overview-table text-queue-table technician-review-table"><table aria-label={verify ? "Needs verification" : "Handled findings"}>
          <thead><tr><th scope="col">Finding</th><th scope="col"><FilterableLabel label="Device" fields={deviceFields} /></th><th scope="col">{verify ? "Missing evidence" : "Outcome"}</th>
            <th scope="col">{verify ? "Next step" : "Evidence or reason"}</th><th scope="col">{verify ? "Recorded" : "Decision"}</th></tr></thead>
          <tbody>{current?.items.map((row) => <tr key={row.asset_id + ":" + row.vendor + ":" + row.advisory_id}
            className="workqueue-clickable-row workqueue-navigation-row" onClick={(event) => openFromRow(event, () => onFinding ? onFinding(row) : onAsset?.(row.asset_id))}>
            <th scope="row"><button type="button" className="device-identity workqueue-device row-identity"
              data-finding-return={[row.asset_id, row.vendor, row.advisory_id].join(":")} onClick={() => onFinding ? onFinding(row) : onAsset?.(row.asset_id)}>
              <RowNavigation /><span className="visually-hidden">Open finding details: </span><span>{row.advisory_id}</span><span className="workqueue-device-context">{row.product}</span>
            </button></th>
            <td data-label="Device"><div className="workqueue-stack">{row.hostname}
              <span className="severity-source">{row.site_name} · {row.version}</span></div></td>
            <td data-label={verify ? "Missing evidence" : "Outcome"}><div className="workqueue-stack">
              {verify ? row.evidence : reviewOutcomes[row.outcome] ?? "Decision unavailable"}
              {!verify && row.expires_at && <span className="severity-source">Expires {formatTime(row.expires_at)}</span>}
            </div></td>
            <td data-label={verify ? "Next step" : "Evidence or reason"}><div className="workqueue-stack">
              {verify ? row.next_step : row.evidence}
              {!verify && row.ticket && <span className="severity-source">{row.ticket}</span>}
            </div></td>
            <td data-label={verify ? "Recorded" : "Decision"}><div className="workqueue-stack">{formatTime(row.date)}
              <span className="severity-source">{row.team ?? "Unassigned"}</span></div></td>
          </tr>)}</tbody>
        </table></div>
    {current && <>
      <QueuePager label="Technician work pagination"
        count={resultCount(current.total, offset, current.items.length, "finding", "findings", size)}
        page={Math.floor(offset / size) + 1} lastPage={Math.min(Math.floor(10_000 / size) + 1, Math.ceil(current.total / size))}
        pageSize={size} onPageSize={(value) => { setOffset(0); setSize(value); }}
        onPage={(value) => setOffset((value - 1) * size)}
        singlePage={offset === 0 && current.total <= size} previousDisabled={offset === 0}
        nextDisabled={offset + size >= current.total || offset + size > 10000}
        onPrevious={() => setOffset(Math.max(0, offset - size))} onNext={() => setOffset(offset + size)} />
    </>}
  </div>;
}
