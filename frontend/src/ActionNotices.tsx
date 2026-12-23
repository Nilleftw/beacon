import { openFromRow, RowChevron } from "./RowOpening";
import DiagnosticDetails from "./DiagnosticDetails";
import { useEffect, useState } from "react";
import { formatTime } from "./displayTime";
import { appendTeamScope } from "./teamScope";
import { workspaceFetch } from "./workspace";

type Notice = {
  created_at: string; vendor: string; advisory_id: string; type: string;
  team: string | null; customer: string | null;
  assets: { hostname: string; site: string }[]; asset_count: number; site_count: number; kev: boolean;
};

const labels: Record<string, string> = {
  NEW_AFFECTED: "New priority impact",
  REOPENED_AFFECTED: "Priority impact reopened",
  SEVERITY_ESCALATED: "Priority increased",
  RISK_EXPIRED: "Risk acceptance expired",
};

export default function ActionNotices({ siteId, team, customer, refresh }: {
  siteId: string; team: string; customer: string; refresh: number;
}) {
  const [opened, setOpened] = useState(false);
  const [result, setResult] = useState<{ items: Notice[]; truncated: boolean } | null>(null);
  const [settled, setSettled] = useState("");
  const [error, setError] = useState(false);
  const params = new URLSearchParams();
  if (siteId) params.set("site_id", siteId);
  if (customer) params.set("customer", customer);
  appendTeamScope(params, team);
  const path = "/api/findings/action-notices?" + params.toString();
  useEffect(() => {
    if (!opened) return;
    const controller = new AbortController();
    workspaceFetch(path, { credentials: "same-origin", signal: controller.signal }).then((response) => {
      if (!response.ok) throw new Error();
      return response.json() as Promise<{ items: Notice[]; truncated: boolean }>;
    }).then((data) => {
      if (!controller.signal.aborted) { setResult(data); setSettled(path); setError(false); }
    }).catch(() => {
      if (!controller.signal.aborted) { setError(true); setSettled(path); }
    });
    return () => controller.abort();
  }, [path, opened, refresh]);
  const current = opened && settled === path && !error ? result : null;
  return <DiagnosticDetails className="action-notices" label="Recent action notices" onToggle={(event) => setOpened(event.currentTarget.open)}>
    {opened && <>
      {settled !== path && <p role="status">Loading action notices…</p>}
      {settled === path && error && <p role="alert">Action notices could not be loaded.</p>}
      {current && (current.items.length === 0 ? <p>No priority changes in this scope over the last seven days.</p>
        : <div className="table-scroll overview-table text-queue-table"><table aria-label="Recent action notices">
          <thead><tr><th scope="col">Change</th><th scope="col">Scope</th><th scope="col">Devices</th><th scope="col">Recorded</th></tr></thead>
          <tbody>{current.items.map((row, index) => <tr key={row.vendor + ":" + row.advisory_id + ":" + row.created_at + ":" + index} className="workqueue-clickable-row"
            onClick={(event) => {
              const summary = event.currentTarget.querySelector<HTMLElement>("summary.row-identity");
              openFromRow(event, () => summary?.click());
            }}>
            <th scope="row">{labels[row.type] ?? "Action changed"}<span className="severity-source">{row.advisory_id}
              {row.kev && " · KEV"}</span></th>
            <td data-label="Scope"><div className="workqueue-stack">{row.team ?? "Unassigned"}
              <span className="severity-source">{row.customer ?? "No customer label"}</span></div></td>
            <td data-label="Devices"><details className="row-native-disclosure"><summary className="row-identity">
              <RowChevron /><RowChevron expanded />{row.asset_count} {row.asset_count === 1 ? "device" : "devices"} · {row.site_count} {row.site_count === 1 ? "Site" : "Sites"}</summary>
              <ul>{row.assets.map((asset) => <li key={asset.hostname + ":" + asset.site}>{asset.hostname} · {asset.site}</li>)}</ul>
              {row.asset_count > row.assets.length && <span>Other devices are in Findings.</span>}
            </details></td>
            <td data-label="Recorded">{formatTime(row.created_at)}</td>
          </tr>)}</tbody>
        </table></div>)}
      {current?.truncated && <p>Additional notices may be available in a more specific scope.</p>}
    </>}
  </DiagnosticDetails>;
}
