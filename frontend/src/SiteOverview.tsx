import { openFromRow, RowNavigation } from "./RowOpening";
import { InventoryManageButton, InventoryManagement, InventoryManagementRow } from "./InventoryManagement";
import QueueNotice from "./QueueNotice";
import { Fragment, useEffect, useState } from "react";
import { siteWorkqueueHref, workspaceFetch } from "./workspace";
import { csrfHeader } from "./auth";
import { usePendingAction } from "./usePendingAction";
import InventoryRemoval from "./InventoryRemoval";
import QueueSearch from "./QueueSearch";
import ColumnFilters, { FilterableLabel, type FilterField } from "./ColumnFilters";
import QueuePager, { DEFAULT_PAGE_SIZE } from "./QueuePager";
import { isAccessError, pollReads, ReadError } from "./quietRefresh";

type SiteImpact = {
  workspace_id: string;
  workspace: string;
  site_id: string;
  site: string;
  retired_at?: string | null;
  assets: number;
  affected_assets: number;
  open_findings: number;
  uncertain_assets: number;
};

type Result = { items: SiteImpact[]; has_more: boolean };

export default function SiteOverview({ canCreate, workspaceName, workspaceId, canManage, canRemove, onCreated }: {
  canCreate: boolean; workspaceName?: string; workspaceId?: string; canManage?: boolean; canRemove?: boolean; onCreated: () => void;
}) {
  const [retired, setRetired] = useState(false);
  const [editing, setEditing] = useState<SiteImpact | null>(null);
  const [newName, setNewName] = useState("");
  const [feedback, setFeedback] = useState("");
  const mutation = usePendingAction();
  const [adding, setAdding] = useState(false);
  const [siteName, setSiteName] = useState("");
  const [creationStatus, setCreationStatus] = useState("");
  const siteWrite = usePendingAction();

  const [input, setInput] = useState("");
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(0);
  const [pageSize, setPageSize] = useState(DEFAULT_PAGE_SIZE);
  const [result, setResult] = useState<Result | null>(null);
  const [error, setError] = useState(false);
  const [retry, setRetry] = useState(0);

  useEffect(() => {
    const timer = window.setTimeout(() => {
      if (input.trim() === search) return;
      setResult(null);
      setPage(0);
      setSearch(input.trim());
    }, 250);
    return () => window.clearTimeout(timer);
  }, [input, search]);

  useEffect(() => {
    const params = new URLSearchParams({
      limit: String(pageSize), offset: String(page * pageSize), search,
    });
    if (retired) params.set("retired", "true");
    return pollReads(async (signal) => {
      const response = await fetch(`/api/msp/overview?${params}`, { signal, credentials: "same-origin" });
      if (!response.ok) throw new ReadError(response.status);
      return await response.json() as Result;
    }, (data) => {
      setResult(data);
      setError(false);
    }, (cause, background) => {
      if (!background || isAccessError(cause)) setResult(null);
      setError(true);
    });
  }, [page, pageSize, search, retry, retired]);

  function goToPage(next: number) {
    setEditing(null);
    setResult(null);
    setPage(next);
  }

  async function createSite() {
    setCreationStatus("");
    const response = await workspaceFetch("/api/sites", {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", ...csrfHeader() },
      body: JSON.stringify({ name: siteName.trim() }),
    });
    if (!response.ok) {
      setCreationStatus(response.status === 409 ? "A site with that name already exists."
        : "Site could not be created. Check the name and your access.");
      return;
    }
    setSiteName("");
    setCreationStatus("Site created.");
    setPage(0);
    setRetry((value) => value + 1);
    onCreated();
  }

  async function changeSite(action: "edit" | "retire" | "restore") {
    if (!editing) return;
    setFeedback("");
    const response = await workspaceFetch(`/api/sites/${editing.site_id}`, {
      method: "PATCH", credentials: "same-origin",
      headers: { "Content-Type": "application/json", ...csrfHeader() },
      body: JSON.stringify({ action, expected_name: editing.site,
        expected_retired: Boolean(editing.retired_at), name: action === "edit" ? newName.trim() : null }),
    });
    if (!response.ok) {
      const code = (await response.json().catch(() => null))?.detail?.code;
      setFeedback(code === "ACTIVE_DEPENDENCIES" ? "Move or retire the active assets before retiring this site."
        : code === "SITE_CHANGED" ? "This site changed. Reopen it and try again."
        : code === "SITE_EXISTS" ? "A site with that name already exists." : "Could not update the site.");
      return;
    }
    setEditing(null);
    setFeedback(action === "edit" ? "Site renamed." : action === "retire" ? "Site retired." : "Site restored.");
    setRetry((value) => value + 1);
    onCreated();
  }

  const lifecycle: FilterField = {
    key: "lifecycle", label: "Lifecycle", mode: "single",
    fallback: { value: "active", label: "Active sites" },
    options: [{ value: "active", label: "Active sites" }, { value: "retired", label: "Retired sites" }],
    values: retired ? [{ value: "retired", label: "Retired sites" }] : [],
    apply(values) { setRetired(values[0]?.value === "retired"); setEditing(null); setPage(0); setResult(null); },
  };
  const hasActions = canManage && result?.items.some((row) => row.workspace_id === workspaceId);
  return <section className="workspace-list-page" aria-labelledby="sites-title">
    <div className="page-heading"><h1 id="sites-title">Sites</h1>
      {canCreate && <div className="asset-heading-actions"><button type="button" className="asset-create-action"
        aria-expanded={adding} aria-controls="site-create-panel" onClick={() => setAdding((value) => !value)}>New site</button></div>}
    </div>
    {canCreate && <div className="asset-editor-panel" id="site-create-panel" hidden={!adding}>
      <section className="asset-import" aria-label="Create site">
        {workspaceName && <p>Workspace: <strong>{workspaceName}</strong></p>}
        <form className="operational-form" aria-busy={siteWrite.pending} onSubmit={(event) => {
          event.preventDefault();
          void siteWrite.run(createSite).catch(() => setCreationStatus("Site request failed."));
        }}>
          <label>Site name<input value={siteName} required maxLength={120} onChange={(event) => setSiteName(event.target.value)} /></label>
          <div className="operational-form-footer"><button type="submit" disabled={siteWrite.pending || !siteName.trim()}>{siteWrite.pending ? "Adding site…" : "Add site"}</button></div>
        </form>
        {creationStatus && <p role="status">{creationStatus}</p>}
      </section>
    </div>}
    {feedback && <p role="status" className="message">{feedback}</p>}
    <div className="workqueue-surface workspace-list-surface">
      <div className="workqueue-toolbar site-toolbar" role="group" aria-label="Site controls">
        <QueueSearch label="Search sites or workspaces" placeholder="Search sites or workspaces" maxLength={120} value={input} onValueChange={setInput} />
        <ColumnFilters label="Sites" compact fields={[lifecycle]} />
      </div>
    {error && <QueueNotice state={result ? "stale" : "error"} onRetry={() => setRetry((value) => value + 1)}>
      {result ? "Site counts may be out of date." : "Site overview could not be loaded."}
    </QueueNotice>}
    {!error && !result && <QueueNotice state="loading">Loading sites…</QueueNotice>}
    {!error && result && result.items.length === 0 && <QueueNotice state="empty">{search
      ? "No sites match your search." : retired ? "No retired sites in your workspaces." : "No active sites in your workspaces."}</QueueNotice>}
    <div className="table-scroll overview-table site-overview-table"><table aria-busy={!result && !error}>
      <thead><tr>
        <th scope="col"><FilterableLabel label="Site" fields={[lifecycle]} /></th>
        <th scope="col">Assets</th>
        <th scope="col">Confirmed affected assets</th>
        <th scope="col">Open findings</th>
        <th scope="col" title="Assets with unresolved, pending or missing checks">Uncertain assets</th>
        {hasActions && <th scope="col">Actions</th>}
      </tr></thead>
      <tbody>{result?.items.map((row) => <Fragment key={`${row.workspace_id}/${row.site_id}`}>
      <tr className={editing?.site_id === row.site_id && editing.workspace_id === row.workspace_id
        ? "workqueue-clickable-row workqueue-navigation-row inventory-row-selected" : "workqueue-clickable-row workqueue-navigation-row"}
        onClick={(event) => {
          const primary = event.currentTarget.querySelector<HTMLAnchorElement>(".row-identity");
          if (event.target instanceof Element && event.target.closest("[data-static-assessment]")) return;
          openFromRow(event, () => primary?.click());
        }}>
        <th scope="row">
          <a className="site-findings-link row-identity" href={siteWorkqueueHref(row.workspace_id, row.site_id, "open-findings")}
            aria-label={`View open findings for ${row.site} in ${row.workspace}`}><RowNavigation />{row.site}</a>
          <span className="site-workspace-name">{row.workspace}</span>
        </th>
        <td data-label="Assets">{row.assets}</td>
        <td data-label="Confirmed affected assets">
          <a className="site-findings-link site-count-link"
            href={siteWorkqueueHref(row.workspace_id, row.site_id, "affected-assets")}
            aria-label={`View ${row.affected_assets} affected ${row.affected_assets === 1 ? "asset" : "assets"} for ${row.site} in ${row.workspace}`}>
            {row.affected_assets}
          </a>
        </td>
        <td data-label="Open findings" data-static-assessment>
          {row.open_findings}
        </td>
        <td data-label="Uncertain assets" data-static-assessment className={row.uncertain_assets ? "assessment-count-uncertain" : undefined}>
          {row.uncertain_assets}
        </td>
        {hasActions && <td data-label="Actions"><div className="inventory-row-actions">
          {workspaceId === row.workspace_id && <InventoryManageButton name={row.site} expanded={editing?.site_id === row.site_id && editing.workspace_id === row.workspace_id}
            controls="site-management" onClick={() => {
              setEditing(editing?.site_id === row.site_id ? null : row); setNewName(row.site); setFeedback("");
            }} />}
        </div></td>}
      </tr>
      {editing && editing.site_id === row.site_id && editing.workspace_id === row.workspace_id &&
        <InventoryManagementRow columns={hasActions ? 6 : 5}>
          <InventoryManagement id="site-management" name={editing.site} lifecycle={<>
            <button type="button" className="secondary" disabled={mutation.pending} onClick={() =>
              void mutation.run(() => changeSite(editing.retired_at ? "restore" : "retire"))
                .catch(() => setFeedback("Site request failed."))}>{editing.retired_at ? "Restore site" : "Retire site"}</button>
            {canRemove && editing.retired_at && <InventoryRemoval kind="site" name={editing.site} id={editing.site_id}
              retiredAt={editing.retired_at} onRemoved={() => {
                setEditing(null); setFeedback("Site deleted."); setPage(0); setRetry((value) => value + 1); onCreated();
              }} />}
          </>}>
            {!editing.retired_at && <form className="operational-form inventory-management-form" aria-busy={mutation.pending} onSubmit={(event) => {
              event.preventDefault();
              void mutation.run(() => changeSite("edit")).catch(() => setFeedback("Site request failed."));
            }}>
              <div className="inventory-management-grid">
                <label><span>Site name</span><input value={newName} required maxLength={120} onChange={(event) => setNewName(event.target.value)} /></label>
              </div>
              <button type="submit" disabled={mutation.pending || !newName.trim() || newName.trim() === editing.site}>{mutation.pending ? "Saving…" : "Save changes"}</button>
            </form>}
          </InventoryManagement>
        </InventoryManagementRow>}
      </Fragment>)}</tbody>
    </table></div>
    {result && <QueuePager label="Sites pagination" count={`Page ${page + 1}`}
      pageSize={pageSize} onPageSize={(size) => { setPageSize(size); goToPage(0); }}
      singlePage={page === 0 && !result.has_more}
      previousDisabled={page === 0} nextDisabled={!result.has_more || (page + 1) * pageSize > 10_000}
      onPrevious={() => goToPage(page - 1)} onNext={() => goToPage(page + 1)} />}
    </div>
  </section>;
}
