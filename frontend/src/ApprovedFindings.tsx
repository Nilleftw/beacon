import DiagnosticDetails from "./DiagnosticDetails";
import { openFromRow, RowChevron, RowNavigation } from "./RowOpening";
import { Fragment, useEffect, useState, type ReactNode } from "react";
import ActionNotices from "./ActionNotices";
import BatchDecision from "./BatchDecision";
import ColumnFilters, { FilterableLabel, type FilterOption, type FilterField } from "./ColumnFilters";
import { siteDirectorySearch, type SiteOption } from "./siteDirectory";
import { productKey, type ProductOption } from "./productSelection";
import Dropdown from "./Dropdown";
import { FindingAssessment, FindingGuidance, type Finding } from "./FindingCard";
import QueueNotice from "./QueueNotice";
import QueuePager, { DEFAULT_PAGE_SIZE, resultCount } from "./QueuePager";
import QueueSearch from "./QueueSearch";
import { PriorityBadge } from "./SeverityBadge";
import TechnicianReview, { reviewOutcomes, type ReviewItem } from "./TechnicianReview";
import WorkflowPanel from "./WorkflowPanel";
import WorkflowStatus from "./WorkflowStatus";
import { softwareName, vendorName } from "./softwareNames";
import { pollReads, ReadError } from "./quietRefresh";
import { appendTeamScope } from "./teamScope";
import { workspaceFetch } from "./workspace";

type FindingMember = {
  asset_id: string; hostname: string; site_id: string; site_name: string; version: string;
  vendor: string; advisory_id: string; title: string | null; state: string;
};
type WorkAction = {
  id: string; headline: string; identity: string | null; minimum: string | null;
  product: string; vendor: string; team: string | null; customer: string | null; severity: string | null;
  kev: boolean; advisory_count: number; device_count: number; site_count: number; finding_count: number;
  remaining: number; planned: number; awaiting: number; verified_fixed: number; next_step: string;
  open_devices: Pick<FindingMember, "asset_id" | "hostname" | "site_id" | "site_name" | "version" | "state">[];
  device_members: FindingMember[]; device_member_count: number;
  fixed_devices: { hostname: string; site_name: string; version: string }[];
};
type ResponsePage = { work_actions: WorkAction[]; total_groups: number; customers: string[]; customers_truncated?: boolean; product_options?: ProductOption[]; vendor_options?: string[] };

function useQueue<T>(path: string, refresh: number) {
  const [last, setLast] = useState<{ path: string; data?: T; error?: boolean } | null>(null);
  const [retry, setRetry] = useState(0);
  useEffect(() => {
    if (!path) return;
    return pollReads(async (signal) => {
      const result = await workspaceFetch(path, { credentials: "same-origin", signal });
      if (!result.ok) throw new ReadError(result.status);
      return result.json() as Promise<T>;
    }, (data) => setLast({ path, data }), (_error, background) => {
      if (!background) setLast({ path, error: true });
    });
  }, [path, refresh, retry]);
  return { data: last?.path === path ? last.data : undefined, fallback: last?.data,
    error: last?.path === path && last.error, retry: () => setRetry((value) => value + 1) };
}

function quantity(value: number, singular: string, plural = singular + "s") {
  return Intl.NumberFormat("en").format(value) + " " + (value === 1 ? singular : plural);
}

function singleFindingKey(member: Pick<FindingMember, "asset_id" | "vendor" | "advisory_id">) {
  return [member.asset_id, member.vendor, member.advisory_id].join(":");
}

function Progress({ action }: { action: WorkAction }) {
  return <>{quantity(action.remaining, "remaining", "remaining")}
    {action.verified_fixed > 0 && <span className="severity-source">{action.verified_fixed} verified fixed</span>}
    {action.planned > 0 && <span className="severity-source">{action.planned} planned</span>}
    {action.awaiting > 0 && <span className="severity-source">{action.awaiting} awaiting verification</span>}
  </>;
}

function DetailSummary({ affected, next }: { affected: ReactNode; next: ReactNode }) {
  return <div className="approved-action-summary">
    <section className="system-feed" aria-label="What is affected">
      <h3>What is affected</h3><div className="system-feed-content">{affected}</div>
    </section>
    <section className="system-feed" aria-label="Next step">
      <h3>Next step</h3><div className="system-feed-content">{next}</div>
    </section>
  </div>;
}

function DeviceFindingDetails({ finding, mayDecide, onSave }: {
  finding: Finding; mayDecide: boolean; onSave: () => void;
}) {
  const [guidanceOpen, setGuidanceOpen] = useState(false);
  return <section className="expanded-finding-detail" aria-label="Device finding details">
    {(finding.matched_impacts?.length ?? 0) > 0 &&
      <p className="expanded-finding-impact"><strong>Vendor impact:</strong> {finding.matched_impacts?.join("; ")}</p>}
    {finding.retired_at && <p>Retired asset. Historical assessment, not an active finding.</p>}
    <FindingAssessment finding={finding} />
    {mayDecide && !finding.retired_at && !finding.evaluation_stale &&
      <WorkflowPanel finding={finding} onSaved={onSave} primary />}
    <DiagnosticDetails label="Vendor guidance and match evidence" className="finding-guidance-disclosure" onToggle={(event) => setGuidanceOpen(event.currentTarget.open)}>
      {guidanceOpen && <FindingGuidance finding={finding} />}
    </DiagnosticDetails>
  </section>;
}

function ReviewPage({ item, team, mayDecide, refresh, onSave }: {
  item: ReviewItem; team: string; mayDecide: boolean; refresh: number; onSave: () => void;
}) {
  const params = new URLSearchParams({
    asset_id: item.asset_id, site_id: item.site_id, vendor: item.vendor,
    advisory_id: item.advisory_id, limit: "1",
  });
  appendTeamScope(params, team);
  const result = useQueue<{ items: Finding[] }>("/api/findings?" + params, refresh);
  const finding = result.data?.items.find((value) =>
    value.asset_id === item.asset_id && value.vendor === item.vendor && value.vendor_advisory_id === item.advisory_id);
  const [expanded, setExpanded] = useState(false);
  const outcome = reviewOutcomes[item.outcome];
  const next = outcome ?? item.next_step ?? "Review assessment";
  const toggle = () => setExpanded(!expanded);
  return <section className="approved-action-page" aria-label="Finding details">
    {!result.data && !result.error && <QueueNotice state="loading">Loading assessment…</QueueNotice>}
    {result.error && <QueueNotice state="error" onRetry={result.retry}>Assessment could not be loaded.</QueueNotice>}
    {result.data && !finding && <QueueNotice state="empty">The assessment is no longer in scope.</QueueNotice>}
    {finding && <>
      <div className="page-heading detail-finding-title"><h2>{finding.advisory_title ?? item.advisory_id}</h2></div>
      <DetailSummary affected={<>
        <p>1 device · 1 Site</p>
        <p>{softwareName(item.vendor, item.product)} · {item.advisory_id}</p>
        <p>Responsible team: {item.team ?? "Unassigned"}{item.customer && " · Customer: " + item.customer}</p>
      </>} next={<><p><strong>{next}</strong></p>{item.evidence && <p>{item.evidence}</p>}</>} />
      <h3 className="detail-table-heading">Device assessment</h3>
      <div className="approved-queue-table table-scroll overview-table device-detail-table"><table aria-label="Device assessment">
        <thead><tr><th scope="col">Device</th><th scope="col">Site</th><th scope="col">Installed version</th>
          <th scope="col">Progress</th><th scope="col">Next step</th></tr></thead>
        <tbody>
          <tr className="device-detail-row" data-expanded={expanded}
            onClick={(event) => openFromRow(event, toggle)}>
            <th scope="row"><button type="button" className="device-identity workqueue-device row-identity"
              aria-expanded={expanded} aria-controls={expanded ? "review-device" : undefined} onClick={toggle}>
              <RowChevron expanded={expanded} /><span>{item.hostname}</span>
            </button></th>
            <td data-label="Site">{item.site_name}</td><td data-label="Installed version">{item.version}</td>
            <td data-label="Progress">{outcome ?? "Needs verification"}</td>
            <td data-label="Next step">{outcome ? "—" : next}</td>
          </tr>
          {expanded && <tr id="review-device" className="overview-expanded-row device-detail-panel"><td colSpan={5}>
            <DeviceFindingDetails finding={finding} mayDecide={mayDecide} onSave={onSave} />
          </td></tr>}
        </tbody>
      </table></div>
    </>}
  </section>;
}

function ActionPage({ workId, filters, team, mayDecide, refresh, onSave }: {
  workId: string; filters: URLSearchParams; team: string; mayDecide: boolean; refresh: number;
  onSave: () => void;
}) {
  const [offset, setOffset] = useState(0);
  const [devicePageSize, setDevicePageSize] = useState(DEFAULT_PAGE_SIZE);
  const [advisoryPageSize, setAdvisoryPageSize] = useState(DEFAULT_PAGE_SIZE);
  const [batchMode, setBatchMode] = useState(false);
  const [batchIds, setBatchIds] = useState<string[]>([]);
  const [batchNotice, setBatchNotice] = useState("");
  const [selectedDevice, selectDevice] = useState<string | null>(null);
  const [advisoryOffset, setAdvisoryOffset] = useState(0);
  const [chosenFinding, chooseFinding] = useState<string | null>(null);
  const groupParams = new URLSearchParams(filters);
  // A selected exact group survives the overview's text search and severity filter.
  groupParams.delete("search");
  groupParams.set("work_id", workId);
  groupParams.set("work_offset", String(offset));
  groupParams.set("work_limit", String(devicePageSize));
  if (selectedDevice) {
    groupParams.set("work_device", selectedDevice);
    groupParams.set("work_member_offset", String(advisoryOffset));
    groupParams.set("work_member_limit", String(advisoryPageSize));
  }
  const result = useQueue<ResponsePage>("/api/findings/overview?" + groupParams, refresh);
  const fallback = result.fallback?.work_actions[0];
  const action = result.data ? result.data.work_actions[0] : fallback?.id === workId ? fallback : undefined;
  const deviceResult = result.data?.work_actions[0];
  const deviceAdvisories = deviceResult?.device_members ?? [];
  const selected = chosenFinding ? deviceAdvisories.find((member) => singleFindingKey(member) === chosenFinding)
    : deviceAdvisories.length === 1 ? deviceAdvisories[0] : null;
  const memberParams = selected ? new URLSearchParams({
    asset_id: selected.asset_id, site_id: selected.site_id, vendor: selected.vendor,
    advisory_id: selected.advisory_id, limit: "1",
  }) : null;
  if (memberParams) appendTeamScope(memberParams, team);
  const exact = useQueue<{ items: Finding[] }>(memberParams ? "/api/findings?" + memberParams : "", refresh);
  const finding = exact.data?.items[0];
  const exactAdvisory = action?.identity;
  const canBatch = Boolean(mayDecide && exactAdvisory && action?.advisory_count === 1 && action.open_devices.length > 0);
  const selecting = canBatch && batchMode;
  const batchDevices = (action?.open_devices ?? []).filter(device => batchIds.includes(device.asset_id));
  function resetBatch() {
    setBatchMode(false);
    setBatchIds([]);
  }
  function visitDevicePage(next: number) {
    setOffset(next);
    selectDevice(null);
    chooseFinding(null);
    resetBatch();
  }
  return <section className="approved-action-page" aria-label="Finding details">
    {!result.data && !result.error && <QueueNotice state="loading">Loading action…</QueueNotice>}
    {result.error && <QueueNotice state="error" onRetry={result.retry}>The action could not be loaded.</QueueNotice>}
      {batchNotice && <p className="overview-note" role="status">{batchNotice}</p>}
    {result.data && !action && <QueueNotice state="empty">This action is no longer open in this scope.</QueueNotice>}
    {action && <>
      <div className="page-heading detail-finding-title"><h2>{action.identity ? action.headline
        : softwareName(action.vendor, action.product) + " upgrade"}</h2></div>
      <DetailSummary affected={<>
        <p>{quantity(action.device_count, "device")} · {quantity(action.site_count, "Site")}</p>
        <p>{softwareName(action.vendor, action.product)} · {quantity(action.advisory_count, "advisory", "advisories")}</p>
        <p>Responsible team: {action.team ?? "Unassigned"}{action.customer && " · Customer: " + action.customer}</p>
      </>} next={<>
        <p><strong>{action.next_step}</strong></p>
        {action.minimum && <p>Confirm the supported upgrade path before changing software.</p>}
        <p><Progress action={action} /></p>
        {mayDecide && <p>Select a device and advisory below to record its decision.</p>}
      </>} />
      <h3 className="detail-table-heading">Affected devices</h3>
      {canBatch && exactAdvisory && <div className="batch-decision-controls">
        <button type="button" className="secondary" aria-pressed={selecting} onClick={() => {
          setBatchNotice("");
          if (selecting) resetBatch();
          else { setBatchMode(true); selectDevice(null); chooseFinding(null); }
        }}>{selecting ? "Cancel selection" : "Select devices"}</button>
        {selecting && <>
          <span role="status">{quantity(batchDevices.length, "device")} selected on this page (max 25)</span>
          <BatchDecision devices={batchDevices} vendor={action.vendor} advisory={exactAdvisory}
            team={team} onSaved={() => {
              setBatchNotice("Decisions saved for " + quantity(batchDevices.length, "device") + ".");
              resetBatch(); setOffset(0); onSave();
            }} />
        </>}
      </div>}
      <div className="approved-queue-table table-scroll overview-table device-detail-table"><table aria-label="Affected devices" className={selecting ? "batch-selecting" : undefined}>
        <thead><tr>{selecting && <th className="batch-decision-column" scope="col"><span className="visually-hidden">Select</span></th>}
          <th scope="col">Device</th><th scope="col">Site</th>
          <th scope="col">Installed version</th><th scope="col">Progress</th><th scope="col">Next step</th></tr></thead>
        <tbody>{action.open_devices.map((device) => {
          const expanded = selectedDevice === device.asset_id;
          const detailId = `action-device-${device.asset_id}`;
          const toggle = () => {
            selectDevice(expanded ? null : device.asset_id);
            chooseFinding(null); setAdvisoryOffset(0);
          };
          return <Fragment key={device.asset_id}>
          <tr className="device-detail-row" data-expanded={expanded}
            onClick={(event) => openFromRow(event, toggle)}>
            {selecting && <td className="batch-decision-cell"><label className="batch-decision-check">
              <input aria-label={"Select " + device.hostname} type="checkbox" checked={batchIds.includes(device.asset_id)}
                disabled={batchIds.length >= 25 && !batchIds.includes(device.asset_id)}
                onChange={event => {
                  const checked = event.currentTarget.checked;
                  setBatchIds(current => checked
                    ? current.length < 25 ? [...current, device.asset_id] : current
                    : current.filter(id => id !== device.asset_id));
                }} />
            </label></td>}
            <th scope="row"><button type="button" className="device-identity workqueue-device row-identity"
              aria-expanded={expanded} aria-controls={expanded ? detailId : undefined} onClick={toggle}>
              <RowChevron expanded={expanded} /><span>{device.hostname}</span>
            </button></th>
            <td data-label="Site">{device.site_name}</td>
            <td data-label="Installed version">{device.version}</td>
            <td data-label="Progress">{device.state === "MIXED" ? "Mixed progress" : <WorkflowStatus state={device.state} />}</td>
            <td data-label="Next step">{device.state === "AWAITING_VERIFICATION"
              ? "Verify installed version" : action.next_step}</td>
          </tr>
          {expanded && <tr id={detailId} className="overview-expanded-row device-detail-panel"><td colSpan={selecting ? 6 : 5}>
            {!deviceResult && <p role="status">Loading device findings…</p>}
            {deviceAdvisories.length > 1 && <label>Advisory<Dropdown label="Advisory for decision"
              value={selected ? singleFindingKey(selected) : ""} onValueChange={(value) => {
                chooseFinding(value);
              }}>
              <option value="" disabled>Choose advisory</option>
              {deviceAdvisories.map((member) => <option key={singleFindingKey(member)} value={singleFindingKey(member)}>
                {member.advisory_id}{member.title && " · " + member.title}
              </option>)}
            </Dropdown></label>}
            {deviceResult && deviceResult.device_member_count > 0 && <QueuePager
              label="Device advisory pagination"
              count={resultCount(deviceResult.device_member_count, advisoryOffset, deviceAdvisories.length,
                "advisory", "advisories", advisoryPageSize)}
              pageSize={advisoryPageSize} onPageSize={(size) => { setAdvisoryPageSize(size); setAdvisoryOffset(0); chooseFinding(null); }}
              singlePage={!advisoryOffset && deviceResult.device_member_count <= advisoryPageSize}
              previousDisabled={!advisoryOffset}
              nextDisabled={advisoryOffset + advisoryPageSize >= deviceResult.device_member_count || advisoryOffset + advisoryPageSize > 10_000}
              onPrevious={() => { setAdvisoryOffset(Math.max(0, advisoryOffset - advisoryPageSize)); chooseFinding(null); }}
              onNext={() => { setAdvisoryOffset(advisoryOffset + advisoryPageSize); chooseFinding(null); }} />}
            {selected && <>
              {exact.error && <QueueNotice state="error" onRetry={exact.retry}>Assessment could not be loaded.</QueueNotice>}
              {!exact.data && !exact.error && <p role="status">Loading assessment…</p>}
              {exact.data && !finding && <p>The assessment is no longer in scope.</p>}
              {finding && <DeviceFindingDetails key={singleFindingKey(selected)}
                finding={finding} mayDecide={mayDecide} onSave={onSave} />}
            </>}
          </td></tr>}
        </Fragment>; })}</tbody>
      </table></div>
      <QueuePager label="Affected device pagination" count={resultCount(action.remaining, offset,
        action.open_devices.length, "device", "devices", devicePageSize)}
        page={Math.floor(offset / devicePageSize) + 1}
        lastPage={Math.min(Math.floor(10_000 / devicePageSize) + 1, Math.ceil(action.remaining / devicePageSize))}
        pageSize={devicePageSize} onPageSize={(size) => { setDevicePageSize(size); visitDevicePage(0); }}
        onPage={(page) => visitDevicePage((page - 1) * devicePageSize)} singlePage={!offset && action.remaining <= devicePageSize}
        previousDisabled={!offset} nextDisabled={offset + devicePageSize >= action.remaining || offset + devicePageSize > 10_000}
        onPrevious={() => visitDevicePage(Math.max(0, offset - devicePageSize))}
        onNext={() => visitDevicePage(offset + devicePageSize)} />
      {!!action.fixed_devices.length && <details>
        <summary>{quantity(action.verified_fixed, "verified fixed device")}</summary>
        <ul>{action.fixed_devices.map((device, index) => <li key={device.hostname + ":" + index}>
          {device.hostname} · {device.site_name} · {device.version}
        </li>)}</ul>
      </details>}
    </>}
  </section>;
}

export default function ApprovedFindings({ siteId, sites, team, siteControl, teamControl, assetId, assessmentHref, onAssessments, mayDecide, refresh,
  onSave, active, activeReview, onActionChange, onReviewChange, catalogueHref, onCatalogue, onSystem }: {
  siteId: string; sites: SiteOption[]; team: string; siteControl?: ReactNode; teamControl?: ReactNode;
  assetId?: string; assessmentHref?: string; onAssessments: () => void; mayDecide: boolean; refresh: number;
  activeReview: ReviewItem | null; onReviewChange: (item: ReviewItem) => void;
  onSave: () => void; active: string | null; onActionChange: (id: string) => void; catalogueHref: string; onCatalogue: () => void;
  onSystem: () => void;
}) {
  const [tab, setTab] = useState<"action" | "verification" | "handled">("action");

  const [searchInput, setSearchInput] = useState("");
  const [search, setSearch] = useState("");
  const [customer, setCustomer] = useState("");
  const [sort, setSort] = useState("priority");
  const [vendors, setVendors] = useState<FilterOption[]>([]);
  const [products, setProducts] = useState<FilterOption[]>([]);
  const [tableSites, setTableSites] = useState<FilterOption[]>([]);
  const [offset, setOffset] = useState(0);
  const [size, setSize] = useState(DEFAULT_PAGE_SIZE);
  useEffect(() => {
    const timer = window.setTimeout(() => { setSearch(searchInput.trim()); setOffset(0); }, 250);
    return () => window.clearTimeout(timer);
  }, [searchInput]);
  const params = new URLSearchParams({ group_by: "remediation", grouped_actions: "true",
    decision: "OPEN", sort, limit: String(size), offset: String(offset) });
  appendTeamScope(params, team);
  if (siteId) params.set("site_id", siteId);
  if (assetId) params.set("asset_id", assetId);
  if (customer) params.set("customer", customer);
  for (const value of vendors.map(option => option.value).sort()) params.append("vendors", value);
  for (const value of products.map(option => option.value).sort()) params.append("software", value);
  if (!siteId && !assetId) for (const value of tableSites.map(option => option.value).sort()) params.append("site_ids", value);
  if (search) params.set("search", search);
  const result = useQueue<ResponsePage>(tab === "action" && !active && !activeReview ? "/api/findings/overview?" + params : "", refresh);
  const assetScopeFields: FilterField[] = [
    ...(!siteId && !assetId ? [{
      key: "site", label: "Site", values: tableSites, search: siteDirectorySearch.find,
      options: sites.map(site => ({ value: site.id, label: site.name })),
      apply(values: FilterOption[]) { setTableSites(values); setOffset(0); },
    }] : []),
    ...(!assetId ? [{
      key: "customer", label: "Customer", mode: "single" as const,
      values: customer ? [{ value: customer, label: customer }] : [],
      options: (result.fallback?.customers ?? []).map(value => ({ value, label: value })),
      apply(values: FilterOption[]) { setCustomer(values[0]?.value ?? ""); setOffset(0); },
    }] : []),
  ];
  const findingFields: FilterField[] = [
    { key: "vendor", label: "Vendor", values: vendors,
      options: (result.fallback?.vendor_options ?? ["fortinet", "cisco"]).map(value => ({ value, label: vendorName(value) })),
      apply(values) { setVendors(values); setOffset(0); } },
    { key: "product", label: "Product", values: products,
      options: (result.fallback?.product_options ?? []).map(option => ({ value: productKey(option),
        label: `${vendorName(option.vendor)} / ${softwareName(option.vendor, option.product)}` })),
      apply(values) { setProducts(values); setOffset(0); } },
  ];
  const actionParams = new URLSearchParams(params);
  actionParams.set("offset", "0");
  return <>
    {activeReview ? <ReviewPage key={singleFindingKey(activeReview)} item={activeReview}
      team={team} mayDecide={mayDecide} refresh={refresh} onSave={onSave} />
      : active && <ActionPage workId={active} filters={actionParams} team={team} mayDecide={mayDecide}
        refresh={refresh} onSave={onSave} />}
    <div className="finding-overview approved-findings" hidden={Boolean(active || activeReview)}>
    <div className="findings-summary-heading">
      {!assetId && <p className="overview-note">Review what needs action, what needs checking, and what is handled.</p>}
      {assetId ? assessmentHref && <a href={assessmentHref} onClick={(event) => {
        if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey || event.button !== 0) return;
        event.preventDefault(); onAssessments();
      }}>Assessment history and CSV</a> : <a href={catalogueHref} onClick={(event) => {
        if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey || event.button !== 0) return;
        event.preventDefault(); onCatalogue();
      }}>Advisory catalog</a>}
    </div>
    <div className="workqueue-view" role="group" aria-label="Technician queues">
      <button type="button" aria-pressed={tab === "action"} onClick={() => setTab("action")}>Needs action</button>
      <button type="button" aria-pressed={tab === "verification"} onClick={() => setTab("verification")}>Needs verification</button>
      <button type="button" aria-pressed={tab === "handled"} onClick={() => setTab("handled")}>Handled</button>
    </div>
    {tab !== "action" ? <TechnicianReview key={tab} queue={tab} siteId={siteId} siteControl={siteControl}
      team={team} teamControl={teamControl} assetId={assetId} customer={customer} onCustomer={setCustomer}
      sites={sites} tableSites={tableSites} onTableSites={setTableSites}
      refresh={refresh} onFinding={onReviewChange} onSystem={onSystem} />
      : <div className="workqueue-surface">
        <div className="workqueue-toolbar operational-action-toolbar" role="group" aria-label="Findings controls">
          <QueueSearch label={assetId ? "Search device findings" : "Search findings or devices"}
            placeholder={assetId ? "Advisory or target version" : "Hostname, advisory or target version"} maxLength={120}
            value={searchInput} onValueChange={setSearchInput} />
          {teamControl}
          {siteId && siteControl}
          <ColumnFilters label="Findings" compact fields={[...findingFields, ...assetScopeFields]} />
          <label className="queue-sort"><span className="visually-hidden">Sort by</span>
            <Dropdown label="Sort by" value={sort} onValueChange={(value) => { setSort(value); setOffset(0); }}>
              <option value="priority">Priority first</option><option value="severity">Severity</option>
              <option value="open">Most devices remaining</option>
            </Dropdown>
          </label>
        </div>
        {!result.data && !result.error && <QueueNotice state="loading">Loading open work…</QueueNotice>}
        {result.error && <QueueNotice state="error" onRetry={result.retry}>The work queue could not be loaded.</QueueNotice>}
        {result.data?.work_actions.length === 0 &&
          <QueueNotice state="empty">No open affected findings match this scope. This is not a safety clearance.</QueueNotice>}
        <div className="table-scroll overview-table approved-queue-table"><table aria-label="Findings work queue" aria-busy={!result.data && !result.error}>
            <colgroup><col /><col /><col /><col /><col /></colgroup>
            <thead><tr><th scope="col">Priority</th><th scope="col"><FilterableLabel label="Finding" fields={findingFields} /></th>
              <th scope="col"><FilterableLabel label="Affected" fields={assetScopeFields} /></th><th scope="col">Next step</th><th scope="col">Progress</th></tr></thead>
            <tbody>{result.data?.work_actions.map((action) => <tr key={action.id} className="workqueue-clickable-row workqueue-navigation-row"
              onClick={(event) => openFromRow(event, () => onActionChange(action.id))}>
              <td data-label="Priority">
                <PriorityBadge knownExploited={action.kev} severity={action.severity} />
              </td>
              <th scope="row"><button className="device-identity workqueue-device row-identity" type="button"
                data-finding-return={action.id} onClick={() => onActionChange(action.id)}>
                <RowNavigation /><span className="visually-hidden">Open finding details: </span><span>{action.identity ? action.headline : softwareName(action.vendor, action.product) + " upgrade"}</span>
                <span className="workqueue-device-context">
                  {action.identity ? action.identity + " · " + softwareName(action.vendor, action.product) : quantity(action.advisory_count, "advisory", "advisories")}
                </span></button></th>
              <td data-label="Affected"><div className="workqueue-stack"><span>{quantity(action.device_count, "device")}</span>
                <span className="severity-source">{quantity(action.site_count, "Site")}</span></div></td>
              <td data-label="Next step">{action.next_step}</td>
              <td data-label="Progress"><div className="workqueue-stack"><Progress action={action} /></div></td>
            </tr>)}</tbody>
          </table></div>
        {result.data && <QueuePager label="Open action pagination"
          count={"Page " + (Math.floor(offset / size) + 1) + " of " + Math.max(1, Math.ceil(result.data.total_groups / size))}
          page={Math.floor(offset / size) + 1} lastPage={Math.min(Math.floor(10_000 / size) + 1, Math.ceil(result.data.total_groups / size))}
          pageSize={size} onPageSize={(value) => { setOffset(0); setSize(value); }}
          onPage={(value) => setOffset((value - 1) * size)} singlePage={result.data.total_groups <= size}
          previousDisabled={offset === 0} nextDisabled={offset + size >= result.data.total_groups || offset + size > 10000}
          onPrevious={() => setOffset(Math.max(0, offset - size))} onNext={() => setOffset(offset + size)} />}
      </div>}
    <p className="overview-note">Confirmed affected software only. Uncertain assessments are in Needs verification.</p>
    {mayDecide && !assetId && <ActionNotices siteId={siteId} team={team} customer={customer} refresh={refresh} />}
    </div>
  </>;
}
