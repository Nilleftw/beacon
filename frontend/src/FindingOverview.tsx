import DiagnosticDetails from "./DiagnosticDetails";
import { openFromRow, RowChevron, RowNavigation } from "./RowOpening";
import ActionNotices from "./ActionNotices";
import TechnicianReview from "./TechnicianReview";
import TechnicianActionDetail, { nextStep, type TechnicianAction } from "./TechnicianActionDetail";
import { ALL_TEAMS, appendTeamScope, teamName } from "./teamScope";
import QueueNotice from "./QueueNotice";
import ColumnFilters, { FilterableLabel, type FilterField, type FilterOption } from "./ColumnFilters";
import { siteDirectorySearch } from "./siteDirectory";
import QueueFilterSummary from "./QueueFilterSummary";
import { workspaceFetch, type SiteWorkqueue } from "./workspace";
import { Fragment, useEffect, useRef, useState } from "react";
import { AdvisoryIdentity, AdvisorySourceDescription, AssetImpactSummary, SiteImpactList,
  type AssetImpact } from "./AdvisorySummary";
import { AdvisoryDateCell, type AdvisoryDateFields, type AdvisoryDateSort } from "./AdvisoryDates";
import KevTag from "./KevTag";
import SeverityBadge, { highestSeverity, PriorityBadge } from "./SeverityBadge";
import FindingCard, { sourceLink, type Finding } from "./FindingCard";
import SoftwareIdentity from "./SoftwareIdentity";
import AdvisoryRevision from "./AdvisoryRevision";
import { softwareName, vendorName } from "./softwareNames";
import { appendSoftwareParams, productKey, type ProductOption } from "./productSelection";
import SortableHeading from "./SortableHeading";
import WorkflowStatus from "./WorkflowStatus";
import Dropdown from "./Dropdown";
import QueuePager, { DEFAULT_PAGE_SIZE, resultCount } from "./QueuePager";
import QueueSearch from "./QueueSearch";
import { isAccessError, pollReads, ReadError } from "./quietRefresh";

type Group = AssetImpact & AdvisoryDateFields & {
  vendor: string;
  advisory_id: string;
  title: string | null;
  source_incomplete?: boolean;
  matched_severity?: string | null;
  advisory_severity?: string | null;
  cves?: string[];
  affected_products?: string[];
  affected_version_groups?: { product: string; platform?: string; versions: string[] }[];
  descriptions?: { cve: string | null; text: string; source_url: string }[];
  advisory_description?: string | null;
  component?: string | null;
  source_url?: string | null;
  source_export_url?: string | null;
  revision_sha256?: string;
  has_assessments?: boolean;
  open_kev_cves?: string[];
};
type AssetGroup = {
  asset_id: string;
  hostname: string;
  site_name: string;
  vendor: string;
  product: string;
  version: string;
  affected_findings: number;
  uncertain_assessments: number;
  not_affected_assessments: number;
  open_decisions: number;
  completed_decisions: number;
  severity_counts: Record<string, number>;
};
type Sort = "priority" | "severity" | "affected" | "open" | "uncertain" | AdvisoryDateSort;
type View = "advisory" | "asset" | "remediation";
type ActionRow = TechnicianAction;
export type AdvisoryScope = "affected" | "assessed" | "imported";
const formatCount = new Intl.NumberFormat("en-US");

export type QueueViewState = {
  searchInput: string; selectedVendors: FilterOption[]; tableSites: FilterOption[]; severity: string; offset: number; pageSize: number;
  view: View;  focusedAsset: Pick<AssetGroup, "asset_id" | "hostname"> | null;
  softwareFilter: ProductOption[]; catalogFilter: ProductOption[]; decision: string;
  customer?: string;
  showUnresolved: boolean; uncertainOnly: boolean; sort: Sort; direction: "asc" | "desc";
};

function counted(value: number, singular: string, plural: string = singular + "s") {
  return `${formatCount.format(value)} ${value === 1 ? singular : plural}`;
}

function productEntries(group: Group) {
  const versions = group.affected_version_groups ?? [];
  const represented = new Set(versions.map(({ product }) => product));
  return [...versions, ...(group.affected_products ?? []).filter((name) => !represented.has(name))
    .map((product) => ({ product, platform: undefined, versions: [] as string[] }))];
}

function AffectedProducts({ group }: { group: Group }) {
  const entries = productEntries(group);
  const families = [...new Set(entries.map(({ product }) => product))];
  if (!families.length) return "Not listed in imported source";
  return <div className="finding-version-stack">
    {families.slice(0, 2).map((product) => {
      const groups = entries.filter((entry) => entry.product === product);
      const preview = groups.find(({ versions }) => versions.length > 0) ?? groups[0];
      const additionalGroups = groups.length - 1;
      return <span key={product}>
        <strong>{product}</strong>
        <span>{preview.platform && <span>{preview.platform}: </span>}
          <span>{preview.versions.length ? preview.versions.slice(0, 3).join(", ") : "Versions not available"}</span>
          {preview.versions.length > 3 ? ` +${preview.versions.length - 3} more versions` : ""}</span>
        {additionalGroups > 0 && <span>+{additionalGroups} more {additionalGroups === 1 ? "source group" : "source groups"}</span>}
      </span>;
    })}
    {families.length > 2 && <span>+{families.length - 2} more</span>}
  </div>;
}

function AdvisoryProducts({ group }: { group: Group }) {
  const [query, setQuery] = useState("");
  const entries = productEntries(group);
  const term = query.trim().toLowerCase();
  if (!entries.length) return null;
  const matches = entries.flatMap((entry) => {
    if (!term || `${entry.product} ${entry.platform ?? ""}`.toLowerCase().includes(term)) return [entry];
    const versions = entry.versions.filter((version) => version.toLowerCase().includes(term));
    return versions.length ? [{ ...entry, versions }] : [];
  });
  return <DiagnosticDetails className="product-list" label="Affected products and versions">
    <div className="workqueue-toolbar product-list-toolbar" role="group" aria-label="Affected product search">
      <QueueSearch label="Search affected products or versions" placeholder="Product, platform or version"
        value={query} onValueChange={setQuery} maxLength={120} />
    </div>
    {!matches.length ? <p className="message">No source-listed products or versions match this search.</p>
      : <div className="table-scroll"><table className="advisory-product-table" aria-label="Source-listed affected products and versions">
        <thead><tr><th scope="col">Product</th><th scope="col">Platform</th><th scope="col">Affected versions</th></tr></thead>
        <tbody>{matches.map(({ product, platform, versions }) => <tr key={JSON.stringify([product, platform])}>
          <th scope="row">{product}</th><td>{platform ?? "Not specified"}</td>
          <td>{versions.length ? versions.join(", ") : "Versions not available"}</td>
        </tr>)}</tbody>
      </table></div>}
  </DiagnosticDetails>;
}

function MetricSelectionMark() {
  return <svg className="metric-selection-mark" aria-hidden="true" focusable="false"
    viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2"
    strokeLinecap="round" strokeLinejoin="round">
    <path d="m5 12 4 4L19 6" />
  </svg>;
}
type Overview = {
  assets?: AssetGroup[];
  customers?: string[];
  customers_truncated?: boolean;
  actions?: ActionRow[];
  product_options?: ProductOption[];
  vendor_options?: string[];
  product_options_truncated?: boolean;
  items: Group[];
  total_groups: number;
  affected_advisories: number;
  affected_assets: number;
  open_affected_findings: number;
  open_advisories?: number;
  open_sites?: number;
  open_assets?: number;
  uncertain_advisories?: number;
  handled_advisories?: number;
  catalog_advisories?: number;
  kev_open_advisories?: number | null;
  kev_catalog_released_at?: string | null;
  not_affected_assessments: number;
  unresolved_assessments: number;
  no_product_status_assessments: number;
};
export default function FindingOverview({ siteControl, teamControl, siteId, team = ALL_TEAMS, sites, vendor, product, refresh, onDecisionSaved, onOpenAssetFindings,
  advisoryScope, setAdvisoryScope, initialQueue, savedView, onViewChanged, technicianQueue = false, canRecordDecision = false, catalogOnly = false, onSystemStatus = () => {} }: {
  siteControl?: React.ReactNode;
  teamControl?: React.ReactNode;
  siteId: string;
  team?: string;
  sites: { id: string; name: string }[];
  vendor: string;
  product: string;
  refresh: number;
  onDecisionSaved: () => void;
  onOpenAssetFindings: (assetId: string) => void;
  advisoryScope: AdvisoryScope;
  initialQueue?: SiteWorkqueue;
  technicianQueue?: boolean;
  canRecordDecision?: boolean;
  catalogOnly?: boolean;
  onSystemStatus?: () => void;
  savedView: QueueViewState | null;
  onViewChanged: (value: QueueViewState) => void;
  setAdvisoryScope: (scope: AdvisoryScope) => void;
}) {
  const [overview, setOverview] = useState<Overview | null>(null);
  const [siteSummary, setSiteSummary] = useState<{ path: string; data: Overview } | null>(null);
  const [showUnresolved, setShowUnresolved] = useState(savedView?.showUnresolved ?? false);
  const [selectedVendors, setSelectedVendors] = useState<FilterOption[]>(savedView?.selectedVendors ??
    (vendor ? [{ value: vendor, label: vendorName(vendor) }] : []));
  const [tableSites, setTableSites] = useState<FilterOption[]>(savedView?.tableSites ?? []);
  const [searchInput, setSearchInput] = useState(savedView?.searchInput ?? "");
  const [search, setSearch] = useState(savedView?.searchInput.trim() ?? "");
  const [severity, setSeverity] = useState(savedView?.severity ?? "");
  const [offset, setOffset] = useState(savedView?.offset ?? 0);
  const [pageSize, setPageSize] = useState(savedView?.pageSize ?? DEFAULT_PAGE_SIZE);
  const startsWithActions = technicianQueue && initialQueue !== "affected-assets";
  const [customer, setCustomer] = useState(savedView?.customer ?? "");
  const [view, setView] = useState<View>(savedView?.view ?? (
    initialQueue === "affected-assets" ? "asset" : startsWithActions ? "remediation" : "advisory"));
  const [expandedAction, setExpandedAction] = useState<string | null>(null);
  const [focusedAsset, setFocusedAsset] = useState<QueueViewState["focusedAsset"]>(savedView?.focusedAsset ?? null);
  const [softwareFilter, setSoftwareFilter] = useState<ProductOption[]>(savedView?.softwareFilter ?? []);
  const [catalogFilter, setCatalogFilter] = useState<ProductOption[]>(savedView?.catalogFilter ?? []);
  const [decision, setDecision] = useState(savedView?.decision ?? (startsWithActions || initialQueue === "open-findings" || (!initialQueue && team !== ALL_TEAMS) ? "OPEN" : ""));
  const [uncertainOnly, setUncertainOnly] = useState(savedView?.uncertainOnly ?? false);
  const [sort, setSort] = useState<Sort>(savedView?.sort ?? (startsWithActions || initialQueue === "open-findings" || (!initialQueue && team !== ALL_TEAMS) ? "priority" : initialQueue ? "open" : "published"));
  const [direction, setDirection] = useState<"asc" | "desc">(savedView?.direction ?? "desc");
  const surface = useRef<HTMLDivElement>(null);
  const [hasDesktopColumns, setHasDesktopColumns] = useState(false);
  useEffect(() => {
    const element = surface.current;
    if (!element) return;
    const update = () => setHasDesktopColumns(element.clientWidth > 760);
    const observer = new ResizeObserver(update);
    observer.observe(element);
    update();
    return () => observer.disconnect();
  }, []);
  const groupBy = focusedAsset ? "advisory" : view;
  const byAction = groupBy === "remediation";
  const reviewQueue = technicianQueue && !focusedAsset && groupBy === "advisory" && advisoryScope !== "imported"
    ? uncertainOnly ? "verification" : decision === "COMPLETE" ? "handled" : null : null;
  const importedScope = groupBy === "advisory" && !focusedAsset && advisoryScope === "imported";
  const includeUnresolved = groupBy === "asset" ? showUnresolved : advisoryScope !== "affected";
  const activeProducts = importedScope ? catalogFilter : softwareFilter;
  const impactLabel = decision === "COMPLETE" ? "Handled devices" : uncertainOnly ? "Uncertain assessments" : "Open affected devices";
  const scopedSite = siteId ? sites.find((site) => site.id === siteId)?.name ?? "Selected site" : "";
  const visibleFilters = [
    ...selectedVendors.map(option => option.label),
    ...(!siteId && !importedScope ? tableSites.map(option => option.label) : []),
    activeProducts.length ? `${activeProducts.length} ${activeProducts.length === 1 ? "product" : "products"}` : "",
    severity ? (severity === "UNRATED" ? "Unscored" : severity[0] + severity.slice(1).toLowerCase()) : "",

    groupBy === "asset" && showUnresolved ? "Includes devices without confirmed findings" : "",
  ].filter(Boolean);


  const [selected, setSelected] = useState<Group | null>(null);
  const [devices, setDevices] = useState<Finding[]>([]);
  const [selectedDeviceId, setSelectedDeviceId] = useState<string | null>(null);
  const [devicePage, setDevicePage] = useState(0);
  const [devicePageSize, setDevicePageSize] = useState(DEFAULT_PAGE_SIZE);
  const [deviceSiteFilters, setDeviceSiteFilters] = useState<FilterOption[]>([]);
  const [deviceLoading, setDeviceLoading] = useState(false);
  const [settled, setSettled] = useState<{ key: string; scope: string; imported: boolean; siteId: string } | null>(null);
  const [error, setError] = useState(false);
  const [deviceError, setDeviceError] = useState(false);
  const [refreshFailed, setRefreshFailed] = useState(false);

  useEffect(() => {
    onViewChanged({ searchInput, selectedVendors, tableSites, severity, offset, pageSize, view,
      focusedAsset, softwareFilter, catalogFilter, decision, showUnresolved, uncertainOnly, sort, direction, customer });
  }, [onViewChanged, searchInput, selectedVendors, tableSites, severity, offset, pageSize, view,
    focusedAsset, softwareFilter, catalogFilter, decision, showUnresolved, uncertainOnly, sort, direction, customer]);

  useEffect(() => {
    if (searchInput.trim() === search) return;
    const timer = window.setTimeout(() => {
      setSearch(searchInput.trim());
      setOffset(0);
      setSelected(null);
    }, 300);
    return () => window.clearTimeout(timer);
  }, [searchInput, search]);

  const params = new URLSearchParams({ include_unresolved: String(includeUnresolved) });
  if (siteId) params.set("site_id", siteId);
  appendTeamScope(params, team);
  for (const value of selectedVendors.map(option => option.value).sort()) params.append("vendors", value);
  if (!siteId && !importedScope) {
    for (const value of tableSites.map(option => option.value).sort()) params.append("site_ids", value);
  }
  if (customer && !importedScope && !focusedAsset) params.set("customer", customer);
  if (importedScope) {
    params.set("include_unassessed", "true");
    for (const key of catalogFilter.map(productKey).sort()) params.append("catalog_products", key);
  } else {
    if (product.trim()) params.set("product", product.trim());
    appendSoftwareParams(params, softwareFilter);
  }
  if (search) params.set("search", search);
  if (severity) params.set("severity", severity);
  if (groupBy !== "advisory") params.set("group_by", groupBy);
  if (focusedAsset) params.set("asset_id", focusedAsset.asset_id);
  if (decision || byAction) params.set("decision", byAction ? "OPEN" : decision);
  if (uncertainOnly) params.set("uncertain_only", "true");
  const resultScope = params.toString();
  params.set("limit", String(pageSize));
  params.set("offset", String(offset));
  if (sort !== "severity") params.set("sort", sort);
  if (direction !== "desc") params.set("direction", direction);
  const requestPath = `/api/findings/overview?${params}`;
  const loading = settled?.key !== requestPath;
  useEffect(() => {
    return pollReads(async (signal) => {
      const response = await workspaceFetch(requestPath, { credentials: "same-origin", signal });
      if (!response.ok) throw new ReadError(response.status);
      return await response.json() as Overview;
    }, (data) => {
      setOverview(data); setSettled({ key: requestPath, scope: resultScope, imported: importedScope, siteId }); setError(false); setRefreshFailed(false);
    }, (cause, background) => {
      if (background && !isAccessError(cause)) { setRefreshFailed(true); return; }
      setSettled({ key: requestPath, scope: resultScope, imported: importedScope, siteId }); setError(true);
    });
  }, [requestPath, resultScope, refresh, importedScope, siteId]);

  // Cards represent the workspace Site selection, not the table's vendor/product filters.
  const tableNarrowed = !!(selectedVendors.length || (!importedScope && (tableSites.length || product.trim() || softwareFilter.length)));
  const summaryQuery = new URLSearchParams({ limit: "1" });
  if (siteId) summaryQuery.set("site_id", siteId);
  appendTeamScope(summaryQuery, team);
  const summaryPath = tableNarrowed && !focusedAsset ? `/api/findings/overview?${summaryQuery}` : "";
  const summary = summaryPath ? (siteSummary?.path === summaryPath ? siteSummary.data : null)
    : settled?.siteId === siteId ? overview : null;
  useEffect(() => {
    if (!summaryPath) return;
    return pollReads(async (signal) => {
      const response = await workspaceFetch(summaryPath, { credentials: "same-origin", signal });
      if (!response.ok) throw new ReadError(response.status);
      return await response.json() as Overview;
    }, (data) => setSiteSummary({ path: summaryPath, data }), () => setSiteSummary(null));
  }, [summaryPath, refresh]);
  useEffect(() => {
    if (!selected || selected.has_assessments === false) return;
    const controller = new AbortController();
    const params = new URLSearchParams({ limit: String(devicePageSize), offset: String(devicePage * devicePageSize),
      vendor: selected.vendor, advisory_id: selected.advisory_id });
    appendTeamScope(params, team);
    if (siteId) params.set("site_id", siteId);
    else for (const value of (deviceSiteFilters.length ? deviceSiteFilters : importedScope ? [] : tableSites)
      .map(option => option.value).sort()) params.append("site_ids", value);
    if (!importedScope) {
      if (product.trim()) params.set("product", product.trim());
      appendSoftwareParams(params, softwareFilter);
    }
    if (focusedAsset) params.set("asset_id", focusedAsset.asset_id);
    if (uncertainOnly) params.set("uncertain_only", "true");
    else if (decision) params.set("decision", decision);
    workspaceFetch(`/api/findings?${params}`, { credentials: "same-origin", signal: controller.signal })
      .then(async (response) => {
        if (!response.ok) throw new Error();
        return await response.json() as { items: Finding[] };
      }).then((data) => { if (!controller.signal.aborted) { setDevices(data.items); setDeviceLoading(false); setDeviceError(false); } })
      .catch(() => { if (!controller.signal.aborted) { setDeviceLoading(false); setDeviceError(true); } });
    return () => controller.abort();
  }, [selected, team, siteId, tableSites, product, softwareFilter, focusedAsset, decision, refresh, devicePage, devicePageSize, deviceSiteFilters, importedScope, uncertainOnly]);

  // The selected object identifies the request; use the current overview data
  // for displayed impact and severity after a decision has been saved.
  const currentGroup = overview?.items.find((group) =>
    selected !== null && group.vendor === selected.vendor && group.advisory_id === selected.advisory_id) ?? selected;
  const summarySeverity = currentGroup?.matched_severity ?? currentGroup?.advisory_severity;
  const followUpSites = (uncertainOnly ? [] : currentGroup?.site_impact ?? []).filter((site) => (site.open_devices ?? 0) > 0);
  const nestedSiteField: FilterField = {
    key: "device-site", label: "Device site", values: deviceSiteFilters,
    options: (currentGroup?.site_impact ?? []).map(site => ({ value: site.site_id, label: site.site_name })),
    apply(values) { setDeviceSiteFilters(values); setDevicePage(0); setSelectedDeviceId(null); setDeviceLoading(true); },
  };

  const expandedDevices = selected && <section className="overview-devices" aria-label={`CMDB devices for ${selected.advisory_id}`}>
    <div className="overview-impact-head">
      <h3>Asset impact</h3>
      {currentGroup && followUpSites.length > 0 && <AssetImpactSummary impact={currentGroup} />}
      {followUpSites.length > 1
        ? <details><summary>All site assessments</summary><SiteImpactList sites={currentGroup?.site_impact} showHeading={false} /></details>
        : <SiteImpactList sites={currentGroup?.site_impact} showHeading={false} />}
    </div>
    {deviceLoading && <p role="status">Loading devices…</p>}
    {deviceError && <p role="alert">Devices could not be loaded. Close and reopen the advisory to retry.</p>}
    {!siteId && <ColumnFilters label="Advisory devices" compact compactLabel="Filter advisory devices" fields={[nestedSiteField]} />}
    <div className="table-scroll overview-device-table"><table aria-busy={deviceLoading} className={siteId ? "device-table-scoped" : undefined}>
      <thead><tr><th scope="col">Device</th>{!siteId && <th scope="col"><FilterableLabel label="Site" fields={[nestedSiteField]} /></th>}
        <th scope="col">Software</th><th scope="col">Assessment</th>
        <th scope="col">Decision</th></tr></thead>
      <tbody>{!deviceError && !deviceLoading && devices.map((device) => {
        const severity = highestSeverity(device.matched_cvss_scores);
        const affected = !device.evaluation_stale && device.match_state === "AFFECTED";
        const noDecision = !device.workflow_state || device.workflow_state === "NEW";
        return <Fragment key={device.asset_id}>
        <tr className={selectedDeviceId === device.asset_id
          ? "workqueue-clickable-row overview-device-selected" : "workqueue-clickable-row"}
          onClick={(event) => openFromRow(event,
            () => setSelectedDeviceId((current) => current === device.asset_id ? null : device.asset_id))}>
          <th scope="row"><button type="button" className="device-identity row-identity"
            aria-expanded={selectedDeviceId === device.asset_id}
            aria-controls={selectedDeviceId === device.asset_id ? `finding-${device.asset_id}` : undefined}
            onClick={() => setSelectedDeviceId((current) => current === device.asset_id ? null : device.asset_id)}>
            <RowChevron expanded={selectedDeviceId === device.asset_id} />
            <span>{device.hostname}</span>
          </button>{device.customer_name && <span className="site-workspace-name">Customer: {device.customer_name}</span>}</th>
          {!siteId && <td data-label="Site">{sites.find((site) => site.id === device.site_id)?.name ?? "Site unavailable"}</td>}
          <td data-label="Software"><SoftwareIdentity vendor={device.vendor} product={device.product} version={device.version} stacked /></td>
          <td data-label="Assessment">
            <span className={affected ? "assessment-count-affected" : device.match_state === "NOT_AFFECTED" && !device.evaluation_stale
              ? "assessment-count-neutral" : "assessment-count-uncertain"}>
              {device.evaluation_stale ? "Pending recheck"
                : device.match_state === "AFFECTED" ? "Affected"
                  : device.match_state === "NOT_AFFECTED" ? "Vendor not affected"
                  : device.source_incomplete ? "Source incomplete"
                  : device.reason === "advisory has no FortiOS product status" ? "No FortiOS status" : "Unknown"}
            </span>
            {affected && (severity
              ? severity !== summarySeverity && <SeverityBadge severity={severity} />
              : <SeverityBadge severity="UNSCORED" />)}
          </td>
          <td data-label="Decision">{!affected && noDecision
            ? <span className="decision-none" aria-label="No recorded decision">—</span>
            : <WorkflowStatus state={device.workflow_state} />}</td>

        </tr>
        {selectedDeviceId === device.asset_id && <tr id={`finding-${device.asset_id}`}
          className="overview-inline-finding"><td colSpan={siteId ? 4 : 5}>
            <button type="button" className="secondary" onClick={() => onOpenAssetFindings(device.asset_id)}>View all device findings</button>
            <FindingCard finding={device} inline onDecisionSaved={onDecisionSaved}
              parentAdvisory={currentGroup ?? undefined} />
          </td></tr>}
      </Fragment>;
      })}</tbody>
    </table></div>
    {!deviceError && !deviceLoading && devices.length === 0 && <p className="message">No devices on this page.</p>}
    {!deviceError && <QueuePager label="Advisory device pagination" count={`Page ${devicePage + 1}`}
      singlePage={!deviceLoading && devicePage === 0 && devices.length < devicePageSize}
      pageSize={devicePageSize} onPageSize={(size) => { setDevicePageSize(size); setDevicePage(0); setSelectedDeviceId(null); setDeviceLoading(true); }}
      previousDisabled={deviceLoading || devicePage === 0} nextDisabled={deviceLoading || devices.length < devicePageSize || (devicePage + 1) * devicePageSize > 10_000}
      onPrevious={() => { setDevicePage(devicePage - 1); setSelectedDeviceId(null); setDeviceLoading(true); }}
      onNext={() => { setDevicePage(devicePage + 1); setSelectedDeviceId(null); setDeviceLoading(true); }} />}
  </section>;

  function resetResults() {
    setOffset(0); setSelected(null); setSelectedDeviceId(null); setExpandedAction(null);
  }
  function changeView(next: View) {
    if (next === view && !focusedAsset) return;
    setView(next); setFocusedAsset(null); setSearchInput(""); setSearch(""); setSeverity("");
    setAdvisoryScope("affected"); setShowUnresolved(false); setUncertainOnly(false);
    if (next === "remediation") setDecision("OPEN");
    setSort(next === "asset" ? "open" : next === "remediation" ? "priority" : "published");
    setDirection("desc");
    resetResults();
  }
  function openAsset(asset: Pick<AssetGroup, "asset_id" | "hostname">) {
    setFocusedAsset({ asset_id: asset.asset_id, hostname: asset.hostname }); setSearchInput(""); setSearch(""); setSeverity("");
    setAdvisoryScope("affected");
    setSort("published"); setDirection("desc"); resetResults();
  }
  function selectMetric(metric: "catalog" | "open" | "uncertain" | "handled") {
    setView(metric === "open" && technicianQueue ? "remediation" : "advisory"); setFocusedAsset(null);
    setSearchInput(""); setSearch(""); setSeverity(""); setSelectedVendors([]); setTableSites([]);
    setSoftwareFilter([]); setCatalogFilter([]);
    setAdvisoryScope(metric === "uncertain" ? "assessed" : metric === "catalog" ? "imported" : "affected");
    setShowUnresolved(false); setUncertainOnly(metric === "uncertain");
    setDecision(metric === "open" ? "OPEN" : metric === "handled" ? "COMPLETE" : "");
    setSort(metric === "open" ? "priority" : metric === "uncertain" ? "uncertain" : "published");
    setDirection("desc"); resetResults();
  }
  function changeSort(next: Sort) {
    setDirection(sort === next && direction === "desc" ? "asc" : "desc");
    setSort(next); resetResults();
  }
  function sortHeading(label: string, value: Sort, note?: string, className?: string, filters?: FilterField[]) {
    return <SortableHeading label={label} direction={sort === value ? direction : undefined}
      note={note} className={className} filters={filters} onSort={() => changeSort(value)} />;
  }
  const sortOptions: { value: Sort; label: string }[] = [
    { value: "severity", label: "Severity" },
    { value: "affected", label: groupBy === "asset" ? "Affected findings" : "Affected assets" },
    { value: "open", label: "Open findings" },
    { value: "uncertain", label: "Uncertain assessments" },
  ];
  const columnSorts = groupBy === "asset" ? ["affected", "open", "uncertain"] : ["severity", "open"];
  function severityCount(count: number, level: "critical" | "high") {
    return count > 0
      ? <span className={`severity-badge severity-${level} workqueue-severity-count`}>{count}</span>
      : 0;
  }

  const pick = (value: string, label = value) => value ? [{ value, label }] : [];
  const vendorField: FilterField = {
    key: "vendor", label: "Vendor", values: selectedVendors,
    options: (overview?.vendor_options ?? []).map(value => ({ value, label: vendorName(value) })),
    apply(values) { setSelectedVendors(values); resetResults(); },
  };
  const productField: FilterField = {
    key: "product", label: "Product",
    values: activeProducts.map(value => ({ value: productKey(value), label: `${vendorName(value.vendor)} / ${importedScope ? value.product : softwareName(value.vendor, value.product)}` })),
    options: (settled?.imported === importedScope ? overview?.product_options ?? [] : [])
      .map(value => ({ value: productKey(value), label: `${vendorName(value.vendor)} / ${importedScope ? value.product : softwareName(value.vendor, value.product)}` })),
    apply(values) {
      const pairs = values.map(option => JSON.parse(option.value) as [string, string])
        .map(([vendor, product]) => ({ vendor, product }));
      if (importedScope) setCatalogFilter(pairs); else setSoftwareFilter(pairs);
      resetResults();
    },
  };
  const severityField: FilterField = {
    key: "severity", label: "Severity", mode: "single", values: pick(severity, severity === "UNRATED" ? "Unscored" : severity ? severity[0] + severity.slice(1).toLowerCase() : ""),
    options: [["CRITICAL", "Critical"], ["HIGH", "High"], ["MEDIUM", "Medium"], ["LOW", "Low"], ["NONE", "None"], ["UNRATED", "Unscored"]]
      .map(([value, label]) => ({ value, label })),
    apply(values) { setSeverity(values[0]?.value ?? ""); resetResults(); },
  };
  const decisionField: FilterField = {
    key: "decision", label: "Decision status", mode: "single", values: pick(decision, decision === "OPEN" ? "With open findings" : "With completed decisions"),
    options: [{ value: "OPEN", label: "With open findings" }, { value: "COMPLETE", label: "With completed decisions" }],
    apply(values) { setDecision(values[0]?.value ?? ""); setUncertainOnly(false); resetResults(); },
  };
  const areaFields: FilterField[] = [
    ...(!siteId && !importedScope && !focusedAsset ? [{
      key: "site", label: "Site", values: tableSites, options: sites.map(site => ({ value: site.id, label: site.name })),
      search: siteDirectorySearch.find,
      apply(values: FilterOption[]) { setTableSites(values); resetResults(); },
    }] : []),
    ...(technicianQueue && byAction ? [{
      key: "customer", label: "Customer", mode: "single" as const, values: pick(customer),
      options: (overview?.customers ?? []).map(value => ({ value, label: value })),
      apply(values: FilterOption[]) { setCustomer(values[0]?.value ?? ""); resetResults(); },
    }] : []),
  ];
  const assetScopeField: FilterField = {
    key: "asset-scope", label: "Device coverage", mode: "single",
    fallback: { value: "confirmed", label: "Confirmed affected devices" },
    options: [{ value: "confirmed", label: "Confirmed affected devices" },
      { value: "all", label: "Include devices without confirmed affected findings" }],
    values: showUnresolved ? [{ value: "all", label: "Include devices without confirmed affected findings" }] : [],
    apply(values) { setShowUnresolved(values[0]?.value === "all"); setUncertainOnly(false); resetResults(); },
  };
  const inventoryFields = focusedAsset ? [] : [vendorField, productField];
  const impactFields = [...areaFields, ...(!byAction && !catalogOnly ? [decisionField] : []),
    ...(groupBy === "asset" ? [assetScopeField] : [])];
  const columnFields = [...inventoryFields, severityField, ...impactFields];

  const assessmentBreakdown = !error && overview && <details className="overview-breakdown"><summary>Assessment breakdown</summary>
    <dl className="assessment-breakdown-list" aria-label="Assessment counts">
      <div><dt>Unknown or pending recheck</dt><dd className={overview.unresolved_assessments > 0 ? "assessment-count-uncertain" : undefined}>{formatCount.format(overview.unresolved_assessments)}</dd></div>
      {overview.no_product_status_assessments > 0 && <div><dt>Product status missing from source</dt>
        <dd className="assessment-count-uncertain">{formatCount.format(overview.no_product_status_assessments)}</dd></div>}
      <div><dt>Explicitly vendor not affected</dt><dd>{formatCount.format(overview.not_affected_assessments)}</dd></div>
    </dl>
    <details className="assessment-count-help"><summary>About these counts</summary>
      <p>Counts cover recorded assessments in the selected inventory scope. Search, severity and decision filters select groups; counts retain all assessments within each group.</p>
      <p>Decision completion tracks analyst work; it does not mean vulnerable software is patched. Counts cover imported advisories only.</p>
    </details>
  </details>;

  return <div ref={surface} className={catalogOnly ? "finding-overview is-advisory-catalog" : "finding-overview"}>
    {loading && <QueueNotice state="loading">Loading findings overview…</QueueNotice>}
    {error && !loading && <QueueNotice state="error">Advisory overview could not be loaded. Retrying automatically when idle.</QueueNotice>}
    {refreshFailed && !error && <QueueNotice state="stale">Automatic update failed. Overview may be stale.</QueueNotice>}
    {!error && overview && <>
      {!focusedAsset && !catalogOnly && <section className="findings-summary" aria-label="Finding overview counts">
        <div className="findings-summary-heading">
          <p className="findings-summary-scope">Work queue: <strong>{team === ALL_TEAMS ? scopedSite || "All Sites" : teamName(team)}</strong>
            {team !== ALL_TEAMS && scopedSite && ` · ${scopedSite}`}</p>
          <button type="button" className="inventory-row-action" aria-pressed={importedScope} onClick={() => selectMetric("catalog")}>
            Advisory catalog{summary?.catalog_advisories !== undefined && ` · ${formatCount.format(summary.catalog_advisories)} imported advisories`}
          </button>
        </div>
        {technicianQueue ? <div className="workqueue-view" role="group" aria-label="Technician queues">
          <button type="button" aria-pressed={(groupBy === "advisory" || byAction) && decision === "OPEN"}
            onClick={() => selectMetric("open")}>Needs action</button>
          <button type="button" aria-pressed={reviewQueue === "verification"}
            onClick={() => selectMetric("uncertain")}>Needs verification</button>
          <button type="button" aria-pressed={reviewQueue === "handled"}
            onClick={() => selectMetric("handled")}>Handled</button>
        </div> : <div className="findings-summary-cards">
          <button type="button" className="findings-summary-card findings-summary-action" aria-pressed={(groupBy === "advisory" || byAction) && decision === "OPEN"}
            onClick={() => selectMetric("open")}>
            <strong>Needs action</strong>
            <span>{summary?.open_advisories === undefined ? "Count unavailable" : `${counted(summary.open_advisories, "advisory", "advisories")} with open findings`}</span>
            {summary?.open_sites !== undefined && summary.open_assets !== undefined &&
              <span className="findings-summary-note">{formatCount.format(summary.open_sites)} {summary.open_sites === 1 ? "Site" : "Sites"} · {formatCount.format(summary.open_assets)} {summary.open_assets === 1 ? "device" : "devices"}</span>}
            <span className="findings-summary-note"
              title={summary?.kev_catalog_released_at ? `CISA snapshot published ${summary.kev_catalog_released_at.slice(0, 10)}` : undefined}>{summary?.kev_open_advisories == null ? "KEV catalog unavailable" :
              `${counted(summary.kev_open_advisories, "advisory", "advisories")} with open KEV matches`}</span>
            <MetricSelectionMark />
          </button>
          <button type="button" className="findings-summary-card" aria-pressed={groupBy === "advisory" && uncertainOnly}
            onClick={() => selectMetric("uncertain")}>
            <strong>Needs verification</strong>
            <span>{summary?.uncertain_advisories === undefined ? "Count unavailable" : `${counted(summary.uncertain_advisories, "advisory", "advisories")} with uncertain assessments`}</span>
            <span className="findings-summary-note">{summary ? counted(summary.unresolved_assessments + summary.no_product_status_assessments, "assessment to check", "assessments to check") : "Includes assessments due for recheck"}</span>
            <MetricSelectionMark />
          </button>
          <button type="button" className="findings-summary-card"
            aria-pressed={groupBy === "advisory" && decision === "COMPLETE"} onClick={() => selectMetric("handled")}>
            <strong>Handled</strong>
            <span>{summary?.handled_advisories === undefined ? "Count unavailable" :
              `${counted(summary.handled_advisories, "advisory", "advisories")} with a completed decision`}</span>
            <span className="findings-summary-note">Resolved, risk accepted or not applicable</span>
            <MetricSelectionMark />
          </button>
        </div>}
      </section>}
      {reviewQueue ? <TechnicianReview key={reviewQueue + ":" + siteId + ":" + team}
        queue={reviewQueue} siteId={siteId} siteControl={siteControl} teamControl={teamControl} team={team} customer={customer}
        onCustomer={setCustomer} sites={sites} tableSites={tableSites} onTableSites={setTableSites} refresh={refresh} onAsset={onOpenAssetFindings} onSystem={onSystemStatus} />
      : <>{!catalogOnly && <div className="workqueue-view" role="group" aria-label="Group findings by">
        <button type="button" aria-pressed={view === "advisory" && !focusedAsset} onClick={() => changeView("advisory")}>By advisory</button>
        <button type="button" aria-pressed={view === "asset"} onClick={() => changeView("asset")}>By asset</button>
        <button type="button" aria-pressed={byAction} onClick={() => changeView("remediation")}>By action</button>
        {focusedAsset && <span className="workqueue-asset-scope">Advisories for <strong>{focusedAsset.hostname}</strong>{" "}<button type="button" className="secondary" onClick={() => changeView(view === "remediation" ? "remediation" : "asset")}>{view === "remediation" ? "Back to actions" : "Back to devices"}</button></span>}
      </div>}
      <div className="workqueue-surface">
        <div className="workqueue-toolbar operational-action-toolbar" data-group-by={groupBy} role="group" aria-label="Findings controls">
          <QueueSearch label={byAction ? "Search actions" : groupBy === "asset" ? "Search devices" : "Search advisories"} maxLength={120}
            placeholder={byAction ? "Hostname, target version or advisory" : groupBy === "asset" ? "Hostname, site or software" : "FG-IR, CVE, title or product"}
            value={searchInput} onValueChange={setSearchInput} />
        {teamControl}
        {siteId && siteControl}
        <ColumnFilters label="Findings" compact fields={columnFields} />
        {groupBy === "advisory" && !catalogOnly && <label className="queue-scope"><span className="visually-hidden">Scope</span><Dropdown label="Scope" value={advisoryScope} onValueChange={(nextValue) => {
          setAdvisoryScope(nextValue as AdvisoryScope); setUncertainOnly(false); resetResults();
        }}>
          <option value="affected">Affected advisories</option>
          <option value="assessed">All assessed advisories</option>
          {!focusedAsset && <option value="imported">All imported advisories</option>}
        </Dropdown></label>}
        <label className="queue-sort"><span className="visually-hidden">Sort by</span><Dropdown label="Sort by" value={`${sort}:${direction}`} onValueChange={(nextValue) => {
          const [nextSort, nextDirection] = nextValue.split(":") as [Sort, "asc" | "desc"];
          setSort(nextSort); setDirection(nextDirection); resetResults();
        }}>
          {sortOptions.filter((option) => !byAction || option.value === "severity" || option.value === "open").map((option) => {
            if (hasDesktopColumns && columnSorts.includes(option.value)) {
              return sort === option.value ? <option key={option.value} value={`${sort}:${direction}`}>
                {option.label} {direction === "asc" ? "↑" : "↓"}
              </option> : null;
            }
            return <optgroup key={option.value} label={option.label}>
              <option value={`${option.value}:desc`}>{option.label} ↓</option>
              <option value={`${option.value}:asc`}>{option.label} ↑</option>
            </optgroup>;
          })}
          {groupBy !== "asset" && <optgroup label="Priority"><option value="priority:desc">Priority, KEV first</option></optgroup>}
          {groupBy === "advisory" && <>
            <optgroup label="Published"><option value="published:desc">Published, newest first</option><option value="published:asc">Published, oldest first</option></optgroup>
            <optgroup label="Last updated"><option value="updated:desc">Last updated, newest first</option><option value="updated:asc">Last updated, oldest first</option></optgroup>
          </>}
        </Dropdown></label>
        </div>
      {overview.product_options_truncated && <p className="overview-note">Product filter lists the first 500 {importedScope ? "source-listed" : "inventory"} products in this scope.</p>}
      <QueueFilterSummary site={scopedSite} filters={visibleFilters}
        queue={decision === "OPEN" ? "Open affected findings" : decision === "COMPLETE" ? "Handled findings" :
          uncertainOnly ? "Uncertain assessments" : groupBy === "asset" && !showUnresolved ? "Confirmed affected devices" : undefined}
        onClear={() => {
          setSelectedVendors([]); setTableSites([]); setSoftwareFilter([]); setCatalogFilter([]); setSeverity(""); setCustomer("");
          setDecision(byAction ? "OPEN" : ""); setShowUnresolved(false); setUncertainOnly(false); resetResults();
        }} />
      {catalogOnly && assessmentBreakdown}
      {byAction && <p className="overview-note">Same device and vendor minimum only. Check the supported upgrade path before changing software.</p>}
      {(byAction ? (
        technicianQueue ? <div className="table-scroll overview-table advisory-date-table">
          <table aria-label="Open findings by action">
            <thead><tr><th scope="col"><FilterableLabel label="Finding" fields={inventoryFields} /></th>{sortHeading("Priority", "severity", undefined, "advisory-severity-column", [severityField])}
              <th scope="col"><FilterableLabel label="Affected" fields={impactFields} /></th><th scope="col">Next step</th>{sortHeading("Progress", "open")}</tr></thead>
            <tbody>{!loading && overview.actions?.map((action) => {
              const first = action.advisories[0];
              const key = action.asset_id + ":" + (action.minimum ?? ((first?.vendor ?? "") + ":" + (first?.id ?? "")));
              const expanded = expandedAction === key;
              const toggle = () => setExpandedAction(expanded ? null : key);
              return <Fragment key={key}>
                <tr className="workqueue-clickable-row" onClick={(event) => openFromRow(event, toggle)}>
                  <th scope="row"><button type="button" className="device-identity workqueue-device row-identity"
                    aria-expanded={expanded} onClick={toggle}>
                    <RowChevron expanded={expanded} /><span>{action.advisory_count === 1 ? first?.title ?? first?.id : counted(action.advisory_count, "advisory", "advisories") + " with the same upgrade"}</span>
                    <span className="workqueue-device-context">{action.advisory_count === 1 ? first?.id : action.product}</span>
                  </button></th>
                  <td data-label="Priority"><PriorityBadge knownExploited={action.kev} severity={action.severity} /></td>
                  <td data-label="Affected"><div className="workqueue-stack">{action.hostname}<span className="severity-source">{action.site_name}</span></div></td>
                  <td data-label="Next step">{nextStep(action)}</td>
                  <td data-label="Progress"><div className="workqueue-stack">{action.advisory_count} remaining
                    {!!action.planned_count && <span className="severity-source">{action.planned_count} planned</span>}
                    {!!action.awaiting_count && <span className="severity-source">{action.awaiting_count} awaiting verification</span>}
                    {!!action.review_count && <span className="severity-source">{action.review_count} to review again</span>}
                  </div></td>
                </tr>
                {expanded && <tr className="overview-expanded-row"><td colSpan={5}>
                  <TechnicianActionDetail action={action} siteId={siteId} team={team} mayDecide={canRecordDecision}
                    onDecisionSaved={onDecisionSaved} openDevice={() => openAsset(action)} />
                </td></tr>}
              </Fragment>;
            })}</tbody>
          </table>
        </div>
        : <div className="table-scroll overview-table asset-workqueue-table"><table aria-label="Open findings by action">
          <thead><tr><th scope="col"><FilterableLabel label="Device" fields={impactFields} /></th><th scope="col"><FilterableLabel label="Action" fields={inventoryFields} /></th>
            {sortHeading("Severity", "severity", undefined, undefined, [severityField])}{sortHeading("Advisories", "open")}</tr></thead>
          <tbody>{!loading && overview.actions?.map((action) => <tr key={action.asset_id + ":" + (action.minimum ??
            action.advisories[0]?.vendor + ":" + action.advisories[0]?.id)} className="workqueue-clickable-row workqueue-navigation-row"
            onClick={(event) => openFromRow(event, () => openAsset(action))}>
            <th scope="row"><button type="button" className="device-identity workqueue-device row-identity" onClick={() => openAsset(action)}>
              <RowNavigation /><span>{action.hostname}</span><span className="workqueue-device-context">{action.site_name}: <SoftwareIdentity
                vendor={action.vendor} product={action.product} version={action.version} /></span>
              <span className="visually-hidden">View device advisories</span>
            </button></th>
            <td data-label="Action">{action.minimum ? <>Upgrade to {action.minimum} or above</> : "Review vendor guidance"}</td>
            <td data-label="Severity"><SeverityBadge severity={action.severity ?? "UNSCORED"} compact />
              {action.kev && <KevTag/>}</td>
            <td data-label="Advisories"><details><summary>{counted(action.advisory_count, "advisory", "advisories")}</summary>
              <ul>{action.advisories.map((member) => <li key={member.vendor + ":" + member.id}>{member.id}</li>)}</ul>
              {action.advisory_count > action.advisories.length && <span>More in device advisories</span>}
            </details></td>
          </tr>)}</tbody>
        </table></div>) : groupBy === "asset" ? (
          <div className="table-scroll overview-table asset-workqueue-table"><table>
          <thead><tr><th scope="col"><FilterableLabel label="Device" fields={[...inventoryFields, ...impactFields, severityField]} /></th><th scope="col">Critical<span className="severity-source">Matched CVSS</span></th>
            <th scope="col">High<span className="severity-source">Matched CVSS</span></th>
            {sortHeading("Affected", "affected", "Findings")}{sortHeading("Open", "open", "Findings")}{sortHeading("Uncertain", "uncertain", "Assessments")}</tr></thead>
          <tbody>{overview.assets?.map((asset) => <tr key={asset.asset_id} className="workqueue-clickable-row workqueue-navigation-row" onClick={(event) => openFromRow(event, () => openAsset(asset))}>
            <th scope="row"><button type="button" className="device-identity workqueue-device row-identity" onClick={() => openAsset(asset)}>
              <RowNavigation /><span>{asset.hostname}</span><span className="workqueue-device-context">{asset.site_name}: <SoftwareIdentity
                vendor={asset.vendor} product={asset.product} version={asset.version} /></span>
              <span className="visually-hidden">View advisories</span>
            </button></th>
            <td data-label="Critical"><div className="workqueue-value">{severityCount(asset.severity_counts.CRITICAL ?? 0, "critical")}</div></td>
            <td data-label="High"><div className="workqueue-value">{severityCount(asset.severity_counts.HIGH ?? 0, "high")}</div></td>
            <td data-label="Affected"><div className="workqueue-value"><span className={asset.affected_findings ? "assessment-count-affected" : undefined}>
              {asset.affected_findings}</span>{!!asset.severity_counts.UNRATED && <span className="severity-source">{asset.severity_counts.UNRATED} unscored</span>}</div></td>
            <td data-label="Open"><div className="workqueue-value"><span>{asset.open_decisions}</span>{asset.completed_decisions > 0 && <span className="severity-source">{asset.completed_decisions} complete</span>}</div></td>
            <td data-label="Uncertain"><div className="workqueue-value"><span className={asset.uncertain_assessments ? "assessment-count-uncertain" : undefined}>{asset.uncertain_assessments}</span></div></td>
          </tr>)}</tbody>
        </table></div>)
        : <div className="table-scroll overview-table advisory-date-table"><table aria-busy={loading}>
          <thead><tr><th scope="col">Advisory</th><th scope="col" className="advisory-vendor-column"><FilterableLabel label="Vendor" fields={focusedAsset ? [] : [vendorField]} /></th>
            <th scope="col"><FilterableLabel label="Affected products" fields={focusedAsset ? [] : [productField]} /></th>
            <SortableHeading label="Dates" className="advisory-date-column"
              direction={sort === "published" || sort === "updated" ? direction : undefined}
              sortDescription={sort === "updated" ? "Sorted by last updated" :
                sort === "published" ? "Sorted by publication date" : undefined}
              onSort={() => changeSort("published")} />
            {sortHeading("Severity", "severity", catalogOnly ? undefined : "Vendor CVSS", "advisory-severity-column", [severityField])}
            {decision === "COMPLETE" ? <th scope="col" className="advisory-impact-column"><FilterableLabel label={impactLabel} fields={impactFields} /></th>
              : sortHeading(impactLabel, uncertainOnly ? "uncertain" : "open", undefined, "advisory-impact-column", impactFields)}</tr></thead>
          <tbody>{!loading && overview.items.map((group) => {
            const expanded = selected?.advisory_id === group.advisory_id && selected.vendor === group.vendor;
            const openSites = (group.site_impact ?? []).filter((site) => (site.open_devices ?? 0) > 0);
            const officialSource = group.source_url ? sourceLink(group.source_url) : null;
            const sourceExport = group.source_export_url ? sourceLink(group.source_export_url) : null;
            const advisoryContents = expanded ? <>
              <section className="overview-advisory-detail" aria-label={`Details for ${group.advisory_id}`}>
                <AdvisorySourceDescription descriptions={group.descriptions}
                  fallback={group.advisory_description} cves={group.cves} />
                {!!group.open_kev_cves?.length && <p className="overview-note">
                  CISA KEV on an open affected device: {group.open_kev_cves.join(", ")}.
                </p>}
                {group.component && <p className="overview-component"><strong>PSIRT component:</strong> {group.component}</p>}
                <AdvisoryProducts group={group} />
                {(officialSource || sourceExport) && <div className="advisory-source-links">
                  {officialSource && <a href={officialSource} target="_blank" rel="noopener noreferrer">
                    {group.vendor === "cisco" ? "Open official Cisco CSAF export" : "Open official Fortinet advisory"}
                  </a>}
                  {sourceExport && sourceExport !== officialSource && <a href={sourceExport} target="_blank" rel="noopener noreferrer">
                    {group.source_export_url?.endsWith(".json") ? "Official CSAF source" : "Official source export"}
                  </a>}
                </div>}
              </section>
              {group.has_assessments === false
                ? <p className="overview-note">No recorded assessments in this scope.</p>
                : expandedDevices}
            </> : null;
            function toggleAdvisory() {
              setSelected(expanded ? null : group);
              setSelectedDeviceId(null); setDevicePage(0); setDeviceSiteFilters([]); setDevices([]);
              setDeviceLoading(!expanded && group.has_assessments !== false); setDeviceError(false);
            }
            return <Fragment key={`${group.vendor}-${group.advisory_id}`}>
          <tr className="workqueue-clickable-row" onClick={(event) => openFromRow(event, toggleAdvisory)}>
            <th scope="row"><AdvisoryIdentity advisoryId={group.advisory_id}
              cves={group.cves} title={group.title} expanded={expanded}
              controls={`advisory-${group.vendor}-${group.advisory_id}`}
              onToggle={toggleAdvisory} />
              {group.open_kev_cves?.length ? <KevTag/> : null}
              {group.source_incomplete && <span className="overview-source-warning">Source incomplete</span>}
            </th>
            <td data-label="Vendor">{vendorName(group.vendor)}</td>
            <td data-label="Affected products"><AffectedProducts group={group} /></td>
            <AdvisoryDateCell {...group} />
            <td data-label={catalogOnly ? "Severity" : "Vendor CVSS"}>{group.matched_severity ?? group.advisory_severity
              ? <SeverityBadge severity={group.matched_severity ?? group.advisory_severity} compact />
              : <SeverityBadge severity="UNSCORED" compact />}</td>
            <td data-label={impactLabel}>
              {decision === "COMPLETE" ? <div className="asset-impact-summary">
                <strong>{counted(group.completed_decisions ?? 0, "handled device", "handled devices")}</strong>
                {(group.open_decisions ?? 0) > 0 && <span>{counted(group.open_decisions ?? 0, "device still open", "devices still open")}</span>}
              </div> : uncertainOnly ? <div className="asset-impact-summary">
                <strong>{counted(group.unresolved_assets + group.pending_recheck + group.no_product_status_assets,
                  "assessment to verify", "assessments to verify")}</strong>
              </div> : group.has_assessments !== false && group.open_decisions !== undefined ? <div className="asset-impact-summary">
                <strong className="finding-impact-open" data-zero={group.open_decisions === 0 || undefined}>{formatCount.format(group.open_decisions)} {group.open_decisions === 1 ? "device" : "devices"}</strong>
                <span>{formatCount.format(openSites.length)} {openSites.length === 1 ? "Site" : "Sites"}</span>
                {group.open_decisions === 0 && (group.completed_decisions ?? 0) > 0 &&
                  <span className="workflow-summary">{formatCount.format(group.completed_decisions ?? 0)} decisions complete</span>}
                {group.unresolved_assets + group.pending_recheck + group.no_product_status_assets > 0 &&
                  <span className="workflow-summary" data-attention>
                    {formatCount.format(group.unresolved_assets + group.pending_recheck + group.no_product_status_assets)} uncertain
                  </span>}
              </div> : <AssetImpactSummary impact={group.has_assessments === false ? null : group} />}
            </td>
          </tr>
          {expanded && <tr id={`advisory-${group.vendor}-${group.advisory_id}`}
            className="overview-expanded-row"><td colSpan={6}>
            {group.revision_sha256 ? <AdvisoryRevision
              key={group.revision_sha256} vendor={group.vendor} advisoryId={group.advisory_id}
              revisionSha256={group.revision_sha256} evidencePointers={[]}
              matchState="UNKNOWN" showAssetContext={false} inline afterRemediation={advisoryContents} />
              : advisoryContents}
          </td></tr>}
          </Fragment>;
          })}</tbody>
        </table></div>)}
      {!loading && (byAction ? !overview.actions?.length : groupBy === "asset" ? !overview.assets?.length : !overview.items.length) &&
        <QueueNotice state="empty">{byAction ? "No open affected findings match this scope. This is not a safety clearance."
          : groupBy === "asset" ? "No devices with recorded assessments match this scope. This is not a safety clearance."
          : decision === "OPEN" && !search && !severity && !selectedVendors.length && !activeProducts.length
          ? "No open affected findings in this scope. This is not a safety clearance."
          : search || severity || decision || selectedVendors.length || activeProducts.length || advisoryScope !== "affected"
          ? "No advisories match these filters."
          : "No confirmed affected advisories in this scope. This is not a safety clearance."}</QueueNotice>}
      <QueuePager label="Findings pagination" count={loading ? "Updating…" : resultCount(overview.total_groups, offset,
          byAction ? overview.actions?.length ?? 0 : groupBy === "asset" ? overview.assets?.length ?? 0 : overview.items.length,
          byAction ? "action" : groupBy === "asset" ? "device" : "advisory",
          byAction ? "actions" : groupBy === "asset" ? "devices" : "advisories", pageSize)}
        page={loading ? undefined : Math.floor(offset / pageSize) + 1}
        lastPage={Math.min(Math.floor(10000 / pageSize) + 1, Math.ceil(overview.total_groups / pageSize))}
        onPage={(value) => { setOffset((value - 1) * pageSize); setSelected(null); }}
        singlePage={offset === 0 && overview.total_groups <= pageSize}
        previousDisabled={loading || offset === 0} nextDisabled={loading || offset + pageSize >= overview.total_groups || offset + pageSize > 10000}
        onPrevious={() => { setOffset(Math.max(0, offset - pageSize)); setSelected(null); }}
        onNext={() => { setOffset(offset + pageSize); setSelected(null); }}
        pageSize={pageSize} onPageSize={(size) => { setPageSize(size); resetResults(); }} />
      </div>
      </>}
    </>}
    {!catalogOnly && <footer className="findings-meta">
      {technicianQueue && canRecordDecision && !focusedAsset && !importedScope &&
        <ActionNotices siteId={siteId} team={team} customer={customer} refresh={refresh} />}
      {assessmentBreakdown}
    </footer>}
  </div>;
}
