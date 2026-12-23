import { siteDirectorySearch } from "./siteDirectory";
import { openFromRow, RowNavigation } from "./RowOpening";
import ApprovedFindings from "./ApprovedFindings";
import type { ReviewItem } from "./TechnicianReview";
import { ALL_TEAMS, UNASSIGNED_TEAM, appendTeamScope, teamName, teamScope, validTeamSelection } from "./teamScope";
import { InventoryManageButton, InventoryManagement, InventoryManagementRow } from "./InventoryManagement";
import ShellIconButton from "./ShellIconButton";
import QueueNotice from "./QueueNotice";
import Icon from "./Icon";
import QueueFilterSummary from "./QueueFilterSummary";
import { usePendingAction } from "./usePendingAction";
import { Fragment, useCallback, useEffect, useMemo, useRef, useState, type MouseEvent } from "react";
import AssetImport from "./AssetImport";
import AssetCreate from "./AssetCreate";
import Dropdown from "./Dropdown";
import QueuePager, { DEFAULT_PAGE_SIZE, resultCount } from "./QueuePager";
import QueueSearch from "./QueueSearch";
import ColumnFilters, { FilterableLabel, type FilterField, type FilterOption } from "./ColumnFilters";
import { productKey } from "./productSelection";
import AuditView from "./AuditView";
import FindingOverview, { type AdvisoryScope, type QueueViewState } from "./FindingOverview";
import FindingCard, { AssessmentHistoryRecord, type Finding } from "./FindingCard";
import AssetDetail from "./AssetDetail";
import AssetIdentityEditor from "./AssetIdentityEditor";
import AssetRetirement from "./AssetRetirement";
import InventoryRemoval from "./InventoryRemoval";
import AccountMenu from "./AccountMenu";
import { formatTime } from "./displayTime";
import SystemStatusView, { sourceAttentionNeeded, type Context } from "./SystemStatusView";
import SiteOverview from "./SiteOverview";
import { csrfHeader } from "./auth";
import { applyTheme, type Theme } from "./theme";
import SoftwareIdentity from "./SoftwareIdentity";
import { softwareName, vendorName } from "./softwareNames";
import { isAccessError, pollReads, ReadError } from "./quietRefresh";
import { selectedWorkspace, workspaceApiPath, workspaceFetch } from "./workspace";
import { readViewRoute, viewHref, type Page, type ViewRoute } from "./navigation";

type Asset = {
  id: string;
  site_id: string;
  hostname: string;
  vendor: string;
  product: string;
  version: string;
  last_verified_at: string;
  responsible_team?: string | null;
  customer_name?: string | null;
  external_id?: string | null;
  retired_at?: string | null;
  assessment?: { affected: number; unknown: number; pending_recheck: number;
    no_product_status?: number; not_affected?: number; unassessed?: number };
  handling?: { open: number; complete: number };
};
type Site = { id: string; name: string };
type AssetSort = "hostname" | "site" | "software" | "team";
type AssetPage = { items: Asset[]; total?: number;
  options?: { vendor: string; product: string }[]; options_truncated?: boolean };

type InventorySnapshot = {
  search: string; vendors: FilterOption[]; products: FilterOption[]; sites: FilterOption[]; retired: boolean; team: string; sort: AssetSort;
  direction: "asc" | "desc"; page: number; pageSize: number;
};
type EntrySnapshot = {
  inventory: InventorySnapshot;
  queue: QueueViewState | null;
  details: { filter: Filter; vendor: string; product: string; search: string; page: number; pageSize: number };
  advisoryScope: AdvisoryScope;
  fromAssets: boolean;
  fromDeviceQueue?: boolean;
};
type HistorySession = { token: string; current: number; next: number; entries: Map<number, EntrySnapshot> };
const defaultEntry: EntrySnapshot = {
  inventory: { search: "", vendors: [], products: [], sites: [], retired: false, team: "", sort: "hostname", direction: "asc", page: 0, pageSize: DEFAULT_PAGE_SIZE },
  queue: null, details: { filter: "all", vendor: "", product: "", search: "", page: 0, pageSize: DEFAULT_PAGE_SIZE },
  advisoryScope: "affected", fromAssets: false,
};
type Filter = "all" | "affected" | "not_affected" | "unknown";
type AuthMode = "checking" | "development" | "signed-in" | "signed-out";
const NO_FORTIOS_STATUS_REASON = "advisory has no FortiOS product status";

async function readJson<T>(path: string, signal: AbortSignal): Promise<T> {
  const response = await workspaceFetch(path, { signal, credentials: "same-origin" });
  if (!response.ok) throw new ReadError(response.status);
  return (await response.json()) as T;
}

function AssetAssessment({ asset }: { asset: Asset }) {
  const assessment = asset.assessment;
  if (!assessment) return <>Assessment unavailable</>;
  const parts: { count: number; label: string; tone: string }[] = [
    { count: assessment.affected, label: "affected", tone: "affected" },
    { count: assessment.unknown, label: "unresolved", tone: "uncertain" },
    { count: assessment.pending_recheck, label: "recheck pending", tone: "uncertain" },
    { count: assessment.unassessed ?? 0, label: "not yet assessed", tone: "uncertain" },
    { count: assessment.no_product_status ?? 0, label: "without product status", tone: "uncertain" },
    { count: assessment.not_affected ?? 0, label: "vendor not affected", tone: "neutral" },
  ];
  const visible = parts.filter((part) => part.count > 0);
  return visible.length ? <div className="asset-impact-summary asset-assessment-summary">
    {visible.map((part) => <span key={part.label} className={`assessment-count-${part.tone}`}>
      {part.count} {part.label}
    </span>)}
  </div> : <>No completed advisory checks</>;
}

function AssetHandling({ asset }: { asset: Asset }) {
  if (!asset.assessment?.affected || !asset.handling) return <>—</>;
  return <div className="asset-impact-summary">
    <span>{asset.handling.open} need follow-up</span>
    {asset.handling.complete > 0 && <span>{asset.handling.complete} decisions complete</span>}
  </div>;
}


export default function App() {
  const [theme, setTheme] = useState<Theme>(
    () => document.documentElement.dataset.theme === "dark" ? "dark" : "light",
  );
  const [authMode, setAuthMode] = useState<AuthMode>("checking");
  const [localAuth, setLocalAuth] = useState(false);
  const [username, setUsername] = useState<string | null>(null);
  const [navCollapsed, setNavCollapsed] = useState(() => {
    try { return window.localStorage.getItem("fortiwatch-nav-collapsed") === "true"; }
    catch { return false; }
  });
  const [loginName, setLoginName] = useState("");
  const [loginPassword, setLoginPassword] = useState("");
  const [loginError, setLoginError] = useState("");
  const login = usePendingAction();
  const [context, setContext] = useState<Context | null>(null);
  const [sourceCheckedAt, setSourceCheckedAt] = useState(0);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [activeAction, setActiveAction] = useState<string | null>(null);
  const [activeReview, setActiveReview] = useState<ReviewItem | null>(null);
  const hasFindingDetail = Boolean(activeAction || activeReview);
  const detailOriginRow = useRef<string | null>(null);
  useEffect(() => {
    if (hasFindingDetail) {
      window.scrollTo(0, 0);
      document.getElementById("findings-title")?.focus({ preventScroll: true });
    }
  }, [hasFindingDetail]);
  const [deviceIdentity, setDeviceIdentity] = useState<Asset | null>(null);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [assetTotal, setAssetTotal] = useState<number | null>(null);
  const [assetOptions, setAssetOptions] = useState<NonNullable<AssetPage["options"]>>([]);
  const [assetOptionsTruncated, setAssetOptionsTruncated] = useState(false);
  const [assetSearchInput, setAssetSearchInput] = useState("");
  const [assetSearch, setAssetSearch] = useState("");
  const [assetVendors, setAssetVendors] = useState<FilterOption[]>([]);
  const [inventorySites, setInventorySites] = useState<FilterOption[]>([]);
  const [teamInput, setTeamInput] = useState("");
  const [assetTeam, setAssetTeam] = useState("");
  const [showRetiredAssets, setShowRetiredAssets] = useState(false);
  const [assetLifecycleMessage, setAssetLifecycleMessage] = useState("");
  const [assetProducts, setAssetProducts] = useState<FilterOption[]>([]);
  const [assetSort, setAssetSort] = useState<AssetSort>("hostname");
  const [assetDirection, setAssetDirection] = useState<"asc" | "desc">("asc");
  const [assetRequestResult, setAssetRequestResult] = useState<{ key: string; error: boolean } | null>(null);
  const [assetDataKey, setAssetDataKey] = useState<string | null>(null);
  const [assetVisit, setAssetVisit] = useState(0);
  const [assetPanel, setAssetPanel] = useState<"import" | "create" | null>(null);
  const [sites, setSites] = useState<Site[]>([]);
  const [route, setRoute] = useState(readViewRoute);
  const { page, site: siteFilter, asset: assetFilter, detail: showDetailed } = route;
  const [teamOptions, setTeamOptions] = useState<{ items: string[]; truncated: boolean } | null>(null);
  const [teamError, setTeamError] = useState(false);
  const [preferredTeam, setPreferredTeam] = useState(ALL_TEAMS);
  const activeTeam = route.team ?? preferredTeam;
  const deviceWork = Boolean(route.deviceWork && assetFilter);
  const selectedTeam = teamScope(activeTeam);
  const selectedDevice = deviceWork && deviceIdentity && deviceIdentity.id === assetFilter
    && (!siteFilter || deviceIdentity.site_id === siteFilter)
    && (selectedTeam === undefined || (deviceIdentity.responsible_team ?? "") === selectedTeam) ? deviceIdentity : null;
  const loadedTeamPreferenceKey = useRef<string | null>(null);
  const showsSiteScope = page === "findings" || page === "assets";
  const [compactNavOpen, setCompactNavOpen] = useState(false);
  const workspaceNav = useRef<HTMLElement>(null);
  const compactToggle = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!compactNavOpen) return;
    function dismiss(event: PointerEvent) {
      if (event.target instanceof Node && !workspaceNav.current?.contains(event.target)) setCompactNavOpen(false);
    }
    function escape(event: KeyboardEvent) {
      if (event.key !== "Escape" || !workspaceNav.current?.contains(document.activeElement)) return;
      event.preventDefault();
      setCompactNavOpen(false);
      compactToggle.current?.focus();
    }
    const compactLayout = window.matchMedia("(max-width: 640px)");
    const reset = () => setCompactNavOpen(false);
    document.addEventListener("pointerdown", dismiss);
    document.addEventListener("keydown", escape);
    compactLayout.addEventListener("change", reset);
    return () => {
      document.removeEventListener("pointerdown", dismiss);
      document.removeEventListener("keydown", escape);
      compactLayout.removeEventListener("change", reset);
    };
  }, [compactNavOpen]);
  const browserHistory = useRef<HistorySession | null>(null);
  const mainContent = useRef<HTMLElement>(null);
  const focusRoute = useRef(false);
  const restoreSiteFocus = useRef(false);

  const overviewView = useRef<QueueViewState | null>(null);
  const [restoredOverview, setRestoredOverview] = useState<QueueViewState | null>(null);
  const [fromAssets, setFromAssets] = useState(false);
  const [fromDeviceQueue, setFromDeviceQueue] = useState(false);
  const [findingPage, setFindingPage] = useState(0);
  const [assetPage, setAssetPage] = useState(0);
  const [assetPageSize, setAssetPageSize] = useState(DEFAULT_PAGE_SIZE);
  const [findingPageSize, setFindingPageSize] = useState(DEFAULT_PAGE_SIZE);
  const [managedAssetId, setManagedAssetId] = useState<string | null>(null);
  const [advisoryScope, setAdvisoryScope] = useState<AdvisoryScope>("affected");
  const [filter, setFilter] = useState<Filter>("all");
  const [vendorFilter, setVendorFilter] = useState("");
  const [productFilter, setProductFilter] = useState("");
  const [vendorDraft, setVendorDraft] = useState("");
  const [productDraft, setProductDraft] = useState("");
  const [exactFilterPending, setExactFilterPending] = useState(false);
  const exactFiltersChanged = vendorDraft.trim() !== vendorFilter || productDraft.trim() !== productFilter;
  const [search, setSearch] = useState("");
  const [reviewExpanded, setReviewExpanded] = useState(false);
  const [showNoProductStatus, setShowNoProductStatus] = useState(false);
  const [showNotAffected, setShowNotAffected] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [refresh, setRefresh] = useState(0);
  const [workspaceRefreshFailed, setWorkspaceRefreshFailed] = useState(false);
  const [assetRefreshFailed, setAssetRefreshFailed] = useState(false);

  useEffect(() => {
    if (loading || !restoreSiteFocus.current) return;
    restoreSiteFocus.current = false;
    document.getElementById("site-filter")?.focus({ preventScroll: true });
  }, [loading]);


  const restoreEntry = useCallback((next: ViewRoute, snapshot: EntrySnapshot) => {
    setRoute(next);
    setActiveAction(null);
    setActiveReview(null);
    detailOriginRow.current = null;
    setFromAssets(snapshot.fromAssets);
    setFromDeviceQueue(Boolean(snapshot.fromDeviceQueue));
    setAssetSearchInput(snapshot.inventory.search);
    setAssetSearch(snapshot.inventory.search.trim());
    setAssetVendors(snapshot.inventory.vendors);
    setAssetProducts(snapshot.inventory.products);
    setInventorySites(snapshot.inventory.sites);
    setShowRetiredAssets(snapshot.inventory.retired);
    setTeamInput(snapshot.inventory.team); setAssetTeam(snapshot.inventory.team);
    setAssetSort(snapshot.inventory.sort);
    setAssetDirection(snapshot.inventory.direction);
    setAssetPage(snapshot.inventory.page);
    setAssetPageSize(snapshot.inventory.pageSize);
    setAssetVisit((value) => value + 1);
    setAssetPanel(null);
    setManagedAssetId(null);
    overviewView.current = snapshot.queue;
    setRestoredOverview(snapshot.queue);
    setAdvisoryScope(snapshot.advisoryScope);
    setFindingPage(snapshot.details.page);
    setFindingPageSize(snapshot.details.pageSize);
    setFilter(snapshot.details.filter);
    setVendorFilter(snapshot.details.vendor);
    setProductFilter(snapshot.details.product);
    setVendorDraft(snapshot.details.vendor);
    setProductDraft(snapshot.details.product);
    setExactFilterPending(false);
    setSearch(snapshot.details.search);
    setReviewExpanded(false);
    setShowNoProductStatus(false);
    setShowNotAffected(false);
    setLoading(true);
  }, []);

  useEffect(() => {
    if (!focusRoute.current || !mainContent.current) return;
    const heading = mainContent.current.querySelector<HTMLElement>("h1");
    if (!heading && loading) return;
    focusRoute.current = false;
    if (heading) {
      heading.tabIndex = -1;
      heading.focus({ preventScroll: true });
    } else {
      mainContent.current.focus({ preventScroll: true });
    }
  }, [route, loading]);

  useEffect(() => {
    // Search terms and inventory filters live only in this tab's memory, not in addresses.
    const history = browserHistory.current ?? {
      token: String(performance.timeOrigin), current: 0, next: 1, entries: new Map<number, EntrySnapshot>(),
    };
    browserHistory.current = history;
    window.history.replaceState({ fortiwatch: history.token, entry: history.current }, "");
    function onPop(event: PopStateEvent) {
      const known = event.state?.fortiwatch === history.token && Number.isSafeInteger(event.state.entry);
      const current = known ? event.state.entry as number : history.next++;
      history.current = current;
      if (!known) window.history.replaceState({ fortiwatch: history.token, entry: current }, "");
      focusRoute.current = true;
      restoreEntry(readViewRoute(), history.entries.get(current) ?? defaultEntry);
    }
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, [restoreEntry]);

  const captureEntry = useCallback((): EntrySnapshot => ({
    inventory: { search: assetSearchInput, vendors: assetVendors, products: assetProducts, sites: inventorySites, retired: showRetiredAssets, team: teamInput,
      sort: assetSort, direction: assetDirection, page: assetPage, pageSize: assetPageSize },
    queue: overviewView.current,
    details: { filter, vendor: vendorFilter, product: productFilter, search, page: findingPage, pageSize: findingPageSize },
    advisoryScope, fromAssets, fromDeviceQueue,
  }), [assetSearchInput, assetVendors, assetProducts, inventorySites, showRetiredAssets, teamInput, assetSort, assetDirection, assetPage, assetPageSize,
    filter, vendorFilter, productFilter, search, findingPage, findingPageSize, advisoryScope, fromAssets, fromDeviceQueue]);

  useEffect(() => {
    const history = browserHistory.current;
    if (history && authMode !== "checking" && authMode !== "signed-out") {
      history.entries.set(history.current, captureEntry());
    }
  }, [authMode, route, captureEntry]);

  const rememberOverview = useCallback((value: QueueViewState) => {
    overviewView.current = value;
    const history = browserHistory.current;
    const entry = history?.entries.get(history.current);
    if (entry) entry.queue = value;
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    fetch("/auth/session", { signal: controller.signal, credentials: "same-origin" })
      .then(async (response) => {
        if (!response.ok || !response.headers.get("content-type")?.includes("application/json")) {
          return null;
        }
        const data = await response.json() as { authenticated?: boolean; auth_mode?: string; username?: string | null };
        if (controller.signal.aborted) return null;
        setLocalAuth(data.auth_mode === "local");
        setUsername(data.authenticated === true && typeof data.username === "string" ? data.username : null);
        return typeof data.authenticated === "boolean" ? data.authenticated : null;
      })
      .then((authenticated) => {
        if (!controller.signal.aborted) setAuthMode(authenticated === null ? "development"
          : authenticated ? "signed-in" : "signed-out");
      })
      .catch(() => { if (!controller.signal.aborted) setAuthMode("development"); });
    return () => controller.abort();
  }, []);

  const teamPreferenceKey = context?.tenant_id && username
    ? `fortiwatch-team:${context.tenant_id}:${username}` : null;
  useEffect(() => {
    if (authMode === "checking" || authMode === "signed-out") return;
    return pollReads((signal) => readJson<{ items: string[]; truncated: boolean }>("/api/teams", signal), (data) => {
      if (!Array.isArray(data.items)) { setTeamError(true); return; }
      setTeamOptions(data); setTeamError(false);
    }, () => setTeamError(true));
  }, [authMode, refresh]);

  useEffect(() => {
    if (authMode === "checking" || authMode === "signed-out") return;
    const siteQuery = siteFilter ? `&site_id=${encodeURIComponent(siteFilter)}` : "";
    const teamParams = new URLSearchParams();
    appendTeamScope(teamParams, activeTeam);
    const teamQuery = teamParams.size ? `&${teamParams}` : "";
    const assetQuery = assetFilter ? `&asset_id=${encodeURIComponent(assetFilter)}` : "";
    const stateQuery = filter === "all" ? "" : `&match_state=${filter.toUpperCase()}`;
    const vendorQuery = vendorFilter.trim() ? `&vendor=${encodeURIComponent(vendorFilter.trim())}` : "";
    const productQuery = productFilter.trim() ? `&product=${encodeURIComponent(productFilter.trim())}` : "";
    const findingOffset = findingPage ? `&offset=${findingPage * findingPageSize}` : "";
    return pollReads((signal) => Promise.all([
      readJson<Context>("/api/context", signal),
      showDetailed || (assetFilter && !deviceWork)
        ? readJson<{ items: Finding[] }>(`/api/findings?limit=${findingPageSize}${siteQuery}${assetQuery}${stateQuery}${vendorQuery}${productQuery}${findingOffset}${teamQuery}`, signal)
        : Promise.resolve({ items: [] as Finding[] }),
      page === "sites" ? Promise.resolve({ items: [] as Site[] })
        : readJson<{ items: Site[] }>(siteFilter
          ? `/api/sites?selected_site_id=${encodeURIComponent(siteFilter)}` : "/api/sites", signal),
      assetFilter && deviceWork
        ? readJson<Asset>(`/api/assets/${encodeURIComponent(assetFilter)}`, signal).catch((cause) => {
          if (cause instanceof ReadError && cause.status === 404) return null;
          throw cause;
        })
        : Promise.resolve(null),
    ]), ([current, found, siteList, device]) => {
      setDeviceIdentity(device);
      const key = current.tenant_id && username ? `fortiwatch-team:${current.tenant_id}:${username}` : null;
      if (key !== loadedTeamPreferenceKey.current) {
        loadedTeamPreferenceKey.current = key;
        let remembered: string | null = null;
        try { if (key) remembered = localStorage.getItem(key); } catch { /* storage disabled */ }
        setPreferredTeam(validTeamSelection(remembered) ? remembered : ALL_TEAMS);
      }
      setContext(current);
      setSourceCheckedAt(Date.now());
      setFindings(found.items);
      setExactFilterPending(false);
      setSites(siteList.items);
      setError(null);
      setLoading(false);
      setWorkspaceRefreshFailed(false);
    }, (cause, background) => {
      if (background && !isAccessError(cause)) { setWorkspaceRefreshFailed(true); return; }
      setError(cause instanceof Error ? cause.message : "Unable to load data");
      setExactFilterPending(false);
      setLoading(false);
    });
  }, [authMode, page, refresh, siteFilter, assetFilter, filter, vendorFilter, productFilter, findingPage, findingPageSize, showDetailed, activeTeam, username, route.catalog, deviceWork]);

  useEffect(() => {
    if (assetSearchInput.trim() === assetSearch) return;
    const timer = window.setTimeout(() => {
      setAssetSearch(assetSearchInput.trim());
      setAssetPage(0);
      setManagedAssetId(null);
    }, 250);
    return () => window.clearTimeout(timer);
  }, [assetSearchInput, assetSearch]);

  const assetParams = new URLSearchParams({ limit: String(assetPageSize) });
  if (siteFilter) assetParams.set("site_id", siteFilter);
  if (assetPage) assetParams.set("offset", String(assetPage * assetPageSize));
  if (assetSearch) assetParams.set("search", assetSearch);
  if (!siteFilter) inventorySites.map(option => option.value).sort().forEach(value => assetParams.append("site_ids", value));
  assetVendors.map(option => option.value).sort().forEach(value => assetParams.append("vendors", value));
  if (showRetiredAssets) assetParams.set("retired", "true");
  if (assetTeam) assetParams.set("team", assetTeam);
  assetProducts.map(option => option.value).sort().forEach(value => assetParams.append("software", value));
  if (assetSort !== "hostname") assetParams.set("sort", assetSort);
  if (assetDirection !== "asc") assetParams.set("direction", assetDirection);
  useEffect(() => {
    const timer = window.setTimeout(() => {
      if (teamInput.trim() === assetTeam) return;
      setAssetTeam(teamInput.trim()); setAssetPage(0); setManagedAssetId(null);
    }, 250);
    return () => window.clearTimeout(timer);
  }, [teamInput, assetTeam]);
  appendTeamScope(assetParams, activeTeam);
  const assetUrl = `/api/assets?${assetParams}`;
  const assetScopeKey = JSON.stringify([assetUrl, assetVisit, authMode]);
  const assetRequestKey = JSON.stringify([assetScopeKey, refresh]);
  const assetPending = assetRequestResult?.key !== assetRequestKey;
  // Refreshes of the same inventory scope must not unmount an open management form.
  const assetLoading = assetPending && assetDataKey !== assetScopeKey;
  const assetError = !assetPending && assetRequestResult?.error === true;

  useEffect(() => {
    if (page !== "assets" || authMode === "checking" || authMode === "signed-out") return;
    return pollReads((signal) => readJson<AssetPage>(assetUrl, signal), (data) => {
      setAssets(data.items);
      setAssetTotal(data.total ?? null);
      setAssetOptions(data.options ?? []);
      setAssetOptionsTruncated(data.options_truncated ?? false);
      setAssetDataKey(assetScopeKey);
      setAssetRequestResult({ key: assetRequestKey, error: false });
      setAssetRefreshFailed(false);
    }, (cause, background) => {
      if (background && !isAccessError(cause)) { setAssetRefreshFailed(true); return; }
      setAssetRequestResult({ key: assetRequestKey, error: true });
    });
  }, [page, authMode, assetUrl, assetScopeKey, assetRequestKey]);

  function changeAssetSort(sort: AssetSort, direction: "asc" | "desc") {
    setAssetSort(sort); setAssetDirection(direction); setAssetPage(0); setManagedAssetId(null);
  }
  function assetSortHeader(label: string, sort: AssetSort, className: string, fields: FilterField[] = []) {
    return <th scope="col" className={className}
      aria-sort={assetSort === sort ? (assetDirection === "asc" ? "ascending" : "descending") : "none"}>
      <span className="column-filter-heading">
        <button type="button" className="asset-sort" onClick={() =>
          changeAssetSort(sort, assetSort === sort && assetDirection === "asc" ? "desc" : "asc")}>
          {label}<span aria-hidden="true">{assetSort === sort ? (assetDirection === "asc" ? "↑" : "↓") : "↕"}</span>
        </button>
        {fields.length > 0 && <ColumnFilters label={fields.map(field => field.label).join(" and ")} fields={fields} />}
      </span>
    </th>;
  }
  function resetAssetPage() { setAssetPage(0); setManagedAssetId(null); }
  const assetSiteField: FilterField = {
    key: "site", label: "Site", values: inventorySites, search: siteDirectorySearch.find,
    options: sites.map(site => ({ value: site.id, label: site.name })),
    apply(values) { setInventorySites(values); resetAssetPage(); },
  };
  const assetSoftwareFields: FilterField[] = [
    { key: "vendor", label: "Vendor", values: assetVendors,
      options: [...new Set(assetOptions.map(option => option.vendor))].sort().map(vendor => ({ value: vendor, label: vendorName(vendor) })),
      apply(values) { setAssetVendors(values); resetAssetPage(); } },
    { key: "product", label: "Product", values: assetProducts,
      options: assetOptions.map(option => ({ value: productKey(option), label: `${vendorName(option.vendor)} / ${softwareName(option.vendor, option.product)}` })),
      apply(values) { setAssetProducts(values); resetAssetPage(); } },
  ];
  const assetTeamField: FilterField = {
    key: "team", label: "Responsible team", mode: "text",
    values: teamInput ? [{ value: teamInput, label: teamInput }] : [],
    apply(values) { const term = values[0]?.value.trim() ?? ""; setTeamInput(term); setAssetTeam(term); resetAssetPage(); },
  };
  const assetLifecycleField: FilterField = {
    key: "lifecycle", label: "Lifecycle", mode: "single",
    fallback: { value: "active", label: "Active assets" },
    options: [{ value: "active", label: "Active assets" }, { value: "retired", label: "Retired assets" }],
    values: showRetiredAssets ? [{ value: "retired", label: "Retired assets" }] : [],
    apply(values) { setShowRetiredAssets(values[0]?.value === "retired"); resetAssetPage(); },
  };
  const assetFilters = [...(siteFilter ? [] : [assetSiteField]), ...assetSoftwareFields, assetTeamField, assetLifecycleField];

  const noProductStatusCount = findings.filter((finding) =>
    !finding.evaluation_stale && finding.reason === NO_FORTIOS_STATUS_REASON).length;
  const notAffectedCount = findings.filter((finding) =>
    !finding.evaluation_stale && finding.match_state === "NOT_AFFECTED").length;
  const visibleFindings = useMemo(() => findings.filter((finding) => {
    const terms = `${finding.hostname} ${finding.product} ${finding.vendor_advisory_id} ${finding.advisory_title ?? ""} ${(finding.matched_cves ?? []).join(" ")}`.toLowerCase();
    return terms.includes(search.trim().toLowerCase()) && (
      showNoProductStatus || search.trim().length > 0 || finding.evaluation_stale
      || finding.reason !== NO_FORTIOS_STATUS_REASON
    ) && (
      showNotAffected || filter === "not_affected" || search.trim().length > 0
      || finding.evaluation_stale || finding.match_state !== "NOT_AFFECTED"
    );
  }), [findings, search, showNoProductStatus, showNotAffected, filter]);
  const reviewCount = visibleFindings.filter((finding) =>
    finding.evaluation_stale || finding.match_state === "UNKNOWN").length;
  const collapseReview = filter === "all" && !assetFilter && !search.trim();
  const confirmedCount = visibleFindings.length - reviewCount;
  const themeAction = theme === "dark" ? "Switch to light mode" : "Switch to dark mode";
  const brand = <div className="brand">
    <picture>
      <source media="(max-width: 640px)" srcSet={`/brand/beacon-mark-on-${theme}.svg`} />
      <img src={`/brand/beacon-wordmark-on-${theme}.svg`} alt="Beacon" width={290} height={64} />
    </picture>
  </div>;
  const themeToggle = <ShellIconButton className="theme-toggle" label={themeAction}
    onClick={() => {
      const next = theme === "dark" ? "light" : "dark";
      applyTheme(next, true);
      setTheme(next);
    }}>
    <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor"
      strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" focusable="false">
      {theme === "light" ? <>
        <circle cx="12" cy="12" r="4" />
        <path d="M12 2v2m0 16v2M2 12h2m16 0h2M4.93 4.93l1.42 1.42m11.3 11.3 1.42 1.42M4.93 19.07l1.42-1.42m11.3-11.3 1.42-1.42" />
      </> : <path d="M20.9 13.35A9 9 0 0 1 10.65 3.1a9 9 0 1 0 10.25 10.25Z" />}
    </svg>
  </ShellIconButton>;

  if (authMode === "checking") return <main className="container"><p role="status">Checking session…</p></main>;
  if (authMode === "signed-out") return <div className="app-shell">
    <header className="topbar">{brand}{themeToggle}</header>
    <main className="container login-main"><section className="message sign-in-panel" aria-labelledby="sign-in-title">
      <h1 id="sign-in-title">Sign in</h1>
      <p>Access requires an explicit workspace grant.</p>
      {localAuth ? <form className="login-form operational-form" onSubmit={(event) => {
        event.preventDefault();
        setLoginError("");
        void login.run(async () => {
          const response = await fetch("/auth/local/login", { method: "POST", credentials: "same-origin",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ username: loginName, password: loginPassword }),
          });
          setLoginPassword("");
          if (!response.ok) { setLoginError("Sign in failed. Check credentials, workspace access or lockout."); return; }
          const session = await fetch("/auth/session", { credentials: "same-origin" });
          if (!session.ok) throw new Error("Session unavailable");
          const data = await session.json() as { authenticated?: boolean; username?: string | null };
          if (data.authenticated !== true) throw new Error("Session unavailable");
          setUsername(typeof data.username === "string" ? data.username : null);
          setLoginName("");
          setLoginError(""); setLoading(true); setAuthMode("signed-in"); setRefresh((value) => value + 1);
        }).catch(() => { setLoginPassword(""); setLoginError("Sign in request failed."); });
      }}>
        <label htmlFor="local-name">Username</label>
        <input id="local-name" value={loginName} required autoComplete="username"
          onChange={(event) => setLoginName(event.target.value)} />
        <label htmlFor="local-password">Password</label>
        <input id="local-password" type="password" value={loginPassword} required autoComplete="current-password"
          onChange={(event) => setLoginPassword(event.target.value)} />
        <button type="submit" disabled={login.pending}>{login.pending ? "Signing in…" : "Sign in"}</button>
        {loginError && <p role="alert">{loginError}</p>}
      </form> : <form action="/auth/login" method="get" className="login-form operational-form">
        <label htmlFor="customer-id">Workspace ID</label>
        <input id="customer-id" name="customer_tenant_id" required
          pattern="[0-9a-fA-F-]{36}" autoComplete="off" />
        <button type="submit">Sign in with Microsoft</button>
      </form>}
    </section></main>
  </div>;

  async function signOut() {
    const response = await fetch("/auth/logout", { method: "POST", credentials: "same-origin", headers: csrfHeader() });
    if (!response.ok) throw new Error("Sign out failed");
    setManagedAssetId(null);
    setUsername(null);
    setContext(null);
    setFindings([]);
    setAssets([]);
    setSites([]);
    setTeamOptions(null); setPreferredTeam(ALL_TEAMS); loadedTeamPreferenceKey.current = null;
    setAssetDataKey(null);
    setAssetRequestResult(null);
    setAssetOptions([]);
    setAssetOptionsTruncated(false);
    setAssetTotal(null);
    browserHistory.current?.entries.clear();
    const next: ViewRoute = { page: "findings", site: "", detail: false, asset: null };
    window.history.replaceState(window.history.state, "", viewHref(next));
    restoreEntry(next, defaultEntry);
    setAuthMode("signed-out");
  }

  function pushView(next: ViewRoute, openedFromAssets = false, openedFromDeviceQueue = false) {
    const history = browserHistory.current;
    const outgoing = captureEntry();
    const incoming = { ...defaultEntry, inventory: outgoing.inventory, fromAssets: openedFromAssets, fromDeviceQueue: openedFromDeviceQueue };
    if (history) {
      for (const id of history.entries.keys()) if (id > history.current) history.entries.delete(id);
      history.entries.set(history.current, outgoing);
      if (history.entries.size >= 100) {
        const oldest = history.entries.keys().next().value;
        if (oldest !== undefined) history.entries.delete(oldest);
      }
      history.current = history.next++;
      history.entries.set(history.current, incoming);
      window.history.pushState({ fortiwatch: history.token, entry: history.current }, "", viewHref(next));
    }
    focusRoute.current = true;
    restoreEntry(next, incoming);
    window.scrollTo(0, 0);
  }

  function chooseTeam(nextTeam: string) {
    if (teamPreferenceKey) {
      try { localStorage.setItem(teamPreferenceKey, nextTeam); } catch { /* storage disabled */ }
    }
    setPreferredTeam(nextTeam);
    pushView({ ...route, team: nextTeam, asset: null, detail: false, deviceWork: false, queue: undefined });
    setTeamInput(""); setAssetTeam(""); setAssetPage(0);
  }

  const teamPicker = teamOptions || activeTeam !== ALL_TEAMS ? <label className="queue-team-filter"><span className="visually-hidden">Team</span>
    <Dropdown id="team-scope" label="Team workspace view" value={activeTeam} onValueChange={chooseTeam}>
      <option value={ALL_TEAMS}>All teams</option>
      <option value={UNASSIGNED_TEAM}>Unassigned</option>
      {activeTeam.startsWith("team:") && !teamOptions?.items.includes(teamName(activeTeam)) &&
        <option value={activeTeam}>{teamName(activeTeam)}</option>}
      {teamOptions?.items.map(team => <option value={`team:${team}`} key={team}>{team}</option>)}
    </Dropdown>
  </label> : null;

  const sitePicker = <label className="queue-site-filter"><span className="visually-hidden">Site</span>
          <Dropdown label="Site for findings and asset impact" id="site-filter" value={siteFilter} search={siteDirectorySearch} onValueChange={(nextValue, name) => {
            if (nextValue) setSites((current) =>
              current.some((site) => site.id === nextValue) ? current : [{ id: nextValue, name }, ...current]);
            restoreSiteFocus.current = true;
            const next = { ...route, site: nextValue, asset: null, deviceWork: false, queue: undefined };
            window.history.replaceState(window.history.state, "", viewHref(next));
            setRoute(next);
            setFromAssets(false);
            overviewView.current = null;
            setRestoredOverview(null);
            setFindingPage(0);
            setAssetPage(0);
            setAssetVendors([]); setAssetProducts([]); setInventorySites([]);
            setManagedAssetId(null);
            setLoading(true);
          }}>
            <option value="">All sites</option>
            {sites.map((site) => <option value={site.id} key={site.id}>{site.name}</option>)}
          </Dropdown></label>;

  function destination(next: Page): ViewRoute {
    return { ...route, page: next, detail: false, asset: null, deviceWork: false, catalog: false, assessments: false, queue: undefined };
  }

  function navigate(next: Page) {
    if (page === next && (next !== "findings" || (!assetFilter && !route.catalog &&
      !showDetailed && !hasFindingDetail && !route.queue))) return;
    pushView(destination(next));
  }

  function followNavigation(event: MouseEvent<HTMLAnchorElement>, next: Page) {
    if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    if (compactNavOpen) {
      setCompactNavOpen(false);
      if (page === next) compactToggle.current?.focus();
    }
    navigate(next);
  }

  function returnToAssets() {
    if (fromAssets) window.history.back();
    else navigate("assets");
  }

  function returnToDeviceQueue() {
    if (fromDeviceQueue) window.history.back();
    else pushView({ ...route, detail: false, deviceWork: true, assessments: false });
  }

  function showFinding(value: string) {
    detailOriginRow.current = value;
    setActiveAction(value);
  }

  function showReview(item: ReviewItem) {
    detailOriginRow.current = [item.asset_id, item.vendor, item.advisory_id].join(":");
    setActiveReview(item);
  }

  function closeFinding() {
    setActiveAction(null);
    setActiveReview(null);
    const id = detailOriginRow.current;
    window.requestAnimationFrame(() => {
      // The queue is re-rendered after detail closes; focus its heading if
      // the original row no longer exists, e.g. after making a decision.
      const button = id ? [...document.querySelectorAll<HTMLElement>("[data-finding-return]")]
        .find((element) => element.dataset.findingReturn === id) : undefined;
      (button ?? document.getElementById("findings-title"))?.focus();
    });
  }

  function toggleNavigation() {
    const next = !navCollapsed;
    setNavCollapsed(next);
    try { window.localStorage.setItem("fortiwatch-nav-collapsed", String(next)); }
    catch { /* The preference remains active for the current page. */ }
  }


  return (
    <div className="app-shell">
      <a className="skip-content" href="#workspace-content" onClick={(event) => {
        event.preventDefault();
        mainContent.current?.focus();
        mainContent.current?.scrollIntoView({ block: "start" });
      }}>Skip to content</a>
      <header className="topbar workspace-topbar">
        {brand}
        <div className="topbar-actions">
          <span className="auto-refresh-note topbar-refresh" title="Checks for new data every 30 seconds at the top of an idle view. Paused while scrolled down, editing or viewing expanded details.">Auto-updates when idle</span>
          {authMode === "development" && <span className="env-badge">Development preview (synthetic inventory only)</span>}
          {themeToggle}
          {authMode === "signed-in" && <AccountMenu username={username} onSignOut={signOut} />}
        </div>
      </header>
      <div className={`workspace${navCollapsed ? " workspace-collapsed" : ""}`}>
        <nav className="workspace-nav" aria-label="Workspace" ref={workspaceNav} data-compact-open={compactNavOpen}>
          <button type="button" className="compact-nav-toggle" ref={compactToggle} aria-expanded={compactNavOpen}
            aria-controls="workspace-destinations" onClick={() => setCompactNavOpen((value) => !value)}>
            <Icon name="menu" size={20} /> Navigation
          </button>
          <div className="workspace-destinations" id="workspace-destinations">
          <a className="nav-link" aria-label="Sites" title="Sites"
            aria-current={page === "sites" ? "page" : undefined} href={viewHref(destination("sites"))} onClick={(event) => followNavigation(event, "sites")}>
            <Icon name="sites" size={20} />
            <span className="nav-label">Sites</span>
          </a>
          <a className="nav-link nav-findings" aria-label="Findings" title="Findings" aria-current={page === "findings" ? "page" : undefined}
            href={viewHref(destination("findings"))} onClick={(event) => followNavigation(event, "findings")}>
              <Icon name="findings" size={20} />
              <span className="nav-label">Findings</span>
            </a>
          <a className="nav-link nav-assets" aria-label="Assets" title="Assets" aria-current={page === "assets" ? "page" : undefined}
            href={viewHref(destination("assets"))} onClick={(event) => followNavigation(event, "assets")}>
              <Icon name="assets" size={20} />
              <span className="nav-label">Assets</span>
            </a>
          <a className="nav-link nav-system-status" aria-label="System status" title="System status" aria-current={page === "system-status" ? "page" : undefined}
            href={viewHref(destination("system-status"))} onClick={(event) => followNavigation(event, "system-status")}>
              <Icon name="systemStatus" size={20} />
              <span className="nav-label">System status</span>
            </a>
          <a className="nav-link nav-audit" aria-label="Audit history" title="Audit history" aria-current={page === "audit" ? "page" : undefined}
            href={viewHref(destination("audit"))} onClick={(event) => followNavigation(event, "audit")}>
              <Icon name="audit" size={20} />
              <span className="nav-label">Audit history</span>
            </a>
          </div>
          <button type="button" className="nav-collapse" aria-label={navCollapsed ? "Expand navigation" : "Collapse navigation"}
            title={navCollapsed ? "Expand navigation" : "Collapse navigation"} aria-expanded={!navCollapsed}
            onClick={toggleNavigation}>
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor"
              strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" focusable="false">
              <rect x="3" y="4" width="18" height="16" rx="2" /><path d="M9 4v16" />
              <path d={navCollapsed ? "m13 9 3 3-3 3" : "m16 9-3 3 3 3"} />
            </svg>
            <span className="nav-label">Collapse</span>
          </button>
        </nav>
      <main className="container" id="workspace-content" ref={mainContent} tabIndex={-1}>
        {page === "sites" ? <SiteOverview canCreate={context?.can_create_site === true && !error} workspaceName={context?.name} workspaceId={context?.tenant_id} canManage={context?.can_manage_sites === true} canRemove={context?.can_remove_inventory === true} onCreated={() => setRefresh((value) => value + 1)} /> : <>
        {page === "findings" && <>
          {(hasFindingDetail || route.catalog || deviceWork || assetFilter) && <div className="detail-back-bar">
            <button type="button" className="source-status-link" onClick={() => {
              if (hasFindingDetail) closeFinding();
              else if (route.catalog) pushView({ ...route, catalog: false });
              else if (route.assessments) returnToDeviceQueue();
              else returnToAssets();
            }}>{hasFindingDetail ? (deviceWork ? "Back to device findings" : "Back to Findings")
              : route.catalog ? "Back to Findings" : route.assessments ? "Back to device findings"
                : deviceWork ? "Back to Assets" : "Back to assets"}</button>
          </div>}
          <div className="page-heading findings-heading-row">
            <h1 id="findings-title" tabIndex={-1}>{route.assessments ? "Assessment history"
              : hasFindingDetail || showDetailed ? "Finding details"
              : route.catalog ? "Advisory catalog" : deviceWork
                ? selectedDevice ? "Findings for " + selectedDevice.hostname : "Device findings" : "Findings"}</h1>
            <p className="coverage-notice">Coverage is limited — absence of a finding does not mean safe</p>
          </div>
        </>}

        {page !== "assets" && showsSiteScope && selectedWorkspace && context && !error &&
          <p className="system-status-note" aria-label="Workspace">{context.name}</p>}
        {showsSiteScope && teamOptions?.truncated && <p className="message">Team list is limited to the first 100 labels.</p>}
        {showsSiteScope && teamError && authMode === "signed-in" && <p className="message" role="status">Team list could not be loaded.</p>}
        {page === "findings" && !loading && (error || workspaceRefreshFailed || sourceAttentionNeeded(context, sourceCheckedAt)) &&
          <p className="source-status-notice">
            Advisory source data may be out of date.{" "}
            <button type="button" className="source-status-link" onClick={() => navigate("system-status")}>
              View system status
            </button>
          </p>}

        {(workspaceRefreshFailed || (page === "assets" && assetRefreshFailed)) && !error && !loading &&
          <p role="status" className="refresh-warning">Automatic update failed. Displayed data may be stale; retrying automatically when idle.</p>}
        {loading && <p role="status" className="message">Loading current data…</p>}
        {error && !loading && <div role="alert" className="error-box">
          Data could not be loaded: {error}. {authMode === "development"
            ? "Check the development API and database." : "Check the API and database."}
          <button type="button" className="secondary" onClick={() => setRefresh((value) => value + 1)}>Retry</button>
        </div>}

        {!loading && !error && page === "findings" && <section aria-labelledby="findings-title">
          {showDetailed && !assetFilter && <div className="section-head">
            <button type="button" className="secondary" onClick={() =>
              pushView({ ...route, detail: false, asset: null })}>Show overview</button>
          </div>}
          {assetFilter && !deviceWork && <p className="asset-scope">
            <span>Showing advisories for <strong>{findings.find((finding) => finding.asset_id === assetFilter)?.hostname
              ?? "the selected device"}</strong>.</span>
          </p>}
          {deviceWork && !selectedDevice && <QueueNotice state="empty">The selected device is unavailable in this scope.</QueueNotice>}
          {deviceWork && selectedDevice && !hasFindingDetail && <p className="system-status-note">
            {softwareName(selectedDevice.vendor, selectedDevice.product)} · {selectedDevice.version}
            {selectedDevice.customer_name && " · " + selectedDevice.customer_name}
            {" · "}{selectedDevice.responsible_team ?? "Unassigned"}
          </p>}
          {!showDetailed && (!assetFilter || selectedDevice) && context?.approved_workqueue && !route.catalog
          && route.queue !== "affected-assets" ? <ApprovedFindings key={JSON.stringify([siteFilter, activeTeam, assetFilter])}
            siteId={siteFilter} sites={sites} team={activeTeam} siteControl={deviceWork ? undefined : sitePicker}
            teamControl={deviceWork ? undefined : teamPicker} assetId={selectedDevice?.id}
            assessmentHref={deviceWork ? viewHref({ ...route, detail: true, deviceWork: false, assessments: true }) : undefined}
            onAssessments={() => pushView({ ...route, detail: true, deviceWork: false, assessments: true }, false, true)}
            mayDecide={Boolean(context.can_assign_team)} refresh={refresh} onSave={() => setRefresh((value) => value + 1)}
            active={activeAction} onActionChange={showFinding} activeReview={activeReview} onReviewChange={showReview}
            catalogueHref={viewHref({ ...route, catalog: true, queue: undefined })}
            onCatalogue={() => pushView({ ...route, catalog: true, queue: undefined })}
            onSystem={() => navigate("system-status")} />
          : !showDetailed && !assetFilter && <>
          <FindingOverview siteControl={sitePicker} teamControl={teamPicker} key={JSON.stringify([siteFilter, vendorFilter, productFilter, activeTeam])} siteId={siteFilter} team={activeTeam}
            initialQueue={route.queue} catalogOnly={route.catalog} technicianQueue={!route.catalog && context?.technician_workqueue} canRecordDecision={context?.can_assign_team} onSystemStatus={() => navigate("system-status")} savedView={restoredOverview} onViewChanged={rememberOverview}
            sites={sites} vendor={vendorFilter} product={productFilter} refresh={refresh}
            onOpenAssetFindings={(asset) => pushView({ ...route, detail: !context?.approved_workqueue, asset,
              deviceWork: context?.approved_workqueue, catalog: false, queue: undefined })}
            advisoryScope={route.catalog ? "imported" : advisoryScope} setAdvisoryScope={route.catalog ? () => {} : setAdvisoryScope}
            onDecisionSaved={() => setRefresh((value) => value + 1)} />
          </>}
          {(showDetailed || (assetFilter && !deviceWork)) && <>
          <div className="workqueue-toolbar operational-action-toolbar finding-detail-toolbar" data-device-scope={Boolean(assetFilter)}
            role="group" aria-label="Finding details controls">
            <QueueSearch label="Search findings on this page" placeholder="Search this page" maxLength={253}
              value={search} onValueChange={setSearch} />
            <label><span className="visually-hidden">Match state</span>
              <Dropdown label="Match state" id="state-filter" value={filter} onValueChange={(nextValue) => {
                setFilter(nextValue as Filter); setFindingPage(0); setLoading(true);
              }}>
                <option value="all">All match states</option>
                <option value="affected">Affected</option>
                <option value="not_affected">Vendor not affected</option>
                <option value="unknown">Unknown</option>
              </Dropdown>
            </label>
            {!assetFilter && teamPicker}
            {!assetFilter && sitePicker}
            {!assetFilter && <form className="finding-exact-filters" aria-label="Exact vendor and product filters"
              onSubmit={(event) => {
                event.preventDefault();
                if (!exactFiltersChanged || exactFilterPending) return;
                setExactFilterPending(true);
                setVendorFilter(vendorDraft.trim()); setProductFilter(productDraft.trim()); setFindingPage(0);
              }}>
              <label><span className="visually-hidden">Vendor (exact)</span>
                <input value={vendorDraft} maxLength={40} placeholder="Vendor (exact)"
                  onChange={(event) => setVendorDraft(event.target.value)} />
              </label>
              <label><span className="visually-hidden">Product (exact)</span>
                <input value={productDraft} maxLength={80} placeholder="Product (exact)"
                  onChange={(event) => setProductDraft(event.target.value)} />
              </label>
              <button type="submit" className="secondary" aria-disabled={!exactFiltersChanged || exactFilterPending}>Apply</button>
            </form>}
          </div>
          {exactFilterPending ? <QueueNotice state="loading">Applying filters…</QueueNotice> : <>
          {noProductStatusCount > 0 && <button type="button" className="secondary review-toggle"
            aria-expanded={showNoProductStatus} onClick={() => setShowNoProductStatus((value) => !value)}>
            {showNoProductStatus ? "Hide" : "Show"} {noProductStatusCount} {noProductStatusCount === 1 ? "assessment" : "assessments"} without FortiOS product status on this page
          </button>}
          {notAffectedCount > 0 && filter !== "not_affected" && <button type="button"
            className="secondary review-toggle" aria-expanded={showNotAffected}
            onClick={() => setShowNotAffected((value) => !value)}>
            {showNotAffected ? "Hide" : "Show"} {notAffectedCount} vendor-not-affected {notAffectedCount === 1 ? "assessment" : "assessments"} on this page
          </button>}
          <p className="export-line"><a href={workspaceApiPath(`/api/findings/export.csv${(() => {
            const params = new URLSearchParams();
            if (filter !== "all") params.set("match_state", filter.toUpperCase());
            if (siteFilter) params.set("site_id", siteFilter);
            if (assetFilter) params.set("asset_id", assetFilter);
            appendTeamScope(params, activeTeam);
            if (vendorFilter.trim()) params.set("vendor", vendorFilter.trim());
            if (productFilter.trim()) params.set("product", productFilter.trim());
            return params.size ? `?${params.toString()}` : "";
          })()}`)}
            download="beacon-findings.csv">Export CSV</a>
            <span>Scope: {assetFilter ? findings.find((finding) => finding.asset_id === assetFilter)?.hostname ?? "Selected device"
              : siteFilter ? sites.find((site) => site.id === siteFilter)?.name ?? "Selected site" : "All sites"}
              {activeTeam !== ALL_TEAMS && ` · Team: ${teamName(activeTeam)}`}
              {" · "}{filter === "all" ? "All match states" : filter === "not_affected" ? "Vendor not affected"
                : filter === "affected" ? "Affected" : "Unknown"}
              {vendorFilter.trim() && ` · Vendor: ${vendorFilter.trim()}`}
              {productFilter.trim() && ` · Product: ${productFilter.trim()}`}
              {" · Maximum 1,000 rows. Page search is not applied."}</span>
          </p>
          {visibleFindings.length === 0 ? <p className="message">No findings in this view. This is not a safety clearance.</p>
            : <>
              {collapseReview && confirmedCount === 0 && <p className="message">No confirmed affected findings on this page. This is not a safety clearance.</p>}
              {collapseReview && reviewCount > 0 && <button type="button" className="secondary review-toggle"
                aria-expanded={reviewExpanded} onClick={() => setReviewExpanded((value) => !value)}>
                {reviewExpanded ? "Hide" : "Show"} {reviewCount} unresolved or pending recheck {reviewCount === 1 ? "assessment" : "assessments"} on this page
              </button>}
              <div className="records">
              {visibleFindings.map((finding) => route.assessments ? <AssessmentHistoryRecord
                key={`${finding.asset_id}-${finding.vendor_advisory_id}`} finding={finding}
                onDecisionSaved={() => setRefresh((value) => value + 1)} /> : <FindingCard
                key={`${finding.asset_id}-${finding.vendor_advisory_id}`} finding={finding} deviceScoped={Boolean(assetFilter)}
                onDecisionSaved={() => setRefresh((value) => value + 1)}
                hidden={collapseReview && !reviewExpanded &&
                  (finding.evaluation_stale || finding.match_state === "UNKNOWN")} />)}
              </div>
            </>}
          <QueuePager label="Finding details pagination" count={`Page ${findingPage + 1}`}
            singlePage={findingPage === 0 && findings.length < findingPageSize}
            pageSize={findingPageSize} onPageSize={(size) => { setFindingPageSize(size); setFindingPage(0); setLoading(true); }}
            previousDisabled={findingPage === 0} nextDisabled={findings.length < findingPageSize || (findingPage + 1) * findingPageSize > 10_000}
            onPrevious={() => { setFindingPage((value) => value - 1); setLoading(true); }}
            onNext={() => { setFindingPage((value) => value + 1); setLoading(true); }} />
          </>}
          </>}
        </section>}

        {!loading && !error && page === "assets" && <section className="assets-page" aria-labelledby="assets-title">
          <div className="page-heading assets-heading">
            <h1 id="assets-title">Assets</h1>
            <div className="asset-heading-actions">
              <button type="button" className="asset-import-action" aria-expanded={assetPanel === "import"} aria-controls="asset-import-panel"
                onClick={() => setAssetPanel((current) => current === "import" ? null : "import")}>Import assets from CMDB CSV</button>
              <button type="button" className="asset-create-action" aria-expanded={assetPanel === "create"} aria-controls="asset-create-panel"
                onClick={() => setAssetPanel((current) => current === "create" ? null : "create")}>New asset</button>
            </div>
          </div>
          {selectedWorkspace && context && <p className="system-status-note" aria-label="Workspace">{context.name}</p>}
          <div className="asset-editor-panel" id="asset-import-panel" hidden={assetPanel !== "import"}>
            <AssetImport onImported={() => setRefresh((value) => value + 1)} />
          </div>
          <div className="asset-editor-panel" id="asset-create-panel" hidden={assetPanel !== "create"}>
            <AssetCreate sites={sites} onCreated={() => setRefresh((value) => value + 1)} />
          </div>
          <div className="workqueue-surface asset-queue">
          {assetLifecycleMessage && <p className="message" role="status">{assetLifecycleMessage}</p>}
          <div className="workqueue-toolbar asset-controls" role="group" aria-label="Inventory controls">
            <QueueSearch label="Search devices" placeholder="Hostname, ID or team" maxLength={253} value={assetSearchInput} onValueChange={setAssetSearchInput} />
            {teamPicker}
            {siteFilter && sitePicker}
            <ColumnFilters label="Inventory" compact fields={assetFilters} />
            <label className="asset-mobile-sort"><span className="visually-hidden">Sort by</span>
              <Dropdown label="Sort by" value={`${assetSort}:${assetDirection}`} onValueChange={(nextValue) => {
              const [sort, direction] = nextValue.split(":") as [AssetSort, "asc" | "desc"];
              changeAssetSort(sort, direction);
            }}>{(["hostname", "site", "software", "team"] as const).flatMap((sort) =>
              (["asc", "desc"] as const).map((direction) => <option key={`${sort}:${direction}`} value={`${sort}:${direction}`}>
                {sort === "hostname" ? "Device" : sort === "site" ? "Site" : sort === "team" ? "Responsible team" : "Software"} {direction === "asc" ? "A–Z" : "Z–A"}
              </option>))}</Dropdown></label>
          </div>
          <QueueFilterSummary site={siteFilter ? sites.find(site => site.id === siteFilter)?.name ?? "Selected site" : ""} filters={
            assetFilters.flatMap(field => field.values.map(option => option.label))
          } onClear={() => {
            for (const field of assetFilters) if (field.values.length) field.apply([]);
          }} />
          {assetOptionsTruncated && <p className="message">Vendor and product options are limited. Search by hostname to find other devices.</p>}
          <div className="table-scroll asset-table"><table aria-busy={assetPending} className={siteFilter ? "asset-table-scoped" : undefined}>
              <thead><tr>{assetSortHeader("Device", "hostname", "asset-col-device")}
                <th scope="col" className="asset-col-id">ID</th>{!siteFilter && assetSortHeader("Site", "site", "asset-col-site", [assetSiteField])}
                {assetSortHeader("Software", "software", "asset-col-software", assetSoftwareFields)}{assetSortHeader("Responsible team", "team", "asset-col-team", [assetTeamField])}<th scope="col" className="asset-col-assessment"><FilterableLabel label="Software assessment" fields={[assetLifecycleField]} /></th>
                <th scope="col" className="asset-col-decision">Decisions</th><th scope="col" className="asset-col-actions">Actions</th></tr></thead>
              <tbody>{!assetLoading && !assetError && assets.map((asset) => <Fragment key={asset.id}>
                <tr className={managedAssetId === asset.id ? "workqueue-clickable-row inventory-row-selected" : "workqueue-clickable-row"}
                  onClick={(event) => {
                    if (event.target instanceof Element && event.target.closest("[data-static-assessment]")) return;
                    openFromRow(event, () => setManagedAssetId((current) => current === asset.id ? null : asset.id));
                  }}>
                <th scope="row">{asset.hostname.split(/(?<=[.-])/).map((part, index) => <Fragment key={index}>{part}<wbr /></Fragment>)}
                  {asset.customer_name && <span className="site-workspace-name">Customer: {asset.customer_name}</span>}</th>
                <td data-label="ID">{asset.external_id ?? "—"}</td>
                {!siteFilter && <td data-label="Site">{sites.find((site) => site.id === asset.site_id)?.name ?? inventorySites.find((site) => site.value === asset.site_id)?.label ?? "Site unavailable"}</td>}
                <td data-label="Software"><SoftwareIdentity vendor={asset.vendor} product={asset.product} version={asset.version} stacked /></td>
                <td data-label="Responsible team">{asset.responsible_team ?? "Unassigned"}</td>
                <td data-label="Software assessment" data-static-assessment>{asset.retired_at ? "Retired" : <AssetAssessment asset={asset} />}</td>
                <td data-label="Decisions" data-static-assessment>{asset.retired_at ? "—" : <AssetHandling asset={asset} />}</td>
                <td data-label="Actions"><div className="inventory-row-actions">
                  <InventoryManageButton name={asset.hostname} expanded={managedAssetId === asset.id}
                    controls={`asset-manage-${asset.id}`}
                    onClick={() => setManagedAssetId((current) => current === asset.id ? null : asset.id)} />
                  <button type="button" className="inventory-row-action row-identity"
                    onClick={() => pushView({ ...route, page: "findings", detail: !context?.approved_workqueue, asset: asset.id,
                      deviceWork: context?.approved_workqueue, catalog: false, queue: undefined }, true)}>
                    <RowNavigation />View findings
                  </button>
                </div></td>
                </tr>
                {managedAssetId === asset.id && <InventoryManagementRow columns={siteFilter ? 7 : 8}>
                    <InventoryManagement id={`asset-manage-${asset.id}`} name={asset.hostname} lifecycle={
                      context?.can_assign_team || (context?.can_remove_inventory && asset.retired_at) ? <>
                        {context?.can_assign_team && <AssetRetirement assetId={asset.id} retired={Boolean(asset.retired_at)}
                          onChanged={(message) => { setManagedAssetId(null); setAssetPage(0);
                            setAssetLifecycleMessage(message); setRefresh((value) => value + 1); }} />}
                        {context?.can_remove_inventory && asset.retired_at && <InventoryRemoval kind="asset"
                          name={asset.hostname} id={asset.id} retiredAt={asset.retired_at} onRemoved={() => {
                            setManagedAssetId(null); setAssetPage(0); setAssetLifecycleMessage("Asset deleted.");
                            setRefresh((value) => value + 1);
                          }} />}
                      </> : undefined
                    }>
                      {context?.can_assign_team && !asset.retired_at && <AssetIdentityEditor asset={asset} sites={sites}
                        onSaved={() => setRefresh((value) => value + 1)} />}
                      {(!context?.can_assign_team || asset.retired_at) && <div className="inventory-management-grid">
                        <div><h3>Software version</h3><p>{asset.version}</p></div>
                        <div><h3>ID</h3><p>{asset.external_id ?? "Not recorded"}</p></div>
                        <div><h3>Responsible team</h3><p>{asset.responsible_team ?? "Unassigned"}</p></div>
                        {asset.customer_name && <div><h3>Customer</h3><p>{asset.customer_name}</p></div>}
                      </div>}
                      <p className="inventory-management-meta">Last recorded {formatTime(asset.last_verified_at)} (Stockholm)</p>
                      <AssetDetail assetId={asset.id} refresh={refresh} />
                    </InventoryManagement>
                </InventoryManagementRow>}
              </Fragment>)}</tbody>
            </table></div>
          {assetLoading ? <QueueNotice state="loading">Loading assets…</QueueNotice>
            : assetError ? <QueueNotice state="error" onRetry={() => setRefresh((value) => value + 1)}>Assets could not be loaded.</QueueNotice>
            : assets.length === 0 && <QueueNotice state="empty">{assetSearch || assetFilters.some(field => field.key !== "lifecycle" && field.values.length)
              ? "No assets match these filters." : showRetiredAssets ? "No retired assets in this scope." : "No active assets in this scope."}</QueueNotice>}
          {!assetLoading && !assetError && <QueuePager className="asset-pager" label="Assets pagination"
            count={assetTotal === null ? `Page ${assetPage + 1}` : resultCount(assetTotal, assetPage * assetPageSize, assets.length, "asset", "assets", assetPageSize)}
            page={assetPending ? undefined : assetPage + 1} lastPage={assetTotal === null ? undefined : Math.min(Math.floor(10_000 / assetPageSize) + 1, Math.ceil(assetTotal / assetPageSize))}
            onPage={(value) => { setManagedAssetId(null); setAssetPage(value - 1); }}
            pageSize={assetPageSize} onPageSize={(value) => { setManagedAssetId(null); setAssetPage(0); setAssetPageSize(value); }}
            singlePage={assetPage === 0 && assetTotal !== null && assetTotal <= assetPageSize}
            previousDisabled={assetPending || assetPage === 0}
            nextDisabled={assetPending || (assetPage + 1) * assetPageSize > 10_000 || (assetTotal === null ? assets.length < assetPageSize : (assetPage + 1) * assetPageSize >= assetTotal)}
            onPrevious={() => { setManagedAssetId(null); setAssetPage((value) => value - 1); }}
            onNext={() => { setManagedAssetId(null); setAssetPage((value) => value + 1); }} />}
          </div>
        </section>}
        {!loading && !error && page === "audit" && <AuditView />}
        {page === "system-status" && !loading && <SystemStatusView context={error ? null : context} checkedAt={sourceCheckedAt} />}
        </>}
      </main>
      </div>
    </div>
  );
}
