import DiagnosticDetails from "./DiagnosticDetails";
import { usePendingAction } from "./usePendingAction";
import { workspaceFetch } from "./workspace";
import { useEffect, useRef, useState } from "react";
import { csrfHeader } from "./auth";

type Site = { id: string; name: string };
type Problem = { row: number; code: string };
type Change = { action: "CREATE" | "UPDATE_VERSION" | "CORRECT_SOFTWARE" | "LINK_EXTERNAL_ID"; site_id: string; hostname: string;
  external_id?: string | null; old_version?: string | null; new_version?: string; old_software?: string; new_software?: string };
type Preview = { sha256: string; row_count: number; valid_count?: number; problems: Problem[];
  warnings?: Problem[];
  corrected_count?: number; linked_count?: number;
  state_sha256?: string; create_count?: number; update_count?: number; unchanged_count?: number;
  changes?: Change[]; changes_truncated?: boolean };

const problemMessages: Record<string, string> = {
  UNKNOWN_SITE: "Site does not exist in this customer. Check the exact site name.",
  INVALID_SITE_NAME: "Site name is empty, too long or has surrounding spaces.",
  INVALID_SITE_ID: "Site ID is not a valid UUID.",
  INVALID_COLUMN_COUNT: "The row does not have the same number of columns as the template.",
  INVALID_ASSET_FIELD: "An asset field is invalid. Check hostname, product and version.",
  DUPLICATE_IN_FILE: "This site and hostname appear more than once in the file.",
  DUPLICATE_EXISTING: "This asset already exists. Use reconciliation mode to update its version.",
  DUPLICATE_EXTERNAL_ID: "This ID already exists or appears more than once in the file.",
  EXTERNAL_ID_CONFLICT: "This ID conflicts with another asset or Site. Review both records before importing.",
  ASSET_RETIRED: "This asset is retired. Review its identity before importing.",
  IDENTITY_MISMATCH: "Existing vendor, product, platform, edition or model differs. Review this row manually.",
  FORMULA_LIKE_VALUE: "A cell starts with a spreadsheet formula character.",
};

const assessmentWarnings: Record<string, string> = {
  SOFTWARE_FAMILY_IN_PLATFORM: "Move the software family from platform to product. Put the hardware model in model.",
  UNSUPPORTED_SOFTWARE_FAMILY: "Software family is not supported for matching. Check product, for example fortios or ios_xe.",
  UNSUPPORTED_CISCO_FIREWALL_MODEL: "ASA and FTD matching currently requires a supported Firepower 1000 or 2100 model code.",
  UNSUPPORTED_SOFTWARE_QUALIFIERS: "The platform or edition is not supported for matching this software family.",
  UNSUPPORTED_VERSION_FORMAT: "The installed version format or build is not supported for matching this software family.",
};

export default function AssetImport({ onImported }: { onImported: () => void }) {
  const [sites, setSites] = useState<Site[]>([]);
  const [file, setFile] = useState<File | null>(null);
  const [mode, setMode] = useState<"create" | "reconcile">("create");
  const [correctColumns, setCorrectColumns] = useState(false);
  const correctionQuery = correctColumns ? "?correct_columns=true" : "";
  const [preview, setPreview] = useState<Preview | null>(null);
  const corrections = preview?.changes?.filter((change) => change.action === "CORRECT_SOFTWARE") ?? [];
  const otherChanges = preview?.changes?.filter((change) => change.action !== "CORRECT_SOFTWARE") ?? [];
  const [message, setMessage] = useState("");
  const write = usePendingAction();
  const raw = useRef<Uint8Array<ArrayBuffer> | null>(null);
  const previewRequest = useRef(0);

  function resetPreview() {
    previewRequest.current += 1;
    raw.current = null;
    setPreview(null);
    setMessage("");
  }

  useEffect(() => {
    const controller = new AbortController();
    workspaceFetch("/api/sites", { signal: controller.signal, credentials: "same-origin" })
      .then((response) => { if (!response.ok) throw new Error(); return response.json() as Promise<{ items: Site[] }>; })
      .then((data) => setSites(data.items))
      .catch(() => { if (!controller.signal.aborted) setMessage("Sites could not be loaded."); });
    return () => controller.abort();
  }, []);

  async function check() {
    if (!file) return;
    resetPreview();
    const requestId = previewRequest.current;
    if (file.size > 1_000_000) {
      setMessage("CSV exceeds the 1 MB limit.");
      return;
    }
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      const response = await workspaceFetch(mode === "reconcile"
        ? `/api/assets/import/reconcile/preview${correctionQuery}` : "/api/assets/import/preview", {
        method: "POST", credentials: "same-origin", body: bytes,
        headers: { "Content-Type": "text/csv", ...csrfHeader() },
      });
      if (!response.ok) throw new Error();
      const data = await response.json() as Preview;
      if (requestId !== previewRequest.current) return;
      raw.current = bytes;
      setPreview(data);
    } catch {
      if (requestId === previewRequest.current) setMessage("CSV preview failed. Check the file and API access.");
    }
  }

  async function commit() {
    if (!preview || !raw.current || preview.problems.length) return;
    try {
      const response = await workspaceFetch(mode === "reconcile"
        ? `/api/assets/import/reconcile/commit${correctionQuery}` : "/api/assets/import/commit", {
        method: "POST", credentials: "same-origin", body: raw.current,
        headers: { "Content-Type": "text/csv", "X-Preview-SHA256": preview.sha256,
          ...(mode === "reconcile" ? { "X-Preview-State-SHA256": preview.state_sha256 ?? "" } : {}),
          ...csrfHeader() },
      });
      if (!response.ok) throw new Error();
      const data = await response.json() as { imported_count: number; updated_count?: number;
        unchanged_count?: number; corrected_count?: number; linked_count?: number };
      const updated = data.updated_count ?? 0;
      const created = data.imported_count;
      setMessage(mode === "reconcile"
        ? `${created} ${created === 1 ? "asset" : "assets"} created, ${updated} ${updated === 1 ? "version" : "versions"} updated${data.corrected_count ? `, ${data.corrected_count} software fields corrected` : ""}, ${data.unchanged_count ?? 0} unchanged.${data.linked_count ? ` Linked ${data.linked_count} external IDs.` : ""} Evaluation is queued for changes.`
        : `${data.imported_count} assets imported. Advisory evaluation is queued; refresh findings shortly.`);
      setPreview(null);
      raw.current = null;
      setFile(null);
      onImported();
    } catch {
      setMessage("Import was not committed. Preview again and check for duplicate assets.");
    }
  }

  return <section className="asset-import" aria-label="CSV import">
    <p><a href="/asset-import-template.csv" download="asset-import-template.csv">Download CSV template</a></p>
    <form className="operational-form" aria-busy={write.pending} onSubmit={(event) => { event.preventDefault(); void write.run(check); }}>
      <label>CSV file<input type="file" accept=".csv,text/csv" required disabled={write.pending && !!preview} onChange={(event) => {
        setFile(event.target.files?.[0] ?? null);
        resetPreview();
      }} /></label>
      <label>Import mode<select value={mode} disabled={write.pending && !!preview} onChange={(event) => {
        setMode(event.target.value as "create" | "reconcile");
        setCorrectColumns(false);
        resetPreview();
      }}>
        <option value="create">Create new assets only</option>
        <option value="reconcile">Reconcile CMDB export: create and update versions</option>
      </select></label>
      {mode === "reconcile" && <label className="import-correction-option"><input type="checkbox" checked={correctColumns} disabled={write.pending && !!preview}
        onChange={(event) => {
          setCorrectColumns(event.target.checked);
          resetPreview();
        }} /> Allow correction of misplaced software and model fields</label>}
      <div className="operational-form-footer"><button type="submit" disabled={write.pending}>{write.pending && !preview ? "Preparing preview…" : "Preview CSV"}</button></div>
    </form>
    <DiagnosticDetails className="import-format" label="CSV format and supported products">
      <p>Columns: <code>site_name,hostname,vendor,product,version,platform,edition,model</code>. Site names must match an existing site exactly. Add <code>external_id</code> as an optional final column.</p>
      <p><code>product</code> is the software family, <code>model</code> is the hardware model,
        and <code>version</code> is the installed release. Cisco product IDs are <code>ios_xe</code>, <code>asa</code> and <code>ftd</code>.
        For ASA and FTD include a model code such as <code>FPR-1010</code> or <code>FPR-2110</code>.
        Leave platform and edition empty when they do not apply.</p>
      <p>For Fortinet, use <code>vendor=fortinet</code> and an exact software product ID such as
        <code>fortios</code>, <code>fortimanager</code>, <code>fortimanager_cloud</code>,
        <code>fortianalyzer</code> or <code>fortianalyzer_cloud</code>. Other products remain UNKNOWN
        until a source rule is supported.</p>
      {mode === "reconcile" && <p>An exact external ID takes precedence over hostname within the Site. Imports do not rename or move assets. Existing rows can link a new ID and update the version. With column correction enabled, the previous platform can move to product and the previous product to model. The version must stay the same for that correction.</p>}
    </DiagnosticDetails>
    {message && <p role="status">{message}</p>}
    {preview && <div className="import-preview">
      <p>{mode === "reconcile"
        ? `${preview.row_count} ${preview.row_count === 1 ? "row" : "rows"}: ${preview.create_count ?? 0} new, ${preview.update_count ?? 0} version ${preview.update_count === 1 ? "update" : "updates"}, ${preview.unchanged_count ?? 0} unchanged.`
        : `${preview.row_count} ${preview.row_count === 1 ? "row" : "rows"}; ${preview.valid_count ?? 0} valid.`}</p>
      {!!preview.linked_count && <p>{preview.linked_count} external {preview.linked_count === 1 ? "ID" : "IDs"} to link</p>}
      {!!preview.corrected_count && <section aria-label="Software field corrections">
        <p>{preview.corrected_count} software field {preview.corrected_count === 1 ? "correction" : "corrections"}</p>
        <ul className="import-corrections">{corrections.map((change) => {
          const siteName = sites.find((site) => site.id === change.site_id)?.name;
          return <li key={`${change.site_id}-${change.hostname}`}>
            <strong>{change.hostname}</strong>{siteName && <> ({siteName})</>}
            <dl>
              <dt>Current</dt><dd>{change.old_software?.replaceAll(" · ", ", ")}</dd>
              <dt>From CSV</dt><dd>{change.new_software?.replaceAll(" · ", ", ")}</dd>
            </dl>
          </li>;
        })}</ul>
      </section>}
      {mode === "reconcile" && otherChanges.length > 0 && <div className="table-scroll"><table>
        <thead><tr><th scope="col">Action</th><th scope="col">Hostname</th><th scope="col">Site</th><th scope="col">Current</th><th scope="col">From CSV</th></tr></thead>
        <tbody>{otherChanges.map((change) => <tr key={`${change.action}-${change.site_id}-${change.hostname}`}>
          <td>{change.action === "CREATE" ? "Create" : change.action === "LINK_EXTERNAL_ID" ? "Link ID" : "Update version"}</td>
          <th scope="row">{change.hostname}</th><td>{sites.find((site) => site.id === change.site_id)?.name ?? change.site_id}</td>
          <td>{change.old_version ?? "—"}</td><td>{change.action === "LINK_EXTERNAL_ID" ? change.external_id : change.new_version}</td>
        </tr>)}</tbody>
      </table></div>}
      {mode === "reconcile" && preview.changes_truncated &&
        <p>Only the first 25 rows of each change type are shown.</p>}
      {!!preview.warnings?.length && <details open={preview.warnings.length <= 5}>
        <summary>Assessment warnings ({preview.warnings.length})</summary>
        <p>These rows can be saved if there are no import errors. Review these fields before relying on assessments.</p>
        <ul>{preview.warnings.map((warning) => <li key={`${warning.row}-${warning.code}`}>
          Row {warning.row}: {assessmentWarnings[warning.code] ?? "Review software fields before matching."}
        </li>)}</ul>
      </details>}
      {preview.problems.length ? <ul>{preview.problems.map((problem) =>
        <li key={`${problem.row}-${problem.code}`}>Row {problem.row}: {problemMessages[problem.code] ?? problem.code}</li>
      )}</ul> : <button type="button" disabled={write.pending} onClick={() => { void write.run(commit); }}>{write.pending ? "Importing…" : "Commit import"}</button>}
    </div>}
  </section>;
}
