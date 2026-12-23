import AssetSiteField from "./AssetSiteField";
import { useState } from "react";
import AssetAssignmentField, { type AssignmentChoice } from "./AssetAssignmentField";
import { csrfHeader } from "./auth";
import { workspaceFetch } from "./workspace";
import { usePendingAction } from "./usePendingAction";

type Identity = {
  id: string; hostname: string; site_id: string; version: string;
  external_id?: string | null;
  customer_name?: string | null; responsible_team?: string | null;
};

export default function AssetIdentityEditor({ asset, sites, onSaved }: {
  asset: Identity; sites: { id: string; name: string }[]; onSaved: () => void;
}) {
  const [hostname, setHostname] = useState(asset.hostname);
  const [externalId, setExternalId] = useState(asset.external_id ?? "");
  const [site, setSite] = useState(asset.site_id);
  const [customer, setCustomer] = useState<AssignmentChoice>({ mode: "known", name: asset.customer_name ?? "" });
  const [team, setTeam] = useState<AssignmentChoice>({ mode: "known", name: asset.responsible_team ?? "" });
  const [version, setVersion] = useState(asset.version);
  const [message, setMessage] = useState("");
  const action = usePendingAction();
  const valid = hostname.trim() !== "" && Boolean(site) && version.trim() !== "" &&
    [customer, team].every((choice) => choice.mode === "known" || !!choice.name.trim());
  const customerChanged = (customer.name.trim() || null) !== (asset.customer_name ?? null);
  const teamChanged = (team.name.trim() || null) !== (asset.responsible_team ?? null);
  const versionChanged = version.trim() !== asset.version;
  const idChanged = (externalId.trim() || null) !== (asset.external_id ?? null);
  const changed = idChanged || customerChanged || teamChanged || versionChanged || hostname.trim().toLowerCase() !== asset.hostname || site !== asset.site_id;
  async function save() {
    setMessage("");
    const response = await workspaceFetch(`/api/assets/${encodeURIComponent(asset.id)}/identity`, {
      method: "PATCH", credentials: "same-origin",
      headers: { "Content-Type": "application/json", ...csrfHeader() },
      body: JSON.stringify({ hostname: hostname.trim(), site_id: site,
        expected_hostname: asset.hostname, expected_site_id: asset.site_id,
        ...(idChanged ? { external_id: { expected: asset.external_id ?? null, name: externalId.trim() || null } } : {}),
        ...(customerChanged ? { customer: { expected: asset.customer_name ?? null, name: customer.name.trim() || null } } : {}),
        ...(teamChanged ? { team: { expected: asset.responsible_team ?? null, name: team.name.trim() || null } } : {}),
        ...(versionChanged ? { software_version: { expected: asset.version, name: version.trim() } } : {}),
      }),
    });
    if (!response.ok) {
      const code = (await response.json().catch(() => null))?.detail?.code;
      setMessage(code === "ASSET_CHANGED" ? "The asset changed elsewhere. Reopen it before saving."
        : code === "DUPLICATE_EXTERNAL_ID" ? "This ID is already assigned in this workspace."
        : "Could not save the asset. Check the hostname, Site and duplicates.");
      return;
    }
    setMessage(versionChanged ? "Changes saved. Advisory recheck queued." : "Changes saved.");
    setCustomer({ mode: "known", name: customer.name.trim() });
    setTeam({ mode: "known", name: team.name.trim() });
    onSaved();
  }
  return <form className="operational-form inventory-management-form" aria-busy={action.pending} onSubmit={(event) => {
    event.preventDefault();
    if (valid && changed) void action.run(save).catch(() => setMessage("Asset request failed."));
  }}>
    <div className="inventory-management-grid">
      <label><span>Hostname</span><input required maxLength={253} value={hostname} onChange={(event) => setHostname(event.target.value)} /></label>
      <AssetSiteField sites={sites} value={site} currentSiteId={asset.site_id} onChange={setSite} />
      <label><span>Software version</span><input required maxLength={80} value={version}
        onChange={(event) => setVersion(event.target.value)} /></label>
      <AssetAssignmentField field="team" current={asset.responsible_team} choice={team} onChange={setTeam} />
      <label><span>ID</span><input value={externalId} maxLength={120} placeholder="Optional external ID"
        onChange={(event) => setExternalId(event.target.value)} /></label>
      <AssetAssignmentField field="customer" current={asset.customer_name} choice={customer} onChange={setCustomer} />
    </div>
    <button type="submit" disabled={!valid || !changed || action.pending}>{action.pending ? "Saving…" : "Save changes"}</button>
    {message && <p role="status">{message}</p>}
  </form>;
}
