import AssetSiteField from "./AssetSiteField";
import { usePendingAction } from "./usePendingAction";
import { workspaceFetch } from "./workspace";
import { useState } from "react";
import { csrfHeader } from "./auth";

type Site = { id: string; name: string };
const fortinetProducts = [
  { id: "fortios", label: "FortiOS (FortiGate software)" },
  { id: "fortimanager", label: "FortiManager" },
  { id: "fortimanager_cloud", label: "FortiManager Cloud" },
  { id: "fortianalyzer", label: "FortiAnalyzer" },
  { id: "fortianalyzer_cloud", label: "FortiAnalyzer Cloud" },
  { id: "fortianalyzer_bigdata", label: "FortiAnalyzer BigData" },
  { id: "fortiauthenticator", label: "FortiAuthenticator" },
  { id: "fortimail", label: "FortiMail" },
  { id: "fortipam", label: "FortiPAM" },
  { id: "fortirecorder", label: "FortiRecorder" },
  { id: "fortivoice", label: "FortiVoice" },
  { id: "fortiproxy", label: "FortiProxy" },
];

export default function AssetCreate({ sites, onCreated }: {
  sites: Site[];
  onCreated: () => void;
}) {
  const [siteId, setSiteId] = useState("");
  const [hostname, setHostname] = useState("");
  const [externalId, setExternalId] = useState("");
  const [vendor, setVendor] = useState("fortinet");
  const [product, setProduct] = useState("");
  const [customProduct, setCustomProduct] = useState("");
  const [version, setVersion] = useState("");
  const [model, setModel] = useState("");
  const [message, setMessage] = useState("");
  const assetWrite = usePendingAction();
  const ciscoFirewall = vendor === "cisco" && (product === "asa" || product === "ftd");

  async function createAsset() {
    const submittedProduct = vendor === "fortinet" && product === "other" ? customProduct : product;
    const response = await workspaceFetch("/api/assets", {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", ...csrfHeader() },
      body: JSON.stringify({ site_id: siteId, hostname, vendor, product: submittedProduct, version,
        ...(ciscoFirewall && model ? { model } : {}),
        ...(externalId.trim() ? { external_id: externalId.trim() } : {}) }),
    });
    if (!response.ok) {
      const code = (await response.json().catch(() => null))?.detail?.code;
      setMessage(code === "DUPLICATE_EXTERNAL_ID" ? "This ID is already assigned in this workspace."
        : "Asset could not be created. Check the site, fields and duplicates.");
      return;
    }
    setHostname("");
    setExternalId("");
    setVersion("");
    setModel("");
    setMessage("Asset created. Advisory evaluation is queued.");
    onCreated();
  }

  return <section className="asset-import asset-create" aria-label="Create asset">
    <form className="create-asset-form operational-form" aria-busy={assetWrite.pending} onSubmit={(event) => { event.preventDefault(); if (!siteId) return; void assetWrite.run(createAsset).catch(() => setMessage("Asset request failed.")); }}>
      <AssetSiteField sites={sites} value={siteId} onChange={setSiteId} />
      <label>Hostname<input value={hostname} required maxLength={253}
        onChange={(event) => setHostname(event.target.value)} /></label>
      <label>ID<input value={externalId} maxLength={120} placeholder="Optional external ID"
        onChange={(event) => setExternalId(event.target.value)} /></label>
      <label>Vendor<input value={vendor} required maxLength={40}
        onChange={(event) => { setVendor(event.target.value); setProduct(""); setCustomProduct(""); setModel(""); }} /></label>
      {vendor === "fortinet" ? <>
        <label>Product<select value={product} required onChange={(event) => setProduct(event.target.value)}>
          <option value="">Select Fortinet software</option>
          {fortinetProducts.map((item) => <option key={item.id} value={item.id}>{item.label}</option>)}
          <option value="other">Other or unsupported Fortinet product</option>
        </select></label>
        {product === "other" && <label>Product ID<input value={customProduct} required maxLength={80}
          onChange={(event) => setCustomProduct(event.target.value)} /></label>}
        <p>FortiGate hardware is distinct from FortiOS software. Unsupported products stay UNKNOWN.</p>
      </> : <label>Product<input value={product} required maxLength={80}
        onChange={(event) => setProduct(event.target.value)} /></label>}
      <label>Version<input value={version} required maxLength={80}
        onChange={(event) => setVersion(event.target.value)} /></label>
      {ciscoFirewall && <label>Hardware model<input value={model} maxLength={80}
        placeholder="FPR-1010" onChange={(event) => setModel(event.target.value)} /></label>}
      <div className="operational-form-footer"><button type="submit" disabled={assetWrite.pending || !siteId}>{assetWrite.pending ? "Adding asset…" : "Add asset"}</button></div>
    </form>
    {message && <p role="status">{message}</p>}
  </section>;
}
