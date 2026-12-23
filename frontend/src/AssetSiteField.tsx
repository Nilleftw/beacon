import { useId, useState } from "react";
import Dropdown from "./Dropdown";
import { siteDirectorySearch, type SiteOption } from "./siteDirectory";

export default function AssetSiteField({ sites, value, onChange, currentSiteId }: {
  sites: SiteOption[]; value: string; onChange: (siteId: string) => void; currentSiteId?: string;
}) {
  const id = useId();
  // Search can return a Site outside the initial directory page. Keep its
  // label while it is selected, including if background reads replace sites.
  const [picked, setPicked] = useState<SiteOption | null>(null);
  const known = sites.some(site => site.id === value);
  const missingSelection = value && !known
    ? { id: value, name: picked?.id === value ? picked.name : "Current Site" }
    : null;
  const missingCurrent = currentSiteId && currentSiteId !== value && !sites.some(site => site.id === currentSiteId);
  return <div className="asset-assignment-field">
    <label htmlFor={id}>Site</label>
    <Dropdown id={id} label="Site" required value={value}
      search={{ ...siteDirectorySearch, browseHint: sites.length >= 100 ? "Search to find more sites." : undefined }}
      onValueChange={(siteId, name) => { setPicked({ id: siteId, name }); onChange(siteId); }}>
      {!currentSiteId && <option value="">Select site</option>}
      {missingCurrent && <option value={currentSiteId}>Current Site</option>}
      {missingSelection && <option value={missingSelection.id}>{missingSelection.name}</option>}
      {sites.map(site => <option key={site.id} value={site.id}>{site.name}</option>)}
    </Dropdown>
  </div>;
}
