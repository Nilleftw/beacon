import { hasSoftwareName, softwareName, vendorName } from "./softwareNames";
import { displaySoftwareVersion } from "./softwareVersion";

// Only known product identifiers receive friendly names. Preserve an unknown
// inventory product exactly as recorded so mapping errors remain visible.
export default function SoftwareIdentity({ vendor, product, version, stacked = false }: {
  vendor: string; product: string; version: string; stacked?: boolean;
}) {
  const name = <>{vendorName(vendor)} / {hasSoftwareName(vendor, product)
    ? softwareName(vendor, product) : <span className="software-unmapped" title="Unrecognized inventory product identifier">{product}<span className="software-unmapped-label"> (unmapped)</span></span>}</>;
  const release = <span className="software-release">{displaySoftwareVersion(vendor, version)}</span>;
  return stacked ? <span className="workqueue-stack">{name}<br />{release}</span> : <>{name} {release}</>;
}
