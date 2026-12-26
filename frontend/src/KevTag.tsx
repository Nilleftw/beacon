import { KevTag as SharedKevTag } from "./AdvisoryTags";
import "./filter-controls.scss";

export default function KevTag({ detail }: { detail?: string }) {
  return <span className="beacon-carbon-kev-theme known-exploited-badge" title={detail}>
    <SharedKevTag detail={detail} />
  </span>;
}
