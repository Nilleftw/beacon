import DiagnosticDetails from "./DiagnosticDetails";
import { formatTime } from "./displayTime";
import { workspaceFetch } from "./workspace";
import { useEffect, useState } from "react";

type Observation = {
  id: string;
  source: string;
  old_version: string;
  new_version: string;
  observed_at: string;
};

type Detail = {
  responsible_team?: string | null;
  customer_name?: string | null;
  platform: string | null;
  edition: string | null;
  model: string | null;
  observations: Observation[];
  observations_truncated: boolean;
};

export default function AssetDetail({ assetId, refresh }: { assetId: string; refresh: number }) {
  const [detail, setDetail] = useState<Detail | null>(null);
  const [error, setError] = useState(false);
  useEffect(() => {
    const controller = new AbortController();
    async function load() {
      try {
        const response = await workspaceFetch(`/api/assets/${encodeURIComponent(assetId)}`, {
          credentials: "same-origin", signal: controller.signal,
        });
        if (!response.ok) throw new Error();
        const result = await response.json() as Detail;
        if (controller.signal.aborted) return;
        setDetail(result);
        setError(false);
      } catch {
        if (controller.signal.aborted) return;
        setDetail(null);
        setError(true);
      }
    }
    void load();
    return () => controller.abort();
  }, [assetId, refresh]);

  return <>
    {error && <p role="alert">Asset details could not be loaded.</p>}
    {!detail && !error && <p role="status">Loading asset details…</p>}
    {detail && <DiagnosticDetails className="inventory-management-history" label="Device information and version history">
        <dl>
          <dt>Platform</dt><dd>{detail.platform ?? "Unknown"}</dd>
          <dt>Edition</dt><dd>{detail.edition ?? "Unknown"}</dd>
          <dt>Model</dt><dd>{detail.model ?? "Unknown"}</dd>
        </dl>
        <h3>Manual version observations</h3>
        {detail.observations.length === 0 ? <p>No manual version changes recorded.</p>
          : <ol>{detail.observations.map((item) => <li key={item.id}>
            {item.old_version} → {item.new_version} ({item.source}, {formatTime(item.observed_at)})
          </li>)}</ol>}
        {detail.observations_truncated && <p>Older observations are not shown here.</p>}
      </DiagnosticDetails>}
  </>;
}
