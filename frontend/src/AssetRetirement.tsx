import { useState } from "react";
import { csrfHeader } from "./auth";
import { workspaceFetch } from "./workspace";
import { usePendingAction } from "./usePendingAction";

export default function AssetRetirement({ assetId, retired, onChanged }: {
  assetId: string; retired: boolean; onChanged: (message: string) => void;
}) {
  const [message, setMessage] = useState("");
  const request = usePendingAction();

  async function change() {
    setMessage("");
    const response = await workspaceFetch(`/api/assets/${encodeURIComponent(assetId)}/retirement`, {
      method: "PATCH", credentials: "same-origin",
      headers: { "Content-Type": "application/json", ...csrfHeader() },
      body: JSON.stringify({ action: retired ? "restore" : "retire" }),
    });
    if (response.ok) {
      onChanged(retired ? "Asset restored." : "Asset retired. Its history is preserved.");
      return;
    }
    const code = (await response.json().catch(() => null))?.detail?.code;
    setMessage(code === "SITE_RETIRED" ? "Restore this asset’s Site first."
      : code === "NOTIFICATION_IN_PROGRESS" ? "A notification is being delivered. Try again once it completes."
      : "Could not change the asset’s lifecycle state.");
  }

  return <div>
    <button className="secondary" type="button" disabled={request.pending}
      onClick={() => void request.run(change).catch(() => setMessage("Asset request failed."))}>
      {retired ? "Restore asset" : "Retire asset"}
    </button>
    {message && <p role="status">{message}</p>}
  </div>;
}
