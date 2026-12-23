import { useId, useRef, useState } from "react";
import { csrfHeader } from "./auth";
import type { Finding } from "./FindingCard";
import { appendTeamScope } from "./teamScope";
import { usePendingAction } from "./usePendingAction";
import { workspaceFetch } from "./workspace";
import WorkflowStatus from "./WorkflowStatus";
import "./batchDecision.css";

type BatchDevice = { asset_id: string; hostname: string; site_id: string; site_name: string; version: string };
type Preview = {
  asset_id: string; hostname: string; site: string; version: string; workflow: string;
  expected_event_id: string | null; expected_revision_sha256: string; expected_asset_fingerprint: string;
};

async function read<T>(path: string): Promise<T> {
  const response = await workspaceFetch(path, { credentials: "same-origin" });
  if (!response.ok) throw new Error("Cannot read the selected finding.");
  return response.json() as Promise<T>;
}

export default function BatchDecision({ devices, vendor, advisory, team, onSaved }: {
  devices: BatchDevice[];
  vendor: string;
  advisory: string;
  team: string;
  onSaved: () => void;
}) {
  const panel = useRef<HTMLDialogElement>(null);
  const opener = useRef<HTMLButtonElement>(null);
  const cancel = useRef<HTMLButtonElement>(null);
  const [preview, setPreview] = useState<Preview[]>([]);
  const [state, setState] = useState("");
  const [reason, setReason] = useState("");
  const [ticket, setTicket] = useState("");
  const [feedback, setFeedback] = useState("");
  const [blocked, setBlocked] = useState(false);
  const request = usePendingAction();
  const title = useId();
  const description = useId();

  async function prepare() {
    setBlocked(false);
    setPreview([]); setReason(""); setState(""); setTicket(""); setFeedback("");
    panel.current?.showModal();
    cancel.current?.focus();
    const records: Preview[] = [];
    // Bound reads for older pilots and avoid a burst of 50 concurrent requests.
    for (let i = 0; i < devices.length; i += 4) {
      records.push(...await Promise.all(devices.slice(i, i + 4).map(async (device) => {
        const scope = new URLSearchParams({ asset_id: device.asset_id, site_id: device.site_id,
          vendor, advisory_id: advisory, limit: "1" });
        appendTeamScope(scope, team);
        const [{ items }, history] = await Promise.all([
          read<{ items: Finding[] }>("/api/findings?" + scope),
          read<{ items: { id: string }[] }>("/api/findings/" + [
            device.asset_id, vendor, advisory, "workflow",
          ].map(encodeURIComponent).join("/")),
        ]);
        const exact = items.find(row => row.asset_id === device.asset_id && row.site_id === device.site_id &&
          row.vendor === vendor && row.vendor_advisory_id === advisory);
        if (!exact || exact.evaluation_stale || exact.retired_at || exact.match_state !== "AFFECTED") throw new Error();
        return { asset_id: exact.asset_id, hostname: exact.hostname, site: device.site_name, version: exact.version,
          workflow: exact.workflow_state ?? "NEW", expected_event_id: history.items[0]?.id ?? null,
          expected_revision_sha256: exact.latest_revision_sha256,
          expected_asset_fingerprint: exact.latest_asset_fingerprint };
      })));
    }
    setPreview(records);
  }

  async function save() {
    if (blocked || !preview.length || !reason.trim() || !["RESOLVED", "NOT_APPLICABLE"].includes(state)) return;
    const response = await workspaceFetch("/api/findings/workflow/batch", {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", ...csrfHeader() },
      body: JSON.stringify({ vendor, advisory_id: advisory, state, reason: reason.trim(),
        ticket_reference: ticket.trim() || null, items: preview.map(item => ({
          asset_id: item.asset_id, expected_event_id: item.expected_event_id,
          expected_revision_sha256: item.expected_revision_sha256,
          expected_asset_fingerprint: item.expected_asset_fingerprint,
        })) }),
    });
    if (response.ok) {
      panel.current?.close(); onSaved(); return;
    }
    setBlocked(true);
    setFeedback(response.status === 409
      ? "An assessment or decision changed. Nothing was saved. Close and review the selection again."
      : "This batch was not saved. Close and review the selection before trying again.");
  }

  const selectionCount = preview.length || devices.length;

  return <>
    <button ref={opener} className="secondary" type="button" aria-haspopup="dialog"
      disabled={request.pending || !devices.length || devices.length > 25}
      onClick={() => void request.run(prepare).catch(() =>
        setFeedback("The selected findings could not be verified. No decisions were saved."))}>
      Review selected devices
    </button>
    <dialog ref={panel} className="inventory-removal-dialog batch-decision-dialog" aria-labelledby={title}
      aria-describedby={description} onClose={() => opener.current?.focus()}
      onCancel={event => { if (request.pending && preview.length) event.preventDefault(); }}>
      <h2 id={title}>Record decision for {selectionCount} {selectionCount === 1 ? "device" : "devices"}</h2>
      <p id={description}>{advisory} · This records an analyst decision. Software applicability and patch verification do not change.</p>
      {!preview.length && request.pending && <p role="status">Checking selected devices…</p>}
      {preview.length > 0 && <ul aria-label="Devices receiving this decision" className="batch-decision-preview">
        {preview.map(device => <li key={device.asset_id}>
          <div><strong>{device.hostname}</strong><div>{device.site} · {device.version}</div></div>
          <WorkflowStatus state={device.workflow} />
        </li>)}
      </ul>}
      <form className="operational-form" aria-busy={request.pending} onSubmit={event => {
        event.preventDefault();
        void request.run(save).catch(() => {
          setBlocked(true);
          setFeedback("The server result could not be confirmed. Refresh and check decision history before trying again.");
        });
      }}>
        {preview.length > 0 && <>
          <label><span>Decision</span><select value={state} required onChange={event => setState(event.target.value)}>
            <option value="" disabled>Choose decision</option>
            <option value="NOT_APPLICABLE">Not applicable</option>
            <option value="RESOLVED">Resolved</option>
          </select></label>
          <label><span>Reason</span><textarea required maxLength={2000}
            value={reason} onChange={event => setReason(event.target.value)} /></label>
          <label><span>Ticket reference (optional)</span><input maxLength={200} value={ticket}
            onChange={event => setTicket(event.target.value)} /></label>
        </>}
        {feedback && <p role="alert">{feedback}</p>}
        <div className="inventory-danger-footer">
          <button ref={cancel} type="button" className="secondary" disabled={request.pending && preview.length > 0}
            onClick={() => panel.current?.close()}>Cancel</button>
          <button type="submit" disabled={!preview.length || !state || !reason.trim() || request.pending || blocked}>
            Save decision
          </button>
        </div>
      </form>
    </dialog>
  </>;
}
