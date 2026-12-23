import { formatTime } from "./displayTime";
import { usePendingAction } from "./usePendingAction";
import { workspaceFetch } from "./workspace";
import { useRef, useState } from "react";
import { csrfHeader } from "./auth";

type Finding = {
  asset_id: string;
  vendor: string;
  vendor_advisory_id: string;
  latest_revision_sha256: string;
  latest_asset_fingerprint: string;
};

type WorkflowEvent = {
  id: string;
  state: string;
  reason: string;
  actor_id: string;
  actor_label?: string;
  ticket_reference?: string | null;
  revision_sha256: string;
  asset_fingerprint: string;
  expires_at: string | null;
  created_at: string;
};


// The selected calendar day is inclusive. Persist the following Stockholm
// midnight as an exclusive UTC expiry, independent of the browser time zone.
const stockholmDate = new Intl.DateTimeFormat("sv-SE", {
  year: "numeric", month: "2-digit", day: "2-digit", timeZone: "Europe/Stockholm",
});
const stockholmOffset = new Intl.DateTimeFormat("en-US", {
  timeZone: "Europe/Stockholm", timeZoneName: "longOffset",
});

function expiryAfterStockholmDate(value: string): Date | null {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return null;
  const day = new Date(`${value}T00:00:00Z`);
  if (!Number.isFinite(day.getTime()) || day.toISOString().slice(0, 10) !== value) return null;
  day.setUTCDate(day.getUTCDate() + 1);
  // Stockholm changes offset after midnight, so the offset at UTC midnight
  // is also the offset at local midnight on the same calendar date.
  const zone = stockholmOffset.formatToParts(day).find((part) => part.type === "timeZoneName")?.value;
  const offset = /^GMT([+-])(\d{2}):(\d{2})$/.exec(zone ?? "");
  if (!offset) return null;
  const minutes = (Number(offset[2]) * 60 + Number(offset[3])) * (offset[1] === "-" ? -1 : 1);
  return new Date(day.getTime() - minutes * 60_000);
}

export default function WorkflowPanel({ finding, onSaved, primary = false }: {
  finding: Finding; onSaved?: () => void; primary?: boolean;
}) {
  const [opened, setOpened] = useState(false);
  const [events, setEvents] = useState<WorkflowEvent[]>([]);
  const [state, setState] = useState("INVESTIGATING");
  const [reason, setReason] = useState("");
  const [ticket, setTicket] = useState("");
  const [expiry, setExpiry] = useState("");
  const [message, setMessage] = useState("");
  const [saved, setSaved] = useState(false);
  const [validationError, setValidationError] = useState<"reason" | "expiry" | null>(null);
  const write = usePendingAction();
  const reasonInput = useRef<HTMLTextAreaElement>(null);
  const expiryInput = useRef<HTMLInputElement>(null);
  const path = `/api/findings/${encodeURIComponent(finding.asset_id)}/${encodeURIComponent(finding.vendor)}/${encodeURIComponent(finding.vendor_advisory_id)}/workflow`;
  const reasonErrorId = `decision-reason-error-${finding.asset_id}-${finding.vendor_advisory_id}`;
  const expiryId = `decision-expiry-${finding.asset_id}-${finding.vendor_advisory_id}`;

  async function load() {
    try {
      const response = await workspaceFetch(path, { credentials: "same-origin" });
      if (!response.ok) throw new Error();
      const data = await response.json() as { items: WorkflowEvent[] };
      setEvents(data.items);
      setMessage("");
    } catch {
      setMessage("Workflow history could not be loaded. Close and reopen Decisions and notes to retry.");
    }
  }

  async function submit() {
    const comment = reason.trim();
    if (!comment) {
      setValidationError("reason");
      reasonInput.current?.focus();
      return;
    }
    const expiryDate = state === "ACCEPTED_RISK" ? expiryAfterStockholmDate(expiry) : null;
    if (state === "ACCEPTED_RISK" && (!expiryDate || !Number.isFinite(expiryDate.getTime())
      || expiryDate.getTime() <= Date.now())) {
      setValidationError("expiry");
      expiryInput.current?.focus();
      return;
    }
    setValidationError(null);
    setSaved(false);
    setMessage("");
    try {
      const response = await workspaceFetch(path, {
        method: "POST", credentials: "same-origin",
        headers: { "Content-Type": "application/json", ...csrfHeader() },
        body: JSON.stringify({
          state, reason: comment, expected_event_id: events[0]?.id ?? null,
          expected_revision_sha256: finding.latest_revision_sha256,
          expected_asset_fingerprint: finding.latest_asset_fingerprint,
          ticket_reference: ticket.trim() || null,
          expires_at: expiryDate?.toISOString() ?? null,
        }),
      });
      if (!response.ok) {
        setMessage(response.status === 409
          ? "Finding or workflow changed. Refresh the page before saving."
          : "Decision could not be saved. Check the fields and try again.");
        return;
      }
      setReason("");
      setTicket("");
      setExpiry("");
      await load();
      setSaved(true);
      onSaved?.();
    } catch {
      setMessage("Decision could not be saved. Check the API connection.");
    }
  }

  return <div className="workflow">
    <button type="button" className={primary ? undefined : "secondary"} onClick={() => {
      if (!opened) { setSaved(false); void load(); }
      setOpened(!opened);
    }} aria-expanded={opened} aria-controls={`decision-panel-${finding.asset_id}-${finding.vendor_advisory_id}`}>
      {opened ? "Hide decisions and notes" : primary ? "Record decision" : "Decisions and notes"}</button>
    {opened && <div id={`decision-panel-${finding.asset_id}-${finding.vendor_advisory_id}`}>
      <h4>Record a decision</h4>
      <p>Current decision: {events[0]?.revision_sha256 === finding.latest_revision_sha256
        && events[0]?.asset_fingerprint === finding.latest_asset_fingerprint
        && (!events[0]?.expires_at || new Date(events[0].expires_at) > new Date())
        ? events[0].state.replaceAll("_", " ") : "NEW — review current evidence"}</p>
      {message && <p role="alert">{message}</p>}
      {saved && <p role="status">Decision saved.</p>}
      <form className="operational-form" aria-busy={write.pending} noValidate onSubmit={(event) => { event.preventDefault(); void write.run(submit); }}>
        <label>Decision<select value={state} onChange={(event) => setState(event.target.value)}>
          <option value="INVESTIGATING">Investigating</option>
          <option value="PLANNED">Planned</option>
          <option value="AWAITING_VERIFICATION">Awaiting verification</option>
          <option value="RESOLVED">Resolved</option>
          <option value="ACCEPTED_RISK">Accepted risk</option>
          <option value="NOT_APPLICABLE">Not applicable</option>
        </select></label>
        <label>Comment / reason (required)<textarea ref={reasonInput} required maxLength={2000}
          aria-invalid={validationError === "reason"} aria-describedby={validationError === "reason" ? reasonErrorId : undefined}
          value={reason} onChange={(event) => { setReason(event.target.value); setValidationError(null); }} />
          {validationError === "reason" && <span id={reasonErrorId} className="workflow-field-error" role="alert">
            Add a comment explaining this decision.</span>}</label>
        <label>Ticket reference (optional)<input maxLength={200} value={ticket}
          onChange={(event) => setTicket(event.target.value)} /></label>
        {state === "ACCEPTED_RISK" && <div className="workflow-expiry-field">
          <label htmlFor={expiryId}>Expiry date (required)</label>
          <input id={expiryId} ref={expiryInput} type="date" min={stockholmDate.format(new Date())} required
            aria-describedby={validationError === "expiry" ? `${expiryId}-help ${expiryId}-error` : `${expiryId}-help`}
            aria-invalid={validationError === "expiry"} value={expiry}
            onChange={(event) => { setExpiry(event.target.value); setValidationError(null); }} />
          <span id={`${expiryId}-help`} className="workflow-expiry-help">
            Valid through the selected date (Stockholm).
          </span>
          {validationError === "expiry" && <span id={`${expiryId}-error`} className="workflow-field-error" role="alert">
            Choose today or a future expiry date.</span>}
        </div>}
        <button type="submit" disabled={write.pending}>{write.pending ? "Saving…" : "Save decision"}</button>
      </form>
      <h4>Decision history</h4>
      {events.length === 0 ? <p>No decisions recorded.</p> : <><p className="workflow-history-note">Oldest first (Europe/Stockholm)</p>
        <ol className="workflow-history">{[...events].reverse().map((entry) =>
        <li key={entry.id}>
          <div className="workflow-history-meta"><strong>{entry.state.replaceAll("_", " ")}</strong>
            <time dateTime={entry.created_at}>{formatTime(entry.created_at)}</time>
            <span>by {entry.actor_label || entry.actor_id}</span></div>
          <p className="workflow-comment-label">Comment</p>
          <p className="workflow-comment">{entry.reason}</p>
          {entry.ticket_reference && <p className="workflow-ticket"><strong>Ticket:</strong> {entry.ticket_reference}</p>}
        </li>
      )}</ol>
      </>}
    </div>}
  </div>;
}
