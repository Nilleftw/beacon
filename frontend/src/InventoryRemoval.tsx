import { useId, useRef, useState } from "react";
import { csrfHeader } from "./auth";
import { workspaceFetch } from "./workspace";
import { usePendingAction } from "./usePendingAction";

export default function InventoryRemoval({ kind, id, name, retiredAt, onRemoved }: {
  kind: "site" | "asset"; id: string; name: string; retiredAt: string; onRemoved: () => void;
}) {
  const panel = useRef<HTMLDialogElement>(null);
  const opener = useRef<HTMLButtonElement>(null);
  const cancel = useRef<HTMLButtonElement>(null);
  const title = useId();
  const description = useId();
  const [typed, setTyped] = useState("");
  const [feedback, setFeedback] = useState("");
  const request = usePendingAction();

  async function remove() {
    if (typed !== name) return;
    const response = await workspaceFetch(`/api/${kind}s/${encodeURIComponent(id)}/permanent-removal`, {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", ...csrfHeader() },
      body: JSON.stringify({ expected_retired_at: retiredAt, confirmed_name: typed }),
    });
    if (response.ok) {
      panel.current?.close();
      onRemoved();
      return;
    }
    const code = (await response.json().catch(() => null))?.detail?.code;
    setFeedback(code === "HISTORY_OR_DEPENDENCIES" ? "This record has linked data and must remain retired."
      : code === "OBJECT_CHANGED" || code === "OBJECT_ACTIVE" ? "This record changed. Reopen it before trying again."
      : "This record could not be removed.");
  }

  return <>
    <button ref={opener} className="secondary" type="button" aria-haspopup="dialog" onClick={() => {
      setTyped(""); setFeedback(""); panel.current?.showModal(); cancel.current?.focus();
    }}>Delete permanently</button>
    <dialog ref={panel} aria-labelledby={title} aria-describedby={description} className="inventory-removal-dialog"
      onCancel={(event) => { if (request.pending) event.preventDefault(); }}
      onClose={() => { if (opener.current?.isConnected) opener.current.focus(); }}>
      <h2 id={title}>Delete {name} permanently?</h2>
      <p id={description}>This cannot be undone. Records with linked data cannot be deleted.</p>
      <form className="operational-form" aria-busy={request.pending} onSubmit={(event) => {
        event.preventDefault();
        void request.run(remove).catch(() => setFeedback("Removal request failed."));
      }}>
        <label>Type {name} to confirm<input disabled={request.pending} autoComplete="off" value={typed} onChange={(event) => setTyped(event.target.value)} /></label>
        {feedback && <p role="alert">{feedback}</p>}
        <div className="inventory-danger-footer">
          <button ref={cancel} type="button" className="secondary" disabled={request.pending}
            onClick={() => panel.current?.close()}>Cancel</button>
          <button type="submit" className="inventory-danger-action" disabled={typed !== name || request.pending}>{request.pending ? "Deleting…" : `Delete ${kind}`}</button>
        </div>
      </form>
    </dialog>
  </>;
}
