import type { ReactNode } from "react";

type State = "loading" | "empty" | "error" | "stale";

export default function QueueNotice({ state, children, onRetry }: {
  state: State; children: ReactNode; onRetry?: () => void;
}) {
  const role = state === "error" ? "alert" : "status";
  const variant = state === "error" ? "error-box" : state === "stale" ? "refresh-warning" : "message";
  return <div className={`queue-notice ${variant}`} data-state={state}>
    <p role={role}>{children}</p>
    {onRetry && <button type="button" className="secondary" onClick={onRetry}>Retry</button>}
  </div>;
}
