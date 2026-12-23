import DiagnosticDetails from "./DiagnosticDetails";
import { useEffect, useState } from "react";
import { FindingAssessment, FindingGuidance, type Finding } from "./FindingCard";
import SoftwareIdentity from "./SoftwareIdentity";
import WorkflowPanel from "./WorkflowPanel";
import WorkflowStatus from "./WorkflowStatus";
import Dropdown from "./Dropdown";
import { appendTeamScope } from "./teamScope";
import { workspaceFetch } from "./workspace";

export type ActionMember = { vendor: string; id: string; title: string | null; workflow_state?: string };
export type TechnicianAction = {
  asset_id: string; hostname: string; site_name: string; vendor: string; product: string;
  version: string; minimum: string | null; severity: string | null; kev: boolean;
  advisory_count: number; advisories: ActionMember[]; planned_count?: number; review_count?: number;
  awaiting_count?: number;
};

export function nextStep(action: TechnicianAction): string {
  if (action.review_count) return "Review changed evidence";
  if ((action.awaiting_count ?? 0) === action.advisory_count) return "Verify installed version after change";
  if (action.minimum) return (action.planned_count ?? 0) === action.advisory_count
    ? "Carry out planned upgrade" : "Plan upgrade to " + action.minimum + " or above";
  return "Review vendor guidance";
}

function memberKey(member: ActionMember) {
  return member.vendor + ":" + member.id;
}

export default function TechnicianActionDetail({ action, siteId, team, mayDecide, onDecisionSaved, openDevice }: {
  action: TechnicianAction; siteId: string; team: string; mayDecide: boolean;
  onDecisionSaved: () => void; openDevice: () => void;
}) {
  const [chosen, setChosen] = useState<string | null>(null);
  const [finding, setFinding] = useState<Finding | null>(null);
  const [settled, setSettled] = useState("");
  const [error, setError] = useState(false);
  const [showEvidence, setShowEvidence] = useState(false);
  const [refresh, setRefresh] = useState(0);
  const selected = chosen ?? (action.advisories[0] ? memberKey(action.advisories[0]) : "");
  const member = action.advisories.find((entry) => memberKey(entry) === selected);
  const query = new URLSearchParams({ asset_id: action.asset_id, limit: "1",
    vendor: member?.vendor ?? "", advisory_id: member?.id ?? "", decision: "OPEN" });
  if (siteId) query.set("site_id", siteId);
  appendTeamScope(query, team);
  const path = member ? "/api/findings?" + query.toString() : "";
  useEffect(() => {
    if (!path) return;
    const controller = new AbortController();
    workspaceFetch(path, { credentials: "same-origin", signal: controller.signal }).then((response) => {
      if (!response.ok) throw new Error();
      return response.json() as Promise<{ items: Finding[] }>;
    }).then((payload) => {
      if (!controller.signal.aborted) { setFinding(payload.items[0] ?? null); setSettled(path); setError(false); }
    }).catch(() => {
      if (!controller.signal.aborted) { setError(true); setSettled(path); }
    });
    return () => controller.abort();
  }, [path, refresh]);
  const current = settled === path && !error ? finding : null;
  return <section className="overview-advisory-detail" aria-label={"Action for " + action.hostname}>
    <h3 className="inline-finding-title">{action.minimum ? "Upgrade " + action.hostname : member?.title ?? member?.id}</h3>
    <div className="device-action-layout">
      <section className="inline-guidance" aria-label="What is affected">
        <h4>What is affected</h4>
        <p>{action.site_name} · <SoftwareIdentity vendor={action.vendor} product={action.product} version={action.version} /></p>
        {current && <>
          <FindingAssessment finding={current} />
          <p>Responsible team: {current.responsible_team ?? "Unassigned"}{current.customer_name && " · Customer: " + current.customer_name}</p>
        </>}
      </section>
      <section className="inline-guidance" aria-label="Next step">
        <h4>Next step</h4>
        <p><strong>{nextStep(action)}</strong></p>
        {action.minimum ? <p>Check the supported upgrade path before changing software.</p>
          : <p>No verified target version for this action.</p>}
        {current && <WorkflowStatus state={current.workflow_state} />}
      </section>
    </div>
    {(action.advisories.length > 1 || !member) && <label>Advisory<Dropdown label="Advisory for decision"
      value={member ? selected : ""} onValueChange={(value) => { setChosen(value); setShowEvidence(false); }}>
      {!member && <option value="" disabled>Choose an open advisory</option>}
      {action.advisories.map((entry) => <option key={memberKey(entry)} value={memberKey(entry)}>
        {entry.id}{entry.title && " · " + entry.title}</option>)}
    </Dropdown></label>}
    {action.advisory_count > action.advisories.length && <p className="overview-note">
      The first {action.advisories.length} open advisories are listed here. View all device findings for the rest.
    </p>}
    {path && settled !== path && <p role="status">Loading assessment…</p>}
    {settled === path && error && <p role="alert">Assessment could not be loaded.</p>}
    {(!member || settled === path && !error && !current) && <p>The assessment is no longer open in this scope.</p>}
    {current && mayDecide && <WorkflowPanel key={path} finding={current} primary
      onSaved={() => { setRefresh((value) => value + 1); onDecisionSaved(); }} />}
    {current && <DiagnosticDetails label="Vendor guidance and match evidence" className="finding-guidance-disclosure" open={showEvidence} onToggle={(event) => setShowEvidence(event.currentTarget.open)}>
      {showEvidence && <FindingGuidance finding={current} />}</DiagnosticDetails>}
    <button className="secondary" type="button" onClick={openDevice}>View all device findings</button>
  </section>;
}
