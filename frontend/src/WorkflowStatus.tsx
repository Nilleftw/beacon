const labels: Record<string, string> = {
  NEW: "No decision",
  INVESTIGATING: "Investigating",
  PLANNED: "Planned",
  AWAITING_VERIFICATION: "Awaiting verification",
  RESOLVED: "Resolved",
  ACCEPTED_RISK: "Accepted risk",
  NOT_APPLICABLE: "Not applicable",
  NEEDS_REVIEW: "Review again",
  RECHECK_PENDING: "Recheck pending",
};

export default function WorkflowStatus({ state }: { state?: string | null }) {
  const value = state ?? "NEW";
  return <span className={`workflow-state workflow-${value.toLowerCase()}`}>
    {labels[value] ?? "Decision unavailable"}
  </span>;
}
