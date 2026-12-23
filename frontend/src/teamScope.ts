export const ALL_TEAMS = "all";
export const UNASSIGNED_TEAM = "unassigned";

export function validTeamSelection(value: string | null): value is string {
  if (value === ALL_TEAMS || value === UNASSIGNED_TEAM) return true;
  if (!value?.startsWith("team:")) return false;
  const label = value.slice(5);
  return Boolean(label) && label.length <= 120 && label === label.trim() &&
    [...label].every(c => c.charCodeAt(0) >= 32 && c.charCodeAt(0) !== 127);
}

export function teamScope(value: string): string | undefined {
  return value === UNASSIGNED_TEAM ? "" : value.startsWith("team:") ? value.slice(5) : undefined;
}

export function appendTeamScope(params: URLSearchParams, value: string): void {
  const scope = teamScope(value);
  if (scope !== undefined) params.set("team_scope", scope);
}

export function teamName(value: string): string {
  if (value === UNASSIGNED_TEAM) return "Unassigned";
  return teamScope(value) ?? "All teams";
}
