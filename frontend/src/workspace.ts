const scope = new URLSearchParams(window.location.search);

export const selectedWorkspace = scope.get("workspace");
export const selectedSite = scope.get("site") ?? "";

export type SiteWorkqueue = "affected-assets" | "open-findings";

export function siteWorkqueueHref(workspace: string, site: string, queue?: SiteWorkqueue): string {
  const params = new URLSearchParams({ workspace, site });
  if (queue) params.set("queue", queue);
  return "/?" + params.toString();
}

export function workspaceApiPath(path: string): string {
  if (!selectedWorkspace) return path;
  const url = new URL(path, window.location.origin);
  url.searchParams.set("workspace_id", selectedWorkspace);
  return url.pathname + url.search;
}

export function workspaceFetch(path: string, init?: RequestInit): Promise<Response> {
  return fetch(workspaceApiPath(path), init);
}
