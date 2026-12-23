import { validTeamSelection } from "./teamScope";
import { selectedWorkspace, type SiteWorkqueue } from "./workspace";

const pages = ["sites", "findings", "assets", "system-status", "audit"] as const;
export type Page = typeof pages[number];
export type ViewRoute = {
  page: Page;
  site: string;
  detail: boolean;
  asset: string | null;
  queue?: SiteWorkqueue;
  team?: string;
  catalog?: boolean;
  deviceWork?: boolean;
  assessments?: boolean;
};

export function readViewRoute(): ViewRoute {
  const params = new URLSearchParams(location.search);
  const page = pages.find((candidate) => candidate === params.get("page")) ?? "findings";
  const site = params.get("site") ?? "";
  const asset = page === "findings" ? params.get("asset") : null;
  const queue = params.get("queue");
  const team = params.get("team");
  return {
    page, site, asset,
    catalog: page === "findings" && params.get("view") === "catalog",
    team: validTeamSelection(team) ? team : undefined,
    deviceWork: asset !== null && params.get("view") === "device-work",
    assessments: asset !== null && params.get("view") === "assessments",
    detail: page === "findings" && (params.get("view") === "details" ||
      (!!asset && params.get("view") !== "device-work")),
    queue: selectedWorkspace && site && params.getAll("queue").length === 1 &&
      (queue === "affected-assets" || queue === "open-findings") ? queue : undefined,
  };
}

export function viewHref(route: ViewRoute): string {
  const params = new URLSearchParams({ page: route.page });
  if (selectedWorkspace) params.set("workspace", selectedWorkspace);
  if (route.team) params.set("team", route.team);
  if (route.site) params.set("site", route.site);
  if (route.queue) params.set("queue", route.queue);
  if (route.asset) params.set("asset", route.asset);
  if (route.asset && route.deviceWork && route.page === "findings") params.set("view", "device-work");
  else if (route.asset && route.assessments && route.page === "findings") params.set("view", "assessments");
  else if (route.detail) params.set("view", "details");
  else if (route.catalog && route.page === "findings") params.set("view", "catalog");
  return location.pathname + "?" + params.toString();
}
