import { workspaceFetch } from "./workspace";

export type SiteOption = { id: string; name: string };

export const siteDirectorySearch = {
  async find(query: string, signal: AbortSignal) {
    const response = await workspaceFetch(`/api/sites?${new URLSearchParams({ search: query })}`, {
      signal, credentials: "same-origin",
    });
    if (!response.ok) throw new Error("Site search unavailable");
    const { items } = await response.json() as { items: SiteOption[] };
    return items.map(({ id, name }) => ({ value: id, label: name }));
  },
};
