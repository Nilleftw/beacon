import { DEFAULT_PAGE_SIZE } from "./QueuePager";
import { useEffect, useState } from "react";
import { workspaceFetch } from "./workspace";
import { isAccessError, pollReads, ReadError } from "./quietRefresh";

type Cursor = { id: string; created_at: string };
type Result<T> = { items: T[]; has_more: boolean };
const firstPage: (Cursor | null)[] = [null];

export function useHistoryPage<T extends Cursor>(
  endpoint: string, filters: string, messages: { forbidden: string; unavailable: string },
  enabled = true, retry = 0,
) {
  const [pageSize, setPageSize] = useState(DEFAULT_PAGE_SIZE);
  const scope = JSON.stringify([filters, pageSize]);
  const [stack, setStack] = useState<{ scope: string; pages: (Cursor | null)[] }>({ scope, pages: firstPage });
  const pages = stack.scope === scope ? stack.pages : firstPage;
  const page = pages.length - 1;
  const cursor = pages[page];
  const params = new URLSearchParams({ limit: String(pageSize) });
  new URLSearchParams(filters).forEach((value, key) => params.set(key, value));
  if (cursor) {
    params.set("before", cursor.created_at);
    params.set("before_id", cursor.id);
  }
  const path = `${endpoint}?${params}`;
  const [state, setState] = useState<{ path: string; result?: Result<T>; error?: string; stale?: boolean } | null>(null);
  const { forbidden, unavailable } = messages;
  useEffect(() => {
    if (!enabled) return;
    return pollReads(async (signal) => {
      const response = await workspaceFetch(path, { credentials: "same-origin", signal });
      if (!response.ok) throw new ReadError(response.status);
      return await response.json() as Result<T>;
    }, (result) => setState({ path, result }), (cause, background) => {
      if (background && !isAccessError(cause)) {
        setState((value) => value?.path === path ? { ...value, stale: true } : value);
      } else {
        setState({ path, error: cause instanceof ReadError && cause.status === 403 ? forbidden : unavailable });
      }
    });
  }, [path, enabled, forbidden, unavailable, retry]);

  const current = enabled && state?.path === path ? state : null;
  const items = current?.result?.items ?? [];
  const last = items.at(-1);
  const next = !!(current?.result?.has_more && last);
  return {
    items, page, loading: enabled && !current, error: current?.error, stale: current?.stale,
    next, pageSize, setPageSize: (size: number) => { setStack({ scope, pages: firstPage }); setPageSize(size); },
    resetPages: () => setStack({ scope, pages: firstPage }),
    onPrevious: () => { if (page > 0) setStack({ scope, pages: pages.slice(0, -1) }); },
    onNext: () => { if (next && last) setStack({ scope, pages: [...pages, { id: last.id, created_at: last.created_at }] }); },
  };
}
