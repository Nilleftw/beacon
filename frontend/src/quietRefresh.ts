// Refresh read-only data while the operator is not interacting with the view.
// In-flight responses are checked again before applying them.
export const REFRESH_INTERVAL_MS = 30_000;

export function canRefreshQuietly(): boolean {
  if (document.visibilityState !== "visible" || window.scrollY > 0) return false;
  const main = document.querySelector("main");
  if (!main || document.querySelector(".account-toggle[aria-expanded=true], .dropdown-trigger[aria-expanded=true]")) return false;
  const focused = document.activeElement;
  if (focused && main.contains(focused) && focused.matches("input, select, textarea, [contenteditable=true], button:focus-visible, a:focus-visible, summary:focus-visible")) return false;
  if (window.getSelection()?.isCollapsed === false) return false;
  // Keep the entire view stable during investigation, including drafts whose
  // inputs are no longer focused and expanded rows with changing evidence.
  return !Array.from(main.querySelectorAll(
    "details[open], .overview-expanded-row, .inventory-management-row, .asset-editor-panel:not([hidden]), .workflow button[aria-expanded=true]"
  )).some((element) => element.getClientRects().length > 0);
}

export class ReadError extends Error {
  readonly status: number;
  constructor(status: number) {
    super(`Request failed (${status})`);
    this.status = status;
  }
}

export function isAccessError(error: unknown): boolean {
  return error instanceof ReadError && (error.status === 401 || error.status === 403);
}

// Each view owns its read cycle. A scope change aborts its old requests, and
// slow reads cannot overlap. Never retry a write through this helper.
export function pollReads<T>(
  read: (signal: AbortSignal) => Promise<T>,
  apply: (data: T) => void,
  fail: (error: unknown, background: boolean) => void,
): () => void {
  const controller = new AbortController();
  let pending = false;
  async function load(background: boolean) {
    if (pending || controller.signal.aborted) return;
    if (background && !canRefreshQuietly()) return;
    pending = true;
    try {
      const data = await read(controller.signal);
      if (!controller.signal.aborted && (!background || canRefreshQuietly())) apply(data);
    } catch (error) {
      if (!controller.signal.aborted && (!background || isAccessError(error) || canRefreshQuietly())) {
        fail(error, background);
      }
    } finally {
      pending = false;
    }
  }
  void load(false);
  const timer = window.setInterval(() => { void load(true); }, REFRESH_INTERVAL_MS);
  return () => {
    controller.abort();
    window.clearInterval(timer);
  };
}
