export type Theme = "light" | "dark";

const STORAGE_KEY = "fortiwatch-theme";

export function readTheme(): Theme {
  try {
    const saved = window.localStorage.getItem(STORAGE_KEY);
    if (saved === "light" || saved === "dark") return saved;
  } catch {
    // Private browsing may block local storage; the system preference still works.
  }
  return window.matchMedia?.("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

export function applyTheme(theme: Theme, persist = false): void {
  document.documentElement.dataset.theme = theme;
  document.querySelectorAll<HTMLLinkElement>("link[data-beacon-icon]").forEach((icon) => {
    icon.setAttribute("href", `/brand/beacon-mark-on-${theme}.svg`);
  });
  const themeColor = document.querySelector<HTMLMetaElement>('meta[name="theme-color"]');
  themeColor?.setAttribute("content", theme === "dark" ? "#111314" : "#FFFFFF");
  if (persist) {
    try {
      window.localStorage.setItem(STORAGE_KEY, theme);
    } catch {
      // The theme remains active for this page even if storage is unavailable.
    }
  }
}
