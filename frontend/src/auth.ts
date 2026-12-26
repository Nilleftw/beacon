export function csrfHeader(): Record<string, string> {
  const token = document.cookie.split("; ").find((part) => part.startsWith("__Host-beacon-csrf="));
  if (!token) return {};
  return { "X-CSRF-Token": decodeURIComponent(token.split("=", 2)[1] ?? "") };
}
