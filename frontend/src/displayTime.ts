const timeZone = "Europe/Stockholm";
const formatter = new Intl.DateTimeFormat("sv-SE", {
  timeZone, year: "numeric", month: "2-digit", day: "2-digit",
  hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23",
});
const offset = new Intl.DateTimeFormat("en-US", { timeZone, timeZoneName: "longOffset" });

export function formatTime(value: string, distinguishRepeatedHour = false): string {
  const instant = Date.parse(value);
  if (!Number.isFinite(instant)) return "Unknown";
  if (/^\d{4}-\d{2}-\d{2}$/.test(value))
    return new Date(instant).toISOString().slice(0, 10) === value ? value : "Unknown";
  const local = formatter.format(instant);
  if (!distinguishRepeatedHour || (formatter.format(instant - 3600000) !== local &&
      formatter.format(instant + 3600000) !== local)) return local;
  const zone = offset.formatToParts(instant).find((part) => part.type === "timeZoneName")?.value;
  return zone ? `${local} (${zone.replace("GMT", "UTC")})` : local;
}


const stockholmDay = new Intl.DateTimeFormat("sv-SE", {
  timeZone, year: "numeric", month: "2-digit", day: "2-digit",
});

export function defaultAuditDates(now = new Date()): { from: string; to: string } {
  const part = Object.fromEntries(stockholmDay.formatToParts(now).map(item => [item.type, item.value]));
  const to = `${part.year}-${part.month}-${part.day}`;
  // Subtract calendar days, not 24-hour periods in a DST-observing zone.
  const day = new Date(`${to}T00:00:00Z`);
  day.setUTCDate(day.getUTCDate() - 6);
  return { from: day.toISOString().slice(0, 10), to };
}
