// Presentation only. Keep the complete inventory version in matching, edits,
// exports and technical evidence. Do not interpret unknown version formats.
export function displaySoftwareVersion(vendor: string, version: string): string {
  if (vendor !== "fortinet") return version;
  const explicitBuild = /^(v?\d+\.\d+\.\d+(?:\.?[FM])?)[\s.-]+build\s*[-:]?\s*\d+$/i.exec(version);
  return explicitBuild?.[1] ?? version;
}
