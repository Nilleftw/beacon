export type AdvisoryDescriptionData = {
  text: string;
  source_url: string;
  sha256: string;
  fetched_at: string;
  component?: string | null;
};

export type SourceDescriptionData = {
  cve: string | null;
  text: string;
  source_url: string;
  source_pointer: string;
};

function officialDetail(url: string, advisoryId: string): string | null {
  try {
    const parsed = new URL(url);
    return parsed.protocol === "https:" && parsed.hostname === "fortiguard.fortinet.com"
      && !parsed.username && !parsed.password && !parsed.search && !parsed.hash
      && parsed.pathname === `/psirt/${advisoryId}`
      && /^FG-IR-\d{2}-\d{3,4}$/.test(advisoryId) ? parsed.href : null;
  } catch {
    return null;
  }
}

export default function AdvisoryDescription({ advisoryId, description, sourceDescriptions = [], matched }: {
  advisoryId: string;
  description?: AdvisoryDescriptionData | null;
  sourceDescriptions?: SourceDescriptionData[];
  matched?: boolean;
}) {
  const source = officialDetail(sourceDescriptions[0]?.source_url ?? description?.source_url ??
    `https://fortiguard.fortinet.com/psirt/${advisoryId}`, advisoryId);
  return <section className="advisory-description" aria-label={matched && sourceDescriptions.length
    ? "Matched vulnerability description" : "Fortinet advisory description"}>
    {sourceDescriptions.length ? sourceDescriptions.map((item) =>
      <p key={item.source_pointer}>{item.cve && <strong>{item.cve}: </strong>}{item.text}</p>)
      : description ? <p>{description.text}</p>
      : <p>The official PSIRT description has not been imported for this advisory.</p>}
    {source && <p><a href={source} target="_blank" rel="noopener noreferrer">
      Open the official Fortinet advisory</a></p>}
  </section>;
}
