export default function QueueFilterSummary({ filters, site, queue, onClear }: {
  filters: string[]; site?: string; queue?: string; onClear: () => void;
}) {
  if (!filters.length && !site && !queue) return null;
  return <div className="queue-context">
    {site && <span>Site: <strong>{site}</strong></span>}
    {queue && <span>Queue: <strong>{queue}</strong></span>}
    {filters.length > 0 && <span>Filters: <strong>{filters.join(" · ")}</strong></span>}
    {(filters.length > 0 || queue) && <button className="queue-filter-reset" type="button" onClick={(event) => {
      const firstControl = event.currentTarget.closest(".workqueue-surface")
        ?.querySelector<HTMLElement>(".workqueue-toolbar input, .workqueue-toolbar button, .workqueue-toolbar select");
      firstControl?.focus();
      onClear();
    }}>Clear filters</button>}
  </div>;
}
