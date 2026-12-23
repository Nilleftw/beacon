import ColumnFilters, { type FilterField } from "./ColumnFilters";
import QueueIcon from "./QueueIcon";

export default function SortableHeading({ label, direction, onSort, note, className, sortDescription, filters }: {
  label: string;
  direction?: "asc" | "desc";
  onSort: () => void;
  note?: string;
  className?: string;
  sortDescription?: string;
  filters?: FilterField[];
}) {
  return <th scope="col" className={className} title={sortDescription} aria-description={sortDescription}
    aria-sort={direction === "asc" ? "ascending" : direction === "desc" ? "descending" : undefined}>
    <span className="column-filter-heading"><button type="button" className="asset-sort" onClick={onSort}>
      {label}<QueueIcon name={direction === "asc" ? "ascending" : direction === "desc" ? "descending" : "sort"} />
    </button>{!!filters?.length && <ColumnFilters label={filters.map(field => field.label).join(" and ")} fields={filters} />}</span>
    {note && <span className="severity-source">{note}</span>}
  </th>;
}
