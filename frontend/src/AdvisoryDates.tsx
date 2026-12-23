export type AdvisoryDateFields = {
  published_date?: string | null;
  updated_date?: string | null;
};

export type AdvisoryDateSort = "published" | "updated";

export function AdvisoryDateSortOptions() {
  return <>
    <optgroup label="Published">
      <option value="published:desc">Published, newest first</option>
      <option value="published:asc">Published, oldest first</option>
    </optgroup>
    <optgroup label="Last updated">
      <option value="updated:desc">Last updated, newest first</option>
      <option value="updated:asc">Last updated, oldest first</option>
    </optgroup>
  </>;
}

export function AdvisoryDateCell({ published_date, updated_date }: AdvisoryDateFields) {
  return <td data-label="Dates" className="advisory-dates"><div>
    <div><span>Published</span> {published_date ? <time dateTime={published_date}>{published_date}</time> : "Unknown"}</div>
    {published_date && updated_date && updated_date > published_date &&
      <div><span>Updated</span> <time dateTime={updated_date}>{updated_date}</time></div>}
  </div></td>;
}
