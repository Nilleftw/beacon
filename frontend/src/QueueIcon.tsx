type QueueIconName = "sort" | "ascending" | "descending" | "expand" | "collapse";

const paths: Record<QueueIconName, string> = {
  sort: "M5 13V3m-3 3 3-3 3 3m3-3v10m-3-3 3 3 3-3",
  ascending: "M8 13V3M4 7l4-4 4 4",
  descending: "M8 3v10m-4-4 4 4 4-4",
  expand: "m6 3 5 5-5 5",
  collapse: "m3 6 5 5 5-5",
};

export default function QueueIcon({ name }: { name: QueueIconName }) {
  return <svg className="queue-icon" viewBox="0 0 16 16" width="16" height="16"
    aria-hidden="true" focusable="false" fill="none" stroke="currentColor" strokeWidth="1.25">
    <path d={paths[name]} />
  </svg>;
}
