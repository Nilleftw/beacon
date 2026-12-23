import { useCallback, useEffect, useId, useRef, useState } from "react";
import Dropdown from "./Dropdown";
import { workspaceFetch } from "./workspace";

type Field = "customer" | "team";
export type AssignmentChoice = { mode: "known" | "new"; name: string };
type Choices = { items: string[]; truncated: boolean };
const fields = {
  team: { label: "Responsible team", plural: "teams", empty: "Unassigned", add: "Enter new team name", draft: "New team name" },
  customer: { label: "Customer", plural: "customers", empty: "Not recorded", add: "Enter new customer name", draft: "New customer name" },
} as const;

async function readChoices(field: Field, search: string, signal: AbortSignal): Promise<Choices> {
  const params = new URLSearchParams({ field });
  if (search) params.set("search", search);
  const response = await workspaceFetch("/api/assets/assignment-options?" + params, { signal, credentials: "same-origin" });
  if (!response.ok) throw new Error("Assignment search unavailable");
  const data = await response.json() as Partial<Choices>;
  if (!Array.isArray(data.items) || data.items.some((name) => typeof name !== "string")) {
    throw new Error("Invalid assignment options");
  }
  return { items: data.items, truncated: data.truncated === true };
}
const known = (name: string) => "known:" + name;

export default function AssetAssignmentField({ field, current, choice, onChange }: {
  field: Field; current?: string | null; choice: AssignmentChoice; onChange: (choice: AssignmentChoice) => void;
}) {
  const id = useId();
  const draft = useRef<HTMLInputElement>(null);
  const [choices, setChoices] = useState<Choices>();
  const [unavailable, setUnavailable] = useState(false);
  const fieldCopy = fields[field];
  const find = useCallback(async (query: string, signal: AbortSignal) => {
    const { items } = await readChoices(field, query, signal);
    return items.map((name) => ({ value: known(name), label: name }));
  }, [field]);
  useEffect(() => {
    const controller = new AbortController();
    void readChoices(field, "", controller.signal).then((data) => {
      if (!controller.signal.aborted) { setChoices(data); setUnavailable(false); }
    }).catch(() => { if (!controller.signal.aborted) setUnavailable(true); });
    return () => controller.abort();
  }, [field, current]);

  function select(value: string) {
    if (value === "new") {
      onChange({ mode: "new", name: "" });
      // Dropdown restores focus back to its trigger first. Move to the newly
      // revealed input on the next frame, only after this explicit selection.
      requestAnimationFrame(() => draft.current?.focus());
    } else {
      onChange({ mode: "known", name: value.slice("known:".length) });
    }
  }

  const names = [...new Set([current, ...(choice.mode === "known" ? [choice.name] : []), ...(choices?.items ?? [])]
    .filter((name): name is string => !!name))];

  return <div className="asset-assignment-field">
    <label htmlFor={id}>{fieldCopy.label}</label>
    <Dropdown id={id} label={fieldCopy.label} value={choice.mode === "new" ? "new" : known(choice.name)}
      onValueChange={select}
      search={{
        find,
        label: "Search " + fieldCopy.plural,
        unavailable: "Could not search " + fieldCopy.plural + ".",
        empty: "No matching " + fieldCopy.plural + ".",
        browseHint: unavailable ? "Could not load suggestions. Try searching." :
          choices?.truncated ? "Search to find more " + fieldCopy.plural + "." : undefined,
      }}>
      <option value={known("")}>{fieldCopy.empty}</option>
      <option value="new">{fieldCopy.add}…</option>
      {names.map((name) => <option value={known(name)} key={name}>{name}</option>)}
    </Dropdown>
    {choice.mode === "new" && <label><span>{fieldCopy.draft}</span><input ref={draft} required maxLength={120} value={choice.name}
      onChange={(event) => onChange({ mode: "new", name: event.target.value })} /></label>}
  </div>;
}
