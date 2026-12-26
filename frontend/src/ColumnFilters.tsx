import { Button, Checkbox, ComboBox, Dropdown, FormGroup, RadioButton, RadioButtonGroup, Search, TextInput } from "@carbon/react";
import { SidePanel } from "@carbon/ibm-products";
import { useEffect, useId, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import Icon from "./Icon";
import "./filter-controls.scss";

export type FilterOption = { value: string; label: string };
export type FilterField = {
  key: string;
  label: string;
  values: FilterOption[];
  options?: FilterOption[];
  mode?: "multiple" | "single" | "text" | "date";
  maxLength?: number;
  search?: (query: string, signal: AbortSignal) => Promise<FilterOption[]>;
  fallback?: FilterOption;
  apply: (values: FilterOption[]) => void;
};

function Field({ field, draft, change }: {
  field: FilterField; draft: FilterOption[]; change: (values: FilterOption[]) => void;
}) {
  const [query, setQuery] = useState("");
  const [remote, setRemote] = useState<{ query: string; items: FilterOption[] } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const term = query.trim();
  const search = field.search;
  useEffect(() => {
    if (!search || !term) return;
    const controller = new AbortController();
    const timer = window.setTimeout(() => {
      search(term, controller.signal).then(items => {
        if (!controller.signal.aborted) { setRemote({ query: term, items }); setError(null); }
      }, () => { if (!controller.signal.aborted) setError(term); });
    }, 200);
    return () => { window.clearTimeout(timer); controller.abort(); };
  }, [term, search]);
  const id = useId();
  if (field.mode === "text" || field.mode === "date") return <TextInput id={id} labelText={field.label}
    type={field.mode === "date" ? "date" : "text"} maxLength={field.mode === "date" ? undefined : field.maxLength ?? 120}
    value={draft[0]?.value ?? ""} onChange={event => {
      const value = event.target.value;
      change(value ? [{ value, label: value }] : []);
    }} />;

  const selected = new Set(draft.map(option => option.value));
  // Preserve source order. Keep selected remote values that are no longer in
  // the current result at the end, never promote a checked row to the top.
  const source = search && term ? remote?.query === term ? remote.items : [] : (field.options ?? [])
    .filter(option => !term || option.label.toLocaleLowerCase().includes(term.toLocaleLowerCase()));
  const visible = [...new Map([...source, ...draft].map(option => [option.value, option])).values()];
  if (field.mode === "single") {
    const current = draft[0]?.value ?? field.fallback?.value;
    const items = [...visible];
    const onSelect = (value: string | null) => {
      const item = items.find(option => option.value === value);
      change(item && item.value !== field.fallback?.value ? [item] : []);
    };
    if (items.length <= 2 && items.length) return <RadioButtonGroup name={id} legendText={field.label} orientation="vertical"
      valueSelected={current ?? ""} onChange={value => onSelect(String(value))}>
      {items.map((item, index) => <RadioButton key={item.value} id={`${id}-${index}`}
        value={item.value} labelText={item.label} />)}
    </RadioButtonGroup>;

    if (items.length > 10 || field.key === "customer") return <ComboBox id={id} titleText={field.label} items={items}
      placeholder="All options" selectedItem={items.find(item => item.value === current) ?? null}
      itemToString={item => item?.label ?? ""}
      shouldFilterItem={({ item, inputValue }) => item.label.toLocaleLowerCase().includes((inputValue ?? "").toLocaleLowerCase())}
      onChange={({ selectedItem }) => onSelect(selectedItem?.value ?? null)} />;

    const all = { value: "", label: "All options" };
    return <Dropdown id={id} titleText={field.label} label="All options" items={[all, ...items]}
      selectedItem={items.find(item => item.value === current) ?? all}
      itemToString={item => item?.label ?? ""} onChange={({ selectedItem }) => onSelect(selectedItem?.value ?? null)} />;
  }

  return <FormGroup legendText={field.label}>
    {(!!search || (field.options?.length ?? 0) > 8) &&
      <Search id={`${id}-search`} labelText={`Search ${field.label.toLocaleLowerCase()}`} placeholder="Search options"
        value={query} onChange={event => setQuery(event.target.value.slice(0, 120))} />}
    {error === term && term && <p role="status">Search unavailable. Try a different query.</p>}
    {search && term && remote?.query !== term && error !== term && <p role="status">Searching…</p>}
    {!visible.length && (!search || !term || remote?.query === term) && <p role="status">No matching options.</p>}
    <div className="column-filter-options">
      {visible.map(option => <Checkbox key={option.value} id={`${id}-${encodeURIComponent(option.value)}`}
        labelText={option.label} checked={selected.has(option.value)} disabled={!selected.has(option.value) && draft.length >= 25}
        onChange={(_event, { checked }) => change(checked ? [...draft, option] : draft.filter(item => item.value !== option.value))} />)}
    </div>
    {draft.length >= 25 && <p role="status">25 options selected. Clear one to add another.</p>}
  </FormGroup>;
}

export default function ColumnFilters({ label, fields, compact = false, compactLabel = "Filters" }: {
  label: string; fields: FilterField[]; compact?: boolean; compactLabel?: string;
}) {
  const id = useId();
  const button = useRef<HTMLButtonElement>(null);
  const [open, setOpen] = useState(false);
  const [draft, setDraft] = useState<Record<string, FilterOption[]>>({});
  const count = fields.reduce((total, field) => total + field.values.length, 0);
  const active = count > 0;
  const name = compact ? compactLabel : `Filter by ${label.toLocaleLowerCase()}`;
  function close() { setOpen(false); }
  function apply(clear: boolean) {
    for (const field of fields) {
      const values = clear ? [] : draft[field.key] ?? [];
      if (JSON.stringify(values) !== JSON.stringify(field.values)) field.apply(values);
    }
    close();
  }
  return <span className={compact ? "column-filter-compact beacon-carbon-filter-theme" : "column-filter-slot beacon-carbon-filter-theme"}>
    <Button ref={button} kind="ghost" size="sm" type="button" className="column-filter-trigger" data-filter-active={active}
      aria-label={name} aria-expanded={open} aria-haspopup="dialog" aria-controls={open ? id + "-panel" : undefined}
      aria-describedby={active ? id + "-active" : undefined} onClick={() => {
        if (open) { close(); return; }
        setDraft(Object.fromEntries(fields.map(field => [field.key, field.values])));
        setOpen(true);
      }}>
      <Icon name="filter" />{compact && "Filters"}{active && <span className="column-filter-count" aria-hidden="true">{count}</span>}
    </Button>
    {active && <span id={id + "-active"} className="visually-hidden">{count} filter values active</span>}
    {createPortal(<SidePanel id={id + "-panel"} title={name} size="md" placement="right"
      {...{ role: "dialog", "aria-modal": true }} includeOverlay condensedActions animateTitle={false} launcherButtonRef={button}
      className="beacon-carbon-filter-panel beacon-carbon-filter-theme" open={open} onRequestClose={close}
      actions={[
        { label: "Reset", "aria-label": "Reset filters", kind: "secondary", onClick: () => apply(true) },
        { label: "Apply filters", kind: "primary", onClick: () => apply(false) },
      ]}>
      <div className="column-filter-fields">{fields.map(field => <Field key={field.key}
        field={field} draft={draft[field.key] ?? []} change={values => setDraft(current => ({ ...current, [field.key]: values }))} />)}</div>
    </SidePanel>, document.body)}
  </span>;
}

export function FilterableLabel({ label, fields, filterLabel }: { label: ReactNode; fields: FilterField[]; filterLabel?: string }) {
  return <span className="column-filter-heading">{label}{fields.length > 0 && <ColumnFilters label={filterLabel ?? fields.map(field => field.label).join(" and ")} fields={fields} />}</span>;
}
