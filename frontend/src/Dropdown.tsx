import { Children, Fragment, isValidElement, useEffect, useId, useRef, useState, type KeyboardEvent, type ReactNode } from "react";
import { createPortal } from "react-dom";

type Option = { value: string; label: string; group: string };
type Search = {
  find: (query: string, signal: AbortSignal) => Promise<Pick<Option, "value" | "label">[]>;
  label?: string;
  unavailable?: string;
  empty?: string;
  browseHint?: string;
};
type OptionElement = { value?: string | number; label?: string; children?: ReactNode };

// Accept ordinary option/optgroup JSX without introducing a second source of truth
// for the existing option values. Fragment/array children are supported.
function optionText(node: ReactNode): string {
  if (typeof node === "string" || typeof node === "number") return String(node);
  return Children.toArray(node).map((child) =>
    isValidElement<OptionElement>(child) ? optionText(child.props.children) :
      typeof child === "string" || typeof child === "number" ? String(child) : "").join("");
}
function collectOptions(children: ReactNode, group = ""): Option[] {
  return Children.toArray(children).flatMap((child) => {
    if (!isValidElement<OptionElement>(child)) return [];
    if (child.type === "option") {
      const label = child.props.label ?? optionText(child.props.children).trim();
      return [{ value: String(child.props.value ?? label), label, group }];
    }
    if (child.type === "optgroup" || child.type === Fragment) {
      return collectOptions(child.props.children, child.type === "optgroup" ? child.props.label ?? "" : group);
    }
    return [];
  });
}

export default function Dropdown({ value, onValueChange, label, id, children, search, required }: {
  value: string | number;
  onValueChange: (value: string, label: string) => void;
  label: string;
  id?: string;
  required?: boolean;
  children: ReactNode;
  search?: Search;
}) {
  const initialOptions = collectOptions(children);
  const selected = initialOptions.findIndex((option) => option.value === String(value));
  const uid = useId();
  const listId = `${uid}-options`;
  const trigger = useRef<HTMLButtonElement>(null);
  const list = useRef<HTMLDivElement>(null);
  const searchInput = useRef<HTMLInputElement>(null);
  const pointerType = useRef("");
  const focusSearchOnOpen = useRef(true);
  const [query, setQuery] = useState("");
  const [results, setResults] = useState<{ query: string; options: Option[]; failed?: boolean } | null>(null);
  const options = query.trim() ? results?.query === query.trim() ? results.options : [] : initialOptions;
  const waiting = !!query.trim() && results?.query !== query.trim();
  const find = search?.find;
  const typeahead = useRef({ text: "", at: 0 });
  const [active, setActive] = useState(-1);
  const [position, setPosition] = useState<{ left: number; top?: number; bottom?: number; width: number; maxHeight: number } | null>(null);
  const open = position !== null;
  const activeOption = options[active];

  function close(restoreFocus = false) {
    setPosition(null); setQuery(""); setResults(null);
    typeahead.current = { text: "", at: 0 };
    if (restoreFocus) window.requestAnimationFrame(() => trigger.current?.focus({ preventScroll: true }));
  }
  function positionForTrigger() {
    const rect = trigger.current?.getBoundingClientRect();
    if (!rect) return null;
    // A soft keyboard or zoom changes the visual viewport without
    // necessarily resizing the layout viewport used by a fixed menu.
    const viewport = window.visualViewport;
    const inset = 8;
    const left = (viewport?.offsetLeft ?? 0) + inset;
    const top = (viewport?.offsetTop ?? 0) + inset;
    const right = left + (viewport?.width ?? document.documentElement.clientWidth) - 2 * inset;
    const bottom = top + (viewport?.height ?? window.innerHeight) - 2 * inset;
    const editing = !!searchInput.current && document.activeElement === searchInput.current;
    if (!editing && (rect.bottom <= top - inset || rect.top >= bottom + inset)) return null;

    const width = Math.min(Math.max(0, right - left), Math.max(rect.width, 240));
    const belowStart = Math.max(top, Math.min(rect.bottom + 2, bottom));
    const aboveEnd = Math.max(top, Math.min(rect.top - 2, bottom));
    const below = bottom - belowStart;
    const above = aboveEnd - top;
    const upward = below < 160 && above > below;
    const available = upward ? above : below;
    const horizontal = { left: Math.max(left, Math.min(rect.left, right - width)), width };
    if (available < 48) {
      // If the trigger covers most of the visible area, keep the search
      // reachable instead of placing it under the keyboard.
      return { ...horizontal, top, maxHeight: Math.max(0, Math.min(320, bottom - top)) };
    }
    return { ...horizontal,
      ...(upward ? { bottom: window.innerHeight - aboveEnd } : { top: belowStart }),
      maxHeight: Math.min(320, available) };
  }
  function show(index: number, focusSearch = true) {
    const nextPosition = positionForTrigger();
    if (!nextPosition || !options.length) return;
    focusSearchOnOpen.current = focusSearch;
    setActive(Math.min(options.length - 1, Math.max(0, index)));
    setPosition(nextPosition);
  }
  function choose(index: number) {
    const option = options[index];
    close(!!search);
    if (option && option.value !== String(value)) onValueChange(option.value, option.label);
  }

  useEffect(() => {
    if (!open) return;
    if (focusSearchOnOpen.current) searchInput.current?.focus({ preventScroll: true });
    const viewport = window.visualViewport;
    function outside(event: PointerEvent) {
      const target = event.target;
      if (target instanceof Node && !trigger.current?.contains(target) && !list.current?.contains(target)) {
        setPosition(null); setQuery(""); setResults(null);
      }
    }
    function onScroll(event: Event) {
      if (!(event.target instanceof Node && list.current?.contains(event.target))) onResize();
    }
    function onResize() {
      const next = positionForTrigger();
      setPosition(next);
      if (!next) { setQuery(""); setResults(null); }
    }
    document.addEventListener("pointerdown", outside);
    window.addEventListener("scroll", onScroll, true);
    window.addEventListener("resize", onResize);
    viewport?.addEventListener("resize", onResize);
    viewport?.addEventListener("scroll", onResize);
    return () => {
      document.removeEventListener("pointerdown", outside);
      window.removeEventListener("scroll", onScroll, true);
      window.removeEventListener("resize", onResize);
      viewport?.removeEventListener("resize", onResize);
      viewport?.removeEventListener("scroll", onResize);
    };
  }, [open]);
  useEffect(() => {
    const term = query.trim();
    if (!open || !find || !term) return;
    const controller = new AbortController();
    const timer = window.setTimeout(() => {
      void find(term, controller.signal).then((options) => {
        if (!controller.signal.aborted) {
          setResults({ query: term, options: options.map((option) => ({ ...option, group: "" })) });
          setActive(0);
        }
      }).catch(() => {
        if (!controller.signal.aborted) setResults({ query: term, options: [], failed: true });
      });
    }, 200);
    return () => { window.clearTimeout(timer); controller.abort(); };
  }, [find, open, query]);

  useEffect(() => {
    if (open && active >= 0) {
      const item = document.getElementById(`${listId}-${active}`);
      const menu = list.current;
      if (item && menu) {
        const row = item.getBoundingClientRect(), bounds = menu.getBoundingClientRect();
        const top = searchInput.current?.parentElement?.getBoundingClientRect().bottom ?? bounds.top;
        if (row.top < top) menu.scrollTop += row.top - top;
        else if (row.bottom > bounds.bottom) menu.scrollTop += row.bottom - bounds.bottom;
      }
    }
  }, [open, active, listId]);

  function keyboard(event: KeyboardEvent<HTMLButtonElement>) {
    if (!options.length) return;
    const { key } = event;
    if (key === "Escape" && open) { event.preventDefault(); event.stopPropagation(); close(); return; }
    if (key === "Tab") {
      if (open && search && !event.shiftKey && searchInput.current) {
        event.preventDefault();
        searchInput.current.focus({ preventScroll: true });
      } else if (open && search) close();
      else if (open) choose(active);
      return;
    }
    if (key === "Enter" || key === " ") {
      event.preventDefault();
      if (open) choose(active); else show(selected);
      return;
    }
    if (["ArrowDown", "ArrowUp", "Home", "End"].includes(key)) {
      event.preventDefault();
      const next = key === "Home" ? 0 : key === "End" ? options.length - 1 :
        Math.max(0, Math.min(options.length - 1, (open ? active : Math.max(0, selected)) + (key === "ArrowDown" ? 1 : -1)));
      if (open) setActive(next); else show(key === "Home" || key === "End" ? next : Math.max(0, selected));
      return;
    }
    if (key.length === 1 && !event.ctrlKey && !event.metaKey && !event.altKey) {
      event.preventDefault();
      const now = Date.now(), letter = key.toLocaleLowerCase();
      const prior = now - typeahead.current.at < 650 ? typeahead.current.text : "";
      const prefix = prior && [...prior].every((char) => char === letter) ? letter : prior + letter;
      typeahead.current = { text: prefix, at: now };
      const start = open ? active : selected;
      const match = Array.from({ length: options.length }, (_, i) => (start + i + 1 + options.length) % options.length)
        .find((i) => options[i].label.toLocaleLowerCase().startsWith(prefix));
      if (match !== undefined) { if (open) setActive(match); else show(match); }
    }
  }
  function searchKeyboard(event: KeyboardEvent<HTMLInputElement>) {
    if (event.key === "Escape") { event.preventDefault(); event.stopPropagation(); close(true); return; }
    if (event.key === "Tab") { trigger.current?.focus({ preventScroll: true }); close(); return; }
    if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      event.preventDefault();
      setActive((current) => Math.max(0, Math.min(options.length - 1, current + (event.key === "ArrowDown" ? 1 : -1))));
    }
    if (event.key === "Enter") {
      event.preventDefault();
      if (options[active]) choose(active);
    }
  }

  return <>
    <button ref={trigger} id={id} type="button" className="dropdown-trigger" role="combobox"
      aria-label={label} aria-required={required || undefined} aria-haspopup="listbox" aria-expanded={open} aria-controls={open ? listId : undefined}
      aria-activedescendant={open && activeOption ? `${listId}-${active}` : undefined}
      data-value={String(value)} disabled={!initialOptions.length}
      onPointerDown={(event) => { pointerType.current = event.pointerType; }}
      onPointerCancel={() => { pointerType.current = ""; }}
      onClick={(event) => {
        const touch = event.detail > 0 && pointerType.current === "touch";
        pointerType.current = "";
        // A tap is for browsing the list. Only an explicit tap on Search
        // should summon the soft keyboard, even in a desktop-sized layout.
        if (open) close(); else show(selected, !touch);
      }} onKeyDown={keyboard} onBlur={search ? undefined : () => close()}>
      <span className="dropdown-value">{initialOptions[selected]?.label ?? "Select…"}</span>
      <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true" focusable="false"><path d={open ? "m4 10 4-4 4 4" : "m4 6 4 4 4-4"}/></svg>
    </button>
    {position && createPortal(<div ref={list} className="dropdown-menu" style={position}
      id={search ? undefined : listId} role={search ? undefined : "listbox"} aria-label={search ? undefined : label}>
      {search && <div className="dropdown-search">
        <input ref={searchInput} type="search" role="combobox" aria-label={search.label ?? "Search sites"} aria-expanded="true"
          aria-controls={listId} aria-activedescendant={activeOption ? `${listId}-${active}` : undefined}
          autoComplete="off" placeholder={search.label ?? "Search sites"} maxLength={120} value={query} onKeyDown={searchKeyboard}
          onChange={(event) => { setQuery(event.target.value); setResults(null); setActive(-1); }} />
        {!query.trim() && search.browseHint && <p>{search.browseHint}</p>}
        {waiting && <p role="status">Searching…</p>}
        {results?.failed && <p role="alert">{search.unavailable ?? "Site search unavailable."}</p>}
        {!waiting && !results?.failed && query.trim() && !options.length && <p role="status">{search.empty ?? "No matching sites."}</p>}
        {!waiting && query.trim() && options.length >= 100 && <p>First 100 matches. Narrow your search.</p>}
      </div>}
      <div id={search ? listId : undefined} role={search ? "listbox" : undefined} aria-label={search ? label : undefined}>
      {options.map((option, index) => <Fragment key={`${option.value}-${index}`}>
        {option.group && option.group !== options[index - 1]?.group && <div className="dropdown-group" role="presentation">{option.group}</div>}
        <div id={`${listId}-${index}`} role="option" aria-selected={option.value === String(value)}
          data-value={option.value} data-active={index === active} className="dropdown-option"
          onMouseDown={(event) => event.preventDefault()} onClick={() => choose(index)}>
          <span>{option.label}</span>
          {option.value === String(value) && <svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" aria-hidden="true"><path d="m3 8 3 3 7-7"/></svg>}
        </div>
      </Fragment>)}
      </div>
    </div>, document.body)}
  </>;
}
