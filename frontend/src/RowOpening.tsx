import { useId, useState, type MouseEvent, type ReactNode } from "react";
import QueueIcon from "./QueueIcon";
import Icon from "./Icon";

export function openFromRow(event: MouseEvent<HTMLTableRowElement>, open: () => void) {
  // The native button or link is the keyboard control; the row is a pointer shortcut.
  const target = event.target;
  const selection = event.currentTarget.ownerDocument.getSelection();
  if (event.defaultPrevented || event.button !== 0 || event.altKey || event.ctrlKey ||
    event.metaKey || event.shiftKey || !(target instanceof Element) ||
    target.closest("tr") !== event.currentTarget) return;
  const control = target.closest("a, button, input, select, textarea, label, details, [role=button], [contenteditable=true]");
  if ((control && event.currentTarget.contains(control)) ||
    (selection?.toString() && (event.currentTarget.contains(selection.anchorNode) ||
      event.currentTarget.contains(selection.focusNode)))) return;
  open();
}

export function RowChevron({ expanded = false }: { expanded?: boolean }) {
  return <span className="row-chevron"><QueueIcon name={expanded ? "collapse" : "expand"} /></span>;
}

export function RowNavigation() {
  return <span className="row-navigation"><Icon name="arrowRight" /></span>;
}

// Keep the row shortcut separate from its native, keyboard-operable control.
export function ExpandableRecord({ label, columns, renderCells, children }: {
  label: string;
  columns: number;
  renderCells: (control: ReactNode) => ReactNode;
  children: ReactNode;
}) {
  const [expanded, setExpanded] = useState(false);
  const panelId = useId();
  const toggle = () => setExpanded(value => !value);
  return <>
    <tr className="expandable-record" data-expanded={expanded} onClick={event => openFromRow(event, toggle)}>
      {renderCells(<button type="button" className="row-identity record-identity"
        aria-expanded={expanded} aria-controls={panelId} onClick={toggle}>
        <RowChevron expanded={expanded} />{label}
      </button>)}
    </tr>
    <tr className="expandable-record-panel" id={panelId} hidden={!expanded}>
      <td colSpan={columns}>{expanded && children}</td>
    </tr>
  </>;
}
