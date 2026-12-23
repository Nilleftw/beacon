import type { ReactNode } from "react";
import { RowChevron } from "./RowOpening";

export function InventoryManageButton({ name, expanded, controls, onClick }: {
  name: string; expanded: boolean; controls: string; onClick: () => void;
}) {
  return <button type="button" className="inventory-row-action row-identity inventory-manage-toggle"
    aria-label={`Manage ${name}`} aria-expanded={expanded} aria-controls={expanded ? controls : undefined}
    onClick={onClick}><RowChevron expanded={expanded} />Manage</button>;
}

export function InventoryManagementRow({ columns, children }: { columns: number; children: ReactNode }) {
  return <tr className="inventory-management-row"><td colSpan={columns}>{children}</td></tr>;
}

export function InventoryManagement({ id, name, children, lifecycle }: {
  id: string; name: string; children?: ReactNode; lifecycle?: ReactNode;
}) {
  return <section id={id} className="inventory-management" aria-labelledby={`${id}-title`}>
    <h2 id={`${id}-title`}>Manage {name}</h2>
    <div className="inventory-management-content">{children}</div>
    {lifecycle && <div className="inventory-management-lifecycle" role="group" aria-label="Lifecycle">
      {lifecycle}
    </div>}
  </section>;
}
