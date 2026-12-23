import Dropdown from "./Dropdown";

export default function InventoryLifecycleFilter({ kind, retired, onChange }: {
  kind: "sites" | "assets"; retired: boolean; onChange: (retired: boolean) => void;
}) {
  return <label className="inventory-lifecycle-filter">
    <span className="visually-hidden">Lifecycle</span>
    <Dropdown label="Lifecycle" value={retired ? "retired" : "active"} onValueChange={(value) => onChange(value === "retired")}>
      <option value="active">Active {kind}</option>
      <option value="retired">Retired {kind}</option>
    </Dropdown>
  </label>;
}
