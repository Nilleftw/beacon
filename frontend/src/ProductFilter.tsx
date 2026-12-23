import { useEffect, useId, useRef } from "react";
import { productKey, type ProductOption } from "./productSelection";
import { softwareName, vendorName } from "./softwareNames";

export default function ProductFilter({ options, selected, onChange }: {
  options: ProductOption[];
  selected: ProductOption[];
  onChange: (options: ProductOption[]) => void;
}) {
  const labelId = useId();
  const valueId = useId();
  const countId = useId();
  const summary = useRef<HTMLElement>(null);
  const disclosure = useRef<HTMLDetailsElement>(null);

  useEffect(() => {
    function dismissOutside(event: PointerEvent) {
      const current = disclosure.current;
      if (current?.open && event.target instanceof Node && !current.contains(event.target)) {
        current.open = false;
      }
    }
    document.addEventListener("pointerdown", dismissOutside);
    return () => document.removeEventListener("pointerdown", dismissOutside);
  }, []);
  const keys = new Set(selected.map(productKey));
  const visible = new Map([...options, ...selected].map((option) => [productKey(option), option]));
  const first = selected[0];
  const count = selected.length - 1;

  return <div className="product-filter">
    <span id={labelId}>Product</span>
    <details ref={disclosure} onBlur={(event) => {
      if (event.relatedTarget && !event.currentTarget.contains(event.relatedTarget)) event.currentTarget.open = false;
    }} onKeyDown={(event) => {
      if (event.key === "Escape" && event.currentTarget.open) {
        event.stopPropagation();
        event.currentTarget.open = false;
        summary.current?.focus();
      }
    }}>
      <summary ref={summary} aria-labelledby={[labelId, valueId, count > 0 ? countId : ""].filter(Boolean).join(" ")}>
        <span id={valueId} className="product-filter-value">
          {first ? softwareName(first.vendor, first.product) : "All products"}
        </span>
        {count > 0 && <span id={countId}>+ {count} more</span>}
      </summary>
      <div className="product-filter-options" role="group" aria-labelledby={labelId}>
        <label><input type="checkbox" checked={keys.size === 0} onChange={() => onChange([])} /> All products</label>
        {[...visible].map(([key, option]) => <label key={key}>
          <input type="checkbox" checked={keys.has(key)} onChange={(event) => {
            onChange(event.target.checked ? [...selected, option] : selected.filter((value) => productKey(value) !== key));
          }} />
          <span>{vendorName(option.vendor)} / {softwareName(option.vendor, option.product)}</span>
        </label>)}
      </div>
    </details>
  </div>;
}
