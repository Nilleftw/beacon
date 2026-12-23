import Icon from "./Icon";
import { useRef } from "react";

export default function QueueSearch({ label, placeholder, maxLength, value, onValueChange }: {
  label: string; placeholder: string; maxLength: number; value: string; onValueChange: (value: string) => void;
}) {
  const input = useRef<HTMLInputElement>(null);
  return <div className="queue-search">
    <Icon name="search" className="queue-icon" />
    <input ref={input} type="search" aria-label={label} value={value} maxLength={maxLength} placeholder={placeholder}
      onChange={(event) => onValueChange(event.target.value)} />
    {value && <button className="queue-search-clear" type="button" aria-label={`Clear: ${label}`} title="Clear search"
      onClick={() => { onValueChange(""); input.current?.focus(); }}>
      <Icon name="clear" className="queue-icon" />
    </button>}
  </div>;
}
