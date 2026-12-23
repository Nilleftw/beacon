import { forwardRef, useState, type ButtonHTMLAttributes } from "react";

type Props = ButtonHTMLAttributes<HTMLButtonElement> & { label: string };

export default forwardRef<HTMLButtonElement, Props>(function ShellIconButton({
  label, children, onKeyDown, ...props
}, ref) {
  const [dismissed, setDismissed] = useState(false);
  return <span className="shell-icon-control" data-tooltip-dismissed={dismissed}
    onPointerEnter={() => setDismissed(false)} onFocus={() => setDismissed(false)}>
    <button type="button" ref={ref} {...props} aria-label={label} onKeyDown={(event) => {
      if (event.key === "Escape") setDismissed(true);
      onKeyDown?.(event);
    }}>{children}</button>
    <span className="shell-icon-tooltip" aria-hidden="true">{label}</span>
  </span>;
});
