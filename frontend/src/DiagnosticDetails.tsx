import type { ComponentPropsWithoutRef, ReactNode } from "react";
import { RowChevron } from "./RowOpening";

export default function DiagnosticDetails({ label, children, className, ...props }: {
  label: ReactNode; children: ReactNode; className?: string;
} & Pick<ComponentPropsWithoutRef<"details">, "open" | "onToggle">) {
  return <details {...props} className={`diagnostic-disclosure row-native-disclosure${className ? ` ${className}` : ""}`}>
    <summary className="row-identity"><RowChevron /><RowChevron expanded />{label}</summary>
    {children}
  </details>;
}
