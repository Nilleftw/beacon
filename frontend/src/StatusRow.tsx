import type { ReactNode } from "react";

export default function StatusRow({ label, value, tone = "neutral", children }: {
  label: string; value: ReactNode; tone?: "neutral" | "warning" | "error"; children?: ReactNode;
}) {
  return <div className="source-status-row">
    <dt>{label}</dt>
    <dd><span className="source-status-value" data-tone={tone}>{value}</span>
      {children && <div className="source-status-context">{children}</div>}
    </dd>
  </div>;
}
