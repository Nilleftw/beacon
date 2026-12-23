import React from 'react';

export function SummaryMetric({label,value,children,tone,icon:Icon,href,actionLabel,onActivate,pressed,controls}){
 return <div className="overview-metric" data-tone={tone}>
  <dt>{label}</dt>
  <dd className="overview-metric-value">{Icon&&<Icon aria-hidden="true" size={16}/>}{value}</dd>
  {children&&<dd className="overview-metric-detail">{children}</dd>}
  {href?<dd><a className="overview-metric-action" href={href} onClick={onActivate} aria-label={actionLabel??label}/></dd>:
   onActivate&&<dd><button type="button" className="overview-metric-action" onClick={onActivate}
    aria-label={actionLabel??label} aria-pressed={pressed} aria-controls={controls}/></dd>}
 </div>;
}
