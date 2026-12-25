import React from 'react';
import {Stack} from '@carbon/react';

// Common compact device record: identity, optional row actions, context and
// labelled facts. Inventory-specific and remediation-specific values stay in callers.
export function CompactDeviceSummary({hostname,actions,context,fields}){
 return <Stack className="advisory-device-compact" gap={3}>
  <div className="advisory-device-compact-heading"><strong>{hostname}</strong>
   {actions&&<div className="advisory-device-compact-actions">{actions}</div>}
  </div>
  {context}
  <dl className="record-facts advisory-device-compact-facts">
   {fields.map(([label,value])=><div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}
  </dl>
 </Stack>;
}
