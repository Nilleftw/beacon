import React from 'react';
import {Link} from '@carbon/react';

const destinations=[
 ['Teams','#/settings/teams',true],['Users & roles','#/system/users',true],['Security','#/settings/security','security'],['Single sign-on','#/settings/sso','sso'],
 ['Sources','#/settings/sources'],['SMTP','#/settings/smtp'],['Notifications','#/settings/notifications'],
 ['Maintenance','#/settings/maintenance',true],['System status','#/system'],['Audit log','#/system/audit','audit'],['Region settings','#/settings/region'],
];

export function SectionNavigation({label,items,current}){
 return <nav className="settings-local-nav" aria-label={label}>
  <ul>{items.map(([label,href])=><li key={href}>
   <Link href={href} aria-current={href===current?'page':undefined}>{label}</Link>
  </li>)}</ul>
 </nav>;
}

export function SettingsNavigation({operator,securityOperator=operator,ssoOperator=operator,auditAllowed=true,current}){
 return <SectionNavigation label="Settings navigation" items={destinations.filter(([, ,restricted])=>restricted==='security'?securityOperator:restricted==='sso'?ssoOperator:restricted==='audit'?auditAllowed:!restricted||operator)} current={current.startsWith("#/settings/notifications/")?"#/settings/notifications":current}/>;
}
