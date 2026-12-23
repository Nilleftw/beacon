import React from 'react';
import {Link} from '@carbon/react';

const destinations=[
 ['Teams','#/settings/teams',true],['Users & roles','#/system/users',true],['Single sign-on','#/settings/sso','sso'],
 ['Sources','#/settings/sources'],['SMTP','#/settings/smtp'],
 ['System status','#/system'],['Audit log','#/system/audit'],['Region settings','#/settings/region'],
];

export function SettingsNavigation({operator,ssoOperator=operator,current}){
 return <nav className="settings-local-nav" aria-label="Settings navigation">
  <ul>{destinations.filter(([, ,restricted])=>restricted==='sso'?ssoOperator:!restricted||operator).map(([label,href])=><li key={href}>
   <Link href={href} aria-current={href===current?'page':undefined}>{label}</Link>
  </li>)}</ul>
 </nav>;
}
