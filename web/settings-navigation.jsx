import React from 'react';
import {Link} from '@carbon/react';

const settingsGroups=[
 ['access','Access',[
  ['teams','Teams','Create teams and review members and responsibilities.','#/settings/teams',true],
  ['users','Users & roles','Manage accounts, roles and team membership.','#/system/users',true],
  ['security','Security','Set lockout times for failed local sign-ins.','#/settings/security','security'],
  ['sso','Single sign-on','Set up and test Microsoft Entra ID sign-in.','#/settings/sso','sso'],
 ]],
 ['integrations','Integrations',[
  ['sources','Sources','Manage vendor modules, advisory enrichment and firmware catalogs.','#/settings/sources'],
  ['smtp','SMTP','Set up an email relay and send a test message.','#/settings/smtp'],
  ['notifications','Notifications','Manage personal notification preferences and recipients.','#/settings/notifications'],
 ]],
 ['operations','Operations',[
  ['maintenance','Maintenance','Download an encrypted Beacon backup.','#/settings/maintenance',true],
  ['status','System status','Check advisory sync, assessment jobs and notification delivery.','#/system'],
  ['audit','Audit log','Review recorded actions and changes in this workspace.','#/system/audit','audit'],
  ['region','Region settings','Choose a display time zone, date format and clock format.','#/settings/region'],
 ]],
];
export function visibleSettingsGroups({operator,securityOperator=operator,ssoOperator=operator,auditAllowed=true}){
 return settingsGroups.map(([group,title,links])=>[
  group,title,links.filter(([, , , ,restricted])=>restricted==='security'?securityOperator:restricted==='sso'?ssoOperator:restricted==='audit'?auditAllowed:!restricted||operator),
 ]).filter(([, ,links])=>links.length);
}

export function focusSettingsPage(){
 // A destination can be below the fold on the settings directory. Begin
 // the selected page at its Back link and preserve keyboard reading order.
 requestAnimationFrame(()=>{
  document.getElementById('main-content')?.focus({preventScroll:true});
  window.scrollTo({top:0,behavior:'instant'});
 });
}
export function SectionNavigation({label,items,current,onNavigate}){
 return <nav className="settings-local-nav" aria-label={label}>
  <ul>{items.map(([label,href])=><li key={href}>
   <Link href={href} data-nav-label={label} aria-current={href===current?'page':undefined} onClick={onNavigate?event=>{
     if(event.button===0&&!event.altKey&&!event.ctrlKey&&!event.metaKey&&!event.shiftKey)onNavigate();
    }:undefined}><span>{label}</span></Link>
  </li>)}</ul>
 </nav>;
}

export function SettingsNavigation({operator,securityOperator=operator,ssoOperator=operator,auditAllowed=true,current}){
 const page=current.startsWith("#/settings/notifications/")?"#/settings/notifications":current;
 const group=visibleSettingsGroups({operator,securityOperator,ssoOperator,auditAllowed})
  .find(([, ,links])=>links.some(([, , ,href])=>href===page));
 if(!group)return null;
 const [,title,links]=group;
 return <SectionNavigation label={'Settings navigation: '+title} items={links.map(([,label,,href])=>[label,href])} current={page} onNavigate={focusSettingsPage}/>;
}
