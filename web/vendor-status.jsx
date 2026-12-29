import React from 'react';
import {Stack,preview__IconIndicator as IconIndicator} from '@carbon/react';

const status={
 paused:{kind:'not-started',label:'Paused'},
 unavailable:{kind:'unknown',label:'Unavailable'},
 partial:{kind:'caution-minor',label:'Partial'},
 failed:{kind:'failed',label:'Refresh failed'},
 syncing:{kind:'in-progress',label:'Syncing'},
 pending:{kind:'not-started',label:'Pending'},
 synced:{kind:'succeeded',label:'Synced'},
};
export function catalogOverview(row,msrcStatus){
 const enabled=row.module_enabled??row.enabled;
 if(row.vendor==='microsoft'||row.id==='microsoft')return {
  status:msrcStatus??null,label:'Windows build data (MSRC)',subtitle:msrcStatus?'Windows build data (MSRC)':null,
  detail:'Same advisory sync',
 };
 if(Array.isArray(row.catalogs)){
  const relevant=row.catalogs.filter(c=>c.selected);
  const releases=row.catalogs.reduce((sum,c)=>sum+c.release_count,0);
  const models=row.catalogs.reduce((sum,c)=>sum+c.model_count,0);
  const complete=relevant.filter(c=>['ready','cooldown'].includes(c.phase)&&c.last_success_at&&c.last_result==='success').length;
  const active=relevant.filter(c=>!['disabled','excluded','paused','not_configured','unavailable'].includes(c.phase));
  const result=!enabled?status.paused:row.deployment_available===false?status.unavailable:!relevant.length?null:
   relevant.some(c=>c.last_result==='failed'&&c.phase!=='disabled')?status.failed:
   relevant.some(c=>c.phase==='running')?status.syncing:
   complete===relevant.length?status.synced:
   complete>0?status.partial:active.length?status.pending:
   status.unavailable;
  return {status:result,label:result?.label??'No verified catalog for selected products',
   counts:releases.toLocaleString('en')+' releases, '+models.toLocaleString('en')+' model identities',
   detail:relevant.length?complete+' of '+relevant.length+' selected catalogs synced':null};
 }
 if(row.catalog_state!==undefined){
  const result=!enabled?status.paused:row.deployment_available===false?status.unavailable:
   ({syncing:status.syncing,failed:status.failed,success:status.synced,paused:status.paused})[row.catalog_state]??status.pending;
  return {status:result,label:result.label,counts:row.release_count==null?null:row.release_count.toLocaleString('en')+' releases, '+(row.model_count??0).toLocaleString('en')+' models',
   detail:row.unresolved_groups>0?'Coverage limited: '+row.unresolved_groups.toLocaleString('en')+' '+(row.vendor==='ubiquiti'?'models without verified releases':'unresolved model groups'):null};
 }
 return {status:null,label:'No catalog status recorded'};
}

export function CatalogOverview({row,msrcStatus}){
 const summary=catalogOverview(row,msrcStatus);
 return <Stack gap={2}>{summary.status?<IconIndicator kind={summary.status.kind} label={summary.status.label}/>:<span>{summary.label}</span>}
  {summary.subtitle&&<span>{summary.subtitle}</span>}
  {summary.counts&&<span>{summary.counts}</span>}{summary.detail&&<span>{summary.detail}</span>}</Stack>;
}
