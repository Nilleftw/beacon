import React from 'react';
import {Stack,Toggletip,ToggletipButton,ToggletipContent,StructuredListWrapper,StructuredListHead,StructuredListBody,StructuredListRow,StructuredListCell,preview__IconIndicator as IconIndicator} from '@carbon/react';
import {ChevronDown} from '@carbon/react/icons';
import {formatRegionalDateTime} from './display-datetime.mjs';
import {useCompactLayout} from './data-table.jsx';

const status={
 paused:{kind:'not-started',label:'Paused'},
 off:{kind:'not-started',label:'Off'},
 noSelected:{kind:'not-started',label:'No selected catalogs'},
 unavailable:{kind:'unknown',label:'Unavailable'},
 partial:{kind:'caution-minor',label:'Partial'},
 failed:{kind:'failed',label:'Refresh failed'},
 syncing:{kind:'in-progress',label:'Syncing'},
 pending:{kind:'not-started',label:'Pending'},
 synced:{kind:'succeeded',label:'Synced'},
};
const number=value=>value?.toLocaleString('en')??'—';
const countValue=value=>value==null?<><span aria-hidden="true">—</span><span className="cds--visually-hidden">Not recorded</span></>:number(value);
const date=value=>formatRegionalDateTime(value,{fallback:'Not recorded'});
const quantity=(value,singular,plural=singular+'s')=>number(value)+' '+(value===1?singular:plural);
export const STORED_ADVISORIES='Stored advisories';
export const STORED_ADVISORIES_DEFINITION='Stored advisories: unique retained vendor bulletins or CVEs, not revisions or device hits. Current history and product selection may cover fewer records.';
export const CATALOG_COUNTS_DEFINITION='Catalog counts include retained releases and models for selected and excluded products.';
export function CatalogCountDefinitions({productCount=false}={}){
 return <Toggletip align="bottom-left" autoAlign>
  <ToggletipButton className="source-status-toggle" label="Count definitions">Count definitions<ChevronDown size={16} aria-hidden="true"/></ToggletipButton>
  <ToggletipContent><Stack gap={3}><p>{STORED_ADVISORIES_DEFINITION}</p><p>{CATALOG_COUNTS_DEFINITION}</p>{productCount&&<p>Product counts show supported catalog product families, not verified compatibility or installed devices.</p>}</Stack></ToggletipContent>
 </Toggletip>;
}
export function catalogOverview(row){
 const enabled=row.module_enabled??row.enabled,vendor=row.vendor??row.id;
 if(vendor==='microsoft')return {status:null,label:'Windows build data (MSRC)',detail:'Same advisory sync'};
 const hasCount=value=>Number.isSafeInteger(value)&&value>=0;
 const snapshotCounts=!hasCount(row.release_count)?null:quantity(row.release_count,'release')+(!hasCount(row.model_count)||vendor==='netgate'&&row.model_count===0?'':', '+quantity(row.model_count,'model'));
 if(row.catalog_supported===false&&(!Array.isArray(row.catalogs)||row.catalogs.length===0)){
  const result=row.deployment_available===false?status.unavailable:null;
  return {status:result,label:result?.label??(vendor==='hpe'&&!row.products?.some(p=>p.catalog===true)?'No verified catalog':'No catalog in selection'),counts:snapshotCounts,detail:'No verified catalog for selected products'};
 }
 if(Array.isArray(row.catalogs)){
  const relevant=row.catalogs.filter(c=>c.selected===true);
  const unselected=row.catalogs.length>0&&row.catalogs.every(c=>c.selected===false);
  const selectionKnown=row.catalogs.every(c=>typeof c.selected==='boolean');
  const sum=key=>row.catalogs.every(c=>Number.isSafeInteger(c[key])&&c[key]>=0)?row.catalogs.reduce((total,c)=>total+c[key],0):null;
  const releases=sum('release_count'),models=sum('model_count');
  const complete=relevant.filter(c=>['ready','cooldown'].includes(c.phase)&&c.last_success_at&&c.last_result==='success').length;
  const active=relevant.filter(c=>['queued','running','ready','cooldown'].includes(c.phase));
  const result=row.deployment_available===false||!selectionKnown?status.unavailable:
   !relevant.length?(row.deployment_available===true&&unselected?status.noSelected:status.unavailable):
   enabled===false?status.paused:
   enabled===true&&row.deployment_available===true&&relevant.every(c=>c.phase==='disabled')?status.off:
   relevant.some(c=>c.last_result==='failed'&&c.phase!=='disabled')?status.failed:
   relevant.some(c=>c.phase==='running')?status.syncing:
   complete===relevant.length?status.synced:
   complete>0?status.partial:active.length?status.pending:status.unavailable;
  return {status:result,label:result.label,counts:releases!==null&&models!==null&&(releases||models||relevant.length)?quantity(releases,'release')+', '+quantity(models,'model'):snapshotCounts,
   detail:selectionKnown?(relevant.length?complete+' of '+relevant.length+' selected catalogs synced':unselected?'No catalog-bearing products selected':undefined):undefined};
 }
 if(row.deployment_available===false)return {status:status.unavailable,label:status.unavailable.label,counts:snapshotCounts};
 if(row.catalog_state!==undefined){
  const result=enabled===false?status.paused:
   ({syncing:status.syncing,failed:status.failed,success:status.synced,paused:status.paused})[row.catalog_state]??(row.catalog_state==='pending'?status.pending:status.unavailable);
  return {status:result,label:result.label,counts:snapshotCounts};
 }
 return {status:null,label:'No catalog status recorded'};
}

export function CatalogOverview({row}){
 const summary=catalogOverview(row);
 return <Stack gap={2}>{summary.status?<IconIndicator kind={summary.status.kind} label={summary.status.label}/>:<span>{summary.label}</span>}
  {summary.counts&&<span>{summary.counts}</span>}</Stack>;
}
const phaseLabels={queued:'Queued',ready:'Ready',cooldown:'Cooldown',running:'Syncing',disabled:'Off',excluded:'Excluded',paused:'Paused',not_configured:'Not configured',unavailable:'Unavailable'};
const catalogHeaders=[['selected','Selected',false],['phase','Sync state',false],['releaseCount','Releases',false],['modelCount','Model identities',false],['success','Last successful sync',false],['result','Last result',false]];
const catalogCompactQuery='(width < 66rem)';
export function CatalogRecords({row}){
 const compact=useCompactLayout(catalogCompactQuery);
 if(!Array.isArray(row.catalogs)||!row.catalogs.length)return null;
 const vendor=row.vendor??row.id;
 const title=vendor==='fortinet'?'Fortinet catalogs':vendor==='cisco'?'Cisco catalogs':'Product catalogs';
 return <StructuredListWrapper aria-label={title} isCondensed isFlush>
  <StructuredListHead><StructuredListRow head>
   <StructuredListCell head>Catalog</StructuredListCell>
   {!compact&&catalogHeaders.map(([key,label])=><StructuredListCell head key={key}>{label}</StructuredListCell>)}
  </StructuredListRow></StructuredListHead>
  <StructuredListBody>{row.catalogs.map(c=>{
   const facts={selected:c.selected===true?'Yes':c.selected===false?'No':'Not recorded',phase:phaseLabels[c.phase]??'Not recorded',releaseCount:countValue(c.release_count),modelCount:countValue(c.model_count),success:date(c.last_success_at),result:c.last_result==='success'?'Success':c.last_result==='failed'?'Failed':'Not recorded'};
   return <StructuredListRow key={c.id}>
    <StructuredListCell>{compact?<div className="system-record"><strong>{c.name}</strong><dl className="record-facts catalog-record-facts">{catalogHeaders.map(([key,label])=><div key={key}><dt>{label}</dt><dd>{facts[key]}</dd></div>)}</dl></div>:c.name}</StructuredListCell>
    {!compact&&catalogHeaders.map(([key])=><StructuredListCell key={key}>{facts[key]}</StructuredListCell>)}
   </StructuredListRow>;
  })}</StructuredListBody>
 </StructuredListWrapper>;
}
export function CatalogDetails({row,showRecords=true,productSelectionVisible=false,summaryCountsVisible=false}){
 const vendor=row.vendor??row.id,summary=catalogOverview(row);
 const retained=Array.isArray(row.catalogs)&&row.catalogs.length>0;
 const noCatalogProducts=Array.isArray(row.catalogs)?row.products?.filter(p=>p.catalog===false&&(row.selected_products==null||row.selected_products.includes(p.id)))??[]:[];
 const missingProducts=()=>noCatalogProducts.map(p=>p.name).join(', ');
 const fields=[];
 const add=(label,value)=>fields.push([label,value]);
 if(vendor==='microsoft')add('Windows build data','Same advisory sync');
 else if(vendor==='hpe'){
  if(row.catalog_supported===true||summary.counts){
   add('AOS-CX catalog','6300/6300L/6400 switches: 10.13–10.19');
   add('Compatibility','Exact documented SKUs and releases only; upgrade paths unverified.');
   if(row.lifecycle_count===0)add('Lifecycle','No verified model lifecycle evidence.');
  }
  if(row.catalog_supported===false&&!summary.counts)add('Coverage','Advisories only; no verified firmware catalog.');
  else if(row.selected_products==null||row.selected_products.includes('aos-s'))add('AOS-Switch','Advisories only');
 }
 else if(summary.detail){
  if(summary.detail==='No verified catalog for selected products'&&noCatalogProducts.length){
   if(!productSelectionVisible)add('Selected products without a verified catalog',missingProducts());
  }
  else add('Selected catalog coverage',summary.detail);
 }else if(!summary.counts)add('Catalog snapshot','No verified catalog snapshot has been recorded.');
 if(!productSelectionVisible&&vendor!=='microsoft'&&vendor!=='hpe'&&noCatalogProducts.length&&summary.detail!=='No verified catalog for selected products')add('Selected products without a verified catalog',missingProducts());
 if(vendor==='cisco'){
  add('IOS firmware catalog','Catalyst 2960-S, 2960-X/XR, 3560-X and 3750-X: documented 15.2E releases.');
  add('IOS XE firmware catalog','Catalyst 9200, 9300, 9500 and 9800: 17.15 and 17.18.');
  add('Compatibility','Other models and upgrade paths are unverified.');
  if(row.catalogs?.some(item=>item.selected&&String(item.id).startsWith('cisco-meraki-')))
   add('Meraki catalog','Public version data; verify the installed version and upgrades in Dashboard.');
 }
 if(vendor==='netgate'){
  add('pfSense CE','Software releases only');
  add('pfSense Plus','Software releases and hardware identities');
  add('Compatibility','Model compatibility and upgrade paths are not verified.');
  add('Lifecycle','Hardware lifecycle dates do not establish software support dates.');
 }
 if(vendor==='mikrotik'){
  add('Compatibility','Model-to-release compatibility is not verified.');
  if(row.lifecycle_count===0)add('Lifecycle','No verified model lifecycle evidence.');
 }
 if(row.deployment_available===false)add('Deployment','Source unavailable; setting retained.');
 if(row.lifecycle_refresh_state==='failed')add('Lifecycle refresh','Unavailable; prior verified statuses retained if available.');
 if(summary.label==='Refresh failed')add('Refresh result','Last verified catalog retained if available.');
 if(!retained&&vendor!=='microsoft'&&row.release_count!=null){
  const hasCount=value=>Number.isSafeInteger(value)&&value>=0;
  const releasesAlreadyVisible=summaryCountsVisible&&summary.counts&&hasCount(row.release_count);
  const modelsAlreadyVisible=releasesAlreadyVisible&&hasCount(row.model_count)&&(vendor!=='netgate'||row.model_count>0);
  if(!releasesAlreadyVisible)add('Documented releases',countValue(row.release_count));
  if(vendor==='netgate'){
   if(!modelsAlreadyVisible)add('Hardware model identities',countValue(row.model_count));
   add('With hardware lifecycle dates',countValue(row.lifecycle_count));
  }else{
   if(!modelsAlreadyVisible)add('Models',countValue(row.model_count));
   add(vendor==='palo_alto'?'With train compatibility':'With documented releases',countValue(row.compatibility_count));
   add('With lifecycle evidence',countValue(row.lifecycle_count));
   // Juniper's model catalog explicitly records the vendor EOL flag.
   // UniFi uses Legacy/Vintage; other sources expose dates or no such flag.
   if(vendor==='juniper')add('Marked EOL by vendor',countValue(row.vendor_eol_count));
   // MikroTik records a catalog limitation sentinel, not a counted model group.
   // Its compatibility limitation is stated above; do not present it twice.
   if(row.unresolved_groups>0&&vendor!=='mikrotik'){
    add(vendor==='ubiquiti'?'Models without verified releases':'Model groups without verified compatibility',countValue(row.unresolved_groups));
   }
  }
  add('Last successful catalog sync',date(row.catalog_success_at));
 }
 return <><Stack gap={3} className="source-history-details">
  <h3>Catalog coverage</h3>
  {fields.length>0&&<dl className="record-facts">{fields.map(([label,value])=><div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}</dl>}
 </Stack>{showRecords&&<CatalogRecords row={row}/>}</>;
}
