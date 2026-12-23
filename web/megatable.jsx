import {formatDateTime} from './display-datetime.mjs';
import React,{lazy,Suspense,useEffect,useMemo,useRef,useState} from 'react';
import {Accordion,AccordionItem,Button,Checkbox,Dropdown,InlineNotification,Link,Modal,OverflowMenu,OverflowMenuItem,Tag,TextArea,TextInput,Tile} from '@carbon/react';
import {ArrowRight,Column as ColumnsIcon,Download} from '@carbon/react/icons';
import {ColumnAlignedDetails} from './data-table.jsx';
import {KevTag} from './vulnerability-ui.jsx';
import {matchesColumnFilters} from './column-filters.jsx';
import {demoOperator,technicians} from './batch-review.jsx';
import {advisoryTitle,advisoryDisambiguators,displayAdvisoryId} from './advisory-titles.mjs';

const listedProducts=advisory=>advisory.product.split(', ').filter(Boolean);
function ProductPreview({advisory}){
 const products=listedProducts(advisory), remaining=products.length-2;
 return <span className="megatable-product-preview" title={advisory.product}>
  {products.slice(0,2).join(', ')}{remaining>0&&<small>+{remaining} more</small>}
 </span>;
}
const root='#/work/scenarios';
const HomeDashboard=lazy(()=>import('./home-dashboard.jsx'));
const severityOrder=['Critical','High','Medium','Low','Unscored'];
const teams=['Network & Security East','Network & Security West','All teams'];
const modes=['Active','All advisories','Dismissed'];
const outcomes=['Open','Fixed','Mitigated','Not affected','No action'];
const decisionChoices=(item,rows)=>outcomes.filter(choice=>{
 if(choice==='Fixed')return !!item.covered;
 if(choice==='Mitigated')return true;
 if(choice==='Not affected')return !!item.covered||rows.length>0&&rows.every(row=>row.assessment==='Not affected');
 return true;
});
const fields={
 host:'Hostname',customer:'Customer',site:'Site',firmware:'Firmware',assessment:'Assessment',decision:'Status',owner:'Assignee',
 idCode:'ID (CMDB)',vendor:'Vendor',product:'Product',model:'Model',type:'Device type',form:'Physical / virtual',environment:'Environment',
 team:'Team',account:'Customer owner',technician:'Customer technician',cmdb:'CMDB firmware',observed:'Recorded firmware',
 source:'Evidence source',when:'Observed at',exposure:'Exposure',reason:'Status note',actor:'Updated by',updated:'Last change',follow:'CMDB follow-up',
};
const required=['host','decision'];
const initialFilters={};
const deviceFilters=[
 {key:'customer',label:'Customer'},
 {key:'site',label:'Site',value:row=>({value:row.siteId??row.customerId+':'+row.site,label:row.site+' / '+row.customer})},
 {key:'firmware',label:'Firmware'},
 {key:'assessment',label:'Assessment'},
 {key:'decision',label:'Status'},
];
const defaults=['host','customer','site','firmware','assessment','decision','owner'];
const format=value=>formatDateTime(value,{timeZone:'Europe/Stockholm'});
const shortName=name=>name?name.split(' ')[0]:'Unassigned';
const actionsTrigger=row=>document.querySelector('[aria-label="Actions for '+row.host+'"]');
const time=()=>new Date().toISOString();
const read=(key,fallback)=>{try{return JSON.parse(localStorage.getItem('fortiwatch-megatable-v1-'+key))??fallback;}catch{return fallback;}};
function useStored(key,fallback){
 const [value,setValue]=useState(()=>read(key,fallback));
 useEffect(()=>{try{localStorage.setItem('fortiwatch-megatable-v1-'+key,JSON.stringify(value));}catch{/* Browser storage can be disabled. */}},[key,value]);
 return [value,setValue];
}
const routeTo=item=>root+'/advisory/'+item.id;
const emptyListPosition={page:1,size:25,expanded:[]};
const count=rows=>({total:rows.length,done:rows.filter(r=>r.decision!=='Open').length,
 affected:rows.filter(r=>r.assessment==='Affected'&&r.decision==='Open').length,
 unknown:rows.filter(r=>r.assessment==='Needs verification'&&r.decision==='Open').length});
const hasAffected=(rows,item)=>rows.some(row=>row.assessment==='Affected'&&(!item?.archived||row.matchedKev));
const scopeRows=(rows,team)=>rows.filter(r=>team==='All teams'||r.team===team);
const versionPattern=/^(0|[1-9]\d{0,6})\.(0|[1-9]\d{0,6})\.(0|[1-9]\d{0,6})$/;
function assess(item,version){
 if(!version)return 'Needs verification';
 if(!item.covered)return version===item.range?'Affected':'Needs verification';
 const [branch,min,max]=item.covered;
 const m=versionPattern.exec(version);
 if(!m||m[1]+'.'+m[2]!==branch)return 'Needs verification';
 const patch=Number(m[3]);
 if(patch>=min&&patch<=max)return 'Affected';
 // Only this synthetic advisory explicitly lists a minimum fixed release.
 if(item.id==='DEMO-101'&&patch>=103||version===item.fixed)return 'Not affected';
 return 'Needs verification';
}
const samples={
 'edge-n01':{owner:'Alex Morgan'},'edge-n02':{owner:'Alex Morgan'},
 'edge-n03':{owner:'Alex Morgan',outcome:'Fixed',version:'7.4.104',cmdb:'7.4.101',reason:'Firmware checked after the change.'},
 'edge-s01':{owner:'Samira Berg',stale:true},'edge-s02':{owner:'Samira Berg',outcome:'Not affected',version:'7.4.105',reason:'Running version checked against the advisory.'},
 'edge-s03':{owner:'Samira Berg',outcome:'No action',reason:'Device scheduled for decommissioning in two days.'},
};
function sourceGroups(item){
 if(item.id!=='DEMO-101')return item.groups;
 return [
  ['northline','Northline Health',[['edge-n01','DC','7.4.101'],['edge-n02','DC','7.4.101'],['edge-n03','Västerås','7.4.104']]],
  ['sundby','Sundby Logistics',[['edge-s01','DC','7.4.101'],['edge-s02','Malmö','7.4.105'],['edge-s03','Malmö','7.4.101']]],
  ['ridge','Ridgeway Services',[['edge-w01','DC','7.4.102']]],
 ];
}
function rowsFor(item,logs,devicesById){
 if(item.archived)return item.archivedRows.flatMap(asset=>{
  const device=devicesById.get(asset.id);
  if(!device||device.retired||device.site.retired)return [];
  const changed=(asset.version||'')!==device.version||asset.vendor!==(device.customVendor||device.vendor)||asset.product!==device.product||
    (asset.model==='—'?'':asset.model)!==(device.model==='—'?'':device.model||'');
  const facts=JSON.stringify([device.customVendor||device.vendor,device.product,device.version,device.model,device.site.customerId]);
  const assessment=changed?'Needs verification':asset.assessment;
  const id=item.id+':'+asset.id;
  const history=logs[id]??[];
  const event=history.findLast(e=>e.outcome&&e.rev===item.rev&&(e.facts===facts||!e.facts&&!changed));
  return [{...asset,id,history,facts,host:device.hostname,customer:device.customer,customerId:device.site.customerId,
   site:device.site.name,siteId:device.site.id,team:device.team,version:device.version,model:device.model,assessment,
   matchedKev:asset.matchedKev&&!changed,
   decision:event?.outcome??(assessment==='Not affected'?'Not required':'Open'),
   owner:history.findLast(e=>Object.hasOwn(e,'assignee'))?.assignee??'',
   firmware:device.version||'Unknown',idCode:device.external||'—',cmdb:device.version||'—',
   observed:'—',source:changed?'Inventory updated; reassessment needed':'Source snapshot',when:'—',exposure:'Unknown',
   reason:event?.reason??'—',actor:event?.actor??'—',updated:format(history.at(-1)?.at),follow:'—'}];
 });
 return sourceGroups(item).flatMap(([customerId,customer,assets],g)=>assets.map(([host,site,original],i)=>{
  const seed=item.id==='DEMO-101'?samples[host]??{}:{};
  const team=item.id==='DEMO-202'||customerId==='ridge'?teams[1]:teams[0];
  const id=[item.id,customerId,host].join(':');
  const initial=seed.outcome?[{actor:demoOperator,rev:1,at:'2026-12-08T15:00:00Z',outcome:seed.outcome,reason:seed.reason,
   version:seed.version||null,source:seed.version?'Device console':null}]:[];
  const history=[...initial,...(logs[id]??[])];
  const observation=history.findLast(e=>e.version);
  const event=history.findLast(e=>e.outcome);
  const owner=history.findLast(e=>Object.hasOwn(e,'assignee'))?.assignee??seed.owner??'';
  const cmdb=seed.cmdb??original;
  const version=observation?.version??original;
  const assessment=seed.stale&&!observation?'Needs verification':assess(item,version);
  const current=event?.rev===item.rev?event:null;
  const decision=current?.outcome??'Open';
  const source=observation?.source??(version?(seed.stale?'Stale CMDB':'Device'):'');
  return {id,host,customer,customerId,site,team,cmdb,version,assessment,decision,owner,history,
   firmware:version?version+' / '+source:'Unknown',vendor:item.vendor,product:item.product,
   idCode:customerId.toUpperCase()+'-'+String(g*100+i+1).padStart(3,'0'),model:'—',
   type:item.product==='FortiOS'||item.product==='ASA'?'Firewall':'Management system',form:'—',
   environment:site==='DC'?'Datacenter':site==='Azure'?'Cloud':'—',account:'—',technician:seed.owner??'—',
   observed:observation?.version??(!seed.stale?original:'—'),source:source||'—',when:format(observation?.at),
   exposure:assessment==='Not affected'?'Not required':'Unknown',reason:current?.reason??'—',actor:current?.actor??'—',
   updated:format(history.at(-1)?.at),follow:observation?.version&&cmdb!==observation.version?'CMDB differs':'—'};
 }));
}
function csvCell(value){
 const plain=String(value??'');
 const neutral=/^[\s\uFEFF]*[=+\-@＝＋－＠]|^[\t\r\n]/u.test(plain)?"'"+plain:plain;
 return '"'+neutral.replaceAll('"','""')+'"';
}
function exportRows(item,rows,keys){
 const labels=['Advisory','Title','Revision',...keys.map(k=>fields[k])];
 const csv=[labels,...rows.map(row=>[item.id,item.title,item.rev,...keys.map(k=>row[k])])]
   .map(row=>row.map(csvCell).join(',')).join('\r\n');
 const url=URL.createObjectURL(new Blob(['\uFEFF',csv],{type:'text/csv;charset=utf-8'}));
 const a=document.createElement('a');a.href=url;a.download=item.id+'-findings.csv';a.click();setTimeout(()=>URL.revokeObjectURL(url),2000);
}

function Guidance({item}){
 if(item.archived)return <Accordion className="megatable-guidance"><AccordionItem title="Vendor guidance">
  <div className="megatable-guidance-content">
   {advisoryTitle(item)!==item.title&&<p className="megatable-original-title">{item.title}</p>}
   {item.vendor==='Cisco'&&<small>{[...(item.cves??[]),displayAdvisoryId(item)].join(' / ')}</small>}
   <p>Vendor advisory / Synthetic devices. Applicability is based on the imported assessment.</p>
   <div className="record-facts megatable-guidance-facts">
    <section aria-label="Source products"><h3>Source products</h3><p>{item.product}</p></section>
    <section aria-label="Vendor recommendation"><h3>Vendor recommendation</h3>
     <p>Version and remediation guidance are not included in this demo snapshot.</p><Link href={item.source}>View source advisory</Link></section>
   </div>
   {item.kev&&<small>KEV snapshot: {item.kevDate}</small>}
  </div>
 </AccordionItem></Accordion>;
 const recommendation=item.id==='DEMO-101'?'Upgrade to FortiOS 7.4.103 or later in the 7.4 branch.':
  item.guidance||(item.fixed?'Listed fixed release: '+item.fixed+'.':'No fix is listed.');
 return <Accordion className="megatable-guidance"><AccordionItem title="Vendor guidance">
  <div className="megatable-guidance-content">
   <p>{item.description}</p>
   <div className="record-facts megatable-guidance-facts">
    <section aria-label="Affected software">
     <h3>Affected software</h3>
     <p>{item.product} {item.range}</p>
     <p className="advisory-meta">{item.component}</p>
    </section>
    <section aria-label="Vendor recommendation">
     <h3>Vendor recommendation</h3>
     <p>{recommendation}</p>
    </section>
   </div>
   <small>Synthetic advisory {item.id} / revision {item.rev}. No public vendor source.</small>
  </div>
 </AccordionItem></Accordion>;
}
function DeviceStatusSummary({summary}){
 return <section className="device-status-summary" aria-labelledby="device-status-heading">
  <Tile>
   <h2 id="device-status-heading">Device status</h2>
   <dl aria-live="polite">
    <div><dt>Affected and open</dt><dd>{summary.affected}</dd></div>
    <div><dt>Need verification</dt><dd>{summary.unknown}</dd></div>
    <div><dt>Handled</dt><dd>{summary.done} of {summary.total}</dd></div>
   </dl>
  </Tile>
 </section>;
}
function TeamProgress({rows,TableView}){
 const groups=Map.groupBy(rows,row=>row.team);
 const names=[...groups.keys()].sort();
 if(!names.length)return null;
 return <section className="team-progress" aria-labelledby="team-progress-title">
  <h2 id="team-progress-title">Progress by team</h2>
  <TableView id="team-progress" title="Progress by team" density="compact" showToolbar={false}
   rowHeader="team" pager={false} toolbarOutside
   headers={[[ 'team','Team',false],['affected','Affected and open',false],['unknown','To verify',false],['handled','Handled',false],['total','Assessed devices',false]]}
   rows={names.map(name=>{
    const devices=groups.get(name), stats=count(devices);
    const handled=devices.filter(row=>['Fixed','Mitigated','Not affected','No action'].includes(row.decision)).length;
    return {id:name,team:name,affected:stats.affected,unknown:stats.unknown,handled,total:stats.total};
   })}/>
  <p className="hint">Handled counts recorded decisions, not automatically excluded devices.</p>
 </section>;
}
function matches(row,term,keys){
 return [...new Set(['host','customer','site',...keys])].some(k=>String(row[k]??'').toLowerCase().includes(term.trim().toLowerCase()));
}

export function Megatable({route,Page,TableView,cases,Signs,light,devices=[],team}){
 const labels=useMemo(()=>advisoryDisambiguators(cases),[cases]);
 const section=route[2];
 const severity=section==='severity'&&severityOrder.includes(route[3])?route[3]:null;
 const item=section!=='advisory'?null:cases.find(a=>a.id===route[3]);
 const from=route[4]==='from'?route[5]:null;
 const [severitySearch,setSeveritySearch]=useState({});
 const [listPositions,setListPositions]=useState({});
 const [logs,setLogs]=useStored('records',{});
 const [dismissed,setDismissed]=useStored('dismissed',{});
 const [storedColumns,setColumns]=useStored('columns',defaults);
 const columns=Object.keys(fields).filter(k=>required.includes(k)||storedColumns.includes(k));
 const [sort,setSort]=useStored('sort',{key:null,direction:'NONE'});
 const [overview,setOverview]=useStored('overview',{mode:'Active',search:''});
 const [deviceViews,setDeviceViews]=useStored('device-views',{});
 const viewKey=(item?.id??'overview')+':'+team;
 const search=deviceViews[viewKey]?.search??'';
 const filters=deviceViews[viewKey]?.filters??initialFilters;
 const setSearch=value=>setDeviceViews(previous=>({...previous,[viewKey]:{...previous[viewKey],search:value}}));
 const setFilters=value=>setDeviceViews(previous=>({...previous,[viewKey]:{...previous[viewKey],filters:value}}));
 const [panel,setPanel]=useState(null);
 const [draft,setDraft]=useState(null);
 const [dialog,setDialog]=useState(null);
 const [notice,setNotice]=useState('');
 const [reason,setReason]=useState('');
 const [version,setVersion]=useState('');
 const [ticket,setTicket]=useState('');
 const [choice,setChoice]=useState('Open');
 const [owner,setOwner]=useState('Unassigned');
 const launcher=useRef(null),columnButton=useRef(null),panelTitle=useRef(null);
 useEffect(()=>{setPanel(null);setDialog(null);setNotice('');},[item?.id,team]);
 useEffect(()=>{if(panel)panelTitle.current?.focus();},[panel]);
 const devicesById=useMemo(()=>new Map(devices.map(device=>[device.id,device])),[devices]);
 const all=item?rowsFor(item,logs,devicesById):[];
 const teamRows=scopeRows(all,team);
 const subset=teamRows.filter(row=>matches(row,search,columns)&&matchesColumnFilters(row,deviceFilters,filters));
 const summary=count(teamRows);
 const isDismissed=a=>team!=='All teams'&&dismissed[team+':'+a.id]?.rev===a.rev&&
  !scopeRows(rowsFor(a,logs,devicesById),team).some(r=>r.decision==='Open'&&r.assessment!=='Not affected');
 function open(action,rows,event,initial='Open',advisory=item){
  launcher.current=event?.currentTarget??event??null;
  setChoice(initial);setReason('');setVersion('');setTicket('');
  setOwner(rows[0]?.owner||'Unassigned');setDialog({action,ids:rows.map(r=>r.id),advisory,team,previous:rows.map(r=>r.history.length)});
 }
 const current=dialog?.ids.map(id=>teamRows.find(r=>r.id===id))??[];
 const stale=!!dialog&&(dialog.team!==team||current.some((r,i)=>!r||r.history.length!==dialog.previous[i]));
 const selectedRows=current.filter(Boolean);
 const available=dialog?.action==='decision'&&item?decisionChoices(item,selectedRows):[];
 const needsFirmware=dialog?.action==='decision'&&(choice==='Fixed'||choice==='Not affected'&&selectedRows.some(r=>r.assessment!=='Not affected'));
 const nextAssessment=version.trim()&&item?assess(item,version.trim()):null;
 const validFirmware=Boolean(version.trim()&&(dialog?.action==='observation'?versionPattern.test(version.trim()):nextAssessment==='Not affected'));
 const invalidBatch=dialog?.action==='decision'&&new Set(selectedRows.map(r=>r.customerId)).size>1;
 const decisionError=stale?'The selection changed. Close this dialog and try again.':invalidBatch?'Select devices from one customer.':dialog?.action==='decision'&&!available.includes(choice)?'This status is not available for the selected devices.':'';
 const versionError=needsFirmware&&version.trim()&&nextAssessment!=='Not affected'?
  (nextAssessment==='Affected'?'This version is affected. The finding stays open.':'The advisory data cannot confirm that this version is outside the affected range. The finding stays open.'):'';
 const dismissBlock=advisory=>{
  if(team==='All teams')return 'Select one team before dismissing this advisory.';
  const rows=scopeRows(rowsFor(advisory,logs,devicesById),team);
  if(!rows.length)return 'There are no device findings for this team.';
  return rows.some(r=>r.decision==='Open'&&r.assessment!=='Not affected')?'Resolve the open device findings before dismissing this advisory.':'';
 };
 const mayDismiss=advisory=>!dismissBlock(advisory);
 function append(rows,details){
  setLogs(old=>{const next={...old};for(const row of rows)next[row.id]=[...(old[row.id]??[]),
   {...details,facts:row.facts,at:time(),actor:demoOperator,rev:item.rev}];return next;});
 }
 const close=()=>setDialog(null);
 function save(){
  if(!dialog||decisionError)return;
  if(dialog.action==='decision'){
   if(blockSave)return;
   append(current,{outcome:choice,reason:reason.trim(),...(needsFirmware?{version:version.trim(),source:'Technician entry'}:{}),...(ticket.trim()?{ticket:ticket.trim()}:{})});
   dialog.clear?.();setNotice('Saved for '+current.length+(current.length===1?' device.':' devices.'));
  }else if(dialog.action==='observation'){
   if(!validFirmware)return;
   const row=current[0];
   const previousDecision=row.history.findLast(e=>e.outcome);
   const reopen=nextAssessment!=='Not affected'&&(row.decision==='Not affected'||row.decision==='Fixed'&&previousDecision?.version);
   append(current,{version:version.trim(),source:'Technician entry',...(ticket.trim()?{ticket:ticket.trim()}:{}),...(reopen?{outcome:'Open'}:{})});
   setNotice(reopen?'Installed firmware saved. Finding reopened.':'Installed firmware saved.');
  }else if(dialog.action==='owner'){
   append(current,{assignee:owner==='Unassigned'?'':owner});setNotice('Assignee updated.');
  }else if(dialog.action==='dismiss'&&mayDismiss(dialog.advisory)&&reason.trim()){
   const a=dialog.advisory;
   setDismissed(old=>({...old,[team+':'+a.id]:{reason:reason.trim(),rev:a.rev,at:time(),actor:demoOperator}}));
   setNotice('Dismissed for '+team+'.');
  }
  close();
 }
 const feedback=notice&&<InlineNotification lowContrast kind="success" title={notice} onCloseButtonClick={()=>setNotice('')}/>;
 const dismissDialog=dialog?.action==='dismiss'&&<Modal open size="sm" modalHeading="Dismiss for this team" launcherButtonRef={launcher}
  primaryButtonText="Dismiss advisory" secondaryButtonText="Cancel" primaryButtonDisabled={!reason.trim()||!mayDismiss(dialog.advisory)}
  onRequestClose={close} onRequestSubmit={save}><p>{advisoryTitle(dialog.advisory)} / {team}</p>
  <TextArea id="dismiss-reason" labelText="Reason" value={reason} maxLength={1000} onChange={e=>setReason(e.target.value)}/></Modal>;

 const scoped=cases.map(a=>{const rows=scopeRows(rowsFor(a,logs,devicesById),team);return {a,rows,stats:count(rows)};});
 const hasOpenKev=entry=>!!entry.a.kev&&hasAffected(entry.rows.filter(row=>row.decision==='Open'),entry.a);
 const ranked=(a,b)=>Number(hasOpenKev(b))-Number(hasOpenKev(a))||
  severityOrder.indexOf(a.a.severity)-severityOrder.indexOf(b.a.severity)||b.stats.affected-a.stats.affected||
  (b.a.published??'').localeCompare(a.a.published??'')||a.a.title.localeCompare(b.a.title);
 const activeAdvisories=scoped.filter(({a,rows,stats})=>rows.length>stats.done&&!isDismissed(a)).sort(ranked);
 if(section==='home'){
  return <Suspense fallback={<Page title="Vulnerability overview" topLevel><p role="status">Loading dashboard…</p></Page>}>
   <HomeDashboard active={activeAdvisories}
    Page={Page} Signs={Signs} hasAffected={hasAffected} light={light} detailLink={a=>routeTo(a)+'/from/home'} listLink={root}
    severityLink={value=>root+'/severity/'+value} advisoryLabels={labels} openAllAdvisories={()=>{
     setOverview({mode:'All advisories',search:''});
     setListPositions(old=>({...old,[team+'/overview']:emptyListPosition}));
    }}/>
  </Suspense>;
 }
 if(!item){
  const listKey=team+'/'+(severity??'overview');
  const position=listPositions[listKey]??emptyListPosition;
  const setPosition=update=>setListPositions(previous=>({...previous,[listKey]:update(previous[listKey]??emptyListPosition)}));
  const resetPosition=()=>setPosition(old=>({...old,page:1,expanded:[]}));
  const search=severity?(severitySearch[listKey]??''):overview.search;
  const term=search.toLowerCase().trim();
  const cards=(severity||overview.mode==='Active'?activeAdvisories:scoped).filter(({a})=>{
   if(severity&&a.severity!==severity)return false;
   if(!severity&&overview.mode==='Dismissed'&&!isDismissed(a))return false;
   return [advisoryTitle(a).replace(' … ',' '),a.title,a.id,a.product,a.vendor,...(a.cves??[])].some(value=>value.toLowerCase().includes(term));
  }).sort((a,b)=>(b.a.published??'').localeCompare(a.a.published??'')||ranked(a,b));
  const defaultSort={key:'published',direction:'DESC'};
  const rows=cards.map(({a,stats,rows})=>({id:a.id,item:a,
   advisory:<><span className="megatable-advisory-title" title={a.title}>{advisoryTitle(a)}</span></>,
   published:a.published||'—',
   cve:<><span className="advisory-cve">{a.cves?.[0]??'—'}</span>{a.cves?.length>1&&<small>+{a.cves.length-1} more</small>}</>,
   vendor:a.vendor,kev:a.kev?<KevTag affected={hasAffected(rows,a)}/>:'—',
   product:<ProductPreview advisory={a}/>,
   severity:<Signs advisory={{...a,kev:false}} affected={hasAffected(rows,a)}/>,
   action:<Button size="md" kind="primary" hasIconOnly autoAlign renderIcon={ArrowRight}
    data-advisory-entry={a.id} iconDescription={'Open device findings: '+advisoryTitle(a)+(labels.has(a.id)?' / '+labels.get(a.id):'')} href={routeTo(a)+(severity?'/from/'+severity:'')}/>,
   progress:isDismissed(a)?'Dismissed':!stats.total?'Not assessed':stats.done===stats.total?'No open findings':<><strong>{stats.affected} affected</strong><small>{stats.unknown} to verify</small></>,
   sortValues:{kev:a.kev?'Listed':'Not listed',published:a.published??'',advisory:advisoryTitle(a),severity:severityOrder.indexOf(a.severity),progress:stats.total-stats.done},
  }));
  return <Page title="Advisories" topLevel description="Browse vendor advisories by publication date. Devices shows how many are affected or still need verification.">
   <div className="scenario-filters">{severity?<Link href={root}>Clear severity filter: {severity}</Link>:<Dropdown id="megatable-mode" titleText="View"
    label="Select view" items={modes} selectedItem={overview.mode} onChange={({selectedItem})=>{if(selectedItem){resetPosition();setOverview(p=>({...p,mode:selectedItem}));}}}/>}</div>
   {feedback}<TableView id="megatable-advisories" title="Advisories" rows={rows} primaryColumn="advisory"
    filterDefinitions={[
     {key:'vendor',label:'Vendor'},
     {key:'product',label:'Product',value:row=>listedProducts(row.item)},
     {key:'kev',label:'KEV',single:true},
     {key:'severity',label:'Severity',value:row=>row.item.severity},
    ]}
    headers={[['published','Published'],['cve','CVE',false],['advisory','Advisory'],['vendor','Vendor'],['product','Product',false],['kev','KEV',false],['severity','Severity'],['progress','Devices'],['action','Open',false]]}
    search={search} onSearch={value=>{
     resetPosition();
     if(severity)setSeveritySearch(old=>({...old,[listKey]:value}));else setOverview(p=>({...p,search:value}));
    }} listPosition={position} setListPosition={setPosition} sortState={position.sort??defaultSort}
    onSort={sort=>setPosition(old=>({...old,sort}))}
    expandHint={expanded=>expanded?'Hide summary':'Show summary'} expandedLabel={row=>'Summary for '+advisoryTitle(row.item)+(labels.has(row.id)?' / '+labels.get(row.id):'')} expand={({item:a})=><ColumnAlignedDetails firstColumn="advisory" secondColumn="product"
      first={<>
        <p><strong>Advisory</strong></p>
        <p className="megatable-original-title">{a.archived?a.title:a.description}</p>
        <p className="megatable-summary-meta">{[...(a.cves??[]),displayAdvisoryId(a)].join(' / ')}</p>
        {a.updated&&a.updated!==a.published&&<p className="megatable-summary-meta">Updated {a.updated}</p>}
        {a.archived&&<Link href={a.source}>View source advisory</Link>}
      </>}
      second={<>
        <p><strong>{a.archived?'Products':'Affected versions'}</strong></p>
        <p data-full-product-list>{a.archived?a.product:a.product+' '+a.range}</p>
        {a.archived&&<p className="megatable-summary-meta">Archived vendor advisory / Synthetic inventory</p>}
      </>}>
      {isDismissed(a)&&<p><strong>Dismissed:</strong> {dismissed[team+':'+a.id].reason}</p>}
      <div className="field-actions">
      {isDismissed(a)?<Button size="sm" kind="ghost" onClick={()=>{setDismissed(old=>{const next={...old};delete next[team+':'+a.id];return next;});setNotice('Advisory restored.');}}>Restore advisory</Button>:
       <Button size="sm" kind="ghost" disabled={!mayDismiss(a)} onClick={e=>open('dismiss',[],e,'Open',a)}>Dismiss for this team</Button>}</div>
      {!isDismissed(a)&&dismissBlock(a)&&<p className="hint">{dismissBlock(a)}</p>}
    </ColumnAlignedDetails>}/>{dismissDialog}
  </Page>;
 }

 function switchPanel(next){
  const trigger=columnButton;
  if(panel===next){setPanel(null);trigger.current?.focus();return;}
  setDraft([...columns]);setPanel(next);
 }
 function closePanel(){
  columnButton.current?.focus();setPanel(null);
 }
 const headers=[...columns.map(k=>[k,fields[k],k!=='decision']),['action','Actions',false]];
 const rows=subset.map(row=>({...row,selectionLabel:row.host+' / '+row.customer,
  sortValues:{...row,owner:row.owner},
  owner:shortName(row.owner),
  decision:<Dropdown className="megatable-decision" id={'decision-'+row.id} type="inline" label="Status" ariaLabel={'Status for '+row.host} autoAlign
   items={[...new Set([row.decision,...decisionChoices(item,[row])])]} selectedItem={row.decision} onChange={({selectedItem})=>selectedItem&&selectedItem!=='Not required'&&selectedItem!==row.decision&&open('decision',[row],document.querySelector('[aria-label="Status for '+row.host+'"]'),selectedItem)}/>,
  action:<OverflowMenu ariaLabel={'Actions for '+row.host} menuOptionsClass="megatable-row-menu" flipped
    size="sm" iconDescription={'Actions for '+row.host}>
    <OverflowMenuItem itemText="Change assignee" onClick={()=>open('owner',[row],actionsTrigger(row))}/>
    <OverflowMenuItem itemText="Assign to me" disabled={row.owner===demoOperator} onClick={()=>{append([row],{assignee:demoOperator});setNotice('Assigned to you.');}}/>
    {item.covered&&<OverflowMenuItem itemText="Record firmware" onClick={()=>open('observation',[row],actionsTrigger(row))}/>}
    <OverflowMenuItem itemText="Status history" onClick={()=>open('history',[row],actionsTrigger(row))}/>
   </OverflowMenu>
 }));
 const dialogTitle={observation:'Record installed firmware',decision:'Change status',owner:'Change assignee',history:'Status history',export:'Export findings'};
 const blockSave=dialog?.action==='observation'&&!validFirmware||dialog?.action==='decision'&&(decisionError||needsFirmware&&!validFirmware||
  ['No action','Mitigated'].includes(choice)&&!reason.trim());
 const exportAllowed=columns.filter(k=>k!=='reason');
 return <Page title={advisoryTitle(item)} returnLink={from==='home'?[root+'/home','Vulnerability overview']:[severityOrder.includes(from)?root+'/severity/'+from:root,'Advisories']}>
  <div className="record-heading"><Signs advisory={item} affected={hasAffected(teamRows,item)}/>
   {item.vendor==='Cisco'&&<small>{[item.vendor,item.product,labels.get(item.id)??item.cves?.[0]??displayAdvisoryId(item)].join(' / ')}</small>}
  </div>
  <DeviceStatusSummary summary={summary}/>
  {isDismissed(item)&&<Tag type="gray">Dismissed for this team</Tag>}
  {team==='All teams'&&<TeamProgress TableView={TableView} rows={teamRows}/>}
  <Guidance item={item}/>
  {item.archived&&<p className="hint">Applicability comes from the imported assessment. An inventory change puts the device back under Needs verification; automatic reassessment is not connected yet. Decisions are saved in this browser.</p>}
  {feedback}
  {panel&&<section className="table-filters megatable-settings" aria-labelledby="megatable-panel" onKeyDown={e=>{if(e.key==='Escape'&&!e.defaultPrevented&&!e.target.closest('.cds--list-box')?.querySelector('[aria-expanded="true"]'))closePanel();}}>
   <h2 id="megatable-panel" ref={panelTitle} tabIndex={-1}>Visible columns</h2>
    <div className="megatable-column-toggle"><Checkbox id="megatable-select-columns" labelText="Select all columns"
     checked={Object.keys(fields).every(k=>draft.includes(k))}
     indeterminate={Object.keys(fields).some(k=>!required.includes(k)&&draft.includes(k))&&Object.keys(fields).some(k=>!draft.includes(k))}
     onChange={()=>setDraft(Object.keys(fields).every(k=>draft.includes(k))?[...required]:Object.keys(fields))}/>
     <small>Hostname and Status are always visible.</small>
    </div>
    <div className="megatable-column-list">{Object.entries(fields).map(([k,label])=><Checkbox key={k} id={'column-'+k} labelText={label}
     checked={draft.includes(k)} disabled={required.includes(k)} onChange={(_,{checked:check})=>setDraft(old=>check.checked?[...old,k]:old.filter(x=>x!==k))}/>)}</div>
   <div className="field-actions"><Button size="sm" onClick={()=>{setColumns(draft);if(!draft.includes(sort.key))setSort({key:null,direction:'NONE'});closePanel();}}>Apply columns</Button>
   <Button size="sm" kind="secondary" onClick={closePanel}>Cancel</Button>
   <Button size="sm" kind="ghost" onClick={()=>setDraft([...defaults])}>Use default columns</Button></div>
  </section>}
  <TableView id="megatable-devices" title="Devices and customers" headers={headers} rows={rows}
   search={search} onSearch={setSearch} sortState={sort} onSort={setSort}
   filterDefinitions={deviceFilters} filterOptionRows={teamRows} filterSelection={filters} onFilterSelection={setFilters}
   selectionScope={JSON.stringify([item.id,team,filters,columns])} toolbarOutside
   batchAction={{label:'Change status',minimum:1,review:(ids,clear,button)=>{
    open('decision',subset.filter(row=>ids.includes(row.id)),button);
    setDialog(previous=>({...previous,clear}));
   }}}
   tools={<>
   <Button ref={columnButton} kind="ghost" renderIcon={ColumnsIcon} aria-expanded={panel==='columns'} onClick={()=>switchPanel('columns')}>Columns</Button>
   <Button kind="ghost" renderIcon={Download} onClick={e=>open('export',[],e)}>Export</Button></>}/>
  {dialog&&<Modal open size="sm" launcherButtonRef={launcher} modalHeading={dialogTitle[dialog.action]??''}
   passiveModal={dialog.action==='history'} primaryButtonText={dialog.action==='export'?'Export shown results':'Save'}
   secondaryButtonText="Cancel" primaryButtonDisabled={blockSave||stale||dialog.action==='export'&&!subset.length}
   onRequestClose={close} onRequestSubmit={dialog.action==='export'?()=>{exportRows(item,subset,exportAllowed);close();}:save}>
   {dialog.action!=='export'&&<><p>{current[0]?.customer||'Selection unavailable'}</p><ul>{current.filter(Boolean).map(r=><li key={r.id}>{r.host}</li>)}</ul></>}
   {decisionError&&<InlineNotification hideCloseButton kind="warning" title={decisionError}/>}
   {dialog.action==='decision'&&!invalidBatch&&<>
    <Dropdown id="megatable-outcome" titleText="Status" label="Choose status" items={available} selectedItem={choice}
     onChange={({selectedItem})=>selectedItem&&setChoice(selectedItem)}/>
    {!available.includes('Not affected')&&<p className="hint">{item.archived?
     'Not affected requires a source-backed assessment for every selected device.':
     'This example does not have version rules for changing the assessment.'}</p>}
    {needsFirmware&&<TextInput id="megatable-verified-firmware" labelText="Installed firmware version"
     value={version} maxLength={64} invalid={!!versionError} invalidText={versionError}
     helperText={current.length>1?'Enter the version installed on every selected device.':choice==='Not affected'?'Enter the installed version if the inventory was wrong. If you upgraded the device, choose Fixed.':undefined}
     onChange={e=>setVersion(e.target.value)}/>}
    {['Mitigated','No action'].includes(choice)&&<TextArea id="megatable-reason" labelText={choice==='Mitigated'?'What did you change?':'Why is no action needed?'}
     helperText={choice==='Mitigated'?'Describe what prevents exposure. This does not change the software assessment.':undefined}
     maxLength={1000} value={reason} onChange={e=>setReason(e.target.value)}/>}
   </>}
   {dialog.action==='observation'&&<TextInput id="megatable-observation" labelText="Installed firmware version" value={version} maxLength={64}
     invalid={!!version&&!versionPattern.test(version.trim())} invalidText="Enter the installed version, for example 7.4.103." onChange={e=>setVersion(e.target.value)}/>}
   {(dialog.action==='observation'||dialog.action==='decision'&&!invalidBatch&&choice!=='Open')&&
    <TextInput id="megatable-ticket" labelText="Change ticket (optional)" value={ticket} maxLength={120} onChange={e=>setTicket(e.target.value)}/>}
   {dialog.action==='owner'&&<Dropdown id="megatable-owner" titleText="Assignee" label="Select assignee" items={['Unassigned',...technicians]} selectedItem={owner}
    onChange={({selectedItem})=>selectedItem&&setOwner(selectedItem)}/>}
   {dialog.action==='history'&&<>{current[0]?.history.length?<ul className="scenario-history">{[...current[0].history].reverse().map((entry,index)=><li key={index}>
    <strong>{entry.outcome??(entry.version?'Firmware observed':'Assigned to '+(entry.assignee||'no one'))}</strong><p>{entry.actor} / {format(entry.at)} / revision {entry.rev}</p>
    {entry.reason&&<p>{entry.reason}</p>}{entry.ticket&&<p>Change ticket: {entry.ticket}</p>}{entry.version&&<p>{entry.version} / {entry.source}</p>}</li>)}</ul>:<p>No decisions recorded.</p>}</>}
   {dialog.action==='export'&&<><p>{subset.length} rows in the current results. The CSV excludes internal decision reasons.</p>
    <div className="field-actions"><Button size="sm" kind="tertiary" disabled={!teamRows.length} onClick={()=>{exportRows(item,teamRows,Object.keys(fields).filter(k=>k!=='reason'));close();}}>Export selected team scope ({teamRows.length})</Button></div></>}
  </Modal>}
 </Page>;
}
