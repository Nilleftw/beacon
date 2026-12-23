import {formatDateTime} from './display-datetime.mjs';
import React, {useEffect, useRef, useState} from 'react';
import {Button, Column, ComboBox, DismissibleTag, Dropdown, FileUploaderButton, Grid, InlineNotification, Link, Modal, OverflowMenu, OverflowMenuItem, ProgressIndicator, ProgressStep, Select, SelectItem, TextArea, TextInput} from '@carbon/react';
import {ArrowRight} from '@carbon/react/icons';
import {demoOperator, technicians} from './batch-review.jsx';
import {KevTag} from './vulnerability-ui.jsx';
import {AdvisorySeverity} from './advisory-severity.jsx';
import {ScenarioOverview} from './scenario-overview.jsx';

const base='#/work/scenarios';
export const cases=[
 {id:'DEMO-101',title:'Management interface access',vendor:'Fortinet',product:'FortiOS',severity:'High',score:'8.1',kev:true,rev:1,component:'HTTPS management interface',description:'A session validation flaw could expose restricted configuration to a user with management interface access.',range:'7.4.100–7.4.102',covered:['7.4',100,102],fixed:'7.4.103',type:'upgrade',groups:[
  ['northline','Northline Health',[['edge-n01','DC','7.4.101'],['edge-n02','Stockholm','7.4.101']]],
  ['sundby','Sundby Logistics',[['edge-s01','DC','7.4.101']]]]},
 {id:'DEMO-104',title:'Administrative API validation',vendor:'Fortinet',product:'FortiOS',severity:'High',score:'7.5',rev:1,component:'Administrative REST API',description:'A request validation defect could disclose configuration data to an authenticated operator.',range:'7.4.100–7.4.102',covered:['7.4',100,102],fixed:'7.4.103',type:'verify',groups:[['northline','Northline Health',[['edge-n06','Azure',null]]]]},
 {id:'DEMO-089',title:'Manager API access',vendor:'Fortinet',product:'FortiManager',severity:'Medium',score:'6.5',rev:2,component:'Management API authorization',description:'An authenticated operator could read objects outside their assigned administrative domain.',range:'7.4.100–7.4.105',covered:['7.4',100,105],fixed:'7.4.106',type:'upgrade',groups:[['northline','Northline Health',[['mgr-n01','DC','7.4.105']]]]},
 {id:'DEMO-201',title:'VPN gateway availability',vendor:'Cisco',product:'ASA',severity:'Medium',score:'6.5',rev:1,component:'Remote-access VPN gateway',description:'Loss of gateway availability is possible in the affected lab branch.',range:'Lab firmware branch A',guidance:'A workaround is available. Review its service impact before planning a change.',type:'workaround',groups:[['sundby','Sundby Logistics',[['asa-s01','DC','Lab branch A'],['asa-s02','Azure','Lab branch A']]]]},
 {id:'DEMO-202',title:'Management agent availability',vendor:'Fortinet',product:'FortiManager',severity:'Medium',score:'5.3',rev:1,component:'Management agent',description:'Management access could be interrupted until the agent recovers.',range:'Lab firmware branch B',guidance:'No fix or workaround has been published in this scenario.',type:'monitor',groups:[['northline','Northline Health',[['mgr-n02','DC','Lab branch B']]]]},
];

const stages={
 upgrade:[
  ['Open','Plan upgrade','Save upgrade plan'],
  ['Waiting for maintenance window','Set maintenance window','Save maintenance window'],
  ['Scheduled','Record completed change','Save completed change'],
  ['Awaiting verification','Verify firmware','Save firmware verification'],
  ['Verified','Record firmware observation','Save firmware observation'],
 ],
 verify:[['Open','Verify firmware','Save firmware observation'],['CMDB follow-up','Reconcile CMDB version']],
 workaround:[['Open','Review workaround','Save workaround plan'],['Workaround planned','Confirm change window']],
 monitor:[['Open','Track vendor update','Save follow-up'],['Follow-up scheduled','Check for new vendor guidance']],
};
const locator=(advisory,group)=>advisory.id+'/'+group[0];
const advisoryUrl=advisory=>base+'/advisory/'+advisory.id;
const actionsUrl=advisory=>base+'/actions'+(advisory?'/'+advisory.id:'');
const workUrl=(advisory,group,all)=>base+'/customer/'+locator(advisory,group)+(all?'/all':'');
const assigned=record=>record.owner||'Unassigned';
const status=(advisory,phase)=>stages[advisory.type][phase];
function applicabilityFor(advisory,version){
 if(!version)return 'Unknown';
 if(advisory.fixed===version)return 'Not affected';
 if(!advisory.covered)return version===advisory.range?'Affected':'Unknown';
 const parsed=/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.exec(version);
 const [branch,min,max]=advisory.covered;
 return parsed&&parsed[1]+'.'+parsed[2]===branch&&Number(parsed[3])>=min&&Number(parsed[3])<=max?'Affected':'Unknown';
}
function nextFor(advisory,phases){
 const counts=new Map();
 for(const phase of phases){
  const [,step,submit]=status(advisory,phase);
  if(submit&&step!=='Record firmware observation')counts.set(step,(counts.get(step)||0)+1);
 }
 return counts.size>1?[...counts].map(([step,count])=>count+' × '+step).join(' · ')
  :counts.size===1?[...counts.keys()][0]:'Review evidence';
}
function acceptHandoff(payload,item,group){
 const {record}=payload||{};
 if(payload?.format!=='fortiwatch-synthetic-handoff-v1'||payload.scope!==locator(item,group)||
    payload.revision!==item.rev||!record||![...ownerChoices,''].includes(record.owner)||
    !Array.isArray(record.events)||!Array.isArray(record.ownerEvents))return null;
 const names=new Set(group[2].map(d=>d[0]));
 const phases=new Map();
 const bounded=(x,n)=>typeof x==='string'&&x.length<=n;
 const valid=e=>e&&e.rev===item.rev&&ownerChoices.slice(1).includes(e.actor)&&
   bounded(e.at,40)&&!Number.isNaN(Date.parse(e.at))&&bounded(e.reason,3000)&&bounded(e.result,120);
 if(record.events.length+record.ownerEvents.length>500||
    !record.ownerEvents.every(e=>valid(e)&&Array.isArray(e.names)&&e.names.length===0&&['Owner assigned','Owner removed'].includes(e.result)))return null;
 const lastObservations=new Map();
 for(const e of record.events){
  if(!valid(e)||!Array.isArray(e.names)||!e.names.length||new Set(e.names).size!==e.names.length||
     !e.names.every(n=>names.has(n))||!Number.isInteger(e.phase)||!status(item,e.phase)||
     !(e.window===null||bounded(e.window,25))||!(e.version===null||bounded(e.version,128)))return null;
  if(e.observedAt!=null&&(!e.version||!bounded(e.observedAt,40)||!Number.isFinite(Date.parse(e.observedAt))||!firmwareSources.includes(e.source)))return null;
  for(const name of e.names){
   const prior=phases.get(name)??0, time=observedTime(e), last=lastObservations.get(name);
   if(!status(item,prior)[2])return null;
   const historical=!!(e.version&&last&&time<=last);
   const fixed=applicabilityFor(item,e.version)==='Not affected';
   let expected=prior+1;
   if(item.type==='upgrade'){
    if(prior===0&&e.window)expected=2;
    if(prior>=3&&!e.version)return null;
    if(e.version){
     if(prior<2)return null;
     expected=historical?Math.max(3,prior):fixed?4:3;
    }
   }else if(item.type==='verify'&&(!e.version||historical||!fixed))expected=prior;
   if(e.phase!==expected)return null;
   phases.set(name,e.phase);
   if(e.version&&!historical)lastObservations.set(name,time);
  }
 }
 return record;
}

const firmwareSources=['Device console','Management system','Change evidence'];
const observedTime=event=>event.observedAt||event.at;
const latestObservation=(record,device)=>record.events.reduce((latest,event)=>
 event.names.includes(device)&&event.version&&(!latest||observedTime(event)>observedTime(latest))?event:latest,null);
const observed=(record,device)=>latestObservation(record,device)?.version;
const fmt=(value,timeZone='Europe/Stockholm')=>formatDateTime(value,{timeZone});
const isoObservation=value=>value?new Date(value+'Z').toISOString():null;
const validTime=value=>/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(value)&&Number.isFinite(Date.parse(value+'Z'));
const evidenceMessage=(item,version)=>{
 const state=applicabilityFor(item,version);
 if(!version)return 'No observed firmware. Verify on the device or in an authoritative management system.';
 if(state==='Not affected')return version+' matches the fixed version in advisory revision '+item.rev+'.';
 if(state==='Affected')return version+' is in the affected range '+item.range+'. The finding remains open.';
 return version+' is not covered by the rule in this demo advisory ('+item.range+
  (item.fixed?'; fixed version '+item.fixed:'')+'). Review vendor guidance; the finding remains open.';
};
const phaseFor=(record,device)=>record.events.findLast(event=>event.names.includes(device))?.phase??0;
const recordedAt=()=>new Date().toISOString();
const ownerChoices=['Unassigned',...technicians];
const ownerLabel=name=>name===demoOperator?name+' (me)':name;

export function Signs({advisory,affected}){
 return <span className="scenario-signs">
  <AdvisorySeverity advisory={advisory}/>
  {advisory.kev&&<KevTag affected={affected}/>}</span>;
}

function FactList({items}){
 return <dl className="record-facts">{items.map(([label,value])=><div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}</dl>;
}
function EntryContext({advisory,affected,showTitle=true}){
 return <div className="record-heading">{showTitle&&<h2>{advisory.title}</h2>}<p>{advisory.vendor} / {advisory.product}</p><Signs advisory={advisory} affected={affected}/></div>;
}

export function WorkflowScenarios({route,Page,TableView,records,setRecords,compact=false}){
 const [, ,view,advisoryId,groupId]=route;
 const advisory=cases.find(item=>item.id===advisoryId);
 const group=advisory?.groups.find(item=>item[0]===groupId);
 const [ownerFilter,setOwnerFilter]=useState('Everyone');
 const [actionSearch,setActionSearch]=useState('');
 const [actionSort,setActionSort]=useState({key:null,direction:'NONE'});
 const device=route.includes('device')?route[route.indexOf('device')+1]:null;
 const [observedAt,setObservedAt]=useState(''),[source,setSource]=useState(''),[windowTime,setWindowTime]=useState('');
 const [dialog,setDialog]=useState(null);
 const [value,setValue]=useState('');
 const [reason,setReason]=useState('');
 const [notice,setNotice]=useState('');
 const [handoff,setHandoff]=useState(false);
 const [noticeKind,setNoticeKind]=useState('success');
 const launcher=useRef(null), demoTools=useRef(null);
 const recordFor=(item,customer)=>records[locator(item,customer)]??{owner:item.id==='DEMO-089'?demoOperator:'',events:[]};
 const updateRecord=(item,customer,update)=>setRecords(previous=>{
  const id=locator(item,customer);
  return {...previous,[id]:update(previous[id]??recordFor(item,customer))};
 });
 const setRoute=href=>{window.location.hash=href;};
 useEffect(()=>{setDialog(null);setNotice('');setHandoff(false);},[view,advisoryId,groupId,device]);
 const begin=(request,event)=>{
  launcher.current=event?.currentTarget??event??null;
  setValue('');setSource('');setWindowTime('');setObservedAt(recordedAt().slice(0,16));
  setReason('');
  setDialog(request);
 };
 function impactFor(item,groupIds){
  const totals={affected:0,unknown:0,verified:0,customers:0,phases:[]};
  for(const g of item.groups){
   if(groupIds&&!groupIds.has(g[0]))continue;
   const rec=recordFor(item,g);let affected=false;
   for(const [name,,original] of g[2]){
    totals.phases.push(phaseFor(rec,name));
    const state=applicabilityFor(item,observed(rec,name)||original);
    if(state==='Affected'){totals.affected++;affected=true;}
    if(state==='Unknown')totals.unknown++;
    if(state==='Not affected')totals.verified++;
   }
   if(affected)totals.customers++;
  }
  return totals;
 }
 const noticeElement=notice&&<InlineNotification lowContrast kind={noticeKind} title={notice} onCloseButtonClick={()=>setNotice('')}/>;
 const modalLabel=dialog?status(dialog.item,dialog.phase)[2]:'';
 const upgrade=dialog?.item.type==='upgrade';
 const optionalFirmware=upgrade&&dialog?.phase===2;
 const requiredFirmware=dialog&&(dialog.item.type==='verify'||upgrade&&dialog.phase>=3);
 const firmware=requiredFirmware||optionalFirmware&&!!value.trim();
 const windowRequired=upgrade&&dialog?.phase===1;
 const modalReady=!!dialog&&Boolean(reason.trim()&&(!windowRequired||validTime(windowTime))&&
   (!(upgrade&&dialog.phase===0&&windowTime)||validTime(windowTime))&&
   (!firmware||(value.trim().length>0&&firmwareSources.includes(source)&&validTime(observedAt))));
 function assignOwner(item,customer,name){
  if(!ownerChoices.includes(name))return;
  const next=name==='Unassigned'?'':name;
  updateRecord(item,customer,current=>next===current.owner?current:{...current,owner:next,
   ownerEvents:[...(current.ownerEvents||[]),{names:[],result:next?'Owner assigned':'Owner removed',
    reason:assigned(current)+' → '+(next||'Unassigned'),actor:demoOperator,rev:item.rev,at:recordedAt()}]});
  setNoticeKind('success');setNotice(next?'Assigned to '+next+'.':'Owner removed.');
 }
 function save(){
  if(!modalReady||!dialog)return;
  const {item,group:customer,names,phase}=dialog, record=recordFor(item,customer);
  if(names.some(name=>phaseFor(record,name)!==phase)){
   setNoticeKind('warning');setNotice('Device status changed. Review the current step and try again.');setDialog(null);return;
  }
  const version=firmware?value.trim():null, time=version?isoObservation(observedAt):null;
  const window=upgrade&&phase<=1&&windowTime?windowTime:null;
  const events=names.map(name=>{
   const latest=latestObservation(record,name);
   const historical=!!(version&&latest&&time<=observedTime(latest));
   const state=applicabilityFor(item,version);
   const next=upgrade&&phase===0&&window?2:upgrade&&version?(historical?Math.max(3,phase):state==='Not affected'?4:3)
     :version&&item.type==='verify'?(historical||state!=='Not affected'?phase:1):phase+1;
   const result=historical?'Older observation saved to history':version&&state!=='Not affected'?
     (state==='Affected'?'Affected firmware observed':'Applicability still unknown'):status(item,next)[0];
   return {names:[name],phase:next,result,version,window,observedAt:time,source:version?source:null,
    reason:reason.trim(),actor:demoOperator,rev:item.rev,at:recordedAt()};
  });
  updateRecord(item,customer,current=>names.some(name=>phaseFor(current,name)!==phase)?current:
    {...current,events:[...current.events,...events]});
  const allHistorical=events.every(e=>e.result==='Older observation saved to history');
  const anyHistorical=events.some(e=>e.result==='Older observation saved to history');
  const needsWork=!!version&&(applicabilityFor(item,version)!=='Not affected'||anyHistorical);
  setNoticeKind(allHistorical?'info':needsWork?'warning':'success');
  setNotice(allHistorical?'Older observation saved to history. The current assessment did not change.':
    anyHistorical?'Saved. Only observations newer than current evidence changed assessments.':
    version?evidenceMessage(item,version):events[0].result+'.');
  dialog.cancelSelection?.();setDialog(null);
 }
 function downloadHandoff(){
  const record=recordFor(advisory,group);
  const payload={format:'fortiwatch-synthetic-handoff-v1',scope:locator(advisory,group),revision:advisory.rev,
   record:{owner:record.owner,events:record.events,ownerEvents:record.ownerEvents||[]}};
  const url=URL.createObjectURL(new Blob([JSON.stringify(payload,null,2)],{type:'application/json'}));
  const link=document.createElement('a');link.href=url;link.download='beacon-'+advisory.id+'-'+group[0]+'-handoff.json';
  link.click();setTimeout(()=>URL.revokeObjectURL(url),2000);
 }
 async function importHandoff(event){
  const file=event.target.files?.[0];event.target.value='';
  if(!file)return;
  try{
   const candidate=file.size<=262144?acceptHandoff(JSON.parse(await file.text()),advisory,group):null;
   if(!candidate)throw new Error('Invalid handoff');
   const current=recordFor(advisory,group);
   if(current.events.length||current.ownerEvents?.length)throw new Error('Existing work');
   updateRecord(advisory,group,latest=>latest.events.length||latest.ownerEvents?.length?latest:candidate);
   setNoticeKind('success');setNotice('Demo handoff imported. Review ownership and next steps.');
  }catch(error){
   setNoticeKind('warning');setNotice(error.message==='Existing work'?'Import would overwrite existing work. Use an empty demo workspace.':'Choose a valid handoff for this customer and advisory revision.');
  }
  setHandoff(false);
 }
 const modal=<Modal open={!!dialog} launcherButtonRef={launcher} modalHeading={dialog?status(dialog.item,dialog.phase)[1]:''}
  primaryButtonText={modalLabel} primaryButtonDisabled={!modalReady} secondaryButtonText="Cancel" onRequestSubmit={save} onRequestClose={()=>setDialog(null)}>
  {dialog&&<div className="scenario-fields"><p>{dialog.group[1]} / {dialog.item.title}</p>
   <p>{dialog.names.join(', ')}</p>
   {(upgrade&&[0,1].includes(dialog.phase))&&<>
    <p>Advisory fixed version: {dialog.item.fixed}</p>
    <TextInput id="scenario-window" type="datetime-local" labelText={windowRequired?'Maintenance window (Stockholm)':'Maintenance window (Stockholm, optional)'} value={windowTime} onChange={event=>setWindowTime(event.target.value)} required={windowRequired}/>
   </>}
   {(optionalFirmware||requiredFirmware)&&<TextInput id="scenario-firmware" labelText={requiredFirmware?'Observed firmware':'Observed firmware (optional)'} value={value} onChange={event=>setValue(event.target.value)} maxLength={128} required={!!requiredFirmware}/>}
   {firmware&&<>
    <Select id="scenario-source" labelText="Evidence source" value={source} onChange={event=>setSource(event.target.value)}>
     <SelectItem value="" text="Select a source" disabled/>{firmwareSources.map(name=><SelectItem key={name} value={name} text={name}/>)}
    </Select>
    <TextInput id="scenario-observed-at" type="datetime-local" labelText="Observed at (UTC)" value={observedAt} onChange={event=>setObservedAt(event.target.value)} required/>
   </>}
   <TextArea id="scenario-reason" labelText="Reason or change reference" value={reason} onChange={event=>setReason(event.target.value)} maxLength={3000} required/>
  </div>}
 </Modal>;

 if(view==='advisory'&&advisory){
  const impact=impactFor(advisory);
  return <Page title={advisory.title} returnLink={[base,'Overview']} actions={<Button href={actionsUrl(advisory)}>Open advisory actions</Button>}>
   <EntryContext advisory={advisory} affected={impact.affected>0} showTitle={false}/>
   <section className="summary"><Grid fullWidth className="record-summary"><Column lg={8} md={4} sm={4}>
    <h2>Vulnerability</h2><p><strong>Affected component:</strong> {advisory.component}</p><p>{advisory.description}</p><p><strong>Vendor CVSS base score (v3.1):</strong> {advisory.score} / 10</p>
   </Column><Column lg={8} md={4} sm={4}>
    <h2>Vendor guidance</h2><FactList items={[[ 'Affected versions',advisory.range],['Fixed version',advisory.fixed||'Not published']]}/>{advisory.guidance&&<p>{advisory.guidance}</p>}
   </Column></Grid></section>
   <div className="secondary"><h2>Team impact</h2><p>{impact.affected} affected · {impact.unknown} need assessment · {impact.verified} verified</p></div>
   <FactList items={[[ 'Synthetic advisory ID',advisory.id],['Advisory revision',advisory.rev]]}/>
  </Page>;
 }
 if(view==='actions'&&(!advisoryId||advisory)){
  const rows=(advisory?[advisory]:cases).flatMap(item=>item.groups.map(customer=>{
   const record=recordFor(item,customer);
   const phases=customer[2].map(([device])=>phaseFor(record,device));
   const [label]=status(item,Math.min(...phases)), next=nextFor(item,phases), href=workUrl(item,customer,!advisory);
   const affected=customer[2].some(([name,,original])=>applicabilityFor(item,observed(record,name)||original)==='Affected');
   return {id:locator(item,customer),href,deviceCount:customer[2].length,status:new Set(phases).size>1?'Mixed status':label,next,
    sortValues:{customer:customer[1],owner:assigned(record),title:item.title},customer:<><span className="scenario-signs"><Link href={href}>{customer[1]} <ArrowRight size={16} aria-hidden="true"/></Link>{item.kev&&!advisory&&<KevTag affected={affected}/>}</span>{!advisory&&<small>{item.title}</small>}</>,
    owner:<div className="owner-picker" onClick={event=>event.stopPropagation()}>
     <ComboBox id={'scenario-owner-'+item.id+'-'+customer[0]} titleText={'Owner for '+customer[1]+' / '+item.title}
       hideLabel autoAlign size="sm" items={ownerChoices} itemToString={ownerLabel} selectedItem={assigned(record)}
       onChange={({selectedItem})=>assignOwner(item,customer,selectedItem)}/>
     {record.owner!==demoOperator&&<Button kind="ghost" size="sm" aria-label={'Assign to me for '+customer[1]+' / '+item.title} onClick={()=>assignOwner(item,customer,demoOperator)}>Assign to me</Button>}
    </div>};
  })).filter(row=>(ownerFilter==='Everyone'||(ownerFilter==='Assigned to me'?row.sortValues.owner===demoOperator:row.sortValues.owner==='Unassigned'))
   && [row.sortValues.customer,row.sortValues.title,row.next,row.sortValues.owner].some(text=>text.toLowerCase().includes(actionSearch.trim().toLowerCase())));

  return <Page title="Actions" topLevel={!advisory} returnLink={advisory?[advisoryUrl(advisory),'advisory']:undefined}>
   {noticeElement}
   <div className="scenario-filters"><Dropdown id="scenario-owner-filter" titleText="Owner" label="Everyone" items={['Everyone','Assigned to me','Unassigned']} selectedItem={ownerFilter} onChange={({selectedItem})=>setOwnerFilter(selectedItem||'Everyone')}/>
    {advisory&&<DismissibleTag type="gray" title="Clear advisory filter" text={advisory.title} onClose={()=>setRoute(actionsUrl())}/>}
    {advisory?.kev&&<KevTag affected={impactFor(advisory).affected>0}/>}
   </div>
   <TableView id="scenario-actions" title="Work queue" search={actionSearch} onSearch={setActionSearch} sortState={actionSort} onSort={setActionSort} rows={rows}
    headers={[[ 'customer','Customer / Advisory'],['deviceCount','Devices'],['owner','Owner'],['status','Status'],['next','Remaining work']]}/>
   {modal}
  </Page>;
 }
 if(view==='customer'&&advisory&&group){
  const record=recordFor(advisory,group), phases=group[2].map(([name])=>phaseFor(record,name));
  const backToDevices=workUrl(advisory,group,route[5]==='all');
  const deviceUrl=name=>backToDevices+'/device/'+name;
  const [label]=status(advisory,Math.min(...phases)), next=nextFor(advisory,phases);
  const rows=group[2].map(([name,site,original])=>{
   const transition=phaseFor(record,name);
   const [workStatus,next,submit]=status(advisory,transition), version=observed(record,name);
   const applicability=applicabilityFor(advisory,version||original);
   const href=deviceUrl(name), active=transition!==4&&!!submit;
   return {id:name,href,selectionLabel:name,device:<Link href={href}>{name} <ArrowRight size={16} aria-hidden="true"/></Link>,sortValues:{device:name,action:next},site,firmware:version||original||'Unknown',applicability,exposure:applicability==='Unknown'?'Not assessed':'Not required',workStatus,disabled:!active,
    action:active?<Button kind="ghost" size="sm" href={href} aria-label={next+' for '+name}>{next}</Button>:'—'};
  });
  const seed=advisory.id==='DEMO-089'?[{names:['mgr-n01'],result:'Resolved',reason:'7.4.105 met previous minimum',actor:demoOperator,rev:1,at:'2026-12-05T14:40:00Z'}]:[];
  const history=[...record.events,...(record.ownerEvents||[]),...seed].sort((a,b)=>b.at.localeCompare(a.at));
  const historyView=(items)=>items.length>0&&<section className="decision-history"><h2>Decision history</h2><ol className="scenario-history">
   {items.map((event,index)=><li key={index}><h3>{event.result}</h3><p>{event.reason}</p>
    {event.window&&<p>Maintenance window: {event.window.replace('T',' ')} Stockholm</p>}
    {event.version&&<p>Observed firmware: {event.version}{event.source?' · '+event.source:''}{event.observedAt?' · '+fmt(event.observedAt)+' Stockholm':''}</p>}
    <small>{event.names.length>0&&<>{event.names.join(', ')} / </>}{event.actor} / Advisory revision {event.rev} / {fmt(event.at)} Stockholm</small></li>)}
  </ol></section>;
  if(device){
   const row=rows.find(item=>item.id===device);
   if(!row)return <Page title="Device unavailable" returnLink={[backToDevices,group[1]]}/>;
   const phase=phaseFor(record,device), isUpgrade=advisory.type==='upgrade';
   const [state,next,submit]=status(advisory,phase), observation=latestObservation(record,device);
   const planned=record.events.findLast(e=>e.names.includes(device)&&e.window);
   const context={kind:'record',item:advisory,group,names:[device],phase};
   return <Page title={device} returnLink={[backToDevices,group[1]+' devices']}>
    <p>{group[1]} / {row.site} · <Link href={advisoryUrl(advisory)}>{advisory.title}</Link></p>
    <EntryContext advisory={advisory} affected={row.applicability==='Affected'} showTitle={false}/>
    {isUpgrade&&<section className="summary" aria-label="Upgrade progress">
     <ProgressIndicator aria-label="Upgrade steps" vertical={compact} currentIndex={phase<2?0:phase===2?1:2}>
      <ProgressStep label="Plan" complete={phase>=2}/>
      <ProgressStep label="Change" complete={phase>=3}/>
      <ProgressStep label="Verify" complete={phase===4} current={phase===3}/>
     </ProgressIndicator>
    </section>}
    <section className="summary"><h2>{state}</h2>
      <FactList items={[[ 'Owner',assigned(record)],['Applicability',row.applicability],['Installed firmware',row.firmware],
        ['Advisory fixed version',advisory.fixed||'Not published'],['Evidence',observation?
          (observation.source||'Previous demo observation')+' · '+fmt(observedTime(observation))+' Stockholm':'No device observation recorded'],
        ...(isUpgrade?[['Maintenance window',planned?planned.window.replace('T',' ')+' Stockholm':'Not set']]:[])]}/>
      <p>{evidenceMessage(advisory,observation?.version)}</p>
      <p><Link href={advisoryUrl(advisory)}>Review vendor guidance</Link></p>
      {submit&&<div className="record-footer"><Button kind={phase===4?'tertiary':'primary'} onClick={event=>begin(context,event)}>{next}</Button></div>}
    </section>
    {noticeElement}
    {observation&&phase===4&&row.firmware!==group[2].find(d=>d[0]===device)[2]&&<section className="summary">
      <h2>CMDB follow-up</h2><p>Inventory: {group[2].find(d=>d[0]===device)[2]||'Unknown'} · Observed: {row.firmware}. Reconcile separately; this does not change verification.</p>
    </section>}
    {historyView(history.filter(event=>event.names.includes(device)||!event.names.length))}{modal}
   </Page>;
  }
  return <Page title={group[1]+' / '+advisory.title} returnLink={[route[5]==='all'?actionsUrl():actionsUrl(advisory),'Actions']}
    actions={<OverflowMenu ref={demoTools} iconDescription="Demo tools" aria-label="Demo tools" size="md" flipped><OverflowMenuItem itemText="Demo handoff" onClick={()=>{launcher.current=demoTools.current;setHandoff(true);}}/></OverflowMenu>}>
   <EntryContext advisory={advisory} showTitle={false} affected={rows.some(row=>row.applicability==='Affected')}/>
   <section className="summary">
    <FactList items={[[ 'Owner',assigned(record)],['Status',new Set(phases).size>1?'Mixed status':label],['Remaining work',next]]}/>
   </section>
   {noticeElement}
   <div className="scenario-table-space"><TableView id="scenario-devices" title="Devices"
    headers={[[ 'device','Device'],['site','Site'],['firmware','Firmware'],['applicability','Applicability'],['exposure','Exposure'],['workStatus','Work status'],['action','Actions',false]]}
    rows={rows} selectionScope={locator(advisory,group)} batchAction={{label:'Update selected devices',minimum:1,review:(names,cancelSelection,event)=>{
     const selectedPhases=new Set(names.map(name=>phaseFor(record,name)));
     const phase=[...selectedPhases][0];
     if(selectedPhases.size!==1||!status(advisory,phase)[2]){
      setNoticeKind('warning');
      setNotice('Select devices with the same actionable next step.');
      return;
     }
     begin({kind:'record',item:advisory,group,names,phase,cancelSelection},event);
    }}}/></div>
   {historyView(history)}
   {modal}
   <Modal open={handoff} passiveModal modalHeading="Demo handoff" launcherButtonRef={launcher} onRequestClose={()=>setHandoff(false)}>
    <p>Changes are stored in this browser. To hand this customer’s work to a technician in another browser, share the file and open the same customer and advisory there. Use synthetic data only.</p>
    <div className="record-footer">
     <Button kind="secondary" size="md" onClick={downloadHandoff}>Download handoff</Button>
     <FileUploaderButton id="scenario-import-handoff" buttonKind="tertiary" size="md" accept={['.json']} labelText="Import handoff" onChange={importHandoff}/>
    </div>
   </Modal>
  </Page>;
 }
 if(view){
  return <Page title="Scenario unavailable" returnLink={[base,'Overview']}><p>Choose an advisory in Overview.</p></Page>;
 }
 return <ScenarioOverview Page={Page} TableView={TableView} cases={cases} impactFor={impactFor}
  advisoryUrl={advisoryUrl} actionsUrl={actionsUrl} Signs={Signs}/>;
}
