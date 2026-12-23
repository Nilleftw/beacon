import React,{useEffect,useRef,useState} from 'react';
import {Button,Column,ComboBox,Dropdown,Grid,InlineNotification,Link,Modal,Tag,Select,SelectItem,Tabs,Tab,TabList,TabPanels,TabPanel,TextInput} from '@carbon/react';
import {ArrowRight} from '@carbon/react/icons';
import {demoOperator as signedIn,exportCmdbFollowUp,technicians as people} from './batch-review.jsx';
import fixture from './fixture.mjs';
import {DecisionHistory,KevTag} from './vulnerability-ui.jsx';

const {east,devices}=fixture;
const ids=['n1','n2','n3','n6','n7','s1','s2','s4'];
const sources=['Device observation','Change record','Reviewed inventory'];
const knownAffected=['7.4.101','7.2.101'];
const knownExcluded=['7.4.103','7.2.102'];
const initialObservationTime='2026-12-06T09:10';

function software(version){
  if(knownAffected.includes(version)) return 'Affected';
  if(knownExcluded.includes(version)) return 'Not affected';
  return 'Unknown';
}

function tone(state){
  return {Affected:'red',Unknown:'warm-gray','Not affected':'gray','Verified fixed':'green'}[state]||'gray';
}

export function demoImpact(belongs,observations){
  return ids.map(id=>devices.find(d=>d.id===id)).filter(belongs).map(device=>{
    const seed=['n6','s4'].includes(device.id)?null:{version:device.version,at:initialObservationTime,source:'Reviewed inventory',reference:'Synthetic inventory snapshot'};
    const observation=observations[device.id]||seed;
    const state=software(observation?.version);
    const fixed=!!observation&&!!seed&&observation.at>seed.at&&software(seed.version)==='Affected'&&state==='Not affected'&&seed.version.split('.').slice(0,2).join('.')===observation.version.split('.').slice(0,2).join('.');
    return {...device,observation,state,fixed};
  });
}

export function counts(rows){
  return {
    affected:rows.filter(d=>d.state==='Affected').length,
    unknown:rows.filter(d=>d.state==='Unknown').length,
    excluded:rows.filter(d=>d.state==='Not affected'&&!d.fixed).length,
    fixed:rows.filter(d=>d.fixed).length,
  };
}

export function Cases({Page,TableView,context,rows,vpnPending,vpnConfirmed,changed,owners,remediation,scopeControls,isActionOpen}){
 const [query,setQuery]=useState('');
 const c=counts(rows);
 const firmwareCustomers=new Set(rows.filter(device=>device.state==='Unknown'&&!owners[device.customer]).map(device=>device.customer)).size;
 const openAffected=rows.filter(device=>device.state==='Affected'&&isActionOpen(device));
 const changeGroups=new Set(openAffected.map(device=>device.customer+'|'+device.observation.version.split('.').slice(0,2).join('.')));
 const unassignedChanges=[...changeGroups].filter(key=>!remediation[key]?.owner).length;
 const count=(n,label)=>n+' '+label+(n===1?'':'s');
 const vpnHref=vpnConfirmed?'#/work/verify-vpn-assessed':'#/work/verify-vpn';
 const destination=(href,label,ariaLabel)=><Link href={href} aria-label={ariaLabel} className="row-destination">{label} <ArrowRight size={16} aria-hidden="true"/></Link>;
 const records=[
   ...(rows.length?[{id:'demo-101',sortValues:{name:'Management interface access',priority:c.affected?0:3,impact:c.affected},href:'#/work/impact',name:<>{destination('#/work/impact','Management interface access','Open impact assessment for DEMO-101')}<small>DEMO-101 · FortiOS</small></>,
    priority:<KevTag affected={c.affected>0}/>,
    impact:<>{c.affected} affected<small>{c.unknown} need assessment · {rows.length} devices</small></>,
    next:c.unknown&&openAffected.length?'Remediate and verify firmware':c.unknown?'Verify firmware':openAffected.length?'Review remaining remediation':'Review outcomes',
    owner:firmwareCustomers||unassignedChanges?<>{firmwareCustomers>0&&<div>Firmware verification · {count(firmwareCustomers,'customer')}</div>}{unassignedChanges>0&&<div>Remediation · {count(unassignedChanges,'change group')}</div>}</>:'None'}]:[]),
   ...(vpnPending||vpnConfirmed?[{id:'demo-104',sortValues:{name:'VPN configuration exposure',priority:1,impact:vpnConfirmed},href:vpnHref,name:<>{destination(vpnHref,'VPN configuration exposure')}<small>DEMO-104 · FortiOS</small></>,priority:<Tag type="gray">High</Tag>,
    impact:<>{vpnConfirmed>0&&<div>{count(vpnConfirmed,'device')} with confirmed exposure</div>}{vpnPending>0&&<div>{count(vpnPending,'device')} with unknown exposure</div>}</>,
    next:vpnConfirmed?'Review vendor guidance for confirmed exposure':'Check the SSL VPN setting',
    owner:<>{vpnConfirmed>0&&<div>Guidance review · {count(vpnConfirmed,'device')}</div>}{vpnPending>0&&<div>Exposure verification · {count(vpnPending,'device')}</div>}</>}]:[]),
   ...(changed&&rows.length?[{id:'demo-089',sortValues:{name:'Manager API access',priority:2,impact:1},href:'#/work/manager-review',name:destination('#/work/manager-review','Manager API access'),priority:<Tag type="gray">Reopened</Tag>,impact:'1 affected',next:'Review revised vendor guidance',owner:'None'}]:[]),
 ].filter(row=>({ 'demo-101':'management interface access fortios demo-101', 'demo-104':'vpn configuration exposure fortios demo-104','demo-089':'manager api access fortimanager demo-089' }[row.id]).includes(query.trim().toLowerCase()));
 return <Page title="Overview" actions={<Button href="#/work/catalog" kind="tertiary" size="md">Find advisory</Button>}>
  {context}
  {scopeControls}
  <TableView id="cases" title="Advisory cases" headers={[[ 'priority','Priority'],['name','Advisory'],['impact','Current impact'],['next','Next step'],['owner','Unassigned work',false]]} rows={records} onSearch={setQuery} search={query}/>
 </Page>;
}

export function Impact({Page,TableView,rows,onObserve,owners,onOwner,remediation,onRemediation,onBatchPlan,openReview,selectionScope,cmdb,onCmdb,team,scopeControls,initialTab,isActionOpen,deviceHref,statusFor,onDecision,decisionHistory}){
 const [tab,setTab]=useState(initialTab),[filter,setFilter]=useState('All devices'),[query,setQuery]=useState(''),[edit,setEdit]=useState(null),[notice,setNotice]=useState('');
 const [version,setVersion]=useState(''),[source,setSource]=useState(null),[reference,setReference]=useState(''),[when,setWhen]=useState(initialObservationTime),[person,setPerson]=useState(null),[stage,setStage]=useState('Open');
 const [planTicket,setPlanTicket]=useState(''),[planWindow,setPlanWindow]=useState('');
 const launcher=useRef(null), followup=useRef(null);
 const c=counts(rows);
 useEffect(()=>{ if(notice) followup.current?.focus(); },[notice]);
 function launch(event,action){
  launcher.current=event.currentTarget;
  setPlanTicket(remediation[action.id]?.ticket||'');setPlanWindow(remediation[action.id]?.windowStart||'');
  setNotice('');setEdit(action);setPerson(action.kind==='Assign verification'?(owners[action.customer]||null):remediation[action.id]?.owner||null);setStage(remediation[action.id]?.stage||'Open');setVersion('');setSource(null);setReference('');setWhen(action.kind==='Compare CMDB'?'2026-12-06T10:30':'2026-12-06T10:15');
 }
 function unassign(){
  if(edit.kind==='Assign verification')onOwner(edit.customer,null);
  if(edit.kind==='Plan remediation')onRemediation(edit.id,{owner:null,stage:edit.previousStage});
  setNotice(edit.customer+' · Owner removed. Work remains open.');
  setEdit(null);
 }
 function save(){
  if(edit.kind==='Assign verification'){
    onOwner(edit.customer,person);
    setNotice(person+' is verifying firmware for '+edit.customer+'.');
  }
  if(edit.kind==='Plan remediation'){
    onRemediation(edit.id,{owner:person,stage,ticket:planTicket.trim(),windowStart:planWindow});
    setNotice(edit.customer+' · '+edit.branch+' · '+stage+' · '+person);
  }
  if(edit.kind==='Record firmware'){
    onObserve(edit.device.id,{version:version.trim(),source,reference:reference.trim(),at:when});
    setNotice(edit.device.hostname+' · '+software(version.trim())+' · CMDB comparison updated.');
  }
  if(edit.kind==='Compare CMDB'){
    onCmdb(edit.device.id,{version:version.trim(),reference:reference.trim(),at:when});
    setNotice(edit.device.hostname+(version.trim()===edit.device.observation?.version?' · CMDB agrees with the observed version.':' · CMDB mismatch remains open.'));
  }
  setEdit(null);
 }
 const customers=[...new Set(rows.map(d=>d.customer))];
 const hasOpenRemediation=rows.some(device=>device.state==='Affected'&&isActionOpen(device));
 const customerWork=customers.map(customer=>{
  const group=rows.filter(d=>d.customer===customer), status=counts(group);
  const hasOpenChanges=group.some(device=>device.state==='Affected'&&isActionOpen(device));
  const versions=group.filter(d=>d.observation&&d.observation.version!==(cmdb[d.id]?.version||d.version)).length;
  return {id:customer,sortValues:{customer,impact:status.affected,owner:status.unknown?owners[customer]||'Unassigned':'Verification complete',cmdb:versions},customer:<strong>{customer}</strong>,impact:<>{status.affected} affected<small>{status.unknown} unknown · {status.fixed} verified fixed</small></>,
    next:status.unknown?'Verify '+status.unknown+' firmware '+(status.unknown===1?'version':'versions'):hasOpenChanges?'Plan affected-device changes':'Review outcomes',
    owner:status.unknown?<><Tag type={owners[customer]?'blue':'gray'}>{owners[customer]||'Unassigned'}</Tag><Button kind="ghost" size="sm" onClick={event=>launch(event,{kind:'Assign verification',customer})}>{owners[customer]?'Reassign':'Assign verification'}<span className="cds--assistive-text"> for {customer}</span></Button></>:<Tag type="gray">Verification complete</Tag>,
    cmdb:versions?versions+' out of sync':'—'};
 });
 const changes=customers.flatMap(customer=>['7.4','7.2'].flatMap(branch=>{
  const group=rows.filter(d=>d.customer===customer&&d.state==='Affected'&&isActionOpen(d)&&d.observation.version.startsWith(branch+'.'));
  if(!group.length)return [];
  const id=customer+'|'+branch, assignee=remediation[id];
  return [{id,sortValues:{customer,scope:group.length,plan:assignee?.windowStart||assignee?.ticket||''},selectionLabel:customer+' FortiOS '+branch,customerName:customer,customer:<strong>{customer}</strong>,branch:'FortiOS '+branch,scope:group.length+' affected',
    next:'Plan upgrade to '+(branch==='7.4'?'7.4.103':'7.2.102'),
    owner:assignee?.owner||'Unassigned',stage:assignee?.stage||'Open',
    plan:<>{assignee?.ticket||'—'}{assignee?.windowStart&&<small>{assignee.windowStart.replace('T',' ')}</small>}</>,
    action:<Button kind="ghost" size="sm" onClick={event=>launch(event,{kind:'Plan remediation',id,customer,branch,previousStage:assignee?.stage||'Open'})}>{assignee?'Edit plan':'Plan change'}<span className="cds--assistive-text"> for {customer} {branch}</span></Button>}];
 }));
 const deviceRows=rows.filter(d=>{
  const allowed=filter==='All devices'||filter==='Needs firmware'&&d.state==='Unknown'||filter==='CMDB follow-up'&&d.observation&&d.observation.version!==(cmdb[d.id]?.version||d.version);
  return allowed&&[d.hostname,d.customer,d.external].some(value=>value.toLowerCase().includes(query.toLowerCase()));
 }).map(d=>{
  const cmdbVersion=cmdb[d.id]?.version||d.version;
  const mismatch=d.observation&&d.observation.version!==cmdbVersion;
  return {id:d.id,sortValues:{name:d.hostname,observed:d.observation?.version||'',impact:d.fixed?'Verified fixed':d.state,cmdb:cmdbVersion},selectionLabel:d.hostname+' in '+d.site.name+' · '+d.customer,name:<><Link href={deviceHref(d)}>{d.hostname}</Link><small>{d.customer}</small></>,status:statusFor(d.id),
   observed:d.observation?<>{d.observation.version}<small>{d.observation.source} · {d.observation.at.replace('T',' ')}</small></>:<>No current evidence<small>CMDB reports {cmdbVersion}</small></>,
   impact:<><Tag type={tone(d.fixed?'Verified fixed':d.state)}>{d.state}</Tag>{d.fixed&&<small>Verified fixed</small>}</>,
   cmdb:mismatch?<>{cmdbVersion}<small>Needs reconciliation</small></>:cmdb[d.id]?<>{cmdbVersion}<small>Reconciled</small></>:cmdbVersion,
   action:<Button kind="ghost" size="sm" onClick={event=>launch(event,{kind:mismatch?'Compare CMDB':'Record firmware',device:d})}>{mismatch?'Compare CMDB':'Record firmware'}<span className="cds--assistive-text"> for {d.hostname}</span></Button>};
 });
 function reviewPlans(ids,clearSelection,launcher){
  const selected=changes.filter(row=>ids.includes(row.id));
  openReview({
   title:'Plan selected change groups',confirm:'Apply plan',scope:'DEMO-101 · Separate change groups',
   items:selected.map(row=>({id:row.id,label:row.customerName+' · '+row.branch,detail:row.scope+' · '+row.next})),
   choiceLabel:'Technician (optional)',options:people.map(name=>({id:name,label:name})),assignMe:true,plan:true,
   apply:({choice,ticket,windowStart})=>{
    const values={...(choice?{owner:choice.id}:{}),...(ticket?{ticket}:{}),...(windowStart?{windowStart}:{})};
    onBatchPlan(ids,values);
    setNotice(selected.length+' change groups updated.');
   },
  },clearSelection,launcher);
 }
 function reviewExport(ids,clearSelection,launcher){
  const selected=rows.filter(device=>ids.includes(device.id)&&device.observation&&device.observation.version!==(cmdb[device.id]?.version||device.version));
  openReview({
   title:'Export selected CMDB discrepancies',confirm:'Download CSV',scope:'CMDB follow-up',
   items:selected.map(device=>({id:device.id,label:device.hostname,detail:device.customer+' · '+device.site.name+' · Observed '+device.observation.version+' · CMDB '+(cmdb[device.id]?.version||device.version)})),
   apply:()=>{
    exportCmdbFollowUp(selected.map(device=>[device.customer,device.site.name,device.hostname,device.external,device.observation.version,cmdb[device.id]?.version||device.version]));
    setNotice(selected.length+(selected.length===1?' discrepancy exported.':' discrepancies exported.'));
   },
  },clearSelection,launcher);
 }
 return <Page title="Management interface access" back={['#/work','Overview']} actions={<Button kind="tertiary" size="md" href="#/work/devices/DEMO-101">Open actions</Button>}>
   <div className="finding-device-meta"><KevTag affected={c.affected>0}/><p className="advisory-meta">DEMO-101 · FortiOS · Vendor severity High · {team} · Synthetic advisory</p></div>
   {scopeControls}
   <div className="case-summary">
    <Grid fullWidth><Column lg={8} md={4} sm={4}><h2>{c.affected?'Affected in this scope':c.unknown?'Impact still being assessed':'Current scope assessed'}</h2><p>{rows.length? <><strong>{c.affected} affected</strong> · {c.unknown} unknown · {c.excluded} not affected · {c.fixed} verified fixed</>:'No in-scope devices'}</p><p className="advisory-meta">{rows.length} {rows.length===1?'device':'devices'} across {customers.length} {customers.length===1?'customer':'customers'}</p></Column>
    <Column lg={8} md={4} sm={4}><h2>Next step</h2><p>{c.unknown&&hasOpenRemediation?'Start confirmed remediation. Verify the remaining firmware in parallel.':c.unknown?'Verify installed firmware and assign each customer’s work.':hasOpenRemediation?'Schedule the remaining affected devices.':'Review evidence and any CMDB follow-up.'}</p><p className="advisory-meta">Separate FortiOS 7.4 and 7.2 change plans.</p></Column></Grid>
   </div>
   {notice&&<div ref={followup} tabIndex={-1}><InlineNotification lowContrast kind="success" title={notice} hideCloseButton/></div>}
   <Tabs selectedIndex={tab} onChange={({selectedIndex})=>setTab(selectedIndex)}>
    <TabList aria-label="Impact assessment views"><Tab>Customer work</Tab><Tab>Remediation</Tab><Tab>Devices and evidence</Tab><Tab>Decision history</Tab></TabList>
    <TabPanels>
     <TabPanel className="queue-tab"><TableView id="customer-work" title="Customer work" headers={[[ 'customer','Customer'],['impact','Impact'],['next','Next step'],['owner','Firmware verification owner'],['cmdb','CMDB follow-up']]} rows={customerWork}/></TabPanel>
     <TabPanel className="queue-tab"><TableView id="remediation" title="Remediation assignments" selectionScope={selectionScope} batchAction={{label:'Plan selected changes',review:reviewPlans}} headers={[[ 'customer','Customer'],['branch','Software branch'],['scope','Scope'],['next','Vendor minimum'],['owner','Owner'],['stage','Workflow'],['plan','Ticket / window (Stockholm)'],['action','Action']]} rows={changes}/></TabPanel>
     <TabPanel className="queue-tab"><TableView key={filter} id="impact-devices" title="Devices and evidence" selectionScope={selectionScope} batchAction={filter==='CMDB follow-up'?{label:'Export selected',minimum:1,review:reviewExport}:{label:'Change status',minimum:1,review:onDecision}} headers={[[ 'name','Device'],['observed','Firmware / observed at (Stockholm)'],['impact','Applicability'],['status','Status'],['cmdb','CMDB firmware'],['action','Action']]} rows={deviceRows} onSearch={setQuery} search={query} tools={<Dropdown className="delivery-filter" id="evidence-filter" aria-label="Evidence filter" label="All devices" items={['All devices','Needs firmware','CMDB follow-up']} selectedItem={filter} size="lg" onChange={({selectedItem})=>setFilter(selectedItem)}/>} /></TabPanel>
     <TabPanel className="queue-tab"><DecisionHistory rows={decisionHistory} TableView={TableView}/></TabPanel>
    </TabPanels>
   </Tabs>
   <Modal open={!!edit} launcherButtonRef={launcher} modalHeading={edit?.kind||''} primaryButtonText={edit?.kind==='Assign verification'?'Assign':edit?.kind==='Plan remediation'?'Save plan':'Save evidence'} secondaryButtonText="Cancel" secondaryButtons={(edit?.kind==='Assign verification'&&owners[edit.customer]||edit?.kind==='Plan remediation'&&remediation[edit.id]?.owner)?[{buttonText:'Cancel',onClick:()=>setEdit(null)},{buttonText:'Unassign',onClick:unassign}]:undefined} primaryButtonDisabled={edit?.kind==='Assign verification'?!person:edit?.kind==='Plan remediation'?false:!version.trim()||!reference.trim()||!when||(edit?.kind==='Record firmware'&&!source)||(edit?.kind==='Compare CMDB'&&when<=edit.device.observation.at)} onRequestClose={()=>setEdit(null)} onRequestSubmit={save}>
    {edit?.kind==='Assign verification'?<><p>{edit.customer} · DEMO-101 · All sites in this task</p><div className="owner-picker"><ComboBox id="verification-owner" titleText="Technician" items={people} selectedItem={person} onChange={({selectedItem})=>setPerson(selectedItem)}/><Button kind="tertiary" size="md" onClick={()=>setPerson(signedIn)}>Assign to me</Button></div></>:edit?.kind==='Plan remediation'?<div className="evidence-form">
      <p>{edit.customer} · FortiOS {edit.branch} · DEMO-101</p>
      <div className="owner-picker"><ComboBox id="change-owner" titleText="Technician" items={people} selectedItem={person} onChange={({selectedItem})=>setPerson(selectedItem)}/><Button kind="tertiary" size="md" onClick={()=>setPerson(signedIn)}>Assign to me</Button></div>
      <Select id="change-stage" labelText="Workflow status" value={stage} onChange={event=>setStage(event.target.value)}>{['Open','Planned','Awaiting post-change evidence'].map(value=><SelectItem key={value} value={value} text={value}/>)}</Select>
      <TextInput id="change-ticket" labelText="Change ticket (optional)" value={planTicket} onChange={event=>setPlanTicket(event.target.value)}/>
      <TextInput id="change-window" labelText="Maintenance window start (Stockholm, optional)" type="datetime-local" value={planWindow} onChange={event=>setPlanWindow(event.target.value)}/>
    </div>:edit&&<div className="evidence-form">
      <p>{edit.device.hostname} · {edit.device.customer} · {edit.device.external}</p>
      {edit.kind==='Compare CMDB'&&<p>Last observed on device · {edit.device.observation?.version}</p>}
      <TextInput id="evidence-version" labelText={edit.kind==='Compare CMDB'?'Current version in CMDB':'Observed firmware version'} placeholder="7.4.103" value={version} onChange={event=>setVersion(event.target.value)}/>
      {edit.kind==='Record firmware'&&<Dropdown id="evidence-source" titleText="Evidence source" items={sources} label="Select source" onChange={({selectedItem})=>setSource(selectedItem)}/>}
      <TextInput id="evidence-time" labelText="Observation time (Stockholm)" type="datetime-local" value={when} onChange={event=>setWhen(event.target.value)}/>
      <TextInput id="evidence-reference" labelText="Evidence or change reference" value={reference} onChange={event=>setReference(event.target.value)}/>
    </div>}
   </Modal>
 </Page>;
}
