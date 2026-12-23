import {applyCarbonTheme,readLightPreference} from './theme-preference.mjs';
import {formatDateTime} from './display-datetime.mjs';
import React,{useEffect,useLayoutEffect,useRef,useState} from 'react';
import {createRoot} from 'react-dom/client';
import {Theme,Header,HeaderName,HeaderNavigation,HeaderMenu,HeaderMenuItem,HeaderGlobalBar,HeaderGlobalAction,HeaderMenuButton,SkipToContent,SideNav,SideNavItems,SideNavLink,SideNavMenu,SideNavMenuItem,Grid,Column,Button,Dropdown,ComboBox,Link,Tabs,TabList,Tab,TabPanels,TabPanel,Accordion,AccordionItem,Breadcrumb,BreadcrumbItem,Modal,RadioButtonGroup,RadioButton,TextInput,TextArea,InlineNotification,Tag,Layer,Checkbox,Toggle,FileUploader,Select,SelectItem} from '@carbon/react';
import {Task, BareMetalServer, Activity, UserAvatar, Asleep, Light, ArrowRight, Add, Upload, Document, Edit, Archive} from '@carbon/react/icons';
import fixture from './fixture.mjs';
import {KevTag} from './vulnerability-ui.jsx';
import {demoImpact} from './impact.jsx';
import {matchesColumnFilters} from './column-filters.jsx';
import {TableView,tableOrder} from './data-table.jsx';
import {FilterBar,FilterField} from './table-filters.jsx';
import {AssetForm,FormActions,LifecycleDialog,isSameName,stateNames} from './inventory.jsx';
import {BatchReview,technicians} from './batch-review.jsx';
import {Signs} from './workflow-scenarios.jsx';
import {Megatable} from './megatable.jsx';
import {firmwareReleases,versionsForProduct,catalogVersion} from './lab-firmware.mjs';
import {deviceColumns,softwareFields,softwareValues} from './inventory-view.jsx';
import {archivedAssets,archivedAdvisories} from './archive-fixture.jsx';
import './style.scss';
const megatableCases=archivedAdvisories;
const {east,west,title}=fixture;
const directoryTeams=[east,west,'SMB','Unassigned'];
const teamChoices=[...directoryTeams,'All teams'];
const workspaceTeamStorage='fortiwatch-megatable-v2-team';
function savedWorkspaceTeam(){
 try{const team=JSON.parse(localStorage.getItem(workspaceTeamStorage));return teamChoices.includes(team)?team:'All teams';}
 catch{return 'All teams';}
}
const seedCustomers=[...new Map(archivedAssets.map(asset=>[asset.customerId,{id:asset.customerId,name:asset.customer,team:asset.team}])).values()];
const siteKey=asset=>asset.customerId+'-'+encodeURIComponent(asset.site).replaceAll('%','_');
const seedSites=[...new Map(archivedAssets.map(asset=>[siteKey(asset),{id:siteKey(asset),name:asset.site,customerId:asset.customerId,customer:asset.customer,team:asset.team}])).values()];
const knownFamilies=Object.fromEntries(['Fortinet','Cisco'].map(vendor=>[
 vendor,[...new Set(archivedAssets.filter(asset=>asset.vendor===vendor).map(asset=>asset.product))]
]));
const archivedAssessmentIds=new Set(archivedAdvisories.flatMap(advisory=>advisory.archivedRows.map(row=>row.id)));
const seedDevices=archivedAssets.map(asset=>({...asset,hostname:asset.host,siteId:siteKey(asset),version:asset.version||'',external:'',advisory:null}));
function useDirectoryState(name,initial){
 const key='fortiwatch-inventory-v1-'+name;
 const [state,setState]=useState(()=>{try{const saved=JSON.parse(localStorage.getItem(key));if(Array.isArray(saved))return saved;}catch{}return initial;});
 useEffect(()=>{try{localStorage.setItem(key,JSON.stringify(state));}catch{}},[key,state]);
 return [state,setState];
}
const siteText=location=>location?location.name+' · '+location.customer:'';
const initial=[
 {id:'upgrade-74',kind:0,key:'DEMO-101',members:['n1','n2','s1','s2'],priority:'KEV',next:'Plan upgrade to 7.4.103',version:'7.4.103',range:'7.4.100–7.4.102'},
 {id:'upgrade-72',kind:0,key:'DEMO-101',members:['n3'],priority:'KEV',next:'Plan upgrade to 7.2.102',version:'7.2.102',range:'7.2.100–7.2.101'},
 {id:'verify-vpn',kind:1,key:'DEMO-104',members:['n4','s3'],priority:'High',next:'Verify whether SSL VPN is enabled',range:'7.4.100–7.4.102'},
 {id:'manager-review',kind:2,key:'DEMO-089',members:['n5'],priority:'Medium',next:'Resolution recorded',version:'7.4.105',range:'7.4.100–7.4.104'},
];
const modes=['Needs action','Needs verification','Handled'];
const decisionStatuses=['Open','Investigating','Planned','Resolved','Not applicable'];
const isClosedDecision=decision=>decision?.outcome==='Resolved'||decision?.outcome==='Not applicable';
const decisionKey=(advisory,id)=>advisory+':'+id;
// The LAN preview uses HTTP, where randomUUID may be unavailable. These IDs are tab-local.
const demoId=()=>crypto.randomUUID?.()??Array.from(crypto.getRandomValues(new Uint8Array(16)),byte=>byte.toString(16).padStart(2,'0')).join('');
const initialFindingDecisions={
 'DEMO-089:n5':[{id:'manager-seed',revision:1,version:'7.4.105',exposure:'',outcome:'Resolved',
  reason:'Change reviewed by the analyst',actor:'Alex Morgan',time:'2026-12-05 15:40'}],
};
const stockholmNow=()=>formatDateTime(new Date(),{timeZone:'Europe/Stockholm'});
const advisoryRoute='#/work/scenarios';
function canonicalHash(hash){
 if(!hash||hash==='#/home')return advisoryRoute+'/home';
 const [section,page,key,id]=hash.replace(/^#\/?/,'').split('/').filter(Boolean);
 if(section==='assets'&&['software','software-devices'].includes(page))return '#/assets';
 if(section!=='work')return hash;
 if(page==='scenarios'){
  if(key==='inventory')return '#/assets';
  if(!key||['home','severity'].includes(key))return hash;
  const advisoryId=key==='advisory'||key==='actions'||key==='customer'?id:null;
  if(megatableCases.some(advisory=>advisory.id===advisoryId)){
   return key==='advisory'?hash:advisoryRoute+'/advisory/'+advisoryId;
  }
  return advisoryRoute;
 }
 const advisoryId=page==='impact'?'DEMO-101':page==='devices'?key:initial.find(group=>group.id===page?.replace(/-(handled|assessed|condition-closed)$/,''))?.key;
 return megatableCases.some(advisory=>advisory.id===advisoryId)?advisoryRoute+'/advisory/'+advisoryId:advisoryRoute;
}
const read=(hash=location.hash)=>canonicalHash(hash).replace(/^#\/?/,'').split('/').filter(Boolean);
function replaceLegacyHash(){
 const canonical=canonicalHash(location.hash);
 if(location.hash&&canonical!==location.hash)history.replaceState(history.state,'',canonical);
}
const iconProps={size:16,'aria-hidden':true};
const defaultInventoryFilters={};
const inventoryFacets=[...softwareFields,['customer','Customer'],['site','Site']].map(([key,label])=>({
 key,label,value:row=>row.facets[key],
}));
const statusColumn=[['lifecycle','Status']];
const statusFilter={key:'lifecycle',label:'Status',single:true,options:stateNames.filter(name=>name!=='All')};
const recordStatus=record=>record.retired?'Decommissioned':'Active';
const matchesStatus=(record,status)=>status==='All'||Boolean(record.retired)===(status==='Decommissioned');
const distinct=values=>[...new Set(values)].sort((a,b)=>tableOrder.compare(a,b));
const priorityRank={KEV:0,Critical:1,High:2,Medium:3,Low:4};
const quantity=(n,name)=>n+' '+name+(n===1?'':'s');
function Priority({value}){return value==='KEV'?<KevTag affected/>:<Tag type="gray">{value}</Tag>;}
const sectionPages={
 work:{href:advisoryRoute,label:'Advisories'},
 assets:{href:'#/assets',label:'Inventory'},
 customers:{href:'#/assets/customers',label:'Customers'},
 system:{href:'#/system',label:'System overview'},
};
const navigationId='fortiwatch-navigation';
function Page({title,back,returnLink,topLevel=false,actions,description,children}){
 const route=read();
 const customerDirectory=route[0]==='assets'&&['customers','sites'].includes(route[1]);
 const section=customerDirectory?sectionPages.customers:sectionPages[route[0]]??sectionPages.work;
 const parent=back&&back[0]!==section.href?{href:back[0],label:back[1]}:null;
 const ancestors=route[1]&&!topLevel?[section,...(parent?[parent]:[])]:[];
 return <Grid fullWidth className="page"><Column sm={4} md={8} lg={16}>
  {returnLink?<div className="crumb"><Link href={returnLink[0]}>Back to {returnLink[1]}</Link></div>:ancestors.length>0&&<Breadcrumb noTrailingSlash className="crumb" size="sm">
   {ancestors.map(item=><BreadcrumbItem key={item.href} href={item.href}>{item.label}</BreadcrumbItem>)}
  </Breadcrumb>}
  <div className="page-head">{description?<div><h1 id="page-title" tabIndex={-1}>{title}</h1><p className="page-description">{description}</p></div>:<h1 id="page-title" tabIndex={-1}>{title}</h1>}{actions&&<div className="actions">{actions}</div>}</div>{children}
 </Column></Grid>;
}
const directoryPages={
 asset:['#/assets',sectionPages.assets.label],
 customer:['#/assets/customers','Customers'],
 site:['#/assets/sites','Sites'],
};
function formReturnPath([section,page,id,origin,siteId]){
 if(section!=='assets')return null;
 switch(page){
  case 'new': return id?'#/assets/site/'+id:directoryPages.asset[0];
  case 'new-customer': return directoryPages.customer[0];
  case 'new-site': return id?'#/assets/customers/'+id:directoryPages.site[0];
  case 'edit-customer': return '#/assets/customers/'+id;
  case 'edit-site': return '#/assets/sites/'+id;
  default: return id==='edit'?(origin==='from-site'&&siteId?'#/assets/site/'+siteId:origin==='from-inventory'?directoryPages.asset[0]:'#/assets/'+page):null;
 }
}
function RecordFacts({title,items}){
 return <section aria-label={title}>
  <h2>{title}</h2>
  <dl className="record-facts">
   {items.map(([label,value])=><div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}
  </dl>
 </section>;
}
function InventoryRecordPage({kind,record,editHref,notice,onRequest,relatedContent,back=directoryPages[kind],children}){
 const request=action=>event=>onRequest(kind,record,action,event.currentTarget);
 const actions=record.retired
  ?<Button onClick={request('Restore')}>Restore</Button>
  :<Button href={editHref}>Edit</Button>;
 const removalAction=record.retired?'Delete':'Decommission';
 return <Page title={record.name||record.hostname} back={back} actions={actions}>
  {notice}
  <div className="summary"><Grid fullWidth className="record-summary">{children}</Grid></div>
  {relatedContent}
  <div className="record-footer">
   <Button key={removalAction} kind="danger--ghost" onClick={request(removalAction)}>
    {record.retired?'Delete permanently':'Decommission'}
   </Button>
  </div>
 </Page>;
}
function InventoryRowActions({device,editHref,onDecommission,disabled=false}){
 return <div className="inventory-row-actions">
  <Button kind="ghost" size="sm" hasIconOnly autoAlign renderIcon={Edit}
   iconDescription={'Edit '+device} href={disabled?undefined:editHref} disabled={disabled}/>
  <Button kind="ghost" size="sm" hasIconOnly autoAlign renderIcon={Archive}
   iconDescription={'Decommission '+device} disabled={disabled} onClick={onDecommission}/>
 </div>;
}
function App(){
 const [navOpen,setNavOpen]=useState(false);
 const menuButton=useRef(null);
 const operationLauncher=useRef(null);
 const [reviewRequest,setReviewRequest]=useState(null);
 const [verificationOwners,setVerificationOwners]=useState({});
 const [customerDirectory,setCustomerDirectory]=useDirectoryState('customers',seedCustomers);
 const [sites,setSites]=useDirectoryState('sites',seedSites);
 const [assetDirectory,setAssets]=useDirectoryState('devices',seedDevices);
 const [lifecycleState,setLifecycleState]=useState('Active'),[operation,setOperation]=useState(null),[directoryNotice,setDirectoryNotice]=useState(''),[inventoryAudit,setInventoryAudit]=useState([]);
 const lifecycleLauncher=useRef(null);
 const noticeAfterNavigation=useRef('');
 const devices=assetDirectory.flatMap(device=>{
   const site=sites.find(location=>location.id===device.siteId);
   return site?[{...device,site,customer:site.customer,team:site.team}]:[];
 });
 const lookup=id=>devices.find(device=>device.id===id);
 const [newName,setNewName]=useState(''),[newTeam,setNewTeam]=useState(east),[directoryQuery,setDirectoryQuery]=useState('');
 const [inventoryFilters,setInventoryFilters]=useState(defaultInventoryFilters);
 const [directoryCustomerFilters,setDirectoryCustomerFilters]=useState([]);
 const [customerFilters,setCustomerFilters]=useState({});
 const directoryCustomerId=directoryCustomerFilters.length===1?directoryCustomerFilters[0]:'';
 const [desktop,setDesktop]=useState(()=>matchMedia('(min-width: 1056px)').matches);
 const [caseObservations,setCaseObservations]=useState({}),[caseOwners,setCaseOwners]=useState({}),[caseCmdb,setCaseCmdb]=useState({}),[remediationPlans,setRemediationPlans]=useState({}),[catalogQuery,setCatalogQuery]=useState(''),[siteQuery,setSiteQuery]=useState(''),[newCustomer,setNewCustomer]=useState(null);
 useEffect(()=>{
   const media=matchMedia('(min-width: 1056px)');
   const update=event=>setDesktop(event.matches);
   media.addEventListener('change',update);
   return ()=>media.removeEventListener('change',update);
 },[]);
 const scenarioStorage='fortiwatch.synthetic.workflow.v1';
 const loadScenario=raw=>{try{return JSON.parse(raw)||{};}catch{return {};}};
 const [scenarioRecords,setScenarioRecords]=useState(()=>{
  try{return loadScenario(localStorage.getItem(scenarioStorage));}catch{return {};}
 });
 useEffect(()=>{
  try{const data=JSON.stringify(scenarioRecords);if(localStorage.getItem(scenarioStorage)!==data)localStorage.setItem(scenarioStorage,data);}catch{/* Demo can still run when storage is disabled. */}
 },[scenarioRecords]);
 useEffect(()=>{
  const sync=event=>{if(event.key===scenarioStorage)setScenarioRecords(loadScenario(event.newValue));};
  addEventListener('storage',sync);return ()=>removeEventListener('storage',sync);
 },[]);
 const [route,setRoute]=useState(read),[mode,setMode]=useState(0),[team,setTeam]=useState(savedWorkspaceTeam),[customer,setCustomer]=useState(''),[site,setSite]=useState(''),[query,setQuery]=useState(''),[kev,setKev]=useState(false),[reopenedOnly,setReopenedOnly]=useState(false);
 const [batch,setBatch]=useState(null),[outcome,setOutcome]=useState('Resolved'),[reason,setReason]=useState(''),[saved,setSaved]=useState(initialFindingDecisions),[flash,setFlash]=useState(''),[changed,setChanged]=useState(false),[personal,setPersonal]=useState(false),[light,setLight]=useState(readLightPreference);
 useLayoutEffect(()=>{
  applyCarbonTheme(light);
 },[light]);
 const [verification,setVerification]=useState(null),[configuration,setConfiguration]=useState(''),[exposureEvidence,setExposureEvidence]=useState({});

 const [deviceQuery,setDeviceQuery]=useState(''),[assetQuery,setAssetQuery]=useState(''),[deliveryQuery,setDeliveryQuery]=useState(''),[scope,setScope]=useState(''),[assetSave,setAssetSave]=useState(false);

 useEffect(()=>{
  replaceLegacyHash();
  function update(event){
   replaceLegacyHash();
   const nextRoute=read();
   const previousRoute=read(new URL(event.oldURL).hash);
   const returningFromForm=formReturnPath(previousRoute)===location.hash;
   setRoute(nextRoute);
   setNavOpen(false);
   setReviewRequest(null);
   setNewName('');
   setNewCustomer(null);
   if(!formReturnPath(nextRoute)&&!returningFromForm)setLifecycleState('Active');
   setDirectoryNotice(noticeAfterNavigation.current);
   noticeAfterNavigation.current='';
   const deviceDrilldown=nextRoute[0]==='work'&&previousRoute[0]==='work'&&nextRoute[1]===previousRoute[1]&&
    (nextRoute[2]==='device'||previousRoute[2]==='device');
   if(!deviceDrilldown){setScope('');setDeviceQuery('');}
   setBatch(null);
   setVerification(null);
   setFlash(previous=>{
    const showAssetFeedback=nextRoute[0]==='assets'&&nextRoute.length===2&&['Asset created','Asset updated'].includes(previous);
    return showAssetFeedback?previous:'';
   });
  }
  addEventListener('hashchange',update);
  return ()=>removeEventListener('hashchange',update);
 },[]);
 useEffect(()=>{try{localStorage.setItem(workspaceTeamStorage,JSON.stringify(team));}catch{/* Storage is optional. */}},[team]);
 const previousFocusRoute=useRef(route);
 useEffect(()=>{
  const previous=previousFocusRoute.current;
  previousFocusRoute.current=route;
  const fromAdvisory=previous[0]==='work'&&previous[1]==='scenarios'&&previous[2]==='advisory';
  const expectedParent=previous[4]==='from'&&previous[5]==='home'?'home':
   previous[4]==='from'&&previous[5]?'severity/'+previous[5]:'';
  const isReturn=fromAdvisory&&route[0]==='work'&&route[1]==='scenarios'&&route.slice(2).join('/')===expectedParent;
  const trigger=isReturn&&Array.from(document.querySelectorAll('[data-advisory-entry]')).find(el=>el.dataset.advisoryEntry===previous[3]);
  if(route.length)(trigger||document.getElementById('page-title'))?.focus();
 },[route.join('/')]);
 const where=route[0]||'work',key=route[1],advisoryScope=key==='devices'?route[2]:null;
 const deviceFindingRoute=where==='work'&&route[2]==='device';
 const selectedCustomer=where==='assets'&&key==='customers'&&customerDirectory.find(record=>record.id===route[2]);
 const selectedSite=where==='assets'&&key==='sites'&&sites.find(record=>record.id===route[2]);
 const editCustomer=key==='edit-customer'?customerDirectory.find(record=>record.id===route[2]&&!record.retired):null;
 const editSite=key==='edit-site'?sites.find(record=>record.id===route[2]&&!record.retired):null;
 const newSiteParentId=key==='new-site'?route[2]:null;
 const newSiteParent=newSiteParentId?customerDirectory.find(record=>record.id===newSiteParentId&&!record.retired):null;
 useEffect(()=>{
  if(where!=='assets')return;
  if(key==='new-site')setNewCustomer(customerDirectory.find(record=>record.id===(newSiteParentId||directoryCustomerId)&&!record.retired)?.name||null);
  if(editCustomer){setNewName(editCustomer.name);setNewTeam(editCustomer.team);}
  if(editSite)setNewName(editSite.name);
 },[where,key,route[2]]);
 const icon=light?Asleep:Light;
 const allCaseRows=demoImpact(()=>true,caseObservations).flatMap(row=>{
   const asset=lookup(row.id);
   return !asset||asset.retired||asset.site.retired?[]:[{...row,hostname:asset.hostname,customer:asset.customer,team:asset.team,site:asset.site}];
 });
 const current=initial.map(x=>{
  if(x.key==='DEMO-101'){
    const affected=x.id==='upgrade-74'?'7.4.101':'7.2.101';
    return {...x,members:allCaseRows.filter(d=>d.state==='Affected'&&d.observation?.version===affected).map(d=>d.id)};
  }
  if(changed&&x.id==='manager-review')return {...x,kind:0,next:'Review revised minimum 7.4.106',range:'7.4.100–7.4.105',version:'7.4.106',reopened:true};
  return {...x,members:x.members.filter(id=>{const asset=lookup(id);return asset&&!asset.retired&&!asset.site.retired;})};
 });
 const exposureFor=(advisory,id)=>exposureEvidence[advisory+':'+id];
 const revisionFor=advisory=>advisory==='DEMO-089'&&changed?2:1;
 const versionFor=(advisory,id)=>advisory==='DEMO-101'?allCaseRows.find(row=>row.id===id)?.observation?.version:lookup(id)?.version;
 const decisionFor=(advisory,id)=>{
  const revision=revisionFor(advisory);
  const version=versionFor(advisory,id)||'Unknown';
  const exposure=exposureFor(advisory,id)?.state||'';
  const currentDecision=saved[decisionKey(advisory,id)]?.at(-1);
  if(currentDecision?.revision===revision&&currentDecision.version===version&&currentDecision.exposure===exposure)return currentDecision;
 };
 const sourceRows=current.flatMap(group=>{
  const decided=group.members.filter(id=>isClosedDecision(decisionFor(group.key,id)));
  const undecided=group.members.filter(id=>!isClosedDecision(decisionFor(group.key,id)));
  const handled=decided.length?[{...group,id:group.id+'-handled',kind:2,next:'Decision recorded',members:decided}]:[];
  if(group.kind!==1)return [...(undecided.length?[{...group,members:undecided}]:[]),...handled];
  const pending=undecided.filter(id=>!exposureFor(group.key,id));
  const exposed=undecided.filter(id=>exposureFor(group.key,id)?.state==='CONFIRMED');
  const excluded=undecided.filter(id=>exposureFor(group.key,id)?.state==='NOT_EXPOSED_BY_KNOWN_CONDITION');
  return [
   ...(pending.length?[{...group,members:pending}]:[]),
   ...(exposed.length?[{...group,id:group.id+'-assessed',kind:0,next:'Review vendor guidance for confirmed exposure',members:exposed}]:[]),
   ...(excluded.length?[{...group,id:group.id+'-condition-closed',kind:2,conditionClosed:true,next:'Exposure verification complete',members:excluded}]:[]),
   ...handled,
  ];
 });
 const matching=(d,crit=query)=>d.hostname.toLowerCase().includes(crit.toLowerCase())||d.external.toLowerCase().includes(crit.toLowerCase())||d.customer.toLowerCase().includes(crit.toLowerCase());
 const teamAllows=record=>team==='All teams'||record.team===team;
 const routeSite=where==='assets'&&key==='site'?sites.find(location=>location.id===route[2]):null;
 const availableSites=sites.filter(location=>teamAllows(location)&&matchesStatus(location,lifecycleState));
 const visibleCustomers=customerDirectory.filter(teamAllows);
 const activeCustomers=visibleCustomers.filter(record=>!record.retired);
 const permittedCustomers=activeCustomers.map(record=>record.name);
 const applyTeam=({selectedItem})=>{setTeam(selectedItem);setCustomer('');setSite('');setDirectoryCustomerFilters([]);setInventoryFilters(defaultInventoryFilters);};
 const applyCustomer=({selectedItem})=>{setCustomer(selectedItem||'');if(selectedItem&&sites.find(location=>location.id===site)?.customer!==selectedItem)setSite('');};
 const batchScope=JSON.stringify([team,customer,site]);
 const belongs=d=>teamAllows(d)&&(!customer||d.customer===customer)&&(!site||d.site.id===site);
 const results=sourceRows.filter(x=>(!advisoryScope||advisoryScope===x.key)&&x.kind===mode&&(!kev&&!reopenedOnly||kev&&x.priority==='KEV'||reopenedOnly&&x.reopened)).map(x=>({...x,members:x.members.filter(id=>belongs(lookup(id)))})).filter(x=>x.members.length>0&&(!query||[x.key,title[x.key],x.next].some(v=>v.toLowerCase().includes(query.toLowerCase()))||x.members.some(id=>matching(lookup(id)))));
 const workSites=sites.filter(location=>teamAllows(location)&&!location.retired&&(!customer||location.customer===customer));
 const clearWorkFilters=()=>{setCustomer('');setSite('');setKev(false);setReopenedOnly(false);};
 const workFilterRow=showSignals=>{
  const active=[
   ...(customer?[{label:'Customer: '+customer,remove:()=>setCustomer('')}]:[]),
   ...(site?[{label:'Site: '+siteText(sites.find(location=>location.id===site)),remove:()=>setSite('')}]:[]),
   ...(showSignals&&kev?[{label:'Confirmed KEV',remove:()=>setKev(false)}]:[]),
   ...(showSignals&&reopenedOnly?[{label:'Reopened',remove:()=>setReopenedOnly(false)}]:[]),
  ];
  return <FilterBar active={active} onClear={clearWorkFilters}>
   <FilterField><ComboBox id="work-filter-customer" titleText="Customer" placeholder="All customers" items={permittedCustomers} selectedItem={customer||null} onChange={applyCustomer}/></FilterField>
   <FilterField><ComboBox id="work-filter-site" titleText="Site" placeholder="All sites" items={workSites} itemToString={siteText} selectedItem={workSites.find(location=>location.id===site)||null} onChange={({selectedItem})=>setSite(selectedItem?.id||'')}/></FilterField>
   {showSignals&&<FilterField><fieldset className="signal-filters"><legend className="cds--label">Priority signals</legend>
    <Checkbox id="work-filter-kev" labelText="Confirmed KEV" checked={kev} onChange={(_,data)=>setKev(data.checked)}/>
    <Checkbox id="work-filter-reopened" labelText="Reopened" checked={reopenedOnly} onChange={(_,data)=>setReopenedOnly(data.checked)}/>
   </fieldset></FilterField>}
  </FilterBar>;
 };
 const findingLink=x=><><Link href={'#/work/'+x.id} className="row-destination">{title[x.key]} <ArrowRight {...iconProps}/></Link><small>{x.key} · {lookup(x.members[0]).product}</small></>;
 const countScope=x=><>{quantity(new Set(x.members.map(i=>lookup(i).customer)).size,'customer')}<small>{quantity(x.members.length,'device')}</small></>;
 const queueHeaders=[
   [['priority','Priority'],['work','Finding'],['scope','Affected scope'],['step','Next step'],['progress','Owner / progress']],
   [['step','Next check'],['work','Finding'],['scope','Verify scope'],['gap','Evidence gap'],['progress','Owner']],
   [['outcome','Outcome'],['work','Finding'],['scope','Handled scope'],['basis','Decision basis'],['progress','Recorded by / time (Stockholm)']],
 ][mode];
 const queueRows=results.map(x=>{
    const row={id:x.id,href:'#/work/'+x.id,work:findingLink(x),scope:countScope(x)};
    const sortValues={work:title[x.key],scope:x.members.length,step:x.next};
    if(x.kind===1){
      const assigned=x.members.map(id=>verificationOwners[x.key+':'+id]).filter(Boolean);
      const owners=[...new Set(assigned)];
      const progress=!assigned.length?'Unassigned':owners.length===1?owners[0]:'Multiple owners';
      return {...row,sortValues:{...sortValues,progress},step:<strong>{x.next}</strong>,gap:'SSL VPN setting missing',progress:<>{progress}{assigned.length>0&&assigned.length<x.members.length&&<small>{x.members.length-assigned.length} unassigned</small>}</>};
    }
    if(x.conditionClosed){
      const recordedAt=x.members.map(id=>exposureFor(x.key,id).recordedAt).sort().at(-1);
      return {...row,sortValues:{...sortValues,progress:recordedAt},outcome:'Not exposed by this condition',basis:'SSL VPN disabled · Software affected',progress:<>Alex Morgan<small>{recordedAt}</small></>};
    }
    if(x.kind===2){
      const recorded=decisionFor(x.key,x.members[0]);
      const recordedAt=recorded?.time||'2026-12-05 15:40';
      return {...row,sortValues:{...sortValues,progress:recordedAt},outcome:recorded?.outcome==='Not applicable'?'Not applicable':'Resolution recorded',basis:recorded?.reason||'Change reviewed by the analyst',progress:<>Alex Morgan<small>{recordedAt}</small></>};
    }
    return {...row,sortValues:{...sortValues,priority:priorityRank[x.priority]??99,progress:x.reopened?'Alex Morgan':'Unassigned'},priority:<Priority value={x.priority}/>,step:<><strong>{x.next}</strong>{x.reopened&&<small>Reopened · vendor guidance changed</small>}</>,progress:<>{x.reopened?'Alex Morgan':'Unassigned'}<small>{x.members.length} open</small></>};
 });
 const impactRows=allCaseRows.filter(belongs);
 const groupKey=key?.replace(/-(?:handled|condition-closed|assessed)$/,'');
 const baseGroup=current.find(group=>group.id===groupKey);
 const work=sourceRows.find(row=>row.id===key)
  ||sourceRows.find(row=>row.id===groupKey+'-handled'||row.id===groupKey+'-condition-closed'||row.id===groupKey+'-assessed')
  ||baseGroup;
 const showWork=where==='work'&&Boolean(work?.members.length);
 const selectedDevice=where==='assets'&&devices.find(d=>d.id===key);
 const assetHref=selectedDevice?'#/assets/'+selectedDevice.id:null;
 const editingAsset=selectedDevice&&route[2]==='edit'&&!selectedDevice.retired;
 const formReturn=formReturnPath(route);
 const cancelForm=()=>{location.hash=formReturn;};
 const lifecycleFilterProps=(definitions,selection,onSelection)=>({
  filterDefinitions:[...definitions,statusFilter],
  filterSelection:{...selection,lifecycle:lifecycleState==='All'?[]:[lifecycleState]},
  onFilterSelection:({lifecycle,...other})=>{
   setLifecycleState(lifecycle?.[0]??'All');
   onSelection(other);
  },
 });
 const visibleInventoryFacets=routeSite?inventoryFacets.filter(({key})=>!['customer','site'].includes(key)):inventoryFacets;
 const inventoryScope=JSON.stringify([team,routeSite?.id,lifecycleState]);
 const inventoryRecords=devices.filter(device=>where==='assets'&&teamAllows(device)&&(!key||routeSite?.id===device.siteId)&&matchesStatus(device,lifecycleState)).map(device=>{
  const software=softwareValues(device);
  return {device,software,facets:{...software,device:device.hostname+' / '+device.customer+' / '+device.site.name,customer:device.customer,site:{value:device.site.id,label:device.site.name+' / '+device.customer}}};
 });
 const inventoryRows=inventoryRecords.filter(({device,facets})=>(!assetQuery.trim()||[device.hostname,device.customer,device.site.name,device.external,...Object.values(facets),facets.site.label].some(value=>String(value??'').toLowerCase().includes(assetQuery.trim().toLowerCase())))).map(({device,software,facets})=>{
  const href='#/assets/'+device.id;
  const retired=Boolean(device.retired||device.site.retired);
  return {id:device.id,facets,href,disabled:retired,selectionLabel:device.hostname+' in '+device.site.name+' / '+device.customer,
   sortValues:{host:device.hostname,...software,external:device.external},
   host:<Link href={href}>{device.hostname}</Link>,customer:device.customer,site:device.site.name,
   ...software,external:device.external||'—',lifecycle:recordStatus(device),
   action:retired?'—':<InventoryRowActions device={device.hostname}
    editHref={href+'/edit/'+(routeSite?'from-site/'+routeSite.id:'from-inventory')}
    onDecommission={event=>requestLifecycle('asset',device,'Decommission',event.currentTarget)}/>,
  };
 });
 const inventoryCount=inventoryRows.filter(row=>matchesColumnFilters(row,visibleInventoryFacets,inventoryFilters)).length;
 const directoryFeedback=directoryNotice&&<InlineNotification lowContrast kind="success" title={directoryNotice} onCloseButtonClick={()=>setDirectoryNotice('')}/>;
 function recordAudit(event,...names){
  const time=formatDateTime(new Date(),{timeZone:'Europe/Stockholm'});
  const entries=names.map(name=>({id:demoId(),event:event+' · '+name,actor:'Alex Morgan',time}));
  setInventoryAudit(previous=>[...entries,...previous]);
 }
 function openReview(request,clearSelection,launcher){
  operationLauncher.current=launcher;
  setReviewRequest({...request,clearSelection});
 }
 function reviewInventoryMove(ids,clearSelection,launcher){
  const selected=ids.map(lookup).filter(device=>device&&!device.retired&&!device.site.retired&&teamAllows(device));
  const selectedIds=new Set(selected.map(device=>device.id));
  const customerIds=new Set(selected.map(device=>device.site.customerId));
  const options=customerIds.size===1?sites.filter(site=>!site.retired&&customerIds.has(site.customerId)&&selected.some(device=>device.siteId!==site.id)).map(site=>({id:site.id,label:site.name})):[];
  openReview({
   title:'Move selected devices',confirm:'Move devices',scope:selected[0]?.customer||'Inventory',
   items:selected.map(device=>({id:device.id,label:device.hostname,detail:device.customer+' · '+device.site.name})),
   choiceLabel:'Destination site',options,
   validate:({choice})=>{
    if(selected.length!==ids.length)return 'Only active devices can be moved.';
    if(customerIds.size!==1)return 'Select devices belonging to the same customer.';
    if(!options.length)return 'There is no other active site for these devices.';
    if(!choice)return '';
    const names=selected.map(device=>device.hostname.trim().toLowerCase());
    if(new Set(names).size!==names.length||devices.some(device=>device.siteId===choice.id&&!selectedIds.has(device.id)&&names.includes(device.hostname.trim().toLowerCase())))return 'The destination would have duplicate hostnames.';
    return '';
   },
   apply:({choice})=>{
    setAssets(previous=>previous.map(asset=>selectedIds.has(asset.id)&&!asset.retired?{...asset,siteId:choice.id}:asset));
    recordAudit('Asset moved to '+choice.label,...selected.map(device=>device.hostname));
    setDirectoryNotice(quantity(selected.length,'device')+' moved to '+choice.label);
   },
  },clearSelection,launcher);
 }
 function reviewAssetBatch(ids,clearSelection,launcher,decommission=false){
  const selected=ids.map(lookup).filter(device=>device&&!device.retired&&!device.site.retired&&teamAllows(device));
  const selectedIds=new Set(selected.map(device=>device.id));
  const oneCustomer=new Set(selected.map(device=>device.site.customerId)).size===1;
  const oneProduct=new Set(selected.map(device=>JSON.stringify([device.customVendor||device.vendor,device.product]))).size===1;
  const firmwareOptions=oneProduct?versionsForProduct(selected[0].customVendor||selected[0].vendor,selected[0].product,selected[0].model).filter(version=>selected.every(device=>versionsForProduct(device.customVendor||device.vendor,device.product,device.model).includes(version))):[];

  openReview({
   title:decommission?'Decommission selected devices':'Edit selected devices',
   confirm:decommission?'Decommission devices':'Save changes',
   danger:decommission,scope:selected[0]?.customer||'Inventory',
   description:decommission?'Selected devices will leave active inventory. You can restore them later.':'Blank fields stay unchanged. These changes update inventory only; they do not upgrade devices or close advisories.',
   items:selected.map(device=>({id:device.id,label:device.hostname,detail:[device.site.name,device.product,device.version||'Unknown'].join(' / ')})),
   choiceLabel:decommission?undefined:'Installed firmware version',
   choiceOptional:!decommission,
   firmwarePicker:!decommission,
   choiceHelp:!decommission&&oneProduct&&!firmwareOptions.length?'No releases for this product are in the catalog yet.':undefined,
   options:firmwareOptions.map(version=>({id:version,label:version})),
   fields:decommission?undefined:[['model','Hardware model']],
   validate:()=>{
    if(selected.length!==ids.length)return 'Only active devices can be changed.';
    if(!oneCustomer)return 'Select devices from one customer.';
    if(!decommission&&!oneProduct)return 'Select devices with the same vendor and product.';
    return '';
   },
   apply:({fields,choice})=>{
    const patch=decommission?{retired:true}:{...Object.fromEntries(Object.entries(fields).filter(([,value])=>value)),...(choice?{version:choice.id}:{})};
    setAssets(previous=>previous.map(asset=>selectedIds.has(asset.id)&&!asset.retired?{...asset,...patch}:asset));
    recordAudit(decommission?'Asset decommissioned':'Asset edited',...selected.map(device=>device.hostname));
    setDirectoryNotice(quantity(selected.length,'device')+(decommission?' decommissioned':' updated'));
   },
  },clearSelection,launcher);
 }
 function reviewCustomerTeams(ids,clearSelection,launcher){
  const selected=customerDirectory.filter(record=>ids.includes(record.id)&&!record.retired);
  const selectedIds=new Set(selected.map(record=>record.id));
  const items=selected.map(record=>({
   id:record.id,label:record.name,
   detail:record.team+' · '+quantity(sites.filter(site=>site.customerId===record.id&&!site.retired).length,'active site')
    +' · '+quantity(devices.filter(device=>device.site.customerId===record.id&&!device.retired&&!device.site.retired).length,'active device'),
  }));
  openReview({
   title:'Change team for selected customers',confirm:'Change team',scope:'Customer ownership',
   items,choiceLabel:'Responsible team',options:directoryTeams.map(name=>({id:name,label:name})),
   validate:({choice})=>{
    if(selected.length!==ids.length)return 'Only active customers can change teams.';
    return choice&&selected.every(record=>record.team===choice.id)?'All selected customers already belong to this team.':'';
   },
   apply:({choice})=>{
    setCustomerDirectory(previous=>previous.map(record=>selectedIds.has(record.id)&&!record.retired?{...record,team:choice.id}:record));
    setSites(previous=>previous.map(site=>selectedIds.has(site.customerId)?{...site,team:choice.id}:site));
    recordAudit('Customer team changed to '+choice.label,...selected.map(record=>record.name));
    setDirectoryNotice('Team changed for '+quantity(selected.length,'customer'));
   },
  },clearSelection,launcher);
 }
 function addCustomer(name,team){
  if(customerDirectory.some(record=>isSameName(record.name,name)))return null;
  const item={id:demoId(),name,team};
  setCustomerDirectory(previous=>[...previous,item]);recordAudit('Customer created',name);
  return item;
 }
 function addSite(name,parent){
  if(parent.retired||sites.some(record=>record.customerId===parent.id&&isSameName(record.name,name)))return null;
  const item={id:demoId(),name,customer:parent.name,customerId:parent.id,team:parent.team};
  setSites(previous=>[...previous,item]);recordAudit('Site created',name);
  return item;
 }
 function saveAsset(data){
  const nextSite=sites.find(site=>site.id===data.siteId&&!site.retired);
  if(!nextSite||!customerDirectory.some(customer=>customer.id===nextSite.customerId&&!customer.retired))return;
  const item={...data,id:selectedDevice?.id||demoId(),advisory:selectedDevice?.advisory||null};
  setAssets(previous=>selectedDevice?previous.map(asset=>asset.id===item.id?{...asset,...item}:asset):[...previous,item]);
  recordAudit(selectedDevice?'Asset edited':'Asset created',item.hostname);
  setFlash(selectedDevice?'Asset updated':'Asset created');
  if(team!=='All teams'&&team!==nextSite.team)applyTeam({selectedItem:nextSite.team});
  if(editingAsset&&['from-site','from-inventory'].includes(route[3])){
   noticeAfterNavigation.current='Asset updated';
   location.hash=formReturn;
  }else location.hash='/assets/'+item.id;
 }
 function requestLifecycle(kind,record,action,launcher){
  lifecycleLauncher.current=launcher;
  setOperation({kind,record:{...record,name:record.name||record.hostname},action});
 }
 function lifecycleBlock(request){
  if(!request)return '';
  const {kind,record,action}=request;
  if(action==='Delete'&&!record.retired)return 'Decommission this record first.';
  if(action==='Restore'){
   if(kind==='asset'&&sites.find(site=>site.id===record.siteId)?.retired)return 'Restore the parent site first.';
   if(kind==='site'&&customerDirectory.find(parent=>parent.id===record.customerId)?.retired)return 'Restore the parent customer first.';
   return '';
  }
  const children=kind==='customer'?sites.filter(site=>site.customerId===record.id):kind==='site'?assetDirectory.filter(asset=>asset.siteId===record.id):[];
  if(children.some(child=>!child.retired))return kind==='customer'?'Decommission or move the active sites first.':'Decommission or move the active assets first.';
  if(action==='Delete'&&children.length)return 'This record still has dependent records. Remove eligible child records first.';
  if(action==='Delete'&&kind==='asset'&&(record.advisory||archivedAssessmentIds.has(record.id)))return 'This asset has assessment history. Its record must be retained.';
  return '';
 }
 function confirmLifecycle(){
  if(!operation||lifecycleBlock(operation))return;
  const {kind,record,action}=operation;
  const update={customer:setCustomerDirectory,site:setSites,asset:setAssets}[kind];
  update(previous=>action==='Delete'?previous.filter(item=>item.id!==record.id):previous.map(item=>item.id===record.id?{...item,retired:action==='Decommission'}:item));
  const result={Decommission:'decommissioned',Restore:'restored',Delete:'deleted'}[action];
  recordAudit(kind[0].toUpperCase()+kind.slice(1)+' '+result,record.name);
  setOperation(null);
  if(action==='Delete'){
   noticeAfterNavigation.current=kind[0].toUpperCase()+kind.slice(1)+' deleted';
   location.hash=kind==='site'?'#/assets/customers/'+record.customerId:directoryPages[kind][0];
  }else{
   setFlash('');
   setDirectoryNotice(record.name+' '+result);
   requestAnimationFrame(()=>document.getElementById('page-title')?.focus());
  }
 }
 const browseAllSites=()=>{setSiteQuery('');setDirectoryCustomerFilters([]);};
 const browseDevices=()=>{setInventoryFilters(defaultInventoryFilters);setAssetQuery('');};
 const activeDevicesByCustomer=new Map();
 for(const device of devices)if(teamAllows(device)&&!device.retired&&!device.site.retired){
  const id=device.site.customerId;
  activeDevicesByCustomer.set(id,(activeDevicesByCustomer.get(id)??0)+1);
 }
 const customerDeviceCount=record=>record.retired?0:activeDevicesByCustomer.get(record.id)??0;
 const customerSiteCount=record=>sites.filter(location=>location.customerId===record.id).length;
 const activeDeviceCount=location=>devices.filter(device=>device.site.id===location.id&&!device.retired).length;
 const checkName=(records,name,exclude)=>!!name.trim()&&records.some(record=>record.id!==exclude&&isSameName(record.name,name));
 const customerDuplicate=checkName(customerDirectory,newName,editCustomer?.id);
 const siteParent=editSite?customerDirectory.find(record=>record.id===editSite.customerId):newSiteParentId?newSiteParent:activeCustomers.find(record=>record.name===newCustomer);
 const siteDuplicate=checkName(sites.filter(record=>record.customerId===siteParent?.id),newName,editSite?.id);
 function saveCustomer(event){
  event.preventDefault();if(!newName.trim()||customerDuplicate)return;
  if(editCustomer){
   const name=newName.trim();
   setCustomerDirectory(previous=>previous.map(record=>record.id===editCustomer.id?{...record,name,team:newTeam}:record));
   setSites(previous=>previous.map(record=>record.customerId===editCustomer.id?{...record,customer:name,team:newTeam}:record));
   recordAudit('Customer edited',name);
  }else if(!addCustomer(newName.trim(),newTeam))return;
  applyTeam({selectedItem:newTeam});location.hash=editCustomer?'/assets/customers/'+editCustomer.id:'/assets/customers';
 }
 function saveSite(event){
  event.preventDefault();if(!siteParent||!newName.trim()||siteDuplicate)return;
  if(editSite){
   const name=newName.trim();
   setSites(previous=>previous.map(record=>record.id===editSite.id?{...record,name}:record));
   recordAudit('Site edited',name);
  }else if(!addSite(newName.trim(),siteParent))return;
  setDirectoryCustomerFilters([siteParent.id]);location.hash=editSite?'/assets/sites/'+editSite.id:newSiteParent?'/assets/customers/'+newSiteParent.id:'/assets/sites';
 }
 const batchLauncher=useRef(null),verificationLauncher=useRef(null);
 const vulnerabilityDevice=route[3]?lookup(route[3]):null;
 const impactById=new Map(allCaseRows.map(row=>[row.id,row]));
 const findingAdvisory=key==='impact'?'DEMO-101':baseGroup?.key;
 function canAccessFindingDevice(advisory,device){
  if(!device||!advisory||device.retired||device.site.retired||!belongs(device))return false;
  return advisory==='DEMO-101'?impactById.has(device.id):device.advisory===advisory;
 }
 const deviceInGroup=key==='impact'||baseGroup?.members.includes(route[3])||
  initial.find(group=>group.id===groupKey)?.members.includes(route[3]);
 const canOpenDeviceFinding=deviceFindingRoute&&deviceInGroup&&canAccessFindingDevice(findingAdvisory,vulnerabilityDevice);
 const matchingMembers=showWork?work.members.map(lookup).filter(device=>belongs(device)&&(!scope||device.customer===scope)&&matching(device,deviceQuery)):[];
 function showDecision(advisory,ids,cancel,launcher){
  if(!ids.length||ids.length>25||!ids.every(id=>canAccessFindingDevice(advisory,lookup(id))))return;
  batchLauncher.current=launcher;
  setOutcome(ids.length===1?decisionFor(advisory,ids[0])?.outcome||'Open':'');
  setReason('');
  setBatch({advisory,ids,cancel});
 }
 function activateBatch(ids,cancel,launcher){showDecision(work.key,ids,cancel,launcher);}
 const decisionCustomers=batch?new Set(batch.ids.map(id=>lookup(id)?.site.customerId)):new Set();
 const canSaveDecision=!!batch&&decisionCustomers.size===1&&!!outcome&&!!reason.trim();
 function saveDecision(){
  if(!canSaveDecision||!batch.ids.every(id=>canAccessFindingDevice(batch.advisory,lookup(id))))return;
  const time=stockholmNow(), revision=revisionFor(batch.advisory);
  const entries=batch.ids.map(id=>[decisionKey(batch.advisory,id),{
   id:demoId(),revision,version:versionFor(batch.advisory,id)||'Unknown',
   exposure:exposureFor(batch.advisory,id)?.state||'',outcome,reason:reason.trim(),actor:'Alex Morgan',time,
  }]);
  setSaved(previous=>({...previous,...Object.fromEntries(entries.map(([id,event])=>[id,[...(previous[id]||[]),event]]))}));
  recordAudit('Finding status changed to '+outcome,...batch.ids.map(id=>lookup(id).hostname));
  batch.cancel?.();
  setBatch(null);
  setFlash(quantity(batch.ids.length,'status update')+' recorded');
  requestAnimationFrame(()=>document.getElementById('page-title')?.focus());
 }
 function historyFor(advisory,records){
  return records.filter(device=>device&&belongs(device)).flatMap(device=>(
   (saved[decisionKey(advisory,device.id)]||[]).map(event=>({...event,device:device.hostname,decision:event.outcome}))
  )).sort((a,b)=>tableOrder.compare(b.time,a.time));
 }
 function assessmentFor(advisory,device){
  const observed=versionFor(advisory,device.id);
  const applicability=advisory==='DEMO-101'?impactById.get(device.id)?.state||'Unknown':'Affected';
  const exposure=exposureFor(advisory,device.id);
  const configuredExposure=exposure?.state==='CONFIRMED'?'Confirmed':exposure?'Not exposed by this condition':'Unknown';
  const matchingRule=current.find(group=>group.key===advisory&&(advisory!=='DEMO-101'||
   observed?.startsWith(group.id==='upgrade-72'?'7.2.':'7.4.')));
  const basis=applicability==='Unknown'?'There is not enough version evidence to determine whether this device is affected.'
   :applicability==='Not affected'?'The recorded version is outside the affected range.'
   :'The recorded version falls within the affected range.';
  return {version:observed||'Unknown',applicability,exposure:advisory==='DEMO-104'?configuredExposure:'Not required',
   status:decisionFor(advisory,device.id)?.outcome||(configuredExposure==='Not exposed by this condition'?'Verification complete':'Open'),
   basis,range:matchingRule?.range,condition:advisory==='DEMO-104'?'SSL VPN enabled':null,
   evidence:exposure?('SSL VPN '+(exposure.state==='CONFIRMED'?'enabled':'disabled')+' · '+exposure.reason):null};
 }
 const workHistory=showWork?historyFor(work.key,[...new Set([...(baseGroup?.members||[]),...(initial.find(group=>group.id===groupKey)?.members||[])])]
  .map(lookup).filter(device=>device&&(!scope||device.customer===scope))):[];
 const advisoryHistory=where==='work'&&key==='impact'?historyFor('DEMO-101',impactRows):[];
 function startExposure(id,event){
  verificationLauncher.current=event.currentTarget;
  const existing=exposureFor(findingAdvisory,id);
  setConfiguration(existing?.state==='CONFIRMED'?'enabled':existing?'disabled':'');
  setReason('');
  setVerification(id);
 }
 function closeNavigation(restoreFocus=false){
  setNavOpen(false);
  if(restoreFocus)menuButton.current?.focus();
 }
 function navigateFromPanel(event){
  const href=event.target.closest('a[href]')?.getAttribute('href');
  if(desktop||event.defaultPrevented||!href||event.altKey||event.ctrlKey||event.metaKey||event.shiftKey)return;
  closeNavigation();
  if(href===(location.hash||'#/work'))document.getElementById('page-title')?.focus();
 }
 function reviewVerification(ids,clearSelection,launcher){
  const selected=matchingMembers.filter(device=>ids.includes(device.id));
  const advisory=work.key;
  openReview({
   title:'Assign verification tasks',confirm:'Assign tasks',scope:advisory+' · SSL VPN check',
   items:selected.map(device=>({id:device.id,label:device.hostname,detail:device.customer+' · '+device.site.name+' · '+(verificationOwners[advisory+':'+device.id]||'Unassigned')})),
   choiceLabel:'Technician',options:technicians.map(name=>({id:name,label:name})),assignMe:true,
   validate:()=>new Set(selected.map(device=>device.team)).size>1?'Select devices assigned to the same team.':'',
   apply:({choice})=>{
    setVerificationOwners(previous=>({...previous,...Object.fromEntries(selected.map(device=>[advisory+':'+device.id,choice.id]))}));
    recordAudit('Verification assigned to '+choice.label,...selected.map(device=>device.hostname));
    setFlash(quantity(selected.length,'verification task')+' assigned to '+choice.label);
   },
  },clearSelection,launcher);
 }
 const deviceHeaders=[['host','Device'],['customer','Customer / Site'],['version','Recorded version'],
  ['app','Applicability'],['exposure','Exposure'],['status','Status'],...(work?.kind===1?[['owner','Verification owner']]:[])];
 const deviceRows=matchingMembers.map(device=>{
  const assessment=assessmentFor(work.key,device);
  return {id:device.id,sortValues:{host:device.hostname,customer:device.customer+' / '+device.site.name},
   selectionLabel:device.hostname,owner:verificationOwners[work.key+':'+device.id]||'Unassigned',
   host:<Link href={'#/work/'+key+'/device/'+device.id}>{device.hostname}</Link>,customer:<>{device.customer}<small>{device.site.name}</small></>,
   version:assessment.version,app:assessment.applicability,exposure:assessment.exposure,status:assessment.status};
 });
 const vpnWork=devices.filter(device=>device.advisory==='DEMO-104'&&belongs(device)&&!device.retired&&!device.site.retired&&!isClosedDecision(decisionFor('DEMO-104',device.id)));
 const vpnPending=vpnWork.filter(device=>!exposureFor('DEMO-104',device.id)).length;
 const vpnConfirmed=vpnWork.filter(device=>exposureFor('DEMO-104',device.id)?.state==='CONFIRMED').length;
 function saveExposure(){
  if(!configuration||!reason.trim()||!canAccessFindingDevice(findingAdvisory,lookup(verification)))return;
  const state=configuration==='enabled'?'CONFIRMED':'NOT_EXPOSED_BY_KNOWN_CONDITION';
  const recordedAt=stockholmNow();
  setExposureEvidence(previous=>({...previous,[findingAdvisory+':'+verification]:{state,reason:reason.trim(),recordedAt}}));
  recordAudit('Configuration evidence recorded',lookup(verification).hostname);
  setVerification(null);
  setFlash(state==='CONFIRMED'?'Exposure confirmed. Vendor guidance needs review.':'Verification complete. SSL VPN is disabled.');
 }
 const findingBatchActions=[{label:'Change status',minimum:1,review:activateBatch}];
 if(work?.kind===1)findingBatchActions.push({label:'Assign verification',minimum:1,review:reviewVerification});
 const scenarioPath=where==='work'&&key==='scenarios';
 const advisoryNavActive=scenarioPath&&!['home','inventory'].includes(route[2]);
 const navGroups=[
  {name:'Assets',icon:BareMetalServer,items:[
   ['Inventory','#/assets',Boolean(where==='assets'&&(!key||!!selectedDevice||['site','new','import'].includes(key)))],
   ['Firmware inventory','#/assets/firmware',where==='assets'&&key==='firmware'],
   ['Customers','#/assets/customers',where==='assets'&&['customers','sites','new-site','edit-site','new-customer','edit-customer'].includes(key)],
  ]},
  {name:'System status',icon:Activity,items:[
   ['System overview','#/system',where==='system'&&!key],
   ['Audit history','#/system/audit',where==='system'&&key==='audit'],
  ]},
 ];
 const teamContext=<div className="context"><Link href="#/system">Coverage limited</Link></div>;
 const statusRows=[{id:'delivery-demo-01',device:'edge-n01',sortValues:{status:'Failed'},event:'New affected · DEMO-101',status:<span className="status-error">Failed</span>,time:'2026-12-06 10:10'}].filter(r=>[r.device,r.event].some(x=>x.toLowerCase().includes(deliveryQuery.toLowerCase())));
 // Carbon OverflowMenu portals must inherit the active theme outside scrolling tables.
 return <Theme theme={light?'white':'g100'} data-floating-menu-container="" className={'app '+(light?'light':'dark')}>
 <Header aria-label="Beacon">
  <SkipToContent href="#main-content" onClick={event=>{event.preventDefault();closeNavigation();document.getElementById('main-content').focus();}}/>
  {!desktop&&<HeaderMenuButton ref={menuButton} aria-label={navOpen?'Close navigation':'Open navigation'} aria-expanded={!desktop&&navOpen} aria-controls={navigationId} isActive={!desktop&&navOpen} onClick={()=>setNavOpen(open=>!open)}/>}
  <HeaderName className="fortiwatch-header-name" href="#/work/scenarios/home" prefix="" aria-label="Beacon: Vulnerability overview" aria-current={scenarioPath&&route[2]==='home'?'page':undefined}>Beacon</HeaderName>
  {desktop&&<HeaderNavigation aria-label="Beacon navigation">
   <HeaderMenuItem href="#/work/scenarios" isActive={advisoryNavActive}>Advisories</HeaderMenuItem>
   {navGroups.map(({name,items})=><HeaderMenu key={name} aria-label={name} menuLinkName={name}>
    {items.map(([label,href,active])=><HeaderMenuItem key={href} href={href} isActive={active}>{label}</HeaderMenuItem>)}
   </HeaderMenu>)}
  </HeaderNavigation>}
  <HeaderGlobalBar>
   {teamChoices.length>1?<Dropdown className="header-team" id="workspace-team" titleText="Team" hideLabel aria-label="Team"
    type="inline" size="lg" autoAlign={false} items={teamChoices} selectedItem={team} label="Team"
    renderSelectedItem={item=> <span className="header-team-name" title={'Team: '+item}>Team: {item}</span>} onChange={applyTeam}/>:
    <span className="header-team-name">Team: {team}</span>}
   <HeaderGlobalAction aria-label={light?'Dark mode':'Light mode'} onClick={()=>setLight(!light)}>{React.createElement(icon,{size:20})}</HeaderGlobalAction><HeaderGlobalAction aria-label="Account" onClick={()=>setPersonal(!personal)} isActive={personal}><UserAvatar size={20}/></HeaderGlobalAction></HeaderGlobalBar>
 </Header>
 {!desktop&&<SideNav id={navigationId} aria-label="Beacon navigation" expanded={navOpen}
  onToggle={(event,expanded)=>{if(!expanded)closeNavigation(event.key==='Escape');}}
  onOverlayClick={()=>closeNavigation(true)} onClick={navigateFromPanel}><SideNavItems>
  <SideNavLink href="#/work/scenarios" isActive={advisoryNavActive} aria-current={advisoryNavActive?'location':undefined} renderIcon={Task}>Advisories</SideNavLink>
  {navGroups.map(({name,icon,items})=><SideNavMenu key={name} title={name} renderIcon={icon}>
   {items.map(([label,href,active])=><SideNavMenuItem key={href} href={href} isActive={active}>{label}</SideNavMenuItem>)}
  </SideNavMenu>)}
 </SideNavItems></SideNav>}
 <main id="main-content" tabIndex={-1} className="workspace">
 {personal&&<InlineNotification lowContrast kind="info" title="Synthetic analyst" subtitle="Prototype session · no connected workspace" onCloseButtonClick={()=>setPersonal(false)}/>}
 {scenarioPath&&<Megatable route={route} Page={Page} TableView={TableView} cases={megatableCases} devices={devices} Signs={Signs} light={light} team={team}/>}
 {where==='assets'&&key==='firmware'&&<Page title="Firmware inventory" topLevel
  description="Vendor-documented releases. Installed counts follow the selected team. Catalog coverage is partial.">
  <TableView id="firmware-catalog" title="Firmware releases" toolbarOutside
   filterDefinitions={[{key:"vendor",label:"Vendor"},{key:"product",label:"Product"},{key:"branch",label:"Branch"}]}
   headers={[[ 'vendor','Vendor'],['product','Product'],['branch','Branch'],['version','Version'],['installed','Installed devices'],['source','Source',false]]}
   rows={[...firmwareReleases]
    .sort((a,b)=>tableOrder.compare(a.product,b.product)||tableOrder.compare(b.version,a.version))
    .map(release=>{
     const installed=devices.filter(device=>teamAllows(device)&&!device.retired&&!device.site.retired&&
      (device.customVendor||device.vendor)===release.vendor&&device.product===release.product&&catalogVersion(release.vendor,release.product,device.version)===release.version).length;
     return {...release,id:release.vendor+':'+release.product+':'+release.version,installed,
      source:<Link href={release.source} target="_blank" rel="noopener noreferrer" aria-label={'Vendor documentation for '+release.product+' '+release.version}>Vendor documentation</Link>};
    })}/>
 </Page>}
 {where==='assets'&&!selectedDevice&&(!key||key==='site'&&routeSite)&&<Page title={routeSite?'Devices at '+routeSite.name:'Inventory'} description={routeSite?quantity(inventoryCount,'device')+' / '+routeSite.customer:quantity(inventoryCount,'device')}
  returnLink={routeSite?['#/assets/sites/'+routeSite.id,routeSite.name]:null} actions={<><Button kind="secondary" renderIcon={Upload} href={routeSite?'#/assets/import/'+routeSite.id:'#/assets/import'}>Import CSV</Button><Button renderIcon={Add} href={routeSite?'#/assets/new/'+routeSite.id:'#/assets/new'}>New asset</Button></>}>
  {directoryFeedback}
  <TableView id="assets" title="Devices" selectionScope={inventoryScope} batchAction={lifecycleState!=='Decommissioned'?[
    {label:'Move to site',minimum:1,review:reviewInventoryMove},
    {label:'Edit',minimum:1,review:reviewAssetBatch},
    {label:'Decommission',minimum:1,review:(ids,clear,button)=>reviewAssetBatch(ids,clear,button,true)},
   ]:null}
   headers={[...deviceColumns,...statusColumn,['action','Actions',false]]}
   rows={inventoryRows} filterOptionRows={inventoryRecords}
   {...lifecycleFilterProps(visibleInventoryFacets,inventoryFilters,setInventoryFilters)} search={assetQuery} onSearch={setAssetQuery} toolbarOutside/>
 </Page>}
 {where==='assets'&&(key==='new'||editingAsset)&&<Page title={editingAsset?'Edit '+selectedDevice.hostname:'New asset'} returnLink={[formReturn,editingAsset?(route[3]==='from-inventory'?sectionPages.assets.label:route[3]==='from-site'?sites.find(site=>site.id===route[4])?.name||sectionPages.assets.label:selectedDevice.hostname):route[2]?sites.find(site=>site.id===route[2])?.name||sectionPages.assets.label:sectionPages.assets.label]}>
  <AssetForm key={selectedDevice?.id||'new'} asset={selectedDevice} customers={customerDirectory.filter(record=>!record.retired)} sites={sites.filter(record=>!record.retired)} assets={assetDirectory} onSave={saveAsset} onCancel={cancelForm} knownFamilies={knownFamilies}/>
 </Page>}
 {selectedDevice&&!editingAsset&&<InventoryRecordPage kind="asset" record={selectedDevice} editHref={assetHref+'/edit'} onRequest={requestLifecycle}
  notice={<>{flash&&<InlineNotification lowContrast kind="success" title={flash} hideCloseButton/>}{directoryFeedback}</>}>
  <Column lg={8} md={4} sm={4}><RecordFacts title="Assignment" items={[
   ['Team',selectedDevice.team],['Customer',<Link href={'#/assets/customers/'+selectedDevice.site.customerId}>{selectedDevice.customer}</Link>],['Site',<Link href={'#/assets/sites/'+selectedDevice.site.id}>{selectedDevice.site.name}</Link>],
  ]}/></Column>
  <Column lg={8} md={4} sm={4}><RecordFacts title="Device information" items={[
   ['Software version',selectedDevice.product+' · '+(caseObservations[selectedDevice.id]?.version||selectedDevice.version||'Unknown')],
   ['Status',recordStatus(selectedDevice)],
   ['Vendor',selectedDevice.customVendor||selectedDevice.vendor],
   ...(selectedDevice.model?[['Hardware model',selectedDevice.model]]:[]),
   ...(selectedDevice.external?[['CMDB ID',selectedDevice.external]]:[]),
   ...(caseObservations[selectedDevice.id]&&caseObservations[selectedDevice.id].version!==selectedDevice.version
    ?[['Recorded inventory version',selectedDevice.version||'Unknown']]:[]),
  ]}/></Column>
 </InventoryRecordPage>}
 {selectedCustomer&&<InventoryRecordPage kind="customer" record={selectedCustomer} editHref={'#/assets/edit-customer/'+selectedCustomer.id} onRequest={requestLifecycle} notice={directoryFeedback}
  relatedContent={<section aria-labelledby="customer-sites-heading">
   <div className="section-head"><h2 id="customer-sites-heading">Sites</h2>{!selectedCustomer.retired&&<Button kind="secondary" size="sm" renderIcon={Add} href={'#/assets/new-site/'+selectedCustomer.id}>New site</Button>}</div>
   <TableView id="customer-sites" title="Sites" headers={[[ 'name','Site'],['count','Devices'],['lifecycle','Status']]} rows={
    sites.filter(location=>location.customerId===selectedCustomer.id).map(location=>({
     id:location.id,sortValues:{name:location.name,count:activeDeviceCount(location)},lifecycle:recordStatus(location),
     name:<Link href={'#/assets/sites/'+location.id}>{location.name}</Link>,
     count:<Link href={'#/assets/site/'+location.id} onClick={browseDevices} aria-label={'Browse '+location.name+' devices for '+location.customer}>{activeDeviceCount(location)}</Link>
    }))
   }/>
  </section>}>
  <Column lg={8} md={4} sm={4}><RecordFacts title="Customer information" items={[
   ['Responsible team',selectedCustomer.team],['Status',recordStatus(selectedCustomer)],
  ]}/></Column>
 </InventoryRecordPage>}
 {selectedSite&&<InventoryRecordPage kind="site" record={selectedSite} back={['#/assets/customers/'+selectedSite.customerId,selectedSite.customer]} editHref={'#/assets/edit-site/'+selectedSite.id} onRequest={requestLifecycle} notice={directoryFeedback}>
  <Column lg={8} md={4} sm={4}><RecordFacts title="Site information" items={[
   ['Customer',selectedSite.customer],['Status',recordStatus(selectedSite)],
  ]}/></Column>
  <Column lg={8} md={4} sm={4}><section aria-label="Devices"><h2>Devices</h2>
   <p>{quantity(activeDeviceCount(selectedSite),'active device')}</p>
   <Link href={'#/assets/site/'+selectedSite.id} onClick={browseDevices}>Browse devices</Link>
  </section></Column>
 </InventoryRecordPage>}
 {where==='assets'&&route[2]&&(key==='customers'&&!selectedCustomer||key==='sites'&&!selectedSite)&&<Page title={key==='customers'?'Customer unavailable':'Site unavailable'} returnLink={directoryPages[key==='customers'?'customer':'site']}><p>Choose an entry from the directory.</p></Page>}
 {where==='assets'&&key==='customers'&&!route[2]&&<Page title="Customers" topLevel actions={<><Button kind="secondary" href="#/assets/sites" onClick={browseAllSites}>All sites</Button><Button href="#/assets/new-customer" renderIcon={Add}>New customer</Button></>}>
  {directoryFeedback}
  <TableView id="customers" title="Customers" {...lifecycleFilterProps([{key:'team',label:'Responsible team'}],customerFilters,setCustomerFilters)} selectionScope={team+'|'+lifecycleState} batchAction={lifecycleState!=='Decommissioned'?{label:'Change team',review:reviewCustomerTeams}:null} search={directoryQuery} onSearch={setDirectoryQuery} headers={[[ 'name','Customer'],['team','Responsible team'],['sites','Sites'],['deviceCount','Devices'],...statusColumn]} rows={visibleCustomers.filter(record=>record.name.toLowerCase().includes(directoryQuery.trim().toLowerCase())&&matchesStatus(record,lifecycleState)).map(record=>({id:record.id,disabled:Boolean(record.retired),lifecycle:recordStatus(record),sortValues:{name:record.name,sites:customerSiteCount(record)},deviceCount:customerDeviceCount(record),selectionLabel:record.name,name:<Link href={'#/assets/customers/'+record.id}>{record.name}</Link>,team:record.team,sites:<Link href={'#/assets/customers/'+record.id}>{quantity(customerSiteCount(record),'site')}<span className="cds--assistive-text"> for {record.name}</span></Link>}))}/>
 </Page>}
 {where==='assets'&&(key==='new-customer'||editCustomer)&&<Page title={editCustomer?'Edit customer':'New customer'} returnLink={[formReturn,editCustomer?.name||'Customers']}>
  <form className="narrow evidence-form" onSubmit={saveCustomer}>
   <TextInput id="customer-name" labelText="Customer name" value={newName} onChange={event=>setNewName(event.target.value)} invalid={customerDuplicate} invalidText="A customer with this name exists"/>
   <Dropdown id="customer-owner-team" titleText="Responsible team" label="Select team" items={directoryTeams} selectedItem={newTeam} onChange={({selectedItem})=>setNewTeam(selectedItem)}/>
   <FormActions disabled={!newName.trim()||customerDuplicate} submitLabel={editCustomer?'Save changes':'Create customer'} onCancel={cancelForm}/>
  </form>
 </Page>}
 {where==='assets'&&(key==='new-site'&&(!newSiteParentId||newSiteParent)||editSite)&&<Page title={editSite?'Edit site':'New site'} returnLink={[formReturn,editSite?.name||newSiteParent?.name||'Sites']}>
  <form className="narrow evidence-form" onSubmit={saveSite}>
   {(editSite||newSiteParentId)?<TextInput id="site-customer" labelText="Customer" value={siteParent?.name||''} readOnly/>:<ComboBox id="site-customer" titleText="Customer" placeholder="Choose a customer" items={permittedCustomers} selectedItem={newCustomer} onChange={({selectedItem})=>setNewCustomer(selectedItem)}/>}
   <TextInput id="site-name" labelText="Site name" value={newName} onChange={event=>setNewName(event.target.value)} invalid={siteDuplicate} invalidText="This customer already has a site with this name"/>
   <FormActions disabled={!newName.trim()||!siteParent||siteDuplicate} submitLabel={editSite?'Save changes':'Create site'} onCancel={cancelForm}/>
  </form>
 </Page>}
 {where==='assets'&&key==='sites'&&!route[2]&&<Page title="Sites" returnLink={['#/assets/customers','Customers']} actions={<Button href="#/assets/new-site" renderIcon={Add}>New site</Button>}>

  {directoryFeedback}
  <TableView id="sites" title="Sites"
   {...lifecycleFilterProps(
    [{key:'org',label:'Customer',value:row=>({value:row.customerId,label:row.org})}],
    {org:directoryCustomerFilters},value=>setDirectoryCustomerFilters(value.org??[])
   )} search={siteQuery} onSearch={setSiteQuery} headers={[[ 'org','Customer'],['name','Site'],['count','Devices'],...statusColumn]} rows={availableSites.filter(location=>siteText(location).toLowerCase().includes(siteQuery.trim().toLowerCase())).map(location=>({id:location.id,lifecycle:recordStatus(location),sortValues:{name:location.name,count:activeDeviceCount(location),org:location.customer},org:location.customer,customerId:location.customerId,name:<Link href={'#/assets/sites/'+location.id}>{location.name}<span className="cds--assistive-text"> for {location.customer}</span></Link>,count:<Link href={'#/assets/site/'+location.id} onClick={browseDevices} aria-label={'Browse '+location.name+' devices for '+location.customer}>{activeDeviceCount(location)}</Link>}))}/>
 </Page>}
 {where==='assets'&&key==='import'&&<Page title="Import assets" returnLink={route[2]&&sites.some(site=>site.id===route[2])?['#/assets/site/'+route[2],'site inventory']:directoryPages.asset}><FileUploader labelTitle="CMDB CSV" labelDescription="Select a synthetic CSV for review." buttonLabel="Choose file" accept={['.csv']}/></Page>}
 {where==='assets'&&key==='site'&&!routeSite&&<Page title="Site unavailable" returnLink={directoryPages.site}><p>Choose an entry from the site directory.</p></Page>}
 {where==='assets'&&(key==='edit-customer'&&!editCustomer||key==='new-site'&&newSiteParentId&&!newSiteParent)&&
  <Page title="Customer unavailable" returnLink={directoryPages.customer}><p>Choose an active customer.</p></Page>}
 {where==='assets'&&key==='edit-site'&&!editSite&&<Page title="Site unavailable" returnLink={directoryPages.site}><p>Choose an active site.</p></Page>}
 {where==='assets'&&key&&!selectedDevice&&!['site','new','customers','sites','new-site','new-customer','edit-site','edit-customer','import','firmware'].includes(key)&&<Page title="Asset unavailable" returnLink={directoryPages.asset}><p>Return to inventory to choose an asset.</p></Page>}
 {!['work','assets','system'].includes(where)&&<Page title="Page unavailable" topLevel returnLink={[advisoryRoute+'/home','Vulnerability overview']}/>}
 {where==='system'&&key&&key!=='audit'&&<Page title="Page unavailable" returnLink={['#/system','System overview']}/>}
 {where==='system'&&(!key||key==='audit')&&<Page title={key==='audit'?'Audit history':'System overview'} back={null} >
 {key==='audit'?<TableView id="audit" title="Audit events" headers={[[ 'event','Event'],['actor','Actor'],['time','Time (Stockholm)']]} rows={[...inventoryAudit,{id:'audit1',event:'Resolution recorded · mgr-n01',actor:'Alex Morgan',time:'2026-12-05 15:40'}]}/>:<>
 <section className="system-summary"><h2>Source status</h2><TableView id="sources" title="Advisory feeds" pager={false} headers={[[ 'name','Feed'],['status','Latest attempt'],['last','Last successful sync (Stockholm)']]} rows={[{id:'fortinet',name:'Fortinet current feed',sortValues:{status:'Partial · 1 advisory failed'},status:<span className="status-warning">Partial · 1 advisory failed</span>,last:'2026-12-06 10:10'},{id:'cisco',name:'Cisco incremental feed',status:'Complete',last:'2026-12-06 10:10'}]}/>
 <Accordion><AccordionItem title="Coverage details"><p>Current-feed and historical coverage are tracked separately. Incomplete source evidence can leave assessments unknown.</p></AccordionItem></Accordion></section>
 <section><h2>Notification delivery</h2>
 <TableView id="delivery" title="Delivery history" headers={[[ 'device','Device'],['event','Event'],['status','Delivery'],['time','Time (Stockholm)']]} rows={statusRows} search={deliveryQuery} onSearch={setDeliveryQuery} filterDefinitions={[{key:'status',label:'Delivery',single:true,options:['Pending','Failed','Delivered']}]} expandedLabel={d=>'Diagnostics for '+d.device} expand={()=> <div className="diagnostics"><h3>Diagnostics</h3><Grid fullWidth><Column lg={4} md={2} sm={4}><small>Attempts</small><p>3</p></Column><Column lg={5} md={3} sm={4}><small>Last error</small><p>DestinationTimeout</p></Column><Column lg={5} md={3} sm={4}><small>Delivery ID</small><p>delivery-demo-01</p></Column></Grid></div>}/>
 </section></>}</Page>}
 </main>
 <BatchReview request={reviewRequest} launcher={operationLauncher} onClose={()=>setReviewRequest(null)}/>
 <LifecycleDialog operation={operation} blocked={lifecycleBlock(operation)} launcher={lifecycleLauncher} onClose={()=>setOperation(null)} onConfirm={confirmLifecycle}/>
 <Modal open={!!batch} launcherButtonRef={batchLauncher}
  modalHeading={batch?.ids.length===1?'Change finding status':'Change status for selected devices'}
  primaryButtonText="Save status" secondaryButtonText="Cancel" primaryButtonDisabled={!canSaveDecision}
  hasScrollingContent={(batch?.ids.length||0)>5} onRequestClose={()=>setBatch(null)} onRequestSubmit={saveDecision}>
  {batch&&<div className="evidence-form">
   <p>{batch.advisory} · {quantity(batch.ids.length,'device')}</p>
   <ul>{batch.ids.map(id=>{
    const device=lookup(id);
    return <li key={id}><strong>{device.hostname}</strong> · {device.customer} · {device.site.name}</li>;
   })}</ul>
   {decisionCustomers.size>1&&<InlineNotification lowContrast kind="warning" title="Select devices from one customer" hideCloseButton/>}
   <RadioButtonGroup name="decision" legendText="Status" valueSelected={outcome} onChange={setOutcome} orientation="vertical">
    {decisionStatuses.map(status=><RadioButton key={status} id={'decision-'+status.toLowerCase().replaceAll(' ','-')} value={status} labelText={status}/>)}
   </RadioButtonGroup>
   <TextArea id="reason" labelText="Reason (required)" value={reason} onChange={event=>setReason(event.target.value)} rows={2}/>
  </div>}
 </Modal>
 <Modal open={!!verification} launcherButtonRef={verificationLauncher} modalHeading="Record configuration evidence" primaryButtonText="Save evidence" secondaryButtonText="Cancel" primaryButtonDisabled={!configuration||!reason.trim()} onRequestClose={()=>setVerification(null)} onRequestSubmit={saveExposure}>
 {verification&&<><p>{lookup(verification).hostname} · {lookup(verification).customer}</p><RadioButtonGroup name="vpn" legendText="SSL VPN" valueSelected={configuration} onChange={setConfiguration} orientation="vertical"><RadioButton id="vpn-enabled" value="enabled" labelText="Enabled"/><RadioButton id="vpn-disabled" value="disabled" labelText="Disabled"/></RadioButtonGroup><TextArea id="exposure-evidence" labelText="Evidence and observation time (required)" value={reason} onChange={e=>setReason(e.target.value)} rows={2}/></>}
 </Modal>
 </Theme>
}
createRoot(document.getElementById('root')).render(<App/>);
