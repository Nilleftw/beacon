import React,{useEffect,useMemo,useRef,useState} from 'react';
import {formatRegionalDateTime} from './display-datetime.mjs';
import {api} from './live-api.mjs';
import {Breadcrumb,BreadcrumbItem,Button,Link,Modal,Stack,Tag} from '@carbon/react';
import './inventory-catalog.scss';
import {ExternalLink} from './external-link.jsx';
import {OpenRecordLink,TableView,tableOrder,useCompactLayout} from './data-table.jsx';
import {firmwareReleases,catalogRelease,isFortios,recordedFirmwareIdentity,releaseLabel,canonicalPublicProduct,catalogSoftwareLifecycle} from './firmware-releases.mjs';
import {firmwareLifecycle} from './firmware-lifecycle.mjs';
import {inventoryLifecycleFilter,lifecycleFilterValue,releaseEndOfSupport} from './inventory-lifecycle-filter.mjs';
import {VendorLifecycle,GeneralSoftwareLifecycle} from './cisco-lifecycle.jsx';

export const displayVendor=v=>({palo_alto:'Palo Alto Networks',ubiquiti:'Ubiquiti',juniper:'Juniper',mikrotik:'MikroTik',hpe:'HPE Aruba',netgate:'Netgate',fortinet:'Fortinet',cisco:'Cisco',microsoft:'Microsoft'})[v?.toLowerCase()]??v;
const productLabels=new Map(Object.entries({
 aoscx:'AOS-CX',aoss:'AOS-Switch (AOS-S)',routeros:'RouterOS',pfsensece:'pfSense CE',pfsenseplus:'pfSense Plus',panos:'PAN-OS',unifios:'UniFi OS',unifiaccesspoints:'UniFi Access Points',unifiswitches:'UniFi Switches',unifigateways:'UniFi Gateways',unifinetworkapplication:'UniFi Network Application',unifiosserver:'UniFi OS Server',edgerouter:'EdgeRouter',edgemaxedgerouter:'EdgeRouter',unifiprotectcameras:'UniFi Protect Cameras',unifiprotectapplication:'UniFi Protect Application',junosspace:'Junos Space',junosos:'Junos OS',junososevolved:'Junos OS Evolved','11571':'Windows Server 2019','11572':'Windows Server 2019 Core',
 '11923':'Windows Server 2022','11924':'Windows Server 2022 Core',
 '12436':'Windows Server 2025','12437':'Windows Server 2025 Core',
 fortios:'FortiOS',fortimanager:'FortiManager',fortianalyzer:'FortiAnalyzer',forticlientems:'FortiClient EMS',
 fortiswitch:'FortiSwitchOS',fortiswitchos:'FortiSwitchOS',fortiap:'FortiAP',fortiapw2:'FortiAP-W2',fortiapu:'FortiAP-U',fortiapc:'FortiAP-C',fortiaps:'FortiAP-S',fortimail:'FortiMail',
 fortiauthenticator:'FortiAuthenticator',forticlient:'FortiClient',fortiproxy:'FortiProxy',fortiweb:'FortiWeb',fortiadc:'FortiADC',fortipam:'FortiPAM',fortideceptor:'FortiDeceptor',
 aireos:'Cisco AireOS',ciscoaireos:'Cisco AireOS',ciscowlcaireos:'Cisco AireOS',
 ciscowirelesslancontrollerwlc:'Cisco AireOS',ciscowirelesslancontrollerwlcaireossoftware:'Cisco AireOS',
 ise:'Cisco ISE',ciscoise:'Cisco ISE',identityservicesengine:'Cisco ISE',
 ciscoidentityservicesengine:'Cisco ISE',ciscoidentityservicesenginesoftware:'Cisco ISE',
 ios:'Cisco IOS',ciscoios:'Cisco IOS',iosxe:'Cisco IOS XE',ciscoiosxe:'Cisco IOS XE',
 asa:'Cisco ASA',ciscoasa:'Cisco ASA',ftd:'Cisco FTD',ciscoftd:'Cisco FTD',
 merakimx:'Meraki MX',merakiz:'Meraki Z',merakims:'Meraki MS',merakimr:'Meraki MR',
}));
export const releaseProduct=value=>productLabels.get(String(value??'').toLowerCase().replace(/[ _-]/g,''))??value;
const releaseKey=release=>JSON.stringify([release.vendor,release.product,release.version,release.scope??null]);
export const firmwareReleaseForKey=key=>{
 const release=firmwareReleases.find(r=>releaseKey(r)===key);
 if(release)return release;
 try{
  const parts=JSON.parse(key);
  if(!Array.isArray(parts))return;
  const [kind,vendor,product,version,build]=parts;
  if(![vendor,product,version].every(value=>typeof value==='string'&&value.length>0))return;
  if(kind==='branch'&&parts.length===4)return {vendor,product,branch:version,version,branchOnly:true};
  if(kind==='inventory'&&parts.length===5&&(build===null||typeof build==='string'))
   return {vendor,product,version,build,inventoryOnly:true};
 }catch{}
};
const releaseProductLabel=release=>release.platform?release.product+' ('+release.platform+')':release.product;
export const firmwareReleaseLabel=release=>releaseProductLabel(release)+' '+releaseLabel(release);
export const firmwareScopeLabel=release=>releaseLabel(release)+', '+releaseProductLabel(release)+(release.branchOnly?', branch':release.inventoryOnly?', inventory only':'');

// Both the count and the Devices filter use the same normalized, model-aware
// catalogue identity and exclude retired records. The API still scopes by team.
export function installedFirmwareReleaseKey(asset){
 if(asset.retired_at)return null;
 const release=catalogRelease(displayVendor(asset.vendor),releaseProduct(asset.product),asset.version,asset.model);
 return release?releaseKey(release):null;
}
function installedObservation(asset){
 if(asset.retired_at)return null;
 const vendor=displayVendor(asset.vendor),name=releaseProduct(asset.product);
 const product=isFortios(vendor,name)?'FortiOS':canonicalPublicProduct(vendor,name)??name;
 const identity=recordedFirmwareIdentity(vendor,product,asset.version);
 return identity?{...identity,vendor,product}:null;
}
const inventoryKey=({vendor,product,version,build})=>JSON.stringify(['inventory',vendor,product,version,build??null]);
const installedBranchKey=({vendor,product,branch})=>JSON.stringify(['branch',vendor,product,branch]);
export function matchesInstalledFirmware(asset,key,release=firmwareReleaseForKey(key)){
 if(!release||asset.retired_at)return false;
 if(!release.branchOnly&&!release.inventoryOnly)return installedFirmwareReleaseKey(asset)===key;
 const observation=installedObservation(asset);
 return Boolean(observation&&(release.branchOnly?installedBranchKey(observation)===key:
  !installedFirmwareReleaseKey(asset)&&inventoryKey(observation)===key));
}
const scopeFields=['vendor','product','branch'];
const scopeLabels=['Vendor','Product','Branch'];
const specialBranchesLabel='Show special branches';
const firmwareScopeHref=path=>['#/assets/firmware',...path.map(encodeURIComponent)].join('/');
const byFirmware=(a,b)=>tableOrder.compare(b.version,a.version)
 ||tableOrder.compare(b.build??'',a.build??'')||tableOrder.compare(a.scope??'',b.scope??'');
const scopeMatch=(release,path)=>path.every((value,i)=>release[scopeFields[i]]===value);
const branchKey=({vendor,product,branch})=>JSON.stringify([vendor,product,branch]);
const referenceOnly=release=>release.product==='Cisco FTD';
const releaseOnly=r=>['MikroTik','Netgate'].includes(r.vendor)&&!r.inventoryOnly;
const trackedRelease=release=>!referenceOnly(release)&&!releaseOnly(release)&&release.kind!=='family';

function ModelCompatibility({releases}){
 const sets=new Map();
 for(const release of releases){
  const models=[...new Set(release.models??[])].sort(tableOrder.compare);
  const compatibility=release.model_sources?null:release.compatibility_source??null;
  const key=JSON.stringify([models,compatibility]);
  if(!sets.has(key))sets.set(key,{models,compatibility,releases:[]});
  sets.get(key).releases.push(release);
 }
 return <Stack gap={5}>
  <p>Model lists reflect vendor-documented release compatibility. PAN-OS lists reflect train compatibility. Neither verifies an upgrade path.</p>
  {[...sets].map(([key,{models,compatibility,releases:versions}])=><Stack key={key} gap={3}>
   <p><strong>{versions.map(v=>v.platform?firmwareReleaseLabel(v):releaseLabel(v)).join('; ')}</strong></p>
   <p>{models.length?models.join(', '):versions.every(v=>v.software_only)?'Not applicable (software only)':'Model compatibility not verified'}</p>
   {compatibility&&<ExternalLink href={compatibility} label="Vendor compatibility data">Vendor compatibility data</ExternalLink>}
   {versions.some(v=>v.model_sources)&&<Stack gap={2}>{models.map(model=>{
    const url=versions.find(v=>v.model_sources?.[model])?.model_sources?.[model];
    return url?<div key={model}><ExternalLink href={url} label={model+' vendor downloads'}>{model} vendor downloads</ExternalLink></div>:null;
   })}</Stack>}
  </Stack>)}
 </Stack>;
}

export function FirmwareCatalog({assets,path=[]}){
 const [support,setSupport]=useState({});
 const [details,setDetails]=useState(null);
 const pathKey=JSON.stringify(path);
 const [query,setQuery]=useState('');
 const [filters,setFilters]=useState({});
 const showSpecial=filters.special?.includes(specialBranchesLabel)??false;
 const launcher=useRef(null),catalogFocus=useRef(null),scopeFocus=useRef(null),focusScope=useRef(false),restoreModelFocus=useRef(false);
 useEffect(()=>{
  const controller=new AbortController();
  api('/api/fortinet-lifecycle',{signal:controller.signal})
   .then(data=>{if(!controller.signal.aborted)setSupport(data);})
   .catch(()=>{}); // No evidence available. Keep Fortinet rows unverified.
  return ()=>controller.abort();
 },[]);
 useEffect(()=>{
  if(focusScope.current){
   (scopeFocus.current??catalogFocus.current)?.focus();
   focusScope.current=false;
  }
 },[pathKey]);
 useEffect(()=>{
  if(!details&&restoreModelFocus.current){
   launcher.current?.focus();
   restoreModelFocus.current=false;
  }
 },[details]);
 const closeModels=()=>{
  restoreModelFocus.current=true;
  setDetails(null);
 };
 const compact=useCompactLayout();
 const catalog=firmwareReleases;
 const [counts,branchCounts,inventoryRows,exactObservations]=useMemo(()=>{
  const exact=new Map(),branches=new Map(),inventory=new Map(),observations=new Map();
  for(const asset of assets){
   if(asset.retired_at)continue;
   const key=installedFirmwareReleaseKey(asset);
   if(key){
    exact.set(key,1+(exact.get(key)??0));
    if(!observations.has(key))observations.set(key,new Set());
    observations.get(key).add(asset.version);
   }
   const identity=installedObservation(asset);
   if(!identity)continue;
   const {vendor,product}=identity;
   const scopeId=branchKey(identity);
   branches.set(scopeId,1+(branches.get(scopeId)??0));
   if(key)continue;
   const id=inventoryKey(identity);
   const current=inventory.get(id);
   if(current){
    current.installedCount++;
    current.observations.add(asset.version);
   }else inventory.set(id,{...identity,vendor,product,inventoryOnly:true,id,
    installedCount:1,observations:new Set([asset.version])});
  }
  return [exact,branches,[...inventory.values()],observations];
 },[assets,catalog]);
 const releasesAndInventory=[...catalog,...inventoryRows];
 const visibleReleases=releasesAndInventory.filter(r=>showSpecial||r.kind!=='special');
 const inUse=release=>release.inventoryOnly||(counts.get(releaseKey(release))??0)>0;
 const needle=query.trim().toLowerCase();
 const browsing=!needle;
 const selectedPath=path.length&&releasesAndInventory.some(r=>scopeMatch(r,path))?path:[];
 const scope=browsing?selectedPath:[];
 const hasSpecial=catalog.some(r=>r.kind==='special'&&scopeMatch(r,scope));
 const branch=scope.length===3;
 const groups=browsing&&!branch;
 const branchList=browsing&&scope.length===2;
 const branchLifecycle=([vendor,product,branch],summary=false)=>{
  if(branch==='Unknown')return 'Not verified';
  const timeline=catalogSoftwareLifecycle(vendor,product,branch);
  return timeline?<GeneralSoftwareLifecycle timeline={timeline} summary={summary}/>:<VendorLifecycle vendor={vendor} details={firmwareLifecycle({vendor,product,branch},undefined,support)}/>;
 };
 const releaseLifecycleValue=r=>lifecycleFilterValue(releaseEndOfSupport(r,catalogSoftwareLifecycle(r.vendor,r.product,r.branch),support));
 const branchReleases=branch?visibleReleases.filter(r=>!r.inventoryOnly&&scopeMatch(r,scope)).sort(byFirmware):[];
 const included=visibleReleases.filter(r=>(!browsing||scopeMatch(r,scope))
  &&(browsing||[r.vendor,r.product,r.branch,r.version,releaseLabel(r),r.build,
   r.build&&'build'+r.build,...(r.models??[]),...(r.observations??exactObservations.get(releaseKey(r))??[])].some(value=>String(value??'').toLowerCase().includes(needle))));
 const activateScope=(event,fromSearch=false)=>{
  if(event.button!==0||event.ctrlKey||event.metaKey||event.altKey||event.shiftKey)return;
  focusScope.current=true;
  if(fromSearch){
   setQuery('');
   if(event.currentTarget.hash===location.hash){
    focusScope.current=false;
    requestAnimationFrame(()=>(scopeFocus.current??catalogFocus.current)?.focus());
   }
  }
 };
 const branchHref=r=>firmwareScopeHref(scopeFields.map(key=>r[key]));
 const makeLeaf=r=>{
  const id=r.inventoryOnly?r.id:releaseKey(r),count=r.inventoryOnly?r.installedCount:counts.get(id)??0;
  const installed=!r.inventoryOnly&&!trackedRelease(r)?'Not tracked':
   count?<Link href={'#/assets/by-firmware/'+encodeURIComponent(id)}
   aria-label={count+(count===1?' installed device':' installed devices')+' using '+firmwareReleaseLabel(r)}>{count}</Link>:0;
  const sourceLabel=r.product.startsWith('Meraki ')?'Vendor release data':r.kind==='feature-explorer'?'Feature Explorer':['vendor-download-list','release-history'].includes(r.kind)?'Vendor release data':'Release notes';
  const source=r.inventoryOnly?null:<ExternalLink href={r.source} label={sourceLabel+' for '+firmwareReleaseLabel(r)}>{sourceLabel}</ExternalLink>;
  const availability=r.inventoryOnly?null:releaseOnly(r)?'Model compatibility not verified':r.kind==='family'?'Model compatibility not verified':
   referenceOnly(r)?'Reference only, 7.6 Firepower 1000':r.kind==='special'?'Special branch':r.kind==='release-notes'?(r.vendor==='MikroTik'||r.vendor==='Netgate'?'Release notes; model compatibility not verified':'Release notes; train compatibility only'):null;
  const version=releaseLabel(r);
  const metadata=<>{branch&&r.platform&&<p>{r.platform}</p>}{r.inventoryOnly&&<div><Tag size="sm" type="gray">Inventory only</Tag></div>}{availability&&<p>{availability}</p>}
   {r.vendor==='Netgate'&&r.vendor_eol===true&&<p>Vendor marks release unsupported</p>}{r.published_at&&<p>Published: <time dateTime={r.published_at}>{formatRegionalDateTime(r.published_at)}</time></p>}</>;
  const visibleVersion=compact?<div className="inventory-record">
   <strong>{version}</strong>
   {!branch&&<p>{r.vendor}, {releaseProductLabel(r)}, <Link href={branchHref(r)}
    aria-label={'Browse '+r.product+' '+r.branch+' releases'} onClick={event=>activateScope(event,true)}>{r.branch}</Link></p>}
   {metadata}
   <dl className="record-facts">
    <div><dt>Installed devices</dt><dd>{installed}</dd></div>
   </dl>
   {source}
  </div>:<div>{version}{metadata}</div>;
  return {...r,id,version:visibleVersion,product:releaseProductLabel(r),supportLifecycle:releaseLifecycleValue(r),
   branch:<Link href={branchHref(r)} aria-label={'Browse '+r.product+' '+r.branch+' releases'}
    onClick={event=>activateScope(event,true)}>{r.branch}</Link>,
   sortValues:{version,branch:r.branch,installed:count},installed,source:source??'—'};
 };
 const matches=filters.installed?.includes('In use')?
  included.filter(r=>groups?(branchCounts.get(branchKey(r))??0)>0:inUse(r)):included;
 const grouped=new Map();
 const lifecycleSelected=filters.supportLifecycle??[];
 // A mixed vendor/product remains navigable; its count reflects matching releases.
 const lifecycleMatches=r=>!lifecycleSelected.length||lifecycleSelected.includes(releaseLifecycleValue(r));
 if(groups)for(const release of matches.filter(lifecycleMatches)){
  const name=release[scopeFields[scope.length]];
  if(!grouped.has(name))grouped.set(name,[]);
  grouped.get(name).push(release);
 }
 const rows=groups?[...grouped].sort(([a],[b])=>scope.length===2?(Number(a==='Unknown')-Number(b==='Unknown')||tableOrder.compare(b,a)):tableOrder.compare(a,b))
  .map(([name,releases])=>{
   const next=[...scope,name],count=releases.filter(r=>!r.inventoryOnly).length;
   const branchKeys=new Set(releases.map(branchKey));
   const installedCount=[...branchKeys].reduce((sum,key)=>sum+(branchCounts.get(key)??0),0);
   const installed=branchList&&installedCount?<Link href={'#/assets/by-firmware/'+encodeURIComponent(installedBranchKey({vendor:next[0],product:next[1],branch:next[2]}))}
    aria-label={installedCount+(installedCount===1?' installed device':' installed devices')+' using '+next[1]+' '+next[2]+' branch'}>{installedCount}</Link>:installedCount;
   const drilldown=scope.length===0?'Browse '+name+' products':scope.length===1?
    'Browse '+name+' branches':'Browse '+scope[1]+' '+name+' releases';
   const open=<OpenRecordLink href={firmwareScopeHref(next)} label={drilldown} onClick={activateScope}/>;
   const lifecycle=branchList?branchLifecycle(next,true):null;
   const cell=branchList&&compact?<div className="inventory-record">
    <strong>{name}</strong>
    <dl className="record-facts">
     <div><dt>Firmware releases</dt><dd>{count}</dd></div>
     <div><dt>Installed devices</dt><dd>{installed}</dd></div>
     <div className="model-lifecycle-fact"><dt>Lifecycle</dt><dd>{lifecycle}</dd></div>
    </dl>
   </div>:name;
   return {id:JSON.stringify(next),href:firmwareScopeHref(next),name:cell,releases:count,lifecycle,installed,open,
    supportLifecycle:[...new Set(releases.map(releaseLifecycleValue))],sortValues:{name,installed:installedCount}};
  }):[...included].sort((a,b)=>tableOrder.compare(a.vendor,b.vendor)||tableOrder.compare(a.product,b.product)||byFirmware(a,b)).map(makeLeaf);
 const headers=groups?[
  ['name',scopeLabels[scope.length]],...(branchList?[['lifecycle','Lifecycle',false]]:[]),
  ['releases','Firmware releases'],...(branchList?[['installed','Installed devices']]:[]),['open','Open',false],
 ]:[
  ...(!branch?[['vendor','Vendor'],['product','Product'],['branch','Branch']]:[]),
  ['version','Firmware'],['installed','Installed devices'],['source','Release notes',false],
 ];
 const emptyVendorCatalog=!catalog.length?<Stack className="firmware-catalog-empty" gap={3}>
  <strong>No releases yet from vendor sources</strong>
  <p>Open <Link href="#/assets">Devices</Link> to view or record installed firmware.</p>
 </Stack>:null;
 const visibleBranchReleases=branchReleases.filter(lifecycleMatches);
 const compatibleModels=branch&&visibleBranchReleases.some(r=>!releaseOnly(r)&&r.models?.length>0)?<Button kind="ghost" size="md"
  aria-label={'Supported models for '+scope[1]+' '+scope[2]}
  onClick={event=>{launcher.current=event.currentTarget;setDetails({name:scope[1]+' '+scope[2],releases:visibleBranchReleases});}}>
  Supported models
 </Button>:undefined;
 const hasBranchLifecycle=branch&&scope[2]!=='Unknown';
 const hasInventoryOnly=!groups&&included.some(r=>r.inventoryOnly);
 const hasContext=scope.length>0||!browsing||hasInventoryOnly;
 return <section aria-label="Firmware catalog" className="inventory-catalog" tabIndex={-1} ref={catalogFocus}>
  {emptyVendorCatalog}
  {hasContext&&<Stack gap={3} className="inventory-catalog-context">
   {scope.length>0&&<Breadcrumb aria-label="Firmware catalog hierarchy" noTrailingSlash size="sm">
    {['All vendors',...scope].map((name,index)=><BreadcrumbItem key={index} isCurrentPage={index===scope.length}>
     {index<scope.length?<Link href={firmwareScopeHref(scope.slice(0,index))} onClick={activateScope}>{name}</Link>:
      <span tabIndex={-1} ref={scopeFocus}>{index===3&&name!=='Unknown'?'Branch '+name:name}</span>}
    </BreadcrumbItem>)}
   </Breadcrumb>}
   {!browsing&&<p>Search results across all vendors and branches</p>}
   {hasBranchLifecycle&&<Stack as="section" className="firmware-branch-context" aria-label="Branch lifecycle" gap={3}>
    <h2>Lifecycle</h2>
    {branchLifecycle(scope)}
   </Stack>}
  </Stack>}
  {details&&<Modal open passiveModal modalHeading={'Supported models for '+details.name}
   launcherButtonRef={launcher} hasScrollingContent
   onKeyDownCapture={event=>{if(event.key==='Escape'){event.preventDefault();event.stopPropagation();closeModels();}}}
   modalLabel="Model compatibility" onRequestClose={closeModels}>
   <ModelCompatibility releases={details.releases}/>
  </Modal>}
  {releasesAndInventory.length>0&&<TableView id="firmware-catalog" density={branchList||!groups?"multiline":"standard"} title="Firmware releases" countNote={branchList?<small>Installed device counts include recorded firmware, even when no vendor release is listed.</small>:hasInventoryOnly?<small>Inventory only means the recorded firmware has no exact catalog match. Release notes are not inferred.</small>:undefined} rows={rows} tools={compatibleModels}
   totalCount={groups?new Set(matches.map(r=>r[scopeFields[scope.length]])).size:rows.length}
   countLabels={groups?scope.length===0?['vendor','vendors']:scope.length===1?['product','products']:['branch','branches']:
    included.some(r=>r.inventoryOnly)?['firmware version','firmware versions']:['firmware release','firmware releases']}
   catalog compactColumns={branchList?['name','open']:groups?['name','releases','open']:['version']} compactControls={false}
   searchState={[query,setQuery]} onSearch={setQuery} scrollResetKey={JSON.stringify(scope)} filterPanel
   filterSelection={filters} onFilterSelection={setFilters}
   filterOptionRows={visibleReleases.map(r=>({sortValues:{installed:groups?branchCounts.get(branchKey(r))??0:inUse(r)?1:0}}))}
   filterDefinitions={[
    {key:'installed',label:'Installed devices',single:true,options:['In use'],value:row=>row.sortValues.installed>0?'In use':[]},
    inventoryLifecycleFilter,
    // This option broadens the rows upstream; it must not exclude standard releases.
    ...(hasSpecial||showSpecial?[{key:'special',label:'Release scope',options:[specialBranchesLabel],value:()=>specialBranchesLabel}]:[]),
   ]}
   emptyMessage="No firmware releases match this view." headers={headers}/>}
 </section>;
}
export function downloadTableCSV(filename,rows,columns,context=[]){
 const escape=value=>{
  let text=String(value??'');
  if(/^[\t\r\n\ufeff]/.test(text)||/^[\ufeff \t\r\n]*[=+@-]/.test(text))text="'"+text;
  return '"'+text.replaceAll('"','""')+'"';
 };
 const lines=[[...context.map(([label])=>label),...columns.map(([,label])=>label)],...rows.map(row=>[...context.map(([,value])=>value),...columns.map(([key])=>row.sortValues?.[key]??row[key])])];
 const url=URL.createObjectURL(new Blob([lines.map(line=>line.map(escape).join(',')).join('\r\n')+'\r\n'],{type:'text/csv;charset=utf-8'}));
 const link=document.createElement('a');
 link.href=url;link.download='Beacon-'+filename.replace(/[^A-Za-z0-9._-]/g,'_')+'.csv';
 document.body.append(link);link.click();link.remove();setTimeout(()=>URL.revokeObjectURL(url),30_000);
}
