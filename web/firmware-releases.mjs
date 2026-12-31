const releaseBranch=version=>/^\d+\.\d+/.exec(version)?.[0]??version;
const fortinetVersion=/^v?(\d+\.\d+\.\d+)(?:\.(\d+)(?:\.[A-Z])?|\.?[A-Z]?-build(\d+)(?:-(\d{6}))?)?$/i;
const normal=value=>String(value??'').trim().toLowerCase().replace(/[-_ ]+/g,'');
const oneOf=(value,choices)=>choices.includes(normal(value));
export const observationScopes={
 ap231f:{vendor:'Fortinet',product:'FortiAP',platform:'231F',
  family:p=>oneOf(p,['fortiap','fortiap231f','fap231f']),
  model:(m,p)=>oneOf(m||p,['fap231f','fortiap231f','231f'])},
 switch248e:{vendor:'Fortinet',product:'FortiSwitchOS',platform:'248E-FPOE',
  family:p=>oneOf(p,['fortiswitch','fortiswitchos','fortiswitch248efpoe','fs248efpoe']),
  model:(m,p)=>oneOf(m||p,['fs248efpoe','fortiswitch248efpoe','248efpoe'])},
 catalyst9200l:{vendor:'Cisco',product:'Cisco IOS XE',platform:'Catalyst 9200L',
  family:p=>oneOf(p,['iosxe','ciscoiosxe']),model:m=>/^C9200L(?:-[A-Z0-9]+)+$/i.test(m??'')},
 catalyst9120:{vendor:'Cisco',product:'Cisco Catalyst AP',platform:'9120AXI',
  family:p=>oneOf(p,['iosxe','ciscoiosxe','ciscocatalystap']),
  model:m=>/^C9120AXI(?:-[A-Z0-9]+)*$/i.test(m??'')},
};
observationScopes.asr1001x={vendor:'Cisco',product:'Cisco IOS XE',platform:'ASR1001-X',
 family:p=>oneOf(p,['iosxe','ciscoiosxe']),model:m=>normal(m)==='asr1001x'};
// Only synchronized releases may appear in inventory or selection controls.
export let firmwareReleases=[];
let fortiosRows=[],productRows=[],vendorRows=[];
export let panModels={},panTrains={},panReleases=[],catalogProducts=[];
const newVendorNames={ubiquiti:'Ubiquiti',juniper:'Juniper',mikrotik:'MikroTik',netgate:'Netgate',hpe:'HPE Aruba'};
let networkAliases={},networkModelAliases={},netgateModelIdentities=[],softwareLifecycleRows=[];
export const canonicalPublicProduct=(vendor,product)=>{
 const label=String(product??'').trim().toLowerCase();
 const candidate=networkAliases[normal(vendor)]?.[label]??product;
 return catalogProducts.find(item=>normal(item.vendor)===normal(vendor)&&normal(item.product)===normal(candidate))?.product;
};
export const isPublicNetworkProduct=(vendor,product)=>Boolean(canonicalPublicProduct(vendor,product));
const safeBranch=value=>/^([0-9]+\.[0-9]+)/.exec(value)?.[1]??value;
const publicProducts=new Map([
 ['fortiswitchos',{name:'FortiSwitchOS',prefix:'FS'}],
 ['fortiswitch',{name:'FortiSwitchOS',prefix:'FS'}],
 ['fortiap',{name:'FortiAP',prefix:'FAP'}],
 ['fortiapw2',{name:'FortiAP-W2',prefix:'FAP'}],
 ['fortimanager',{name:'FortiManager',prefix:'FMG'}],
 ['fortianalyzer',{name:'FortiAnalyzer',prefix:'FAZ'}],
 ['forticlientems',{name:'FortiClient EMS'}],
 ['fortiauthenticator',{name:'FortiAuthenticator',prefix:'FAC'}],
 ['fortimail',{name:'FortiMail',prefix:'FML',sourceModels:true}],
 ['fortiproxy',{name:'FortiProxy',prefix:'FPX',sourceModels:true}],
 ['fortiweb',{name:'FortiWeb',prefix:'FWB',sourceModels:true}],
 ['fortiadc',{name:'FortiADC',prefix:'FAD',sourceModels:true}],
 ['fortipam',{name:'FortiPAM',prefix:'FPA',sourceModels:true}],
 ['fortideceptor',{name:'FortiDeceptor',prefix:'FDC',sourceModels:true,exactModel:true}],
 ['ciscoasa',{name:'Cisco ASA',vendor:'Cisco'}],
 ['ciscoftd',{name:'Cisco FTD',vendor:'Cisco'}],
 ['ciscoise',{name:'Cisco ISE',vendor:'Cisco'}],
 ['ciscoiosxe',{name:'Cisco IOS XE',vendor:'Cisco'}],
 ['ciscoios',{name:'Cisco IOS',vendor:'Cisco'}],
 ['merakimx',{name:'Meraki MX',vendor:'Cisco'}],
 ['merakiz',{name:'Meraki Z',vendor:'Cisco'}],
 ['merakimr',{name:'Meraki MR',vendor:'Cisco'}],
 ['merakims',{name:'Meraki MS',vendor:'Cisco'}],
]);
const publish=()=>{firmwareReleases=[...fortiosRows,...productRows,...vendorRows];};
export function loadProductReleases(items){
 if(!Array.isArray(items))return;
 productRows=items.filter(({product,platform,version,build,models,kind})=>publicProducts.has(normal(product))&&
  (!isMeraki('Cisco',product)||(build===''&&merakiVersion(product,version)&&Array.isArray(models)&&
   (kind==='family'?models.length===0:kind==='standard'&&models.length>0)))&&
  (normal(product)!=='ciscoiosxe'||((['Catalyst 9200','Catalyst 9300','Catalyst 9800'].includes(platform)||
   (platform==='Catalyst 9500'&&['17.15','17.18'].includes(releaseBranch(version))))&&
   iosxeVersion(version)===version&&build===''&&Array.isArray(models)&&models.length>0)))
  .filter(({product,version,platform,build,models})=>normal(product)!=='ciscoios'||(classicIosCatalogRow(platform,version,models)&&build===''))
  .map(({product,version,build,models,source,kind,published_at,compatibility_source,platform})=>({
   vendor:publicProducts.get(normal(product))?.vendor??'Fortinet',product,version,build,models,source,kind,branch:normal(product)==='ciscoios'?classicIosBranch(version):releaseBranch(version),
   scope:kind+'-'+build+(platform?'-'+platform:''),published_at,compatibility_source,platform,
  }));
 publish();
}
export function loadVendorCatalogs(items){
 if(!Array.isArray(items))return;
 const pan=items.find(item=>item.vendor==='palo_alto')?.payload;
 panModels=Object.fromEntries((pan?.models??[]).map(model=>[model.name,model]));
 panTrains=Object.fromEntries(Object.entries(panModels).map(([name,model])=>[name,Object.keys(model.trains??{})]));
 panReleases=(pan?.releases??[]).map(row=>row.version);
 vendorRows=(pan?.releases??[]).map(row=>({...row,vendor:'Palo Alto Networks',product:'PAN-OS',branch:releaseBranch(row.version),scope:'PAN-OS-release-notes'}));
 const scopes=new Map();
 networkAliases={};networkModelAliases={};netgateModelIdentities=[];softwareLifecycleRows=[];
 for(const item of items){
  const timelineVendor=item.vendor==='palo_alto'?'Palo Alto Networks':newVendorNames[item.vendor];
  if(timelineVendor)for(const row of item.payload?.software_lifecycle??[]){
   if(row.scope==='general'&&typeof row.product==='string'&&typeof row.branch==='string'&&typeof row.source==='string'&&row.source.startsWith('https://'))softwareLifecycleRows.push({...row,vendor:timelineVendor});
  }
  const vendor=newVendorNames[item.vendor];
  if(!vendor||!item.payload)continue;
  networkAliases[normal(vendor)]=item.payload.product_aliases??{};
  networkModelAliases[normal(vendor)]=item.payload.model_aliases??{};
  if(item.vendor==='netgate')netgateModelIdentities=(item.payload.models??[]).filter(model=>normal(model.product)==='pfsenseplus'&&typeof model.name==='string'&&model.name.trim()).map(model=>model.name);
  for(const entry of [...(item.payload.models??[]),...(item.payload.releases??[])]){
   if(typeof entry.product!=='string')continue;
   scopes.set(vendor+'|'+entry.product,{vendor,product:entry.product,key:item.vendor});
  }
  for(const row of item.payload.releases??[]){
   if(typeof row.version!=='string'||typeof row.product!=='string'||!Array.isArray(row.models))continue;
   vendorRows.push({...row,vendor,branch:safeBranch(row.version),scope:row.product+'-'+row.kind});
  }
 }
 catalogProducts=[...scopes.values()];
 publish();
}
// General vendor branch timelines are separate from device-specific support.
export function catalogSoftwareLifecycle(vendor,product,branch){
 const matches=softwareLifecycleRows.filter(row=>normal(row.vendor)===normal(vendor)&&normal(row.product)===normal(product)&&row.branch===branch);
 return matches.length===1?matches[0]:null;
}
export const isPanOS=(vendor,product)=>['paloalto','paloaltonetworks'].includes(normal(vendor))&&normal(product)==='panos';
const panKey=value=>/^([0-9]{1,2})\.([0-9]{1,2})\.([0-9]{1,3})(?:-h([0-9]{1,4}))?$/.exec(String(value??''));
export function panCompatibility(model,version){
 const row=panModels[String(model??'').trim().toUpperCase()],key=panKey(version);
 if(!row||!key||row.compatibility_known===false)return null;
 const train=key[1]+'.'+key[2],trains=row.trains??{};
 if(!Object.hasOwn(trains,train))return false;
 const minimum=trains[train],floor=panKey(minimum);
 if(!minimum)return true;
 if(!floor)return null;
 return Number(key[3])>Number(floor[3])||(Number(key[3])===Number(floor[3])&&Number(key[4]??0)>=Number(floor[4]??0));
}
export function loadFortios(items){
 if(!Array.isArray(items))return;
 fortiosRows=items.map(({version,build,models,source,kind})=>({
  vendor:'Fortinet',product:'FortiOS',version,build,models,source,kind,branch:releaseBranch(version),
  scope:kind+'-'+build,
 }));
 publish();
}
const gateSku=model=>{
 const value=String(model??'').trim().toUpperCase().replace(/^FORTIGATE[ -]+/,'FG-');
 return /^\d[A-Z0-9-]*$/.test(value)?'FG-'+value:value;
};
export const isFortios=(vendor,product)=>normal(vendor)==='fortinet'&&
 (oneOf(product,['fortios','fortigate'])||/^FortiGate[ -]+\d[A-Z0-9-]*$/i.test(product));
export const isClassicIos=(vendor,product)=>normal(vendor)==='cisco'&&oneOf(product,['ios','ciscoios']);
const classicIosVersion=value=>/^[0-9]+\.[0-9]+\([0-9]+[a-z]?\)[A-Z]+[0-9]*(?:[a-z][0-9]*)?$/.test(String(value??''))?value:null;
const classicIosBranch=value=>/^[0-9]+\.[0-9]+\([0-9]+[a-z]?\)[A-Z]+/.exec(value)?.[0]??value;
const classicIosCatalogRow=(platform,version,models)=>{
 const scope={
  'Catalyst 2960-X':[/^15\.2\((2|4|6|7)\)E(?:[0-9]{1,3}[a-z]?)?$/, /^WS-C2960X-[A-Z0-9]+-[A-Z]+$/],
  'Catalyst 2960-XR':[/^15\.2\((2|4|6|7)\)E(?:[0-9]{1,3}[a-z]?)?$/, /^WS-C2960XR-[A-Z0-9]+-[A-Z]+$/],
  'Catalyst 2960-S':[/^15\.2\(2\)E(?:[0-9]{1,3}[a-z]?)?$/, /^WS-C2960S-[A-Z0-9]+-[LS]$/],
  'Catalyst 3560-X':[/^15\.2\(4\)E(?:[0-9]{1,3}[a-z]?)?$/, /^WS-C3560X-[A-Z0-9]+-[LSE]$/],
  'Catalyst 3750-X':[/^15\.2\(4\)E(?:[0-9]{1,3}[a-z]?)?$/, /^WS-C3750X-[A-Z0-9]+-[LSE]$/],
 }[platform];
 return scope&&scope[0].test(version)&&Array.isArray(models)&&models.length>0&&models.every(model=>scope[1].test(model));
};
export const isIosXe=(vendor,product)=>normal(vendor)==='cisco'&&oneOf(product,['iosxe','ciscoiosxe']);
const iosxeVersion=value=>{
 const m=/^(\d{1,2})\.(\d{1,2})\.(\d{1,3})([a-z]?)$/i.exec(String(value??'').trim());
 return m?m.slice(1,4).map(n=>Number(n)).join('.')+m[4].toLowerCase():null;
};
export const isMeraki=(vendor,product)=>normal(vendor)==='cisco'&&oneOf(product,['merakimx','merakiz','merakimr','merakims']);
const merakiVersion=(product,value)=>{
 const exact=normal(product)==='merakimr'?/^(?:0|[1-9]\d{0,3})(?:\.(?:0|[1-9]\d{0,3})){2,3}$/:normal(product)==='merakims'?/^(?:0|[1-9]\d{0,3})(?:\.(?:0|[1-9]\d{0,3})){1,2}$/:/^(?:0|[1-9]\d{0,3})(?:\.(?:0|[1-9]\d{0,3})){2}$/;
 return typeof value==='string'&&exact.test(value);
};
const isAsa=(vendor,product)=>normal(vendor)==='cisco'&&oneOf(product,['asa','ciscoasa']);
const isIse=(vendor,product)=>normal(vendor)==='cisco'&&oneOf(product,['ise','ciscoise','identityservicesengine','ciscoidentityservicesengine','ciscoidentityservicesenginesoftware']);
const asaSku=model=>{
 const compact=String(model??'').trim().toUpperCase().replace(/^CISCO /,'').replace(/\s+/g,'');
 if(['ASAV','ASAVIRTUAL'].includes(compact))return 'ASAV';
 const firepower=/^(?:FPR-?|FIREPOWER)([0-9]{4}E?)(?:-(?:ASA-)?K9)?$/.exec(compact);
 if(firepower)return 'FPR'+firepower[1];
 if(/^5[0-9]{3}(?:[HW]?-X)?$/.test(compact))return 'ASA'+compact;
 return compact;
};
const canonicalAsa=value=>{
 const v=String(value??'').trim();
 const m=/^(9\.\d{1,2})\((\d{1,3})(?:\.(\d{1,5}))?\)(\d{0,5})$/.exec(v);
 return m&&!(m[3]&&m[4])?[m[1],m[2],m[3]||m[4]].filter(Boolean).join('.'):v;
};
const isEdgeRouter=(vendor,product)=>normal(vendor)==='ubiquiti'&&oneOf(product,['edgerouter','edgemaxedgerouter']);
const isProtectCamera=(vendor,product)=>normal(vendor)==='ubiquiti'&&normal(product)==='unifiprotectcameras';
const ubiquitiModelRelease=(vendor,product,rawVersion)=>{
 const raw=String(rawVersion??'').trim();
 const edge=isEdgeRouter(vendor,product);
 if(!edge&&!isProtectCamera(vendor,product))return null;
 const matcher=edge?/^v?((?:0|[1-9]\d{0,5})(?:\.(?:0|[1-9]\d{0,5})){2}(?:-hotfix\.[1-9]\d{0,3})?)$/:
  /^v?((?:0|[1-9]\d{0,5})(?:\.(?:0|[1-9]\d{0,5})){2})$/;
 return matcher.exec(raw)?.[1]??null;
};
// Inventory evidence never supplies a compatible model, official release notes,
// or a new firmware-picker choice.
export function recordedFirmwareIdentity(vendor,product,rawVersion){
 const value=String(rawVersion??'').trim();
 const unknown={version:'Unknown',branch:'Unknown'};
 if(isPanOS(vendor,product))return panKey(value)?{version:value,branch:releaseBranch(value)}:unknown;
 if(isEdgeRouter(vendor,product)||isProtectCamera(vendor,product)){
  const version=ubiquitiModelRelease(vendor,product,value);
  return version?{version,branch:safeBranch(version)}:unknown;
 }
 if(['ubiquiti','juniper'].includes(normal(vendor))&&value){
  const valid=normal(vendor)==='juniper'?/^\d{1,2}\.\d(?:R\d+(?:-S\d+(?:\.\d+)?)?(?:\.\d+)?|[FX]\d+(?:(?:-[SD]|R)\d+(?:\.\d+)?)?)?(?:-EVO)?$/.test(value):/^\d+\.\d+\.\d+$/.test(value);
  return valid?{version:value,branch:safeBranch(value)}:unknown;
 }
 if(['mikrotik','netgate','hpe','hpearuba'].includes(normal(vendor))){
  const valid=normal(vendor)==='mikrotik'?/^[1-9]\d{0,2}\.(?:0|[1-9]\d{0,3})(?:\.(?:0|[1-9]\d{0,3}))?$/.test(value):
   normal(vendor)==='netgate'?/^\d+\.\d+(?:\.\d+){0,2}$/.test(value):
   oneOf(product,['aoss','aosswitch','aosswitch(aoss)','arubaosswitch','hpenetworkingaosswitch(aoss)'])?
    /^(?:16\.\d{2}\.\d{4}|(?:KB|WC|YA|YB|YC)\.16\.11\.\d{4})$/.test(value):
    oneOf(product,['aoscx','arubaoscx','hpenetworkingaoscx','hpearubanetworkingaoscx'])&&
    /^(?:(?:ML|FL|GL|LL)\.)?10\.\d{2}\.\d{4}$/.test(value);
  return valid?{version:value,branch:safeBranch(value.replace(/^(?:ML|FL|GL|LL|KB|WC|YA|YB|YC)\./,''))}:unknown;
 }
 if(normal(vendor)==='cisco'&&oneOf(product,['asa','ciscoasa','ftd','ciscoftd'])){
  const release=isAsa(vendor,product)?canonicalAsa(value):value;
  return /^\d+(?:\.\d+){2,3}$/.test(release)?
   {version:release,branch:releaseBranch(release)}:unknown;
 }
 if(isClassicIos(vendor,product)){const release=classicIosVersion(value);return release?{version:release,branch:classicIosBranch(release)}:unknown;}
 if(isIosXe(vendor,product)){const release=iosxeVersion(value);return release?{version:release,branch:releaseBranch(release)}:unknown;}
 if(isIse(vendor,product)){
  // Group only equivalent explicit patch spellings; never infer a cumulative
  // patch from a 4-part build or from an unknown/suffixed observation.
  const patch=/^(\d+\.\d+)(?:\.0)?(?: ?P| Patch )([1-9][0-9]?)$/i.exec(value);
  if(patch)return {version:patch[1]+' patch '+patch[2],branch:patch[1]};
  const release=/^(\d+\.\d+)(?:\.\d+\.\d+)?$/.exec(value);
  return release?{version:value,branch:release[1]}:unknown;
 }
 if(isMeraki(vendor,product)){
  return merakiVersion(product,value)?{version:value,branch:releaseBranch(value)}:unknown;
 }
 const family=publicProducts.get(normal(product));
 if(normal(vendor)==='fortinet'&&(isFortios(vendor,product)||family&&!family.vendor)){
  const release=fortinetVersion.exec(value);
  if(!release)return unknown;
  const branch=releaseBranch(release[1]);
  // Preserve special suffixes and date tags; only merge plain build notation.
  if(/^v?\d+\.\d+\.\d+(?:-build\d+|\.\d+)?$/i.test(value))
   return {version:release[1],build:release[2]??release[3],branch};
  return {version:value.replace(/^v(?=\d)/i,''),branch};
 }
 return null;
}
export function recordedFirmwareBranch(vendor,product,rawVersion){
 const branch=recordedFirmwareIdentity(vendor,product,rawVersion)?.branch;
 return branch&&branch!=='Unknown'?branch:null;
}
const observation=row=>row.build?'v'+row.version+'-build'+row.build:row.version;
const withBuild=(version,build)=>build?version+' build '+build:version;
export const releaseLabel=row=>withBuild(row.version,row.build);

const order=new Intl.Collator('en',{numeric:true});
export function releasesForProduct(vendor,product,model){
 if(isPanOS(vendor,product))return vendorRows.filter(row=>row.vendor==='Palo Alto Networks'&&row.models.includes(String(model??'').trim().toUpperCase()));
 const publicProduct=canonicalPublicProduct(vendor,product);
 if(publicProduct){
  // Public model identities and software release notes are not compatibility.
  if(['mikrotik','netgate'].includes(normal(vendor)))return [];
  const exact=networkModelAliases[normal(vendor)]?.[String(product??'').trim().toLowerCase()];
  if(exact&&model&&exact.toLowerCase()!==String(model).trim().toLowerCase())return [];
  return vendorRows.filter(row=>normal(row.vendor)===normal(vendor)&&row.product===publicProduct&&
   (row.software_only||row.models.some(name=>String(name).toLowerCase()===String(model||exact||'').trim().toLowerCase())));
 }

 if(isFortios(vendor,product)){
  const embedded=oneOf(product,['fortios','fortigate'])?'':gateSku(product);
  const sku=gateSku(model)||embedded;
  return fortiosRows.filter(r=>(!embedded||embedded===sku)&&r.models.includes(sku));
 }
 if(isClassicIos(vendor,product))return productRows.filter(r=>r.product==='Cisco IOS'&&
  r.models.includes(String(model??'').trim().toUpperCase()));
 if(isIosXe(vendor,product))return productRows.filter(r=>r.product==='Cisco IOS XE'&&
  r.models.some(name=>String(name).toUpperCase()===String(model??'').trim().toUpperCase()));
 if(isAsa(vendor,product))return productRows.filter(r=>r.product==='Cisco ASA'&&r.models.includes(asaSku(model)));
 if(isMeraki(vendor,product))return productRows.filter(r=>normal(r.product)===normal(product)&&
  r.kind==='standard'&&r.models.some(name=>String(name).toUpperCase()===String(model??'').trim().toUpperCase()));

 if(normal(vendor)!=='fortinet')return [];
 const family=publicProducts.get(normal(product));
 if(!family?.prefix||!model)return [];
 const recordedModel=String(model).trim().toUpperCase();
 if(family.exactModel&&!/^(?:FDC|FDR)-[A-Z0-9]+(?:-[A-Z0-9]+)*$/.test(recordedModel))return [];
 const sku=recordedModel.replaceAll('_','-').replace(new RegExp('^'+family.name+'[ -]+','i'),family.prefix+'-')
  .replace(/^FORTISWITCH[ -]+/i,'FS-').replace(/^FORTIAP[ -]+/i,'FAP-');
 const normalized=/^\d[A-Z0-9-]*$/.test(sku)||(family.prefix==='FAC'&&sku==='VM')?family.prefix+'-'+sku:sku;
 return productRows.filter(r=>r.product===family.name&&(!family.sourceModels||r.kind==='standard')&&r.models.includes(normalized));
}
export function versionsForProduct(vendor,product,model){
 return [...new Set(releasesForProduct(vendor,product,model).map(observation))].sort((a,b)=>order.compare(b,a));
}
// Observation choices when no model is recorded; these do not establish compatibility.
export function fortiosVersionsWithoutModel(){
 return [...new Set(fortiosRows.map(observation))]
  .sort((a,b)=>order.compare(b,a));
}
export function catalogModelsForProduct(vendor,product){
 const family=publicProducts.get(normal(product));
 if(normal(vendor)==='fortinet'&&family?.sourceModels){
  // Public model suggestions are observations from exact release catalogs,
  // separate from editable, registered inventory model identities.
  return [...new Set(productRows.filter(r=>r.product===family.name&&r.kind==='standard').flatMap(r=>r.models??[])
   .filter(name=>typeof name==='string'&&name.trim()))].sort(order.compare);
 }
 if(isMeraki(vendor,product))return [...new Set(productRows.filter(r=>normal(r.product)===normal(product)&&r.kind==='standard').flatMap(r=>r.models??[]))].sort(order.compare);
 if(normal(vendor)==='netgate')return normal(product)==='pfsenseplus'?[...new Set(netgateModelIdentities)].sort(order.compare):[];
 if(!isIosXe(vendor,product)&&!isClassicIos(vendor,product))return [];
 return [...new Set(productRows.filter(r=>r.product===(isClassicIos(vendor,product)?'Cisco IOS':'Cisco IOS XE')).flatMap(r=>r.models))].sort(order.compare);
}
export function deviceFirmwareVersions(vendor,product,model){
 if(isMeraki(vendor,product))return [...new Set(productRows.filter(r=>normal(r.product)===normal(product)).map(observation))].sort((a,b)=>order.compare(b,a));
 const family=canonicalPublicProduct(vendor,product);
 if(family&&['mikrotik','netgate'].includes(normal(vendor))){
  return vendorRows.filter(row=>normal(row.vendor)===normal(vendor)&&row.product===family)
   .map(observation).sort((a,b)=>order.compare(b,a));
 }
 return versionsForProduct(vendor,product,model);
}

export function catalogRelease(vendor,product,rawVersion,model){
 if(isPanOS(vendor,product)||isPublicNetworkProduct(vendor,product)){
  const version=isEdgeRouter(vendor,product)||isProtectCamera(vendor,product)?
   ubiquitiModelRelease(vendor,product,rawVersion):String(rawVersion??'').trim();
  return releasesForProduct(vendor,product,model).find(row=>row.version===version)??null;
 }

 if(isClassicIos(vendor,product)||isIosXe(vendor,product)){
  const version=isClassicIos(vendor,product)?classicIosVersion(rawVersion):iosxeVersion(rawVersion);
  const matches=releasesForProduct(vendor,product,model).filter(r=>r.version===version);
  return matches.length===1?matches[0]:null;
 }
 if(isMeraki(vendor,product)){
  const version=String(rawVersion??'').trim();
  return releasesForProduct(vendor,product,model).find(r=>r.version===version)??null;
 }
 if(isAsa(vendor,product)){
  const version=canonicalAsa(rawVersion);
  return releasesForProduct(vendor,product,model).find(r=>r.version===version)??null;
 }
 const raw=String(rawVersion??'').trim();
 if(normal(vendor)==='fortinet'&&publicProducts.get(normal(product))?.sourceModels&&!/^v?\d{1,2}\.\d{1,2}\.\d{1,3}(?:-build|\.)\d{3,4}$/.test(raw))return null;
 const shape=fortinetVersion.exec(raw);
 if(!shape||shape[4])return null;
 const build=shape[2]??shape[3];
 if(!build)return null;
 return releasesForProduct(vendor,product,model).find(r=>r.version===shape[1]&&r.build===build)??null;
}

// Preserve the exact historical boundaries for installed lifecycle badges and
// ASR image labels. These rules cannot supply releases, choices or assessment data.
const observedVersions={
 FortiAnalyzer:/^7\.4\.(7|10|11)$/,
 'FortiClient EMS':/^7\.4\.[013-9]$/,
 FortiManager:/^7\.4\.[089]$/,
 ap231f:/^7\.(0\.7|4\.6|6\.5)$/,
 switch248e:/^7\.(0\.0|4\.9|6\.6)$/,
 catalyst9200l:/^17\.(3\.[45]|12\.8|15\.6|18\.[45])$/,
 catalyst9120:/^17\.(6\.4\.56|12\.8\.4|15\.6\.12|18\.5\.24)$/,
 asr1001x:/^16\.6\.4$/,
};
export function installedFirmware(vendor,product,rawVersion,model){
 const verified=catalogRelease(vendor,product,rawVersion,model);
 if(verified||isFortios(vendor,product))return verified;
 if(isIse(vendor,product)){
  const identity=recordedFirmwareIdentity(vendor,product,rawVersion);
  return identity&&identity.branch!=='Unknown'?{...identity,vendor:'Cisco',product:'Cisco ISE'}:null;
 }
 const raw=String(rawVersion??'').trim();
 const key=Object.keys(observedVersions).find(name=>{
  const scope=observationScopes[name];
  return scope?normal(vendor)===normal(scope.vendor)&&scope.family(product)&&scope.model(model,product):
   normal(vendor)==='fortinet'&&normal(product)===normal(name);
 });
 if(!key)return null;
 let version=raw;
 if(normal(vendor)==='fortinet'){
  const shape=fortinetVersion.exec(raw);
  if(!shape||(shape[4]&&key!=='switch248e'))return null;
  version=shape[1];
 }else{
  const parts=key==='catalyst9200l'?/^(\d+)\.(\d+)\.(\d+)$/.exec(raw):
   key==='asr1001x'?/^asr1001x-universalk9\.(\d+)\.(\d+)\.(\d+)\.SPA\.bin$/i.exec(raw):null;
  if(parts)version=parts.slice(1).map(Number).join('.');
 }
 if(!observedVersions[key].test(version))return null;
 return {vendor:observationScopes[key]?.vendor??'Fortinet',product:observationScopes[key]?.product??key,version,branch:releaseBranch(version)};
}

// Short labels do not establish applicability and must never be written back
// in place of a raw observation merely because it was displayed.
export function firmwareLabel(vendor,product,rawVersion,model){
 const raw=String(rawVersion??'').trim();
 if(!raw||/^(?:unknown|not specified|n\/a|—)$/i.test(raw))return 'Unknown';
 if(isFortios(vendor,product)){
  const match=fortinetVersion.exec(raw);
  if(!match)return raw;
  const build=match[2]??match[3];
  return withBuild(match[1],build);
 }
 if(isIse(vendor,product)){
  return raw;
 }
 if(isEdgeRouter(vendor,product)||isProtectCamera(vendor,product))return ubiquitiModelRelease(vendor,product,raw)||raw;
 if(isAsa(vendor,product)){
  const normalized=canonicalAsa(raw);
  if(/^9\.\d{1,2}\.\d{1,3}(?:\.\d{1,5})?$/.test(normalized))return normalized;
 }
 if(normal(model)==='asr1001x'){
  const image=installedFirmware(vendor,product,raw,model);
  if(image)return image.version;
 }
 if(normal(vendor)==='fortinet'){
  const shape=fortinetVersion.exec(raw);
  if(shape){
   const build=shape[2]??shape[3];
   return withBuild(shape[1],publicProducts.has(normal(product))?build:null);
  }
 }
 if(normal(vendor)==='cisco'&&oneOf(product,['iosxe','ciscoiosxe'])){
  const xe=/^(\d+)\.(\d+)\.(\d+)([a-z][0-9]*)?$/i.exec(raw);
  if(xe)return xe.slice(1,4).map(n=>n.replace(/^0+(?=\d)/,'')).join('.')+(xe[4]??'');
 }
 // Preserve Cisco IOS train names, ASA interim numbers and AP image revisions:
 // they are part of the version, not additional build text.
 if(/^v?\d+(?:\.\d+)+(?:\(\d+[a-z]?\)[a-z0-9]*|[a-z][a-z0-9]*)?$/i.test(raw))
  return raw.replace(/^v(?=\d)/i,'');
 if(isPanOS(vendor,product)||['ubiquiti','juniper','mikrotik','netgate','hpe','hpearuba'].includes(normal(vendor)))return raw;
 return 'Unrecognized';
}

// An advisory table may omit a verified standard Fortinet build. The raw
// observation and full display label still drive evidence, filters and exports.
export function advisoryFirmwareLabel(vendor,product,rawVersion,model){
 const full=firmwareLabel(vendor,product,rawVersion,model);
 if(full==='Unknown'||normal(vendor)!=='fortinet')return full;
 const raw=String(rawVersion??'').trim();
 const plain=/^v?(\d+\.\d+\.\d+)(?:-build(\d+)|\.(\d+))?$/i.exec(raw);
 // FortiOS reports its GA mature/feature channel in installed observations.
 // Only compact these tagged values with an exact model/build standard match.
 const channel=isFortios(vendor,product)?/^v?(\d+\.\d+\.\d+)\.?[FM]-build(\d+)$/i.exec(raw):null;
 const value=plain??channel;
 if(!value)return raw;
 const build=value[2]??value[3];
 if(!build)return value[1];
 const candidates=releasesForProduct(vendor,product,model).filter(r=>r.version===value[1]&&r.build===build);
 return candidates.length&&candidates.every(r=>r.kind==='standard')?value[1]:channel?raw:withBuild(value[1],build);
}

export function recordedFirmwareOptions(current,releases,label){
 // The selected item stays the exact recorded string, with no second option
 // that would save the same displayed version while discarding its build.
 return [...new Set([current,...releases.filter(release=>label(release)!==label(current))])].filter(Boolean);
}
