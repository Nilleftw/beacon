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
const newVendorNames={ubiquiti:'Ubiquiti',juniper:'Juniper'};
let networkAliases={},networkModelAliases={};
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
 ['ciscoasa',{name:'Cisco ASA',vendor:'Cisco'}],
 ['ciscoftd',{name:'Cisco FTD',vendor:'Cisco'}],
 ['ciscoise',{name:'Cisco ISE',vendor:'Cisco'}],
]);
const publish=()=>{firmwareReleases=[...fortiosRows,...productRows,...vendorRows];};
export function loadProductReleases(items){
 if(!Array.isArray(items))return;
 productRows=items.filter(({product})=>publicProducts.has(normal(product)))
  .map(({product,version,build,models,source,kind,published_at,compatibility_source})=>({
   vendor:publicProducts.get(normal(product))?.vendor??'Fortinet',product,version,build,models,source,kind,branch:releaseBranch(version),
   scope:kind+'-'+build,published_at,compatibility_source,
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
 networkAliases={};networkModelAliases={};
 for(const item of items){
  const vendor=newVendorNames[item.vendor];
  if(!vendor||!item.payload)continue;
  networkAliases[normal(vendor)]=item.payload.product_aliases??{};
  networkModelAliases[normal(vendor)]=item.payload.model_aliases??{};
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
// Inventory evidence never supplies a compatible model, official release notes,
// or a new firmware-picker choice.
export function recordedFirmwareIdentity(vendor,product,rawVersion){
 const value=String(rawVersion??'').trim();
 const unknown={version:'Unknown',branch:'Unknown'};
 if(isPanOS(vendor,product))return panKey(value)?{version:value,branch:releaseBranch(value)}:unknown;
 if(['ubiquiti','juniper'].includes(normal(vendor))&&value){
  const valid=normal(vendor)==='juniper'?/^\d{1,2}\.\d(?:R\d+(?:-S\d+(?:\.\d+)?)?(?:\.\d+)?|[FX]\d+(?:(?:-[SD]|R)\d+(?:\.\d+)?)?)?(?:-EVO)?$/.test(value):/^\d+\.\d+\.\d+$/.test(value);
  return valid?{version:value,branch:safeBranch(value)}:unknown;
 }
 if(normal(vendor)==='cisco'&&oneOf(product,['asa','ciscoasa','ftd','ciscoftd'])){
  const release=isAsa(vendor,product)?canonicalAsa(value):value;
  return /^\d+(?:\.\d+){2,3}$/.test(release)?
   {version:release,branch:releaseBranch(release)}:unknown;
 }
 if(isIse(vendor,product)){
  // Group only equivalent explicit patch spellings; never infer a cumulative
  // patch from a 4-part build or from an unknown/suffixed observation.
  const patch=/^(\d+\.\d+)(?:\.0)?(?: ?P| Patch )([1-9][0-9]?)$/i.exec(value);
  if(patch)return {version:patch[1]+' patch '+patch[2],branch:patch[1]};
  const release=/^(\d+\.\d+)(?:\.\d+\.\d+)?$/.exec(value);
  return release?{version:value,branch:release[1]}:unknown;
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
 if(isAsa(vendor,product))return productRows.filter(r=>r.product==='Cisco ASA'&&r.models.includes(asaSku(model)));
 if(normal(vendor)!=='fortinet')return [];
 const family=publicProducts.get(normal(product));
 if(!family?.prefix||!model)return [];
 const sku=String(model).trim().toUpperCase().replaceAll('_','-').replace(new RegExp('^'+family.name+'[ -]+','i'),family.prefix+'-')
  .replace(/^FORTISWITCH[ -]+/i,'FS-').replace(/^FORTIAP[ -]+/i,'FAP-');
 const normalized=/^\d[A-Z0-9-]*$/.test(sku)||(family.prefix==='FAC'&&sku==='VM')?family.prefix+'-'+sku:sku;
 return productRows.filter(r=>r.product===family.name&&r.models.includes(normalized));
}
export function versionsForProduct(vendor,product,model){
 return releasesForProduct(vendor,product,model).map(observation).sort((a,b)=>order.compare(b,a));
}
// Observation choices when no model is recorded; these do not establish compatibility.
export function fortiosVersionsWithoutModel(){
 return [...new Set(fortiosRows.map(observation))]
  .sort((a,b)=>order.compare(b,a));
}
export const deviceFirmwareVersions=versionsForProduct;

export function catalogRelease(vendor,product,rawVersion,model){
 if(isPanOS(vendor,product)||isPublicNetworkProduct(vendor,product))return releasesForProduct(vendor,product,model).find(row=>row.version===String(rawVersion??'').trim())??null;

 if(isAsa(vendor,product)){
  const version=canonicalAsa(rawVersion);
  return releasesForProduct(vendor,product,model).find(r=>r.version===version)??null;
 }
 const shape=fortinetVersion.exec(String(rawVersion??'').trim());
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
 if(isPanOS(vendor,product)||['ubiquiti','juniper'].includes(normal(vendor)))return raw;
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
