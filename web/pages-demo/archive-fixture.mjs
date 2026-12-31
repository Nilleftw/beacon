// Fictional inventory, findings and release catalog fixtures for the public demo.
// Real product/model names only identify supported families. Version floors,
// advisory claims and catalog metadata here are not vendor evidence.
const names={juniper:'Juniper',palo_alto:'Palo Alto Networks',ubiquiti:'Ubiquiti',mikrotik:'MikroTik',hpe:'HPE Aruba',netgate:'Netgate'};
export const archiveProductNames={
 'junos os':'Junos OS','pan-os':'PAN-OS','unifi gateways':'UniFi Gateways',
 'unifi switches':'UniFi Switches','unifi access points':'UniFi Access Points',
 'aos-cx':'AOS-CX','routeros':'RouterOS','pfsense ce':'pfSense CE','pfsense plus':'pfSense Plus',
};
// Fictional observations across the existing three customer sites.
const observations=[
 [0,'juniper','junos os','EX4300-48P','22.4R3-S2.4','juniper-ex','AFFECTED','PLANNED'],
 [1,'juniper','junos os','SRX300','22.4R3-S1.2','juniper-srx','AFFECTED','INVESTIGATING'],
 [2,'juniper','junos os','SRX300','22.4R3-S3.3','juniper-srx','NOT_AFFECTED','NEW'],
 [0,'palo_alto','pan-os','PA-440','11.1.4-h1','pan-edge','AFFECTED','NEW'],
 [1,'palo_alto','pan-os','PA-440','11.1.6-h2','pan-edge','NOT_AFFECTED','NEW'],
 [2,'palo_alto','pan-os','PA-450','11.0.4','pan-edge','UNKNOWN','NEW'],
 [0,'ubiquiti','unifi gateways','UXG-Pro','4.0.6','unifi-gateway','AFFECTED','INVESTIGATING'],
 [2,'ubiquiti','unifi gateways','UXG-Pro','4.0.20','unifi-gateway','NOT_AFFECTED','NEW'],
 [1,'ubiquiti','unifi switches','USW-Lite-8-PoE','7.0.44','unifi-switch','AFFECTED','PLANNED'],
 [2,'ubiquiti','unifi switches','USW-Lite-8-PoE','7.0.50','unifi-switch','NOT_AFFECTED','NEW'],
 [0,'ubiquiti','unifi access points','U6-Pro','6.6.65','unifi-ap','AFFECTED','NEW'],
 [1,'ubiquiti','unifi access points','U6-Pro','6.6.77','unifi-ap','NOT_AFFECTED','NEW'],
 [0,'mikrotik','routeros','RB750Gr3','7.24.1','routeros','AFFECTED','NEW'],
 [1,'hpe','aos-cx','Synthetic Aruba switch','10.13.1000','aos-cx','AFFECTED','NEW'],
 [0,'netgate','pfsense ce','Synthetic CE appliance','2.8.0','pfsense-ce','UNKNOWN','NEW'],
 [2,'netgate','pfsense plus','Synthetic Plus appliance','26.03','pfsense-plus','UNKNOWN','NEW'],
];
const summary='Fictional advisory for an interactive demo. No real vulnerability, vendor statement or customer device is represented.';
const syntheticSource='https://example.invalid/synthetic-release-notes';
const hash=n=>n.toString(16).padStart(64,'0');
const high='CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H';
const critical='CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H';
const medium='CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H';
const specs=[
 ['juniper','junos os','Synthetic Junos OS management service vulnerability','HIGH',8.8,high,'22.4R3-S1.1','22.4R3-S3.3'],
 ['palo_alto','pan-os','Synthetic PAN-OS gateway service vulnerability','CRITICAL',9.8,critical,'11.1.0','11.1.6-h2'],
 ['ubiquiti','unifi gateways','Synthetic UniFi Gateway management vulnerability','HIGH',8.8,high,'4.0.0','4.0.20'],
 ['ubiquiti','unifi switches','Synthetic UniFi Switch service interruption','MEDIUM',6.5,medium,'7.0.0','7.0.50'],
 ['ubiquiti','unifi access points','Synthetic UniFi Access Point service vulnerability','MEDIUM',6.5,medium,'6.6.0','6.6.77'],
 ['mikrotik','routeros','Synthetic RouterOS service vulnerability','HIGH',8.8,high,'7.24','7.24.2'],
 ['hpe','aos-cx','Synthetic AOS-CX management vulnerability','HIGH',8.8,high,'10.13.1000','10.13.2000'],
 ['netgate','pfsense ce','Synthetic pfSense CE review item','MEDIUM',6.5,medium,'2.8.0',null],
 ['netgate','pfsense plus','Synthetic pfSense Plus review item','MEDIUM',6.5,medium,'26.03',null],
];
export const archiveAdvisories=specs.map(([vendor,product,title,severity,score,vector,start,fixed],i)=>{
 const cve=`CVE-2099-${91010+i}`,label=archiveProductNames[product];
 const source_format=vendor==='hpe'?'HPE_CSAF':vendor==='netgate'?'NETGATE_ASC':'cvelist';
 const advisory_id=vendor==='hpe'?'SYN-HPE-2099-001':vendor==='netgate'?'SYN-NETGATE-2099-'+(product==='pfsense ce'?'001':'002'):cve;
 const direct=source_format!=='cvelist';
 return {vendor,product,source_format,advisory_id,title,affected_products:[label],advisory_severity:vendor==='netgate'?null:severity,
  advisory_cvss_base_score:vendor==='netgate'?null:score,advisory_cvss_rating:vendor==='netgate'?null:{cvss_version:'3.1',kind:'CVSS-B',severity,score,vector,
   source_pointer:vendor==='hpe'?'/vulnerabilities/0/scores/0/cvss_v3':'/containers/cna/metrics/0/cvssV3_1'},cisa_kev:false,cves:[cve],
  source_url:direct?'https://example.invalid/synthetic-advisory/'+advisory_id:'https://www.cve.org/CVERecord?id='+advisory_id,published_date:`2026-12-${String(Math.min(29,21+i)).padStart(2,'0')}`,
  updated_date:'2026-12-26',content_sha256:hash(100+i),vendor_summary:summary,fixed,
  advisory_title_source:'cna_title',affected_version_groups:[{product:label,
   versions:fixed?[`${start} to < ${fixed} (affected)`,`${fixed} (unaffected)`]:[`${start} (scope requires review)`],conditions:['Default status: unknown']}],
  direct_vendor_solutions:direct&&fixed?[{product:label,versions:[fixed],cves:[cve]}]:[],
  cvelist_solutions:!direct&&fixed?[`Fictional example: the listed synthetic release ${fixed} is the first fixed version in the selected range. Do not use this sample for remediation.`]:[],
  cvelist_vendor_references:[],cvelist_evidence_truncated:false};
});
export function archiveDevices(sites){return observations.map(([i,vendor,product,model,version,host],j)=>({
 id:`demo-archive-${j}`,hostname:`lab-${i+1}-${host}.example`,tenant_id:sites[i].tenant_id,site_id:sites[i].id,
 vendor,product,model,model_display:model,version,responsible_team:sites[i].team,model_lifecycle:{state:'unverified'},retired_at:null,
}));}
export function archiveFindings(devices){return devices.map((asset,i)=>{
 const [,,,,,,match_state,workflow_state]=observations[i];
 const a=archiveAdvisories.find(item=>item.vendor===asset.vendor&&item.product===asset.product);
 const affected=match_state==='AFFECTED',known=match_state!=='UNKNOWN';
 return {vendor:a.vendor,vendor_advisory_id:a.advisory_id,advisory_title:a.title,tenant_id:asset.tenant_id,site_id:asset.site_id,
  asset_id:asset.id,hostname:asset.hostname,product:asset.product,model:asset.model,version:asset.version,
  responsible_team:asset.responsible_team,model_lifecycle:asset.model_lifecycle,match_state,workflow_state,
  exposure_state:'UNKNOWN',source_url:a.source_url,source_format:a.source_format,source_incomplete:false,evaluation_stale:false,
  reason:affected?'Synthetic installed version falls inside the declared affected range.':known?
   'Synthetic installed version is explicitly listed as unaffected.':a.source_format==='cvelist'?'CVE List has missing, qualified or conflicting version evidence':'Synthetic unresolved version evidence; review the original source',
  matched_firmware_scopes:known?[`${a.affected_products[0]}: ${a.affected_version_groups[0].versions[affected?0:1]}`]:[],
  latest_revision_sha256:a.content_sha256,latest_asset_fingerprint:hash(800+i),matched_kev:[],matched_cves:affected?a.cves:[],
  matched_cvss_scores:affected?[{cve:a.advisory_id,severity:a.advisory_severity,cvss_version:'3.1',cvss_kind:'CVSS-B',
   score:a.advisory_cvss_base_score,vendor_score:a.advisory_cvss_base_score,source_pointer:a.advisory_cvss_rating.source_pointer}]:[],
  fixed_firmware_from:null,
  ...(affected&&a.fixed?{[a.source_format==='cvelist'?'cvelist_first_fixed':'direct_first_fixed']:{version:a.fixed,source:a.vendor==='hpe'?'HPE CSAF':a.vendor==='netgate'?'Netgate signed advisory':'CVE List CNA',revision:a.content_sha256,advisory:a.advisory_id,
   product:asset.product,installed:asset.version,model:asset.model,platform:null,edition:null}}:{}),
  needs_review:!known,assignee:null,assignment_revision:0,last_change_at:null,history:[],assignment_history:[]};
});}
// Static synthetic release records use each actual archive vendor adapter's
// public payload shape. Do not present synthetic release data as live evidence.
export const archiveCatalogs=Object.keys(names).filter(v=>v!=='hpe').map(vendor=>{
 const products=archiveAdvisories.filter(a=>a.vendor===vendor);
 const models=observations.filter(o=>o[1]===vendor&&vendor!=='netgate').map(([, ,product,name])=>({name,product:archiveProductNames[product],
  state:'unverified',...(['palo_alto','mikrotik'].includes(vendor)?{compatibility_known:false}:{} )}));
 const unique=[...new Map(models.map(m=>[m.name,m])).values()];
 const releases=products.flatMap(a=>{
  const versions=[...new Set(observations.filter(o=>o[1]===vendor&&o[2]===a.product&&(vendor==='netgate'||o[6]!=='UNKNOWN')).map(o=>o[4]))];
  return versions.map(version=>({product:archiveProductNames[a.product],version,build:null,
   models:['mikrotik','netgate'].includes(vendor)?[]:unique.filter(m=>m.product===archiveProductNames[a.product]).map(m=>m.name),kind:['mikrotik','netgate'].includes(vendor)?'release-notes':'standard',source:syntheticSource}));
 });
 return {vendor,state:'paused',success_at:null,payload:{models:unique,releases,product_aliases:{},model_aliases:{},
  limitations:['Static fictional release sample; no live vendor compatibility or lifecycle verification.']}};
});
