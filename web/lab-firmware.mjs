// Only the separate lab entry point and regression tests import these examples.
import {installedFirmware,observationScopes as scopes} from './firmware-releases.mjs';
const docs='https://docs.fortinet.com/document/';
// Use the official release-note landing section for the exact listed product and version.
const emsNotes=version=>docs+'forticlient/'+version+'/ems-release-notes/717049/introduction';
const managerNotes=version=>docs+'fortimanager/'+version+'/release-notes/723553/fortimanager-'+version.replaceAll('.','-')+'-release';
const analyzerNotes=version=>docs+'fortianalyzer/'+version+'/release-notes/723553/fortianalyzer-'+version.replaceAll('.','-')+'-release';
const switchNotes=version=>docs+'fortiswitch/'+version+'/fortiswitchos-release-notes/784383/introduction';
const cisco='https://www.cisco.com/c/en/us/td/docs/';
const catalystNotes=minor=>cisco+'switches/lan/catalyst9200/software/release/17-'+minor+'/release_notes/ol-17-'+minor+'-9200.html';
const wirelessMatrix=cisco+'wireless/compatibility/matrix/compatibility-matrix.html';
const releaseBranch=version=>version.split('.').slice(0,2).join('.');
const scopedReleases=[
 ['ap231f','7.0.7',docs+'fortiap/7.0.7/fortiap-release-notes/720334/introduction',true],
 ['switch248e','7.0.0',docs+'fortiswitch/7.0.0/release-notes/784383/introduction',true],
 ['catalyst9200l','17.3.4',catalystNotes('3'),true],
 ['catalyst9200l','17.3.5',catalystNotes('3'),true],
 ['catalyst9120','17.6.4.56',wirelessMatrix,true],
 ['asr1001x','16.6.4','https://www.cisco.com/c/dam/en/us/td/docs/routers/asr1000/release/notes/xe-16-6/asr1000-rel-notes-xe-16-6.html',true],
 ['ap231f','7.4.6',docs+'fortiap/7.4.6/fortiap-release-notes/929745'],
 ['ap231f','7.6.5',docs+'fortiap/7.6.5/fortiap-release-notes/277928'],
 ['switch248e','7.4.9',switchNotes('7.4.9')],
 ['switch248e','7.6.6',switchNotes('7.6.6')],
 ['catalyst9200l','17.12.8',catalystNotes('12')+'/whats_new_in_cisco_ios_dublin_1712x.html'],
 ['catalyst9200l','17.15.6',catalystNotes('15')],
 ['catalyst9200l','17.18.4',catalystNotes('18')],
 ['catalyst9200l','17.18.5',catalystNotes('18')],
 ['catalyst9120','17.12.8.4',wirelessMatrix],
 ['catalyst9120','17.15.6.12',wirelessMatrix],
 ['catalyst9120','17.18.5.24',wirelessMatrix],
].map(([scope,version,source,inventoryOnly=false])=>{
 const {vendor,product,platform}=scopes[scope];
 return {vendor,product,platform,scope,version,source,inventoryOnly,branch:releaseBranch(version)};
});
const baseReleases=[
 ['FortiAnalyzer','7.4.7',analyzerNotes('7.4.7')],
 ['FortiAnalyzer','7.4.10',analyzerNotes('7.4.10')],
 ['FortiAnalyzer','7.4.11',analyzerNotes('7.4.11')],
 ['FortiClient EMS','7.4.0',emsNotes('7.4.0')],
 ['FortiClient EMS','7.4.1',emsNotes('7.4.1')],
 ['FortiClient EMS','7.4.3',emsNotes('7.4.3')],
 ['FortiClient EMS','7.4.4',emsNotes('7.4.4')],
 ['FortiClient EMS','7.4.5',emsNotes('7.4.5')],
 ['FortiClient EMS','7.4.6',emsNotes('7.4.6')],
 ['FortiClient EMS','7.4.7',emsNotes('7.4.7')],
 ['FortiClient EMS','7.4.8',emsNotes('7.4.8')],
 ['FortiClient EMS','7.4.9',emsNotes('7.4.9')],
 ['FortiManager','7.4.0',managerNotes('7.4.0')],
 ['FortiManager','7.4.8',managerNotes('7.4.8')],
 ['FortiManager','7.4.9',managerNotes('7.4.9')],
].map(([product,version,source])=>({vendor:'Fortinet',product,version,source,branch:releaseBranch(version)}));
export const firmwareReleases=[...baseReleases,...scopedReleases];
export function versionsForProduct(vendor,product,model){
 return firmwareReleases.filter(r=>!r.inventoryOnly&&r.vendor===vendor&&
  installedFirmware(vendor,product,r.version,model)?.product===r.product)
  .map(r=>r.version).sort((a,b)=>b.localeCompare(a,'en',{numeric:true}));
}
export function catalogVersion(vendor,product,raw,model){
 return installedFirmware(vendor,product,raw,model)?.version??null;
}
