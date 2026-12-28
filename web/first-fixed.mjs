import {firstFixed as ciscoFirstFixed} from './cisco-vendor-guidance.mjs';
import {catalogRelease,panCompatibility} from './firmware-releases.mjs';

export function firstFixed(advisory,f){
 const notConfirmed={reason:'Fix version not confirmed'};
 if(f.vendor!==advisory.vendorKey)return null;
 const lab=typeof f.source_url==='string'&&f.source_url==='https://www.cve.org/CVERecord?id='+advisory.key;
 if(!lab&&!['fortinet','cisco'].includes(f.vendor))return null;
 if(f.evaluation_stale!==false||f.workflow_state==='RECHECK_PENDING'||
    !advisory.revision||advisory.key!==f.vendor_advisory_id||advisory.revision!==f.latest_revision_sha256)return notConfirmed;
 if(lab){
  if(f.match_state==='NOT_AFFECTED')return null;
  const e=f.cvelist_first_fixed;
  if(f.vendor==='palo_alto'&&(panCompatibility(f.model,e?.version)===false||
   (/^pa-220r?$/i.test(f.model?.trim()??'')&&!/^10\.[12]\./.test(e?.version??''))))return notConfirmed;
  if(f.match_state!=='AFFECTED'||!e||e.advisory!==advisory.key||e.revision!==advisory.revision||
   e.source!=='CVE List CNA'||e.product!==f.product||e.installed!==f.version||
   (e.model??null)!==(f.model??null)||(e.platform??null)!==(f.platform??null)||
   (e.edition??null)!==(f.edition??null)||!e.version)return notConfirmed;
  const exact=['ubiquiti','juniper'].includes(f.vendor)&&catalogRelease(f.vendor,f.product,e.version,f.model);
  return {version:e.version,source:exact?'CVE List CNA (documented release; upgrade path not verified)':'CVE List CNA (model compatibility not verified)'};
 }
 if(f.match_state==='NOT_AFFECTED'){
  // The matcher itself verified this firmware floor against the exact assessment.
  return f.fixed_firmware_from?{version:f.fixed_firmware_from}:null;
 }
 if(['NO_COMPATIBLE_PATCH','NO_COMPATIBLE_VENDOR_FIX_LISTED'].includes(f.lifecycle_action))return null;
 if(f.vendor==='cisco')return ciscoFirstFixed(advisory,f);
 const e=f.fortinet_first_fixed;
 if(f.match_state!=='AFFECTED'||!e||e.advisory!==advisory.key||e.revision!==advisory.revision||
    e.source!=='csaf'||e.product!==f.product||e.installed!==f.version||
    (e.model??null)!==(f.model??null)||(e.recorded_platform??null)!==(f.platform??null)||
    (e.edition??null)!==(f.edition??null)||!e.version)return notConfirmed;
 return {version:e.version,source:'Fortinet CSAF'};
}
