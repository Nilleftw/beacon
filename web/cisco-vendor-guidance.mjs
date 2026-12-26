// Reviewed Cisco PSIRT advisory text for this exact CSAF revision. This is
// guidance, not a match rule, a device exposure decision, or a release floor.
const asaftdVpn = {
 id:'cisco-sa-asaftd-vpn-rce-r4rHZ4QV',
 revision:'db1e89cf44c9300360b10c3569ea4108370c829dd78c0f318d3f9031dd771e16',
 checker:'https://sec.cloudapps.cisco.com/security/center/softwarechecker.x',
 companion:'https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-authbypass-h79qD82x',
};

export function ciscoVendorGuidance({vendorKey,key,revision}){
 return vendorKey==='cisco'&&key===asaftdVpn.id&&revision===asaftdVpn.revision?asaftdVpn:null;
}

const fixSources=new Map([
 ['advisory','Cisco advisory'],
 ['csaf','Cisco CSAF'],
 ['checker','Cisco Software Checker'],
]);

// The authorized finding supplies evidence for the exact installed release.
export function firstFixed(advisory,f){
 const ise=/^(?:ise|cisco ise|identity services engine|cisco identity services engine(?: software)?)$/i.test(f.product);
 if(advisory.vendorKey!=='cisco'||f.vendor!=='cisco'||(!ise&&!['asa','ftd'].includes(f.product))||
    f.match_state==='NOT_AFFECTED')return null;
 const evidence=f.cisco_first_fixed;
 if(!evidence||f.match_state!=='AFFECTED'||f.evaluation_stale!==false||f.workflow_state==='RECHECK_PENDING'||
    advisory.key!==f.vendor_advisory_id||advisory.revision!==f.latest_revision_sha256||
    evidence.advisory!==advisory.key||evidence.revision!==advisory.revision||
    evidence.product!==f.product||evidence.installed!==f.version||evidence.model!==f.model||
    (evidence.recorded_platform??null)!==(f.platform??null)||!fixSources.has(evidence.source)||
    (ise&&(evidence.source!=='csaf'||evidence.platform!=='Cisco ISE'))||
    !evidence.version||!evidence.platform)return {reason:'Fix version not confirmed'};
 const source=fixSources.get(evidence.source);
 return {version:evidence.version,source:source+' ('+evidence.platform.replace(/^Cisco /,'')+')'};
}
