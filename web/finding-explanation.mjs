// Display only. Never infer exposure or change an assessment from presentation data.
const unresolved = {
 'CVE List has missing, qualified or conflicting version evidence': [
  'The CVE List does not establish a version status for this device and its recorded scope.',
  'Check the exact product, firmware, model, and vendor advisory. No safety conclusion can be drawn.',
 ],
 'build-specific fix requires verified branch evidence': [
  'The vendor specifies a build for this fix. The installed build has not been confirmed against that requirement.',
  'Check the exact installed build and model against the vendor’s advisory.',
 ],
 'unsupported installed version or build': [
  'Beacon could not compare the recorded firmware or build with the vendor’s version rules.',
  'Check the running firmware, then correct the recorded version in Inventory if needed.',
 ],
 'unsupported canonical product': [
  'Beacon could not map the product in Inventory to a product it can assess.',
  'Confirm the device’s product and correct it in Inventory if needed.',
 ],
 'platform or edition mapping is not verified for this product': [
  'The recorded platform or edition cannot be matched reliably to the vendor’s product scope.',
  'Confirm the actual platform and edition before deciding whether the advisory applies.',
 ],
 'advisory has no FortiOS product status': [
  'The archived advisory does not contain a FortiOS version rule that Beacon can use.',
  'Use the vendor advisory to check whether it covers the installed release.',
 ],
 'unresolved advisory notes or status': [
  'The vendor’s notes qualify the firmware rules. Beacon cannot decide from the version alone.',
  'Check the vendor’s additional conditions against this device.',
 ],
 'conflicting or unparsed product status': [
  'The imported version rules conflict or include a format Beacon cannot interpret.',
  'Compare the installed firmware with the vendor’s current affected versions table.',
 ],
 'no complete affected or unaffected conclusion for this asset': [
  'The imported rules do not conclusively include or exclude this installed release.',
  'Look for an explicit statement covering this release in the vendor advisory.',
 ],
 'explicit not-affected status requires review': [
  'An exclusion was found, but it does not establish that the device is outside the advisory’s full scope.',
  'Check all relevant product entries before marking this device unaffected.',
 ],
};

function needsWebModeCheck(firmware){
 const [major,minor,patch]=String(firmware).match(/^v?(\d+)\.(\d+)\.(\d+)/i)?.slice(1).map(Number)??[];
 const namedAgentless=major>7||(major===7&&(minor>6||(minor===6&&patch>=3)));
 return namedAgentless?'Check whether Agentless VPN (formerly SSL-VPN Web Mode) is enabled.':'Check whether SSL-VPN Web Mode is enabled.';
}

export function verifiedFirmwareFix(row){
 return !row.evaluation_stale&&row.workflow_state!=='RECHECK_PENDING'&&
  row.match_state==='NOT_AFFECTED'&&Boolean(row.fixed_firmware_from);
}

export function findingExplanation(row,firmware){
 const basis=(text)=>['Firmware assessment',text];
 const check=(text)=>['What to check',text];
 if(row.evaluation_stale||row.workflow_state==='RECHECK_PENDING'){
  const cause=({
   ASSET:'The device record changed.',
   ADVISORY:'The vendor published a newer advisory revision.',
   ASSET_AND_ADVISORY:'Both the device record and the advisory revision changed.',
  })[row.recheck_reason]??'The previous result is no longer current.';
  return [['Why it is pending',cause+' The result was based on the previous data.'],
   ['Next step','Wait for the new assessment, then reload device status.']];
 }
 if(verifiedFirmwareFix(row))return [
  basis('The recorded firmware meets the vendor’s fix threshold for this branch.'),
  ['Fixed firmware',row.fixed_firmware_from+' or later in the same branch'],
 ];
 if(row.workflow_state==='NEEDS_REVIEW')return [
  ['Why it needs review','A previous decision is on record, but Beacon could not carry it forward to this assessment.'],
  ['Next step','Open History and compare the old decision with the current firmware and vendor guidance.'],
 ];
 if(row.workflow_state==='AWAITING_VERIFICATION')return [
  ['Why it needs review','A change was recorded, but Beacon does not yet have a current result that confirms it fixed this finding.'],
  ['Next step','Check that Inventory reflects the running firmware and review the current advisory.'],
 ];
 const scopes=row.matched_firmware_scopes??[];
 if(row.match_state==='NOT_AFFECTED'){
  if(scopes.length)return [basis('The vendor explicitly lists this version as not affected.'),
   ['Vendor’s unaffected versions',scopes.join(', ')]];
  if(row.reason==='Fortinet confirms this FortiOS branch is not affected'){
   return [basis('Fortinet explicitly confirmed that this firmware branch is not affected.')];
  }
  return [];
 }
 if(row.match_state==='AFFECTED'&&(scopes.length||row.verification_action)){
  const result=scopes.length?[['Vendor’s affected versions',scopes.join(', ')]]:[];
  result.unshift(basis(row.exposure_state==='UNKNOWN'||row.verification_action?
   'The installed version is affected. Actual exposure has not been determined.':
   'The installed version matches the vendor’s affected firmware.'));
  if(['RESOLVED','NOT_APPLICABLE','ACCEPTED_RISK'].includes(row.workflow_state)){
   result.push(['Recorded decision','A technician has already recorded a decision. See Work history for the reason.']);
   return result;
  }
  const action=({
   CHECK_SSL_VPN_HISTORY:'Check whether SSL-VPN was ever enabled. Fortinet says devices that never had it enabled are not impacted. Finding it disabled today does not answer that question.',
   CHECK_SSL_VPN_WEB_MODE:needsWebModeCheck(row.version??firmware)+' Beacon does not have the device’s configuration.',
   CHECK_IKE_OVER_TLS:'Check whether IKE over TLS is enabled. Beacon does not have the device’s configuration.',
  })[row.verification_action];
  if(action)result.push(check(action));
  return result;
 }
 if(row.match_state!=='UNKNOWN')return [];
 if(!row.version||/^(unknown|not specified|n\/a)$/i.test(row.version.trim())){
  return [basis('Inventory has no installed firmware version to compare.'),check('Record the running version, then review the new assessment.')];
 }
 const reason=Object.hasOwn(unresolved,row.reason)?unresolved[row.reason]:null;
 return reason?[basis(reason[0]),check(reason[1])]:[];
}
