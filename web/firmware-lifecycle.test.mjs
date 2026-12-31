import assert from 'node:assert/strict';
import test from 'node:test';
import {advisorySupportNotice,asaInstalledFirmwareLifecycle,confirmedSupportEnded,firmwareLifecycle} from './firmware-lifecycle.mjs';
import {firmwareReleases} from './lab-firmware.mjs';
// Test-only API response. Never depend on a locally synced lifecycle file.
const snapshot={
 FortiOS:{'7.4':'2028-11-11','7.2':'2026-09-30'},'FortiClient EMS':{'7.4':'2028-12-03'},
 FortiAP:{'7.0':'2025-10-20'},FortiSwitchOS:{'7.0':'2025-10-15'},
};
const date='2026-12-17';
test('firmware support is scoped to the vendor, product and branch',()=>{
 const status=(vendor,product,branch)=>firmwareLifecycle({vendor,product,branch},date,snapshot);
 assert.equal(status('Fortinet','FortiOS','7.4').end_of_support,'2028-11-11');
 assert.equal(status('Fortinet','FortiClient EMS','7.4').end_of_support,'2028-12-03');
 assert.equal(status('Fortinet','FortiAP','7.0').end_of_support,'2025-10-20');
 assert.equal(status('Fortinet','FortiSwitchOS','7.0').end_of_support,'2025-10-15');
 assert.equal(status('Fortinet','FortiOS','7.2').extended_support,'2028-03-31');
 assert.equal(status('Fortinet','FortiOS','7.2').state,'end_of_support');
 assert.equal(status('Cisco','Cisco IOS XE','17.3').security_support_ended,true);
 assert.equal(status('Cisco','Cisco IOS XE','17.3').end_of_support,'2027-03-31');
 assert.deepEqual(status('Cisco','Cisco Catalyst AP','17.3'),{state:'unverified'});
 assert.deepEqual(status('Fortinet','FortiAP','7.6'),{state:'unverified'});
 assert.deepEqual(status('Cisco','FortiOS','7.4'),{state:'unverified'});
 const counts={verified:0,unverified:0};
 for(const r of firmwareReleases)counts[firmwareLifecycle(r,date,snapshot).end_of_support?'verified':'unverified']++;
 assert.ok(counts.verified>0 && counts.unverified>0);
 console.log(JSON.stringify(counts));
});

test('Cisco ASA 9.12 installed firmware uses the published branch retirement date',()=>{
 const status=(version,product='Cisco ASA',vendor='Cisco',when=date)=>
  asaInstalledFirmwareLifecycle({vendor,product,version},when);
 for(const version of ['9.12(4)67','9.12.4.67','9.12(4)','9.12.4','9.12']){
  const details=status(version);
  assert.equal(details.end_of_support,'2026-02-28');
  assert.match(details.support_source,/adaptive-security-appliance-9-12x-eol\.html$/);
  assert.equal(confirmedSupportEnded(details,date),true);
 }
 assert.equal(confirmedSupportEnded(status('9.12.4.67','Cisco ASA','Cisco','2026-02-28'),'2026-02-28'),false);
 for(const version of ['9.16(4)67','9.120.4.67','9.12(4)xx','unknown',''])assert.equal(status(version),null);
 for(const product of ['Cisco FTD','Cisco IOS XE','Cisco Catalyst AP'])assert.equal(status('9.12.4.67',product),null);
 assert.equal(status('9.12.4.67','Cisco ASA','Other'),null);
});

test('advisory lifecycle retains support losses without future-date or unverified noise',()=>{
 const source='https://example.test/vendor-notice';
 const future={state:'announced',end_of_support:'2032-01-13',support_source:source,verified_release:'8.0.1'};
 assert.equal(advisorySupportNotice(future,date),false);
 assert.equal(advisorySupportNotice({...future,end_of_support:'2026-12-30'},date),false);
 assert.equal(advisorySupportNotice({state:'unverified',verified_release:'8.0.1'},date),false);
 assert.equal(advisorySupportNotice({state:'end_of_support',end_of_support:'2026-09-30'},date),false);
 for(const details of [
  {state:'end_of_support',end_of_support:'2026-09-30',support_source:source},
  {state:'end_of_support',end_of_support:'2026-09-30',extended_support:'2028-03-31',support_source:source},
  {state:'announced',end_of_support:'2027-03-31',security_support_ended:true,security_support:'2026-09-30',support_source:source},
  {state:'vendor_eol',support_source:source},
  {state:'vendor_legacy',vendor_lifecycle:'legacy',support_source:source},
 ])assert.equal(advisorySupportNotice(details,date),true);
 assert.equal(advisorySupportNotice({state:'vendor_vintage',vendor_lifecycle:'vintage',support_source:source},date),false);
 assert.equal(advisorySupportNotice({state:'announced',security_support_ended:true,security_support:'2027-01-01',support_source:source},date),false);
});
