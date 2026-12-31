import assert from 'node:assert/strict';
import test from 'node:test';
import {loadProductReleases,versionsForProduct,deviceFirmwareVersions,catalogModelsForProduct,catalogRelease,recordedFirmwareIdentity,firmwareReleases} from './firmware-releases.mjs';
const source='https://documentation.meraki.com/Platform_Management/Product_Information/Compatibility_and_Firmware/Firmware_Upgrades/Product_Firmware_Version_Restrictions';
const row=(product,version,models,kind=models.length?'standard':'family')=>({product,version,build:'',models,kind,source});
test('Meraki public observation choices are not model-specific remediation choices',()=>{
 loadProductReleases([
  row('Meraki MX','12.1.2',['MX84']),row('Meraki MX','18.107.13',['MX84','MX100']),
  row('Meraki Z','18.107.2',['Z4']),
  row('Meraki MR','28.6.1',['MR57']),row('Meraki MR','28.7.1',['MR28','MR78']),row('Meraki MR','32.2.6',[]),
  row('Meraki MR','33.1.4',[]),row('Meraki MS','17.1.4',[]),row('Meraki MS','17.2.2',[]),
  row('Meraki MR','99.0.1',['MR42'],'family'),row('Meraki MX','18.1',['MX84']),
 ]);
 assert.deepEqual(versionsForProduct('Cisco','Meraki MX','MX84'),['18.107.13','12.1.2']);
 assert.deepEqual(versionsForProduct('Cisco','meraki_mx','MX64W'),[]);
 assert.deepEqual(versionsForProduct('Cisco','Meraki Z','MX84'),[]);
 assert.deepEqual(versionsForProduct('Cisco','Meraki MR','MR57'),['28.6.1']);
 assert.deepEqual(versionsForProduct('Cisco','Meraki MS','MS150-48P'),[]);
 assert.deepEqual(deviceFirmwareVersions('Cisco','Meraki MS','MS150-48P'),['17.2.2','17.1.4']);
 assert.deepEqual(deviceFirmwareVersions('Cisco','Meraki MR','MR42'),['33.1.4','32.2.6','28.7.1','28.6.1']);
 assert.equal(catalogRelease('Cisco','Meraki MR','32.2.6','MR57'),null);
 assert.equal(catalogRelease('Cisco','Meraki MR','28.6.1','MR42'),null);
 assert.equal(catalogRelease('Cisco','Meraki MS','17.2.2','MS320-48'),null);
 assert.equal(catalogRelease('Cisco','Meraki MX','18.107.13','MX100').version,'18.107.13');
 assert.equal(catalogRelease('Cisco','Meraki MX','18.211.2','MX100'),null);
 assert.equal(catalogRelease('Fortinet','Meraki MX','18.107.13','MX100'),null);
 assert.deepEqual(catalogModelsForProduct('Cisco','meraki_mr'),['MR28','MR57','MR78']);
 assert.deepEqual(catalogModelsForProduct('Cisco','Meraki MS'),[]);
 assert.deepEqual(recordedFirmwareIdentity('Cisco','meraki_mr','31.2.5.1'),{version:'31.2.5.1',branch:'31.2'});
 assert.deepEqual(recordedFirmwareIdentity('Cisco','Meraki MS','15.23'),{version:'15.23',branch:'15.23'});
 assert.deepEqual(recordedFirmwareIdentity('Cisco','Meraki MX','18.1'),{version:'Unknown',branch:'Unknown'});
 assert.equal(firmwareReleases.some(r=>r.version==='99.0.1'||r.version==='18.1'),false);
});
