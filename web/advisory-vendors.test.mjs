import {test} from 'node:test';
import assert from 'node:assert/strict';
import {advisoryVendorGroups,advisoryVendorIds,advisoryVendorLabel,defaultRecipientVendorIds,knownAdvisoryVendors} from './advisory-vendors.mjs';

test('all nine public vendors are available with explicit saved selection and legacy defaults',()=>{
 assert.deepEqual(advisoryVendorIds,['fortinet','cisco','juniper','palo_alto','ubiquiti','mikrotik','hpe','netgate','microsoft']);
 assert.equal(advisoryVendorGroups[0].vendors.length,8);
 assert.deepEqual(defaultRecipientVendorIds,['fortinet','cisco','microsoft']);
 assert.deepEqual(knownAdvisoryVendors(defaultRecipientVendorIds),defaultRecipientVendorIds);
 assert.deepEqual(knownAdvisoryVendors(['netgate','unknown','hpe','hpe']),['hpe','netgate']);
 assert.deepEqual(knownAdvisoryVendors(null),[]);
 assert.equal(advisoryVendorLabel(defaultRecipientVendorIds),'Fortinet, Cisco, Windows Server');
 assert.equal(advisoryVendorLabel(advisoryVendorIds),'All');
});
