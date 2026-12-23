import {test} from 'node:test';
import assert from 'node:assert/strict';
import {advisoryRemediation} from './advisory-remediation.mjs';
const a='FortiAnalyzer', m='FortiManager';
const fixture=(extra={})=>({
 cves:['CVE-2000-0001'],
 fortinet_affected_ranges:{entries:{0:{[a+' 8.0']:['8.0.1 through 8.0.2'],[m+' 8.0']:['8.0.1 through 8.0.2']}}},
 fortinet_remediations:{items:[{vulnerability_index:0,cve:'CVE-2000-0001',details:
  [a,m].map(p=>p+' 8.0: Upgrade to 8.0.3 or above\n'+p+' 7.4: Not Applicable').join('\n')}]},
 ...extra,
});
test('same ranges, fixes and guidance render once',()=>{
 const result=advisoryRemediation(fixture());
 assert.equal(result.commonProducts,a+', '+m);
 assert.equal(result.rows.length,1);
 assert.equal(result.rows[0].affected,'8.0.1–8.0.2');
 assert.equal(result.rows[0].fixed,'8.0.3 or later');
 assert.deepEqual(result.notes.map(n=>[n.kind,n.text,n.products]),[['Not applicable','7.4',[a,m]]]);
});
test('different workaround or fix prevents grouping',()=>{
 const result=advisoryRemediation(fixture({fortinet_mitigations:{items:[{vulnerability_index:0,category:'workaround',details:'Disable the affected feature.',product_ids:[m]}]}}));
 assert.equal(result.commonProducts,null);
 assert.equal(result.rows.length,2);
 assert.equal(result.notes.filter(n=>n.kind==='Workaround').length,1);
 const changed=fixture();
 changed.fortinet_remediations.items[0].details=changed.fortinet_remediations.items[0].details.replace(m+' 8.0: Upgrade to 8.0.3',m+' 8.0: Upgrade to 8.0.4');
 assert.equal(advisoryRemediation(changed).rows.length,2);
});
test('unknowns and conflicts never become not affected',()=>{
 const missing=advisoryRemediation({fortinet_affected_ranges:{entries:{0:{[a+' 8.0']:['8.0.2']}}},fortinet_remediations:{items:[]}});
 assert.equal(missing.rows[0].fixed,'No fix listed');
 const conflict=fixture();
 conflict.fortinet_remediations.items[0].details+='\n'+a+' 8.0: Not Applicable';
 const result=advisoryRemediation(conflict);
 assert.equal(result.rows.find(r=>r.products===a).fixed,'See source advisory');
 assert.ok(result.notes.some(n=>n.kind==='Other vendor advice'&&n.text.includes('conflict')));
});
test('partial source and advisory-only prose remain visibly separate',()=>{
 const src=fixture();
 src.fortinet_remediations.incomplete=true;
 src.fortinet_remediations.items[0].details+='\nRead the release notes.';
 const result=advisoryRemediation(src);
 assert.equal(result.rows.length,2);
 assert.equal(result.incomplete,true);
 assert.ok(result.notes.some(n=>n.text==='Read the release notes.'));
});

test('migration remains attached to the explicitly affected branch',()=>{
 const data={fortinet_affected_ranges:{entries:{0:{'FortiOS 7.4':['7.4 (all versions)']}}},
 fortinet_remediations:{items:[{vulnerability_index:0,details:'FortiOS 7.4: Migrate to a fixed release'}]}};
 const result=advisoryRemediation(data);
 assert.equal(result.rows[0].fixed,'Migrate to a fixed release');
 assert.equal(result.notes.length,0);
});

test('only explicit vendor-stated upcoming releases appear in the versions table',()=>{
 const data={fortinet_affected_ranges:{entries:{0:{'FortiManager 7.2':['7.2.0 through 7.2.13']}}},
 fortinet_remediations:{items:[{vulnerability_index:0,details:[
  'FortiManager 7.2: Upgrade to upcoming  7.2.14 or above',
  'FortiManager 7.2: Upgrade to upcoming  7.2.14 or above',
  'FortiManager 7.2: A fix is being investigated.',
 ].join('\n')}]}};
 const result=advisoryRemediation(data);
 assert.equal(result.rows.length,1);
 assert.equal(result.rows[0].fixed,'No available fix listed');
 assert.equal(result.rows[0].upcoming,'7.2.14 or later');
 assert.deepEqual(result.notes.map(n=>n.text),['FortiManager 7.2: A fix is being investigated.']);
});

test('different upcoming release targets remain distinct and contradictory availability is not guessed',()=>{
 const src=fixture();
 src.fortinet_remediations.items[0].details+=
  '\n'+a+' 8.0: Upgrade to upcoming 8.0.4 or later\n'+m+' 8.0: Upgrade to upcoming 8.0.5 or later';
 const result=advisoryRemediation(src);
 assert.equal(result.rows.length,2);
 assert.ok(result.rows.every(row=>row.fixed==='8.0.3 or later'));
 assert.deepEqual(result.rows.map(row=>row.upcoming),['8.0.4 or later','8.0.5 or later']);
 src.fortinet_remediations.items[0].details+='\n'+a+' 8.0: Upgrade to 8.0.4.';
 const conflict=advisoryRemediation(src);
 assert.equal(conflict.rows.find(r=>r.products===a).fixed,'See source advisory');
 assert.equal(conflict.rows.find(r=>r.products===a).upcoming,null);
 assert.ok(conflict.notes.some(n=>n.text.includes('Source statements conflict')));
});

test('upcoming with a vendor workaround keeps the branch and states the version once',()=>{
 const data={fortinet_remediations:{items:[{vulnerability_index:0,details:[
  'FortiManager 8.0: Upgrade to upcoming  8.0.3 or above, or apply workaround',
  'FortiAnalyzer BigData 8.0: Upgrade to upcoming 8.0.4 or above,, or apply workaround',
 ].join('\n')}]}};
 const result=advisoryRemediation(data);
 assert.ok(result.rows.every(row=>row.fixed==='No available fix listed'));
 assert.deepEqual(result.rows.map(row=>row.upcoming),['8.0.4 or later','8.0.3 or later']);
 assert.deepEqual(result.notes.map(n=>n.text),[
  'FortiManager 8.0: Apply the vendor workaround.',
  'FortiAnalyzer BigData 8.0: Apply the vendor workaround.',
 ]);
});
