import assert from 'node:assert/strict';
import test from 'node:test';
import {formatAdvisoryEmail,formatCustomerEmail} from './advisory-email.mjs';

const counts={affected_firmware:14,unresolved:12,needs_review:2,completed:3,fixed:1,risk_accepted:1,unassessed:4,not_affected:0};
const report={
 counts,title:'Synthetic <device> & report',advisory_id:'SYNTH-01',severity:'High',
 as_of:'2026-12-18T21:40:00Z',customer_count:2,rows:[{},{}],
 source_url:'https://example.test/vendor?a=2&b=3',published:'2026-12-17',updated:'2026-12-18',
 kev_label:'Listed (CVE-2099-11111)',kev_matches:['CVE-2099-11111'],cves:['CVE-2099-11111'],
 kev_released_at:'2026-12-18 00:00 UTC',
 vendor:'microsoft',remediation_targets:[{product:'Windows Server 2022 <image>',count:2,fix:'KB1234567 (build 20348.200)'}],
 summary:'Affected OS builds: 14\nNot assessed: 4\nVendor source: https://example.test/vendor?a=2&b=3',
 next_steps:['Verify pending or uncertain assessments.'],
};
test('advisory email preserves assessment uncertainty and escapes title, product and source text',()=>{
 const email=formatAdvisoryEmail(report);
 assert.equal(email.plain,report.summary);
 assert.match(email.html,/Affected OS build/);
 assert.match(email.html,/1 verified fix and 1 accepted risk; accepted risk is not a fix/);
 assert.match(email.html,/Not assessed/);
 assert.match(email.html,/<table .*?>/);
 assert.match(email.html,/scope="col"/);
 assert.match(email.html,/scope="row"/);
 assert.match(email.html,/&lt;device&gt; &amp; report/);
 assert.match(email.html,/KB1234567/);
 assert.match(email.html,/&lt;image&gt;/);
 assert.match(email.html,/https:\/\/example.test\/vendor\?a=2&amp;b=3/);
 assert.doesNotMatch(email.html,/<device>|<image>|<script>/);
 assert.match(email.html,/data:image\/png;base64,/);
});
test('incomplete count data falls back to original summary without inventing zeros',()=>{
 const email=formatAdvisoryEmail({counts:{},summary:'Unknown\n<synthetic>'});
 assert.equal(email.plain,'Unknown\n<synthetic>');
 assert.match(email.html,/Unknown/);
 assert.match(email.html,/&lt;synthetic&gt;/);
 assert.doesNotMatch(email.html,/<table/);
});
test('customer template is scoped, omits raw rows and unsafe source URL, and states accepted risk',()=>{
 const customer=formatCustomerEmail({...report,customer:'Example <customer>',asset_count:20,
  rows:[{device:'do-not-copy.example'}],source_url:'javascript:alert(1)',summary:'Swedish safe summary'});
 assert.equal(customer.plain,'Swedish safe summary');
 assert.match(customer.html,/lang="sv"/);
 assert.match(customer.html,/Example &lt;customer&gt;/);
 assert.match(customer.html,/Listad i CISA KEV/);
 assert.match(customer.html,/Åtgärd verifierad: 1/);
 assert.match(customer.html,/Accepterad risk innebär inte att sårbarheten är åtgärdad/);
 assert.doesNotMatch(customer.html,/do-not-copy\.example|javascript:|<customer>/);
});

test('internal report copy uses plural wording for multiple fixes and risks',()=>{
 const result=formatAdvisoryEmail({...report,counts:{...counts,fixed:2,risk_accepted:3}});
 assert.match(result.html,/2 verified fixes and 3 accepted risks/);
});
