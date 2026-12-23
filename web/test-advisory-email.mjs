import assert from 'node:assert/strict';
import test from 'node:test';
import {formatAdvisoryEmail} from './advisory-email.mjs';

const counts={affected_firmware:14,unresolved:12,needs_review:2,completed:3,fixed:1,risk_accepted:1,unassessed:4};
test('advisory email preserves assessment uncertainty and escapes title text',()=>{
 const email=formatAdvisoryEmail({
  counts,title:'Synthetic <device> & report',advisory_id:'SYNTH-01',severity:'High',
  as_of:'2026-12-18T21:40:00Z',customer_count:2,rows:[{},{}],
 });
 assert.match(email.plain,/Affected firmware: 14/);
 assert.match(email.plain,/Completed includes 1 fixed and 1 risk accepted/);
 assert.match(email.plain,/Not assessed: 4/);
 assert.match(email.html,/<table .*?>/);
 assert.match(email.html,/&lt;device&gt; &amp; report/);
 assert.doesNotMatch(email.html,/<device>/);
});
test('incomplete count data falls back to the original summary without inventing zeros',()=>{
 assert.deepEqual(formatAdvisoryEmail({counts:{},summary:'Unknown\n<synthetic>'}),
  {plain:'Unknown\n<synthetic>',html:'<div>Unknown<br>&lt;synthetic&gt;</div>'});
});
