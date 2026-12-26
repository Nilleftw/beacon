import assert from 'node:assert/strict';
import test from 'node:test';
import {formatAdvisoryEmail,formatCustomerEmail} from './advisory-email.mjs';

const counts={affected_firmware:14,unresolved:12,needs_review:2,completed:3,fixed:1,risk_accepted:1,unassessed:4,not_affected:0};
const report={
 counts,title:'Synthetic <device> & report',advisory_id:'SYNTH-01',severity:'High',cvss_base_score:8.8,
 as_of:'2026-12-18T21:40:00Z',customer_count:2,rows:[{},{}],
 source_url:'https://example.test/vendor?a=2&b=3',published:'2026-12-17',updated:'2026-12-18',
 kev_label:'Listed (CVE-2099-11111)',kev_matches:['CVE-2099-11111'],cves:['CVE-2099-11111'],
 kev_released_at:'2026-12-18 00:00 UTC',
 vendor:'microsoft',remediation_targets:[{product:'Windows Server 2022 <image>',installed_version:'20348.100',count:2,fix:'KB1234567 (build 20348.200)'}],
 summary:'Affected OS builds: 14\nNot assessed: 4\nVendor source: https://example.test/vendor?a=2&b=3',
 next_steps:['Verify pending or uncertain assessments.'],
};
test('advisory email preserves assessment uncertainty and escapes title, product and source text',()=>{
 const email=formatAdvisoryEmail(report);
 assert.equal(email.plain,report.summary);
 assert.match(email.html,/Devices running affected software/);
 assert.match(email.html,/Of the completed work: 1 verified fix and 1 accepted risk/);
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
 assert.doesNotMatch(email.html,/<th scope=/);
});
test('customer template is scoped, omits raw rows and unsafe source URL, and omits internal workflow',()=>{
 const customer=formatCustomerEmail({...report,customer:'Example <customer>',asset_count:20,
  rows:[{device:'do-not-copy.example'}],source_url:'javascript:alert(1)',summary:'Swedish safe summary'},'sv');
 assert.equal(customer.plain,'Swedish safe summary');
 assert.match(customer.html,/lang="sv"/);
 assert.match(customer.html,/Example &lt;customer&gt;/);
 assert.match(customer.html,/Har utnyttjats i attacker \(CISA KEV\)/);
 assert.match(customer.html,/14 av 20 registrerade enheter kör en sårbar version/);
 assert.doesNotMatch(customer.html,/accepterad risk|Kvar att åtgärda|avslutade ärenden|Status för alla/);
 assert.doesNotMatch(customer.html,/do-not-copy\.example|javascript:|<customer>/);
});

test('internal report copy uses plural wording for multiple fixes and risks',()=>{
 const result=formatAdvisoryEmail({...report,counts:{...counts,fixed:2,risk_accepted:3}});
 assert.match(result.html,/2 verified fixes and 3 accepted risks/);
});

test('affected software is separate from workflow buckets; scope, UTC and confirmed fixes remain exact',()=>{
 const result=formatAdvisoryEmail({...report,counts:{...counts,completed:8,fixed:1,risk_accepted:2}});
 assert.match(result.html,/2026-12-18 21:40 UTC/);
 assert.match(result.html,/Report includes 2 customers/);
 assert.match(result.html,/Devices running affected software: 14/);
 assert.doesNotMatch(result.html,/<th scope="row"[^>]*>Devices running affected software/);
 assert.match(result.html,/Of the completed work: 1 verified fix and 2 accepted risks/);
 assert.match(result.html,/5 closed another way/);
});
test('zero and unknown customer coverage, omitted CVEs and groups, and long escaped fields',()=>{
 const zero=formatCustomerEmail({...report,customer:'Long & <customer>',asset_count:0,counts:Object.fromEntries(Object.keys(counts).map(k=>[k,0])),remediation_targets:[],kev_matches:[],kev_label:'Unavailable'},'sv');
 assert.match(zero.html,/0 registrerade enheter/);
 assert.match(zero.html,/Det går därför inte att avgöra om ni är berörda/);
 assert.match(zero.html,/CISA KEV: uppgift saknas/);
 assert.doesNotMatch(zero.html,/Uppdatera till/);
 const dense=formatCustomerEmail({...report,customer:'Long & <customer>',cves:Array.from({length:22},(_,i)=>'CVE-2099-'+(10000+i)),remediation_targets:Array.from({length:12},(_,i)=>({product:'LongProduct'+i,count:2,fix:'No compatible fix confirmed'})),remediation_target_groups_omitted:7,remediation_target_devices_omitted:14,counts:{...counts,affected_firmware:38,unresolved:38}},'sv');
 assert.match(dense.html,/\(\+2 fler hos leverantören\)/);
 assert.match(dense.html,/7 ytterligare versionsgrupper/);
 assert.match(dense.html,/Ingen kompatibel fix bekräftad/);
 assert.match(dense.html,/Long &amp; &lt;customer&gt;/);
 assert.doesNotMatch(dense.html,/<customer>|CVE-2099-10021/);
});

test('both reports use the single safe vendor link as the advisory ID and a compact final disclaimer',()=>{
 for(const formatter of [formatAdvisoryEmail,formatCustomerEmail]){
  const {html}=formatter({...report,customer:'Example customer'});
  assert.match(html,/<a href="https:\/\/example.test\/vendor\?a=2&amp;b=3"[^>]*>SYNTH-01<\/a>/);
  assert.match(html,/<h2[^>]*>Synthetic &lt;device&gt; &amp; report<\/h2>/);
  assert.equal((html.match(/<a href=/g)||[]).length,2);
  assert.match(html,/https:\/\/www.cve.org\/CVERecord\?id=CVE-2099-11111/);
  assert.match(html,/<p style="[^"]*font-size:12px;line-height:16px;[^"]*">(?:Only registered devices|Bara registrerade enheter)/);
  assert.ok(html.indexOf('font-size:12px;line-height:16px;')>html.indexOf('2026-12-17'));
  for(const unsafe of ['javascript:alert(1)','http://example.test/','https://user:pass@example.test/']){
   const {html:blocked}=formatter({...report,customer:'Example customer',source_url:unsafe});
   assert.match(blocked,/<h2[^>]*>Synthetic &lt;device&gt; &amp; report<\/h2>/);
   assert.doesNotMatch(blocked,/href="(?:javascript:|http:|https:\/\/user:)/);
   assert.equal((blocked.match(/<a href=/g)||[]).length,1);
  }
 }
});

test('severity pills match dark Carbon and never manufacture a score; single CVE is linked once',()=>{
 for (const formatter of [formatAdvisoryEmail,formatCustomerEmail]){
  for (const [severity,background,foreground] of [['Critical','#a2191f','#ffd7d9'],['High','#8a3800','#ffd9be'],['Medium','#525252','#f4f4f4'],['Low','#525252','#f4f4f4'],['Unscored','#525252','#f4f4f4']]){
   const html=formatter({...report,customer:'Example',severity,cvss_base_score:severity==='Unscored'?null:8.8,advisory_id:report.cves[0],kev_matches:[],kev_label:'Not listed'}).html;
   assert.ok(html.includes('background:'+background+';color:'+foreground+';font-size:14px'));
   assert.equal((html.match(/<a href=/g)||[]).length,1);
   assert.match(html,/<a href="[^"]+"[^>]*>CVE-2099-11111<\/a>/);
   assert.doesNotMatch(html,/<h2[^>]*><a/);
   assert.equal((html.match(/>CVE-2099-11111</g)||[]).length,1);
   assert.equal(html.includes('8.8</span>'),severity!=='Unscored');
  }
  const html=formatter({...report,customer:'Example',cvss_base_score:null}).html;
  assert.ok(html.includes('background:#4d5358;color:#f2f4f8'));
  assert.doesNotMatch(html,/8.8<\/span>/);
 }
});

test('all report table columns are equal, left-aligned and preserve affected installed version',()=>{
 for(const formatter of [formatAdvisoryEmail,formatCustomerEmail]){
  const html=formatter({...report,customer:'Example'}).html;
  assert.equal((html.match(/<th scope="col" width="25%"/g)||[]).length,4);
  assert.equal((html.match(/<th scope="col" width="50%"/g)||[]).length,formatter===formatCustomerEmail?0:2);
  assert.match(html,/>20348\.<wbr>100<\/td>/);
  assert.doesNotMatch(html,/text-align:right/);
 }
});

test('report snapshot is labeled; published date remains and updated/KEV catalog date are hidden',()=>{
 for(const formatter of [formatAdvisoryEmail,formatCustomerEmail]){
  const html=formatter({...report,customer:'Example'}).html;
  assert.match(html,/(?:Report as of|Lägesbild från): 2026-12-18 21:40 UTC/);
  assert.match(html,/(?:Published|Publicerad): 2026-12-17/);
  assert.doesNotMatch(html,/(?:Updated|Uppdaterad|Catalog|Katalog):|2026-12-18 00:00 UTC/);
 }
});

test('concise report preserves partial KEV scope, count overlap, other closure and omitted device totals',()=>{
 const data={...report,customer:'Example',asset_count:50,counts:{...counts,affected_firmware:38,unresolved:38,completed:3,fixed:1,risk_accepted:1},
  cves:['CVE-2099-11111','CVE-2099-11112'],kev_matches:['CVE-2099-11111'],
  remediation_targets:Array.from({length:12},(_,i)=>({product:'Example '+i,installed_version:'1.2.3',count:2,fix:'1.2.4'})),
  remediation_target_groups_omitted:7,remediation_target_devices_omitted:14};
 for(const formatter of [formatAdvisoryEmail,formatCustomerEmail]){
  const html=formatter(data).html;
  assert.match(html,/(?:Has been used in attacks|Har utnyttjats i attacker) \(CISA KEV\): CVE-2099-11111/);
  assert.match(html,/(?:Showing 24 of 38 (?:affected )?devices|Visar 24 av 38 berörda enheter)/);
  assert.match(html,/(?:14 devices in 7 more version groups|14 enheter i 7 ytterligare versionsgrupper)/);
  if(formatter===formatAdvisoryEmail){assert.match(html,/Status for all 50 devices/);assert.match(html,/1 closed another way/);}
  else assert.doesNotMatch(html,/Status för alla|avslutade på annat sätt|accepterad risk/);
  assert.doesNotMatch(html,/(?:Update to|Uppdatera till) 1.2.4/);
 }
});


test('customer impact report clearly distinguishes unknown coverage from confirmed affected',()=>{
 const html=formatCustomerEmail({...report,asset_count:10,customer:'Example',customer_uncertain_count:10,
 counts:{...counts,affected_firmware:0,unresolved:0,needs_review:6,unassessed:4},remediation_targets:[]},'sv').html;
 assert.match(html,/Inga registrerade enheter har bekräftats köra en sårbar version/);
 assert.match(html,/För 10 enheter saknas en säker bedömning/);
 assert.doesNotMatch(html,/Status för alla|Inte berörda|Kvar att åtgärda|accepterad risk/);
});

test('both report headers include short source context; customer action covers uncertainty and missing fixes',()=>{
 const data={...report,customer:'Example',source_context:[{cve:report.cves[0],description:'A short public source statement.'}],
  asset_count:20,customer_uncertain_count:4,customer_has_unconfirmed_fix:true,
  remediation_targets:[{product:'FortiManager',installed_version:'7.4.9',count:14,fix:'Not confirmed'}]};
 for(const fmt of [formatAdvisoryEmail,formatCustomerEmail]){
  const html=fmt(data).html;
  assert.match(html,/A short public source statement/);
  assert.ok(html.indexOf('A short public source statement')<html.indexOf('Recommended action')||fmt===formatCustomerEmail);
 }
 const html=formatCustomerEmail(data,'sv').html;
 assert.match(html,/Om en fix saknas, följ leverantörens råd/);
 assert.match(html,/Kontrollera även enheter där bedömningen är osäker/);
});

test('customer English is default; both languages use the same snapshot with distinct text',()=>{
 const data={...report,customer:'Example',asset_count:20,customer_uncertain_count:1,
  summaries:{en:'English summary',sv:'Svensk sammanfattning'},
  source_context:[{cve:report.cves[0],description:'Original source description'}],
  remediation_targets:[{product:'FortiManager',installed_version:'7.4.9',count:14,fix:'No compatible fix confirmed'}]};
 const en=formatCustomerEmail(data),sv=formatCustomerEmail(data,'sv');
 assert.equal(en.plain,'English summary');assert.equal(sv.plain,'Svensk sammanfattning');
 assert.match(en.html,/lang="en"/);assert.match(sv.html,/lang="sv"/);
 assert.match(en.html,/14 of 20 registered devices are running affected software/);
 assert.match(sv.html,/14 av 20 registrerade enheter kör en sårbar version/);
 assert.match(en.html,/1 device could not be assessed with certainty/);
 assert.match(sv.html,/För 1 enhet saknas en säker bedömning/);
 assert.match(en.html,/No compatible fix confirmed/);assert.match(sv.html,/Ingen kompatibel fix bekräftad/);
 for(const email of [en,sv])assert.match(email.html,/Original source description/);
 assert.doesNotMatch(en.html,/Sårbarhetsinformation|accepterad risk/);
 assert.doesNotMatch(sv.html,/Vulnerability information|No compatible fix confirmed/);
});
