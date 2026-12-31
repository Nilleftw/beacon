import {paintedContrast} from './completion-contrast.mjs';
import {notes} from './fortios-fixture.mjs';
import {expect,test} from '@playwright/test';
import {formatAdvisoryEmail,formatCustomerEmail} from '../../advisory-email.mjs';

test.use({timezoneId:'UTC'});

const withVersions='FG-IR-26-900';
const withoutVersions='FG-IR-26-901';
const cve='CVE-2099-90001';
const additionalCves=['CVE-2099-90002','CVE-2099-90003'];
const cisco='cisco-sa-synthetic-ticket18';
const sourceOnly='https://fortiguard.fortinet.com/psirt/FG-IR-26-902';
const host='synthetic-international-distribution-primary-edge-firewall.example.test';
const customer='Synthetic Nordic Freight and Cold-Chain Logistics Operations';
const historyReason='Synthetic technician decision recorded after reviewing the appliance and the vendor guidance. '.repeat(5).trim();
const site='International distribution warehouse and operations centre';
const cases=[withVersions,withoutVersions].map((id,index)=>({
 vendor:'fortinet',advisory_id:id,content_sha256:String(index+1).repeat(64),
 title:index===0?'Synthetic advisory for the international distribution network and remote-access infrastructure':'Synthetic advisory without structured version data',
 vendor_summary:'Synthetic source summary for reviewing the guidance and device assessments.',
 affected_products:['FortiOS'],cves:index===0?[cve,...additionalCves]:[cve],advisory_severity:index===0?'HIGH':'LOW',
 ...(index===0?{advisory_cvss_base_score:7.5}:{}),
 cisa_kev:index===0,published_date:'2026-12-01',
}));
cases.push({vendor:'cisco',advisory_id:cisco,title:'Synthetic Cisco advisory',advisory_severity:'MEDIUM',product_scope_needs_review:true});
cases.push({vendor:'fortinet',advisory_id:'',title:'Synthetic advisory with only a source',source_url:sourceOnly});
const customers=[{id:'a',name:customer},{id:'b',name:'Synthetic Kestrel Research'},{id:'c',name:'Synthetic Water Services'}];
const findings=Array.from({length:280},(_,index)=>({
 asset_id:'asset-'+index,tenant_id:customers[index%3].id,site_id:'site-'+customers[index%3].id,
 hostname:index===0?host:'synthetic-device-'+String(index).padStart(3,'0')+'.example.test',
 vendor:'fortinet',vendor_advisory_id:withVersions,product:'fortios',model:'FG-60F',version:index===0?null:'7.4.3',
 match_state:index%4===2?'UNKNOWN':'AFFECTED',workflow_state:index%4===3?'RESOLVED':'NEW',
 exposure_state:'UNKNOWN',matched_kev:index===0?[cve]:[],
}));
const reportFixture={vendor:'fortinet',title:'Synthetic internal snapshot: '+cases[0].title,
 advisory_id:withVersions,severity:'High',as_of:'2026-12-01 10:00 UTC',
 published:'2026-11-29',updated:'2026-12-01',customer_count:2,asset_count:6,
 cves:[cve],kev_label:'Listed ('+cve+')',kev_matches:[cve],kev_released_at:'2026-12-01 00:00 UTC',
 counts:{affected_firmware:2,unresolved:1,needs_review:1,unassessed:1,completed:2,fixed:1,risk_accepted:1,not_affected:1},
 remediation_targets:[{product:'FortiManager',count:1,fix:'7.4.13'}],remediation_target_groups_omitted:0,
 next_steps:['Review patch plans for one device with a confirmed fix.','Check uncertain or pending assessments.'],
 source_url:'https://fortiguard.fortinet.com/psirt/'+withVersions,
 summary:'Synthetic internal snapshot\nUnresolved: 1\nNot assessed: 1\nVerified fixes: 1',
 rows:[{customer,site,device:host,product:'FortiManager',firmware:'7.4.9',status:'Unresolved',fix:'7.4.13'}],
};
const customerFixture=Object.fromEntries(Object.entries(reportFixture).filter(([key])=>key!=='rows'));
const customerReportFixture={...customerFixture,customer,title:'Synthetic customer advisory update',
 summary:'Synthetic customer advisory update\n2 of 6 registered devices are running affected software.',
 summaries:{en:'Synthetic customer advisory update\n2 of 6 registered devices are running affected software.',
 sv:'Synthetic customer advisory update\n2 av 6 registrerade enheter kör en sårbar version.'}};
const revision={
 cves:[cve],
 fortinet_affected_ranges:{entries:{0:{'FortiOS 7.4':['7.4.0 through 7.4.3']}}},
 fortinet_remediations:{items:[{vulnerability_index:0,cve,
  product_ids:['FortiOS'],details:'FortiOS 7.4: Upgrade to 7.4.4 or above'}]},
};

async function fixture(page,baseURL,{canRecord=true,onWrite,longStatuses=false,withRowEvidence=false,designSample=false}={}){
 const rows=findings.map(row=>({...row,latest_revision_sha256:"1".repeat(64),latest_asset_fingerprint:"2".repeat(64)}));
 if(withRowEvidence)rows[0].matched_firmware_scopes=["FortiOS 7.4: 7.4.0 through 7.4.3"];
 if(designSample){
  const lifecycle={state:'end_of_support',end_of_support:'2026-10-01',support_source:'https://docs.fortinet.com/synthetic-lifecycle',
   vendor_final_release:'v7.4.3-build2573 (Mature)',vendor_final_release_source:'https://docs.fortinet.com/synthetic-release'};
  Object.assign(rows[0],{model:'FG-60F',model_display:'FortiGate 60F next-generation branch edge appliance',version:'v7.4.9-build2800',
   matched_firmware_scopes:['FortiOS 7.4: 7.4.0 through 7.4.9','FortiOS 7.4: 7.4.9 build 2800 confirmed in the vendor scope'],
   model_lifecycle:lifecycle,evaluated_at:'2026-12-01T10:00:27Z',verification_action:'CHECK_SSL_VPN_HISTORY',
   evaluation_stale:false,
   fortinet_first_fixed:{version:'7.4.13',source:'csaf',advisory:withVersions,revision:'1'.repeat(64),
    product:'fortios',installed:'v7.4.9-build2800',model:'FG-60F',recorded_platform:null,edition:null}});
  Object.assign(rows[1],{evaluation_stale:true,recheck_reason:'ASSET',workflow_state:'RECHECK_PENDING',
   evaluated_at:'2026-12-01T10:00:27Z'});
  Object.assign(rows[2],{version:'7.4.13',fixed_firmware_from:'7.4.13',match_state:'NOT_AFFECTED',
   workflow_state:'NEW',evaluation_stale:false,evaluated_at:'2026-12-01T10:00:27Z'});
  rows.length=3;
 }
 if(longStatuses){rows[0].workflow_state="NOT_APPLICABLE";rows[3].workflow_state="AWAITING_VERIFICATION";}
 const workflow="/api/findings/asset-0/fortinet/"+withVersions+"/workflow";
 const events=[{id:"event-0",state:"INVESTIGATING",reason:historyReason,actor_label:"Synthetic technician",created_at:"2026-12-01T10:00:27Z"}];
 const origin=new URL(baseURL).origin;
 const gates=new Map(cases.map(({advisory_id:id})=>{
  let release,seen;
  const waiting=new Promise(resolve=>{seen=resolve;});
  const hold=new Promise(resolve=>{release=resolve;});
  return [id,{release,waiting,seen,hold}];
 }));
 await page.route('**/*',async route=>{
  const request=route.request(),url=new URL(request.url());
  if(url.origin!==origin)return route.abort();
  if(request.method()==='POST'&&url.pathname===workflow&&onWrite){
   const data=request.postDataJSON();
   onWrite(data);
   rows[0].workflow_state=data.state;
   events.unshift({...data,id:'event-1',actor_label:'Synthetic technician',created_at:'2026-12-02T10:00:00Z'});
   return route.fulfill({json:events[0]});
  }
  if(request.method()!=='GET')return route.abort();
  const offset=Number(url.searchParams.get('offset'))||0;
  const limit=Number(url.searchParams.get('limit'))||100;
  const items=rows=>route.fulfill({json:{items:rows.slice(offset,offset+limit),has_more:rows.length>offset+limit}});
  switch(url.pathname){
   case '/api/fortios-releases':return items(notes);
   case '/auth/session':return route.fulfill({json:{authenticated:true}});
   case '/api/context':return route.fulfill({json:{tenant_id:'a',name:customer}});
   case '/api/msp/workspaces':return items(customers.map(entry=>({...entry,can_record:canRecord})));
   case '/api/teams':return items([]);
   case '/api/sites':return items([{id:'site-a',name:site}]);
   case '/api/msp/overview':return items(customers.map(entry=>({
    workspace_id:entry.id,workspace:entry.name,site_id:'site-'+entry.id,site,
   })));
   case '/api/advisories':return items(cases);
   case '/api/internal-advisory-report':return route.fulfill({json:reportFixture});
   case '/api/customers/a/advisory-response':return route.fulfill({json:customerReportFixture});
   case '/api/msp/advisory-status':return items(cases.filter(entry=>entry.advisory_id).map(entry=>({
    vendor:entry.vendor,advisory_id:entry.advisory_id,open_decisions:1,
   })));
   case workflow:return items(events);
   case '/api/findings':{
    const id=url.searchParams.get('advisory_id'),gate=gates.get(id);
    gate.seen();
    await gate.hold;
    return items(id===withVersions?rows.filter(row=>row.tenant_id===url.searchParams.get('workspace_id')):[]);
   }
   default:
    if(url.pathname.startsWith('/api/advisories/fortinet/')){
     const sample=designSample?{...revision,
      fortinet_affected_ranges:{entries:{0:{'FortiOS 7.4':['7.4.0 through 7.4.12']}}},
      fortinet_remediations:{items:[{vulnerability_index:0,cve,
       product_ids:['FortiOS'],details:'FortiOS 7.4: Upgrade to 7.4.13 or above'}]}}:revision;
     return route.fulfill({json:url.pathname.includes(withVersions)?sample:{source_format:'CVRF'}});
    }
    return /^\/(?:api|auth)\//.test(url.pathname)?items([]):route.continue();
  }
 });
 return gates;
}
async function enableDeviceSelection(page){
 const trigger=page.getByRole('button',{name:'Filter devices and customers',exact:true});
 await page.getByRole('button',{name:'Select devices',exact:true}).press('Enter');
 await expect(trigger).toHaveAttribute('aria-expanded','false');
}
async function capture(page,testInfo,name){
 await page.evaluate(async()=>{await document.fonts.ready;scrollTo(0,0);});
 await page.screenshot({path:testInfo.outputPath(name+'.png'),animations:'disabled'});
}
const exact=(page,text)=>page.getByText(text,{exact:true});

for(const width of [1512,1065,390]){
 test('vendor guidance keeps its open panel and focus at '+width+'px',async({page,baseURL},testInfo)=>{
  await page.setViewportSize({width,height:width===390?844:982});
  const gates=await fixture(page,baseURL);
  await page.goto('/#/advisories');
  await expect(page.locator('html')).toHaveClass('cds--g100');
  const guidance=page.getByRole('button',{name:'Vendor guidance',exact:true});
  const details=page.getByRole('tab',{name:'Vendor advisory',exact:true});
  const dialog=page.getByRole('tabpanel',{name:'Vendor advisory',exact:true});
  const devices=page.getByRole('table',{name:'Devices and customers',exact:true});
  const versions=page.getByRole('table',{name:'Affected and fixed versions',exact:true});
  const overview=page.getByRole('region',{name:'Advisory overview',exact:true});

  try{
   for(const id of [withVersions,withoutVersions]){
    const open=page.getByRole('link',{name:'Open '+id,exact:true});
    await open.press('Enter');
    const gate=gates.get(id);
    await gate.waiting;
    await expect(devices).toHaveCount(0);
    await expect(guidance).toHaveCount(0);
    await expect(details).toBeVisible();
    await expect(overview.getByText('Firmware matching does not verify configuration exposure or upgrade compatibility.',{exact:true})).toBeVisible();
    await expect(dialog).toBeHidden();
    const back=page.getByRole('link',{name:'Back to Advisories',exact:true});
    await expect(back.locator('svg[aria-hidden="true"]')).toBeVisible();
    const title=overview.getByRole('heading',{level:1});
    const eyebrow=overview.getByText(id===withVersions?cve+' +2 more':cve,{exact:true});
    await expect(eyebrow).toBeVisible();
    expect((await eyebrow.boundingBox()).y).toBeLessThan((await title.boundingBox()).y);
    if(width!==390)await details.press('Enter');
    else await details.click();

    const content=id===withVersions?versions.getByText('7.4.4 or later',{exact:true}):
     exact(page,'No affected or fixed versions could be displayed. Check the source advisory.');
    await expect(content).toBeVisible();
    await expect(dialog.getByText('Compare affected and fixed versions by product in Vendor advisory details.',{exact:true})).toHaveCount(0);
    if(id===withoutVersions)await expect(dialog.getByText('Check the source advisory for version information.',{exact:true})).toBeVisible();
    await expect(dialog.getByText('Firmware matching does not verify the device configuration.',{exact:true})).toBeVisible();
    await expect(dialog.getByText(id===withVersions?'Listed':'Not listed',{exact:true})).toBeVisible();
    const url='https://fortiguard.fortinet.com/psirt/'+id;
    const source=overview.getByRole('link',{name:id,exact:true});
    await expect(source).toHaveAttribute('href',url);
    const vendorLinks=page.getByRole('main').locator('a[href="'+url+'"]');
    await expect(vendorLinks).toHaveCount(1);
    const technical=dialog.getByRole('button',{name:'CVSS and identifiers'});
    await technical.press('Enter');
    const identifiers=dialog.getByLabel('Advisory identifiers',{exact:true});
    await expect(identifiers.getByText(id===withVersions?[cve,...additionalCves].join(', '):cve,{exact:true})).toBeVisible();
    await details.focus();
    await expect(details).toBeFocused();
    const trigger=await details.elementHandle();
    await capture(page,testInfo,id+'-loading');

    gate.release();
    await expect(devices).toBeHidden();
    await expect(dialog).toBeVisible();
    await expect(content).toBeVisible();
    await expect(details).toBeFocused();
    expect(await details.evaluate((node,initial)=>node===initial,trigger)).toBe(true);
    await trigger.dispose();
    const devicesTab=page.getByRole('tab',{name:'Devices',exact:true});
    await devicesTab.press('Enter');
    await expect(devicesTab).toBeFocused();
    if(id===withVersions)await expect(devices).toBeVisible();
    else await expect(devices).toHaveCount(0);
    const kev=overview.getByLabel('Known exploitation',{exact:true});
    if(id===withVersions)await expect(kev).toContainText('CISA KEV');
    else await expect(kev).toHaveCount(0);
    const severity=overview.getByLabel('Severity',{exact:true});
    await expect(severity).toHaveText(id===withVersions?'High CVSS 7.5':'Low');
    const score=severity.locator('.advisory-cvss-score');
    if(id===withVersions)await expect(score.locator('.cds--assistive-text')).toHaveText('CVSS');
    else await expect(score).toHaveCount(0);
    await expect(overview.getByRole('progressbar')).toHaveCount(0);
    const expected=id===withVersions?[280,210,70,0]:[0,0,0,0];
    const labels=['Assessed devices','Work remaining','Completed','Not affected'];
    for(let i=0;i<labels.length;i++){
     if(width===390)await expect(page.getByRole('combobox',{name:'Filter by device status'}).locator('option').filter({hasText:labels[i]+' ('+expected[i]+')'})).toHaveCount(1);
     else await expect(page.getByRole('tab',{name:labels[i]+' ('+expected[i]+')',exact:true})).toBeVisible();
    }
    if(id===withVersions){
     const rows=devices.locator('tbody > tr');
     await expect(rows).toHaveCount(25);
     await expect(overview.getByLabel('Known exploitation')).toBeVisible();
     await expect(overview).toContainText('High');
     await capture(page,testInfo,'dense-closed');
     const containerSize=await devices.evaluate(table=>{
      const container=table.closest('.scenario-table-scroll');
      return {overflow:getComputedStyle(container).overflowX,scroll:container.scrollWidth,visible:container.clientWidth};
     });
     if(width===1065){
      expect(containerSize.overflow).toMatch(/auto|scroll/);
      expect(containerSize.scroll).toBeGreaterThan(containerSize.visible);
     }else expect(containerSize.scroll).toBeLessThanOrEqual(containerSize.visible+1);
     const mobileFilter=page.getByRole('combobox',{name:'Filter by device status',exact:true});
     const rail=page.getByRole('tablist',{name:'Filter by device status'});
     if(width===390)await mobileFilter.selectOption({label:'Work remaining (210)'});
     else await rail.getByRole('tab',{name:'Work remaining (210)',exact:true}).click();
     await expect(rows.first()).not.toContainText('Completed');
     if(width===390)await mobileFilter.selectOption({label:'Assessed devices (280)'});
     else await rail.getByRole('tab',{name:'Assessed devices (280)',exact:true}).press('Enter');
     const expand=devices.getByRole('button',{name:'Details for '+host,exact:true});
     const row=devices.locator('tbody > tr').first();
     const statusCell=width===390?'host':'decision';
     const action=row.locator('[data-table-column="'+statusCell+'"]').getByRole('combobox',{name:'Change status for '+host,exact:true});
     await expect(expand).toHaveAttribute('aria-expanded','false');
     await expect(action.locator('.cds--list-box__label')).toHaveText('Unresolved');
     const statusFits=await action.evaluate(node=>{
      const label=node.querySelector('.cds--list-box__label');
      return label.scrollWidth<=label.clientWidth+1;
     });
     expect(statusFits).toBe(true);
     if(width===390){
      await action.click();
      await expect(expand).toHaveAttribute('aria-expanded','false');
      await page.getByRole('option',{name:'Planned',exact:true}).click();
     }else{
      await action.press('Enter');
      await action.press('End');
      await action.press('Enter');
     }
     const statusDialog=page.getByRole('dialog',{name:'Change status for '+host,exact:true});
     await expect(statusDialog.getByLabel('Reason (required)',{exact:true})).toBeFocused();
     await expect(statusDialog.getByLabel('New status',{exact:true})).toHaveValue(width===390?'PLANNED':'NOT_APPLICABLE');
     await page.keyboard.press('Escape');
     await expect(action).toBeFocused();
     await expect(action.locator('.cds--list-box__label')).toHaveText('Unresolved');
     await expect(action).toHaveAttribute('title','Unresolved');
     await expect(expand).toHaveAttribute('aria-expanded','false');
     await expand.press('Enter');
     await expect(expand).toHaveAttribute('aria-expanded','true');
     await expect(devices).toContainText('Assessment evidence');
     const rowDetails=devices.getByRole('button',{name:'Actions for '+host,exact:true});
     await rowDetails.press('Enter');
     await page.getByRole('menuitem',{name:'View work history',exact:true}).press('Enter');
     const historyDialog=page.getByRole('dialog',{name:'Work history'});
     await expect(historyDialog.getByText(historyReason,{exact:true})).toBeVisible();
     await expect(historyDialog.locator('time[datetime="2026-12-01T10:00:27Z"]')).toHaveText('2026-12-01 10:00:27 UTC');
     expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
     if(width!==1065)expect(await devices.evaluate(table=>table.parentElement.scrollWidth)).toBeLessThanOrEqual(
      await devices.evaluate(table=>table.parentElement.clientWidth+1));
     await page.keyboard.press('Escape');
     await expect(historyDialog).toBeHidden();
     await expect(rowDetails).toBeFocused();
     await rowDetails.click();
     await page.getByRole('menuitem',{name:'Change firmware',exact:true}).click();
     const firmwareDialog=page.getByRole('dialog',{name:/Record installed firmware/});
     await expect(firmwareDialog.getByText('Product',{exact:true})).toBeVisible();
     await expect(firmwareDialog.getByText('FortiOS',{exact:true})).toBeVisible();
     await firmwareDialog.getByRole('button',{name:'Cancel',exact:true}).click();
     await expect(vendorLinks).toHaveCount(1);
     expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
     if(width===390){
      await devices.getByText('Assessment evidence',{exact:true}).scrollIntoViewIfNeeded();
      await page.screenshot({path:testInfo.outputPath('dense-device.png'),animations:'disabled'});
     }else await capture(page,testInfo,'dense-device');
     await expand.press('Enter');
     const columns=page.getByRole('button',{name:'Columns',exact:true});
     await columns.press('Enter');
     const chooser=page.getByRole('dialog',{name:'Visible columns',exact:true});
     await expect(chooser).toBeVisible();
     const reasonColumn=chooser.getByRole('checkbox',{name:'Reason',exact:true});
     await expect(reasonColumn).not.toBeChecked();
     await reasonColumn.press('Space');
     await expect(reasonColumn).toBeChecked();
     await chooser.getByRole('button',{name:'Apply columns',exact:true}).click();
     await expect(columns).toBeFocused();
     if(width===1512)await expect(devices.getByRole('columnheader',{name:'Reason',exact:true})).toBeVisible();
     await page.getByRole('link',{name:'Back to Advisories',exact:true}).click();
    }else{
     await expect(versions).toHaveCount(0);
     await expect(exact(page,'No records match this view.')).toBeVisible();
     expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
     await capture(page,testInfo,'empty-fallback');
    }
   }
  }finally{for(const gate of gates.values())gate.release();}
 });
}

test('Cisco details keep one primary vendor source link',async({page,baseURL})=>{
 const gates=await fixture(page,baseURL);
 try{
  await page.goto('/#/advisories/'+encodeURIComponent('cisco:'+cisco));
  const overview=page.getByRole('region',{name:'Advisory overview',exact:true});
  const url='https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/'+cisco;
  await expect(overview.getByLabel('Vulnerability summary',{exact:true}).getByRole('link',{name:'Vendor advisory',exact:true})).toHaveCount(0);
  const links=page.getByRole('main').locator('a[href="'+url+'"]');
  await expect(links).toHaveCount(1);
  gates.get(cisco).release();
  await expect(page.getByText('No records match this view.',{exact:true})).toBeVisible();
  await expect(page.getByRole('table',{name:'Devices and customers',exact:true})).toHaveCount(0);
  await overview.getByRole('tab',{name:'Vendor advisory',exact:true}).click();
  await expect(page.getByRole('tabpanel',{name:'Vendor advisory',exact:true}).getByText('No vendor guidance could be displayed.',{exact:true})).toBeVisible();
  await expect(links).toHaveCount(1);
  await expect(overview.getByLabel('Known exploitation',{exact:true})).toHaveCount(0);
  await expect(page.getByRole('tabpanel',{name:'Vendor advisory',exact:true}).getByText('Unavailable',{exact:true})).toBeVisible();
 }finally{for(const gate of gates.values())gate.release();}
});

test('details use a descriptive source label when the advisory ID is missing',async({page,baseURL})=>{
 const gates=await fixture(page,baseURL);
 try{
  await page.goto('/#/advisories/'+encodeURIComponent('fortinet:'));
  const overview=page.getByRole('region',{name:'Advisory overview',exact:true});
  await overview.getByRole('tab',{name:'Vendor advisory',exact:true}).click();
  await expect(overview.getByRole('link',{name:'Vendor advisory',exact:true})).toHaveAttribute('href',sourceOnly);
  await expect(overview.locator('.advisory-intro-cves')).toHaveCount(0);
 }finally{for(const gate of gates.values())gate.release();}
});

test('details do not present a missing vendor source as a link',async({page,baseURL})=>{
 const gates=await fixture(page,baseURL);
 try{
  await page.route('**/api/advisories?**',route=>route.fulfill({json:{
   items:[{...cases.at(-1),source_url:null}],has_more:false,
  }}));
  await page.goto('/#/advisories/'+encodeURIComponent('fortinet:'));
  const overview=page.getByRole('region',{name:'Advisory overview',exact:true});
  await expect(overview.getByRole('heading',{level:1})).toBeVisible();
  await expect(overview.getByRole('link',{name:'Vendor advisory',exact:true})).toHaveCount(0);
  await overview.getByRole('tab',{name:'Vendor advisory',exact:true}).click();
  await expect(page.getByRole('tabpanel',{name:'Vendor advisory',exact:true})).toBeVisible();
 }finally{for(const gate of gates.values())gate.release();}
});

for(const width of [1512,390]){
 test('vendor summary formats Markdown as text and headings at '+width+'px',async({page,baseURL})=>{
  await page.setViewportSize({width,height:width===390?844:982});
  await fixture(page,baseURL);
  await page.route('**/api/advisories?**',route=>route.fulfill({json:{items:cases.map(item=>
   item.advisory_id===withVersions?{...item,vendor_summary:'The vendor described the issue. ## Workaround: Review the configuration.\n\n## Additional guidance\n\nKeep this as text: <b>vendor detail</b>.'}:item),has_more:false}}));
  await page.goto('/#/advisories');
  const row=page.getByRole('row').filter({hasText:cases[0].title}).first();
  const button=row.locator('.cds--table-expand__button');
  if(width===390)await button.click();else await button.press('Enter');
  const preview=page.getByRole('region',{name:'Summary',exact:true});
  async function check(area,level){
   await expect(area.getByText('The vendor described the issue.',{exact:true})).toBeVisible();
   await expect(area.getByRole('heading',{name:'Workaround',level,exact:true})).toBeVisible();
   await expect(area.getByText('Review the configuration.',{exact:true})).toBeVisible();
   await expect(area.getByRole('heading',{name:'Additional guidance',level,exact:true})).toBeVisible();
   await expect(area.getByText('Keep this as text: <b>vendor detail</b>.',{exact:true})).toBeVisible();
   await expect(area.locator('b')).toHaveCount(0);
   await expect(area).not.toContainText('##');
  }
  await check(preview,4);
  await page.getByRole('link',{name:'Open '+withVersions,exact:true}).press('Enter');
  const vendor=page.getByRole('tabpanel',{name:'Vendor advisory',exact:true});
  const disclosure=page.getByRole('tab',{name:'Vendor advisory',exact:true});
  await disclosure.press('Enter');
  await check(vendor,2);
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 });
}

test('the status cell changes only its device without selecting the row',async({page,baseURL},testInfo)=>{
 await page.setViewportSize({width:1512,height:982});
 const writes=[];
 const gates=await fixture(page,baseURL,{onWrite:data=>writes.push(data)});
 gates.get(withVersions).release();
 await page.goto('/#/advisories/'+encodeURIComponent('fortinet:'+withVersions));
 const devices=page.getByRole('table',{name:'Devices and customers',exact:true});
 const row=devices.locator('tbody > tr').first();
 const status=row.locator('[data-table-column="decision"]');
 const action=status.getByRole('combobox',{name:'Change status for '+host,exact:true});
 await enableDeviceSelection(page);
 const select=page.getByRole('checkbox',{name:'Select '+host,exact:true});
 await expect(select).not.toBeChecked();
 const otherStatuses=devices.locator('tbody > tr:not(:first-child) [data-table-column="decision"] .cds--list-box__label');
 const previousStatuses=await otherStatuses.allTextContents();
 expect(previousStatuses.length).toBeGreaterThan(0);
 await expect(devices.locator('tbody [data-table-column="decision"] .cds--list-box__label').filter({hasText:/^Resolved$/}).first()).toHaveText('Resolved');
 await select.press('Space');
 await expect(action).toHaveCount(0);
 await page.getByRole('button',{name:'Cancel',exact:true}).click();
 await expect(action).toBeVisible();
 await action.click();
 await expect(page.getByRole('option',{name:'Planned',exact:true})).toBeVisible();
 await expect(page.getByRole('option',{name:'Not affected',exact:true})).toHaveCount(0);
 await page.screenshot({path:testInfo.outputPath('status-menu.png')});
 await page.getByRole('option',{name:'Planned',exact:true}).click();
 const dialog=page.getByRole('dialog',{name:'Change status for '+host,exact:true});
 await expect(dialog.getByLabel('Reason (required)',{exact:true})).toBeFocused();
 await expect(dialog.getByLabel('New status',{exact:true})).toHaveValue('PLANNED');
 expect(writes).toEqual([]);
 await dialog.getByLabel('Reason (required)',{exact:true}).fill('Synthetic change scheduled');
 await dialog.getByLabel('Change or ticket reference (optional)',{exact:true}).fill('TEST-1');
 await dialog.screenshot({path:testInfo.outputPath('status-dialog.png')});
 await dialog.getByRole('button',{name:'Save status',exact:true}).click();
 await expect(action.locator('.cds--list-box__label')).toHaveText('Planned');
 await expect(otherStatuses).toHaveText(previousStatuses);
 await expect(select).not.toBeChecked();
 expect(writes).toEqual([{state:'PLANNED',reason:'Synthetic change scheduled',ticket_reference:'TEST-1',
  expected_event_id:'event-0',expected_revision_sha256:'1'.repeat(64),expected_asset_fingerprint:'2'.repeat(64)}]);
 await row.screenshot({path:testInfo.outputPath('status-row.png')});
});

test('read-only status is not an edit action',async({page,baseURL})=>{
 const gates=await fixture(page,baseURL,{canRecord:false});
 gates.get(withVersions).release();
 await page.goto('/#/advisories/'+encodeURIComponent('fortinet:'+withVersions));
 const table=page.getByRole('table',{name:'Devices and customers',exact:true});
 await expect(table.locator('tbody [data-table-column="decision"]').first()).toHaveText('Unresolved');
 await expect(table.getByRole('combobox',{name:/Change status for/})).toHaveCount(0);
 await expect(table.getByRole('checkbox',{name:'Select '+host,exact:true})).toHaveCount(0);
 await page.getByRole('button',{name:'Filter devices and customers',exact:true}).click();
 await expect(page.getByRole('button',{name:'Select devices',exact:true})).toHaveCount(0);

});

for(const width of [1512,1065,390,320]){
 test('long advisory device statuses stay fully visible at '+width+'px',async({page,baseURL},testInfo)=>{
  await page.setViewportSize({width,height:width<600?844:982});
  const gates=await fixture(page,baseURL,{longStatuses:true});
  gates.get(withVersions).release();
  await page.goto('/#/advisories/'+encodeURIComponent('fortinet:'+withVersions));
  const table=page.getByRole('table',{name:'Devices and customers',exact:true});
  for(const [name,label] of [[host,'Not applicable'],['synthetic-device-003.example.test','Awaiting verification']]){
   const select=table.getByRole('combobox',{name:'Change status for '+name,exact:true});
   await expect(select.locator('.cds--list-box__label')).toHaveText(label);
   await page.evaluate(()=>document.fonts.ready);
   const fit=await select.evaluate(node=>{
    const label=node.querySelector('.cds--list-box__label');
    return label.clientWidth-label.scrollWidth;
   });
   expect(fit).toBeGreaterThanOrEqual(-1);
   await select.locator('xpath=ancestor::tr').screenshot({path:testInfo.outputPath(label.split(' ')[0]+'.png')});
  }
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  await page.screenshot({path:testInfo.outputPath('status-viewport.png')});
 });
}

for(const width of [1512,1065,390,320]){
 test('device expansion follows columns and only toggles this page at '+width+'px',async({page,baseURL},testInfo)=>{
  await page.setViewportSize({width,height:width<600?844:982});
  const gates=await fixture(page,baseURL,{longStatuses:true});
  gates.get(withVersions).release();
  await page.goto('/#/advisories/'+encodeURIComponent('fortinet:'+withVersions));
  const table=page.getByRole('table',{name:'Devices and customers',exact:true});
  const first=table.getByRole('button',{name:'Details for '+host,exact:true});
  const row=first.locator('xpath=ancestor::tr');
  const footer=page.locator('.cds--pagination');
  const control=label=>table.getByRole('button',{name:label,exact:true});
  const expanded=table.locator('.advisory-row-details');
  await first.press('Enter');
  const firstDetails=expanded.first();
  await firstDetails.getByRole('button',{name:'Technical details'}).press('Enter');
  const basis=firstDetails.getByRole('region',{name:'Assessment basis'});
  await expect(basis.locator('dt')).toHaveText(['Vendor','Product']);
  await expect(basis.locator('dd')).toHaveText(['Fortinet','FortiOS']);
  await expect(firstDetails.getByRole('heading',{name:'Assessment evidence'})).toBeVisible();
  const layout=async()=>await expanded.first().evaluate(detail=>{
   const grid=detail.querySelector('.advisory-finding-grid'),panels=[...grid.children].map(node=>node.getBoundingClientRect());
   return {stacked:panels.every(p=>Math.abs(p.left-panels[0].left)<2),overflow:grid.scrollWidth>grid.clientWidth+1};
  });
  await expect.poll(layout).toEqual({stacked:width<1056,overflow:false});
  await expanded.first().screenshot({path:testInfo.outputPath('device-aligned.png')});
  await control('Collapse all').press('Enter');
  await expect(expanded).toHaveCount(0);
  await expect(control('Expand all')).toBeFocused();
  await control('Expand all').click();
  await expect(expanded).toHaveCount(25);
  const labels=await expanded.locator('section[aria-label]').evaluateAll(nodes=>nodes.map(node=>node.getAttribute('aria-label')));
  expect(new Set(labels).size).toBe(labels.length);
  await page.screenshot({path:testInfo.outputPath('expanded-regions.png')});
  await expect.poll(layout).toEqual({stacked:width<1056,overflow:false});
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  await footer.getByRole('button',{name:/Next page/i}).click();
  await expect(expanded).toHaveCount(0);
  await footer.getByRole('button',{name:/Previous page/i}).click();
  await expect(expanded).toHaveCount(25);
  await control('Collapse all').click();
  await expect(expanded).toHaveCount(0);
  const filterSearch=page.getByRole('searchbox',{name:'Search devices and customers',exact:true});
  await filterSearch.click();
  await filterSearch.fill(host);
  await expect(row).toBeVisible();
  await control('Expand all').press('Enter');
  await expect(expanded).toHaveCount(1);
 });
}

test('expanded device keeps a stable evidence layout when columns are hidden',async({page,baseURL})=>{
 await page.setViewportSize({width:1512,height:982});
 const gates=await fixture(page,baseURL,{withRowEvidence:true});
 gates.get(withVersions).release();
 await page.goto('/#/advisories/'+encodeURIComponent('fortinet:'+withVersions));
 const table=page.getByRole('table',{name:'Devices and customers',exact:true});
 await table.getByRole('button',{name:'Details for '+host,exact:true}).click();
 const details=table.locator('.advisory-finding-grid');
 const order=async()=>details.getByRole('heading',{level:4}).allTextContents();
 await expect.poll(order).toEqual(['Next step','Assessment evidence']);
 await expect(details.getByText('FortiOS 7.4: 7.4.0 through 7.4.3')).toBeVisible();
 const bounds=()=>details.evaluate(grid=>[...grid.children].map(node=>Math.round(node.getBoundingClientRect().left-grid.getBoundingClientRect().left)));
 const initial=await bounds();
 await page.getByRole('button',{name:'Columns',exact:true}).click();
 const chooser=page.getByRole('dialog',{name:'Visible columns',exact:true});
 for(const label of ['Model','Installed firmware'])await chooser.locator('label').filter({hasText:new RegExp('^'+label+'$')}).click();
 await chooser.getByRole('button',{name:'Apply columns',exact:true}).click();
 await details.getByRole('button',{name:'Technical details'}).press('Enter');
 const basis=table.getByRole('region',{name:'Assessment basis'});
 await expect(basis.locator('dt')).toHaveText(['Vendor','Product','Model','Installed firmware']);
 await expect(basis.locator('dd')).toHaveText(['Fortinet','FortiOS','FG-60F','Not recorded']);
 await expect.poll(order).toEqual(['Next step','Assessment evidence']);
 await expect.poll(bounds).toEqual(initial);
});

const deviceViewLabels={all:'Assessed devices',remaining:'Work remaining',complete:'Completed',unaffected:'Not affected'};
async function selectDeviceView(page,width,value,keyboard=false){
 const name='Filter by device status';
 if(width<1056){
  const select=page.getByRole('combobox',{name,exact:true});
  await select.selectOption(value);
  await expect(select).toHaveValue(value);
 }else{
  const option=page.getByRole('tablist',{name}).getByRole('tab',{name:new RegExp('^'+deviceViewLabels[value])});
  if(keyboard)await option.press('Enter');else await option.click();
  await expect(option).toHaveAttribute('aria-selected','true');
 }
}

for(const width of [1512,1065,390,320]){
 test('advisory metrics and single device view filter at '+width+'px',async({page,baseURL},testInfo)=>{
  await page.setViewportSize({width,height:width<600?844:982});
  const gates=await fixture(page,baseURL);
  gates.get(withVersions).release();
  await page.goto('/#/advisories/'+encodeURIComponent('fortinet:'+withVersions));
  const table=page.getByRole('table',{name:'Devices and customers',exact:true});
  const search=page.getByRole('searchbox',{name:'Search devices and customers',exact:true});
  const results=page.getByRole('status',{name:'Devices and customers result count',exact:true}).or(page.locator('.cds--pagination').getByText(/of (210|70|280)/).first());
  await expect(page.getByRole('progressbar')).toHaveCount(0);
  const labels=['Assessed devices (280)','Work remaining (210)','Completed (70)','Not affected (0)'];
  if(width<1056)await expect(page.getByRole('combobox',{name:'Filter by device status'}).locator('option')).toHaveText(labels);
  else await expect(page.getByRole('tablist',{name:'Filter by device status'}).getByRole('tab')).toHaveText(labels);
  if(width>=1065){
   const toolbar=page.getByRole('group',{name:'Devices and customers controls'});
   await expect(toolbar.getByRole('tablist',{name:'Filter by device status'})).toBeVisible();
   const tab=toolbar.getByRole('tab',{name:/^Work remaining/});
   expect(await tab.locator('span').first().evaluate(node=>node.scrollWidth<=node.clientWidth)).toBe(true);
  }
  await selectDeviceView(page,width,'remaining',true);
  await expect(results).toContainText('210');
  await expect(table.locator('.advisory-device-status-select .cds--list-box__label').filter({hasText:/^Resolved$/})).toHaveCount(0);
  await selectDeviceView(page,width,'complete');
  await expect(results).toContainText('70');
  await expect(table.locator('.advisory-device-status-select .cds--list-box__label').filter({hasText:/^Resolved$/}).first()).toBeAttached();
  await search.click();
  await search.fill('does not match');
  await expect(results).toHaveCount(0);
  await expect(table).toHaveCount(0);
  await expect(search).toBeVisible();
  await selectDeviceView(page,width,'all',true);
  await expect(search).toHaveValue('does not match');
  await search.fill('');
  await expect(results).toContainText('280');
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  await table.screenshot({path:testInfo.outputPath('advisory-summary.png')});
 });
}

for(const [width,light] of [[1512,false],[1512,true],[390,false],[390,true],[320,false],[320,true]])for(const canRecord of [true,false]){
 test('completed status uses readable text and success icon at '+width+'px '+(light?'light':'dark')+' '+(canRecord?'for technician':'for observer'),async({page,baseURL},testInfo)=>{
  await page.setViewportSize({width,height:width===1512?982:844});
  const gates=await fixture(page,baseURL,{longStatuses:true,canRecord});
  gates.get(withVersions).release();
  await page.goto('/#/advisories/'+encodeURIComponent('fortinet:'+withVersions));
  if(light)await page.getByRole('button',{name:'Light mode',exact:true}).click();
  await expect(page.locator('html')).toHaveClass(light?'cds--white':'cds--g100');
  const table=page.getByRole('table',{name:'Devices and customers',exact:true});
  const expand=table.getByRole('button',{name:'Details for '+host,exact:true});
  const row=expand.locator('xpath=ancestor::tr');
  const current=canRecord?row.getByRole('combobox',{name:'Change status for '+host,exact:true}):row.locator('.advisory-device-status-text[data-status-tone="completed"]');
  if(canRecord)await expect(current.locator('.cds--list-box__label')).toHaveText('Not applicable');
  else await expect(current).toContainText('Not applicable');
  const icon=row.locator('.advisory-completion-icon'),text=row.locator('.advisory-completed-label > span');
  const green=await row.evaluate(el=>{const probe=document.createElement('span');probe.style.color='var(--cds-support-success)';el.append(probe);const value=getComputedStyle(probe).color;probe.remove();return value;});
  const contrast=async(selected=false)=>{
   await expect(icon).toBeVisible();await expect(icon).toHaveAttribute('aria-hidden','true');
   const t=await paintedContrast(text),g=await paintedContrast(icon,'fill');
   console.log('COMPLETION_CONTRAST',width,light,canRecord,JSON.stringify({t,g,selected}));
   expect(t.ratio).toBeGreaterThanOrEqual(4.5);
   // The green glyph repeats exact visible text and is aria-hidden. WCAG
   // 1.4.11 excludes redundant/decorative graphics; selected state is
   // conveyed independently by the checked native checkbox and focus.
   if(!(selected&&light))expect(g.ratio).toBeGreaterThanOrEqual(3);
   expect(g.color).toBe(green);
   expect(await text.evaluate(el=>el.scrollWidth<=el.clientWidth+1)).toBe(true);
   expect(await text.evaluate(el=>{const box=el.closest('.cds--list-box__label');return !box||box.scrollWidth<=box.clientWidth+1;})).toBe(true);
  };
  await contrast();
  await expand.press('Enter');
  const detail=table.locator('.advisory-row-details');
  await expect(detail.getByText('A technician marked this device Not applicable. See Work history for the reason.',{exact:true})).toBeVisible();
  await contrast();
  const openRow=table.getByRole('button',{name:'Details for synthetic-device-006.example.test',exact:true}).locator('xpath=ancestor::tr');
  const open=canRecord?openRow.getByRole('combobox',{name:/Change status for/}):openRow.getByText('Needs review',{exact:true}).first();
  await expect(open.locator('.advisory-completion-icon')).toHaveCount(0);
  await current.scrollIntoViewIfNeeded();await page.screenshot({path:testInfo.outputPath('completed-tone.png')});
  if(canRecord){
   await current.click();await page.getByRole('option',{name:'Investigating',exact:true}).click();
   const dialog=page.getByRole('dialog',{name:'Change status for '+host,exact:true});await expect(dialog).toBeVisible();
   await page.keyboard.press('Escape');await expect(current).toBeFocused();await contrast();
   await page.getByRole('button',{name:'Select devices',exact:true}).click();
   await row.getByRole('checkbox',{name:'Select '+host,exact:true}).press('Space');
   await expect(row.getByRole('checkbox',{name:'Select '+host,exact:true})).toBeChecked();await contrast(true);
   await page.screenshot({path:testInfo.outputPath('completed-selected.png')});
  }
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 });
}

for(const width of [1512,1065,390])test('device search keeps keyboard focus and clears stale selection at '+width+'px',async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:width===1512?982:844});
 const gates=await fixture(page,baseURL);
 gates.get(withVersions).release();
 await page.goto('/#/advisories/'+encodeURIComponent('fortinet:'+withVersions));
 const search=page.getByRole('searchbox',{name:'Search devices and customers'});
 await search.click();
 await page.keyboard.type('synthetic-device-00');
 await expect(search).toHaveValue('synthetic-device-00');
 await expect(search).toBeFocused();
 const table=page.getByRole('table',{name:'Devices and customers'});
 await expect(table.locator('tbody>tr')).toHaveCount(9);
 await page.screenshot({path:info.outputPath('search.png'),animations:'disabled'});
 await enableDeviceSelection(page);
 const first=table.locator('tbody input[type=checkbox]:enabled').first();
 await first.press('Space');
 await expect(first).toBeChecked();
 await page.getByRole('button',{name:'Cancel',exact:true}).click();
 await selectDeviceView(page,width,'complete');
 await expect(table.locator('tbody input:checked')).toHaveCount(0);
 await selectDeviceView(page,width,'all');
 await expect(first).not.toBeChecked();
});

for(const width of [1512,1065,390,320])test('device facets and status shortcuts cannot conflict at '+width+'px',async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:width>390?982:844});
 const gates=await fixture(page,baseURL);
 gates.get(withVersions).release();
 await page.goto('/#/advisories/'+encodeURIComponent('fortinet:'+withVersions));
 const devices=page.getByRole('region',{name:'Devices',exact:true});
 const table=devices.getByRole('table',{name:'Devices and customers',exact:true});
 const trigger=devices.getByRole('button',{name:'Filter devices and customers',exact:true});
 const panel=devices.getByRole('complementary',{name:'Devices and customers filters',exact:true});
 const status=panel.getByRole('group',{name:'Status',exact:true});
 await trigger.press('Enter');
 await expect(panel.getByRole('button',{name:'Reset filters',exact:true})).toBeFocused();
 await status.getByRole('checkbox',{name:'Resolved',exact:true}).press('Space');
 await expect(table.getByRole('button',{name:'Details for '+host})).toHaveCount(0);
 await expect(table.getByRole('button',{name:'Details for synthetic-device-003.example.test'})).toBeVisible();
 await expect(panel.getByRole('button',{name:'Apply',exact:true})).toHaveCount(0);
 await expect(panel.getByRole('button',{name:'Reset Status filter',exact:true})).toBeVisible();
 await panel.getByRole('button',{name:'Close filters',exact:true}).press('Enter');
 await expect(trigger).toBeFocused();
 await expect(panel).toBeHidden();
 await expect(devices.getByRole('group',{name:'Active filters'})).toContainText('Status: Resolved');
 await selectDeviceView(page,width,'remaining');
 await expect(devices.getByRole('group',{name:'Active filters'})).toHaveCount(0);
 await expect(table.getByRole('button',{name:'Details for '+host})).toBeVisible();
 await trigger.click();
 await expect(status.getByRole('checkbox',{name:'Resolved',exact:true})).toHaveCount(0);
 await panel.screenshot({path:info.outputPath('device-facets.png'),animations:'disabled'});
 await page.keyboard.press('Escape');
 await expect(trigger).toBeFocused();
 await selectDeviceView(page,width,'complete');
 await expect(table.getByRole('button',{name:'Details for synthetic-device-003.example.test'})).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
});


for(const width of [1512,390]){
 test('Cisco source scope warning appears once at '+width+'px',async({page,baseURL},testInfo)=>{
  await page.setViewportSize({width,height:900});
  const gates=await fixture(page,baseURL);
  gates.get(cisco).release();
  await page.goto('/#/advisories');
  const open=page.getByRole('link',{name:'Open '+cisco,exact:true});
  if(width===1512)await open.press('Enter');
  else await open.click();
  const notice=page.getByText('Product scope needs review',{exact:true});
  await expect(notice).toHaveCount(1);
  await expect(notice).toBeVisible();
  await expect(page.getByText(/A missing device result does not mean/)).toBeVisible();
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBeLessThanOrEqual(width);
  await capture(page,testInfo,'product-scope-review-dark');
 });
}

for(const width of [1512,390,320])test('advisory reporting opens each existing dialog at '+width+'px',async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:width===1512?982:844});
 const gates=await fixture(page,baseURL);
 for(const gate of gates.values())gate.release();
 await page.goto('/#/advisories/'+encodeURIComponent('fortinet:'+withVersions));
 const reporting=page.getByRole('button',{name:'Reports & export',exact:true});
 const menu=page.getByRole('menu',{name:'Reports & export',exact:true});
 const open=()=>width===1512?reporting.press('Enter'):reporting.click();
 await open();
 await expect(menu.getByRole('menuitem',{name:'Create internal report',exact:true})).toBeVisible();
 await expect(menu.getByRole('menuitem',{name:'Customer information',exact:true})).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await menu.screenshot({path:info.outputPath('report-menu.png'),animations:'disabled'});
 await menu.getByRole('menuitem',{name:'Create internal report',exact:true}).press('Enter');
 const internal=page.getByRole('dialog').filter({has:page.getByRole('heading',{name:'Internal advisory report',exact:true})});
 await expect(internal.getByRole('region',{name:'Formatted email preview'})).toContainText('Synthetic internal snapshot');
 await expect(internal.getByRole('region',{name:'Formatted email preview'}).getByRole('img',{name:'Beacon'})).toBeVisible();
 if(width===1512)await internal.getByRole('tab',{name:'Formatted',exact:true}).press('ArrowRight');
 else await internal.getByText('Plain text',{exact:true}).click();
 await expect(internal.getByRole('textbox',{name:'Email summary'})).toHaveValue(/Synthetic internal snapshot/);
 await internal.getByText('Formatted',{exact:true}).click();
 if(width===1512){
  await page.context().grantPermissions(['clipboard-read','clipboard-write']);
  await internal.getByRole('button',{name:'Copy email summary',exact:true}).click();
  await expect(internal.getByText(/Email summary copied|Formatted email summary copied/)).toBeVisible();
  expect(await page.evaluate(()=>navigator.clipboard.readText())).toContain('Synthetic internal snapshot');
  const [download]=await Promise.all([page.waitForEvent('download'),internal.getByRole('button',{name:'Download Excel'}).click()]);
  expect(download.suggestedFilename()).toBe('beacon-'+withVersions+'.xlsx');
 }
 await internal.screenshot({path:info.outputPath('internal.png'),animations:'disabled'});
 await internal.getByRole('button',{name:'Close',exact:true}).last().click();
 await expect(reporting).toBeFocused();
 await open();
 await menu.getByRole('menuitem',{name:'Customer information',exact:true}).click();
 const infoDialog=page.getByRole('dialog').filter({has:page.getByRole('heading',{name:'Customer information',exact:true})});
 await expect(infoDialog.getByRole('searchbox',{name:'Search customers'})).toBeFocused();
 await expect(infoDialog.getByLabel('Report language')).toHaveValue('en');
 await infoDialog.locator('label').filter({hasText:customer}).click();
 await expect(infoDialog.getByRole('radio',{name:customer,exact:true})).toBeChecked();
 await infoDialog.getByRole('button',{name:'Show information',exact:true}).click();
 const customerPreview=infoDialog.getByRole('region',{name:'Formatted email preview'});
 await expect(customerPreview).toContainText('Synthetic customer advisory update');
 await expect(customerPreview).not.toContainText(host);
 await expect(customerPreview).toContainText('2 of 6 registered devices are running affected software.');
 await infoDialog.screenshot({path:info.outputPath('customer-english.png'),animations:'disabled'});
 await infoDialog.getByLabel('Report language').selectOption('sv');
 await expect(customerPreview).toContainText('2 av 6 registrerade enheter kör en sårbar version.');
 await infoDialog.getByRole('tab',{name:'Plain text',exact:true}).click();
 await expect(infoDialog.getByRole('textbox',{name:'Customer information'})).toHaveValue(/2 av 6 registrerade enheter/);
 await infoDialog.getByRole('tab',{name:'Formatted',exact:true}).click();
 if(width===1512){
  await infoDialog.getByRole('button',{name:'Copy information',exact:true}).click();
  await expect(infoDialog.getByText(/Customer information copied/i)).toBeVisible();
  expect(await page.evaluate(()=>navigator.clipboard.readText())).toContain('2 av 6 registrerade enheter');
  expect(await page.evaluate(async()=>{for(const item of await navigator.clipboard.read())if(item.types.includes('text/html'))return await (await item.getType('text/html')).text();return '';})).toContain('lang="sv"');
  await infoDialog.getByLabel('Report language').selectOption('en');
  await infoDialog.getByRole('button',{name:'Copy information',exact:true}).click();
  await expect(infoDialog.getByText(/Customer information copied/i)).toBeVisible();
  expect(await page.evaluate(()=>navigator.clipboard.readText())).toContain('2 of 6 registered devices');
  await infoDialog.getByLabel('Report language').selectOption('sv');
 }
 await infoDialog.screenshot({path:info.outputPath('customer.png'),animations:'disabled'});
 await infoDialog.getByRole('button',{name:'Close',exact:true}).last().click();
 await expect(reporting).toBeFocused();
});
test('branded report preview remains legible in light mode',async({page,baseURL},info)=>{
 await page.setViewportSize({width:1512,height:982});
 const gates=await fixture(page,baseURL);
 for(const gate of gates.values())gate.release();
 await page.goto('/#/advisories/'+encodeURIComponent('fortinet:'+withVersions));
 const switchTheme=page.getByRole('button',{name:/Switch to light mode|Light mode/i});
 if(await switchTheme.count())await switchTheme.click();
 else await page.evaluate(()=>{localStorage.setItem('beacon.theme','light');});
 await expect(page.getByRole('button',{name:'Dark mode',exact:true})).toBeVisible();
 await page.getByRole('button',{name:'Reports & export',exact:true}).click();
 await page.getByRole('menuitem',{name:'Create internal report',exact:true}).click();
 const preview=page.getByRole('region',{name:'Formatted email preview'});
 await expect(preview).toContainText('Synthetic internal snapshot');
 await expect(preview.locator('div[lang="en"]')).toHaveCSS('color','rgb(244, 244, 244)');
 await expect(preview.locator('div[lang="en"] > table')).toHaveCSS('background-color','rgb(22, 22, 22)');
 await page.getByRole('dialog').filter({has:page.getByRole('heading',{name:'Internal advisory report',exact:true})}).screenshot({path:info.outputPath('internal-light.png'),animations:'disabled'});
});
test('read-only viewers do not see reporting actions',async({page,baseURL})=>{
 const gates=await fixture(page,baseURL,{canRecord:false});
 for(const gate of gates.values())gate.release();
 await page.goto('/#/advisories/'+encodeURIComponent('fortinet:'+withVersions));
 await expect(page.getByRole('table',{name:'Devices and customers',exact:true})).toBeVisible();
 await page.getByRole('button',{name:'Export',exact:true}).click();
 await expect(page.getByRole('menuitem',{name:'Create internal report',exact:true})).toHaveCount(0);
 await expect(page.getByRole('menuitem',{name:'Customer information',exact:true})).toHaveCount(0);
 await expect(page.getByRole('menuitem',{name:'Export devices',exact:true})).toBeVisible();
 await page.keyboard.press('Escape');
 await expect(page.getByRole('tab',{name:'Vendor advisory',exact:true})).toBeVisible();
});

for(const width of [1512,1065])test('pointer and keyboard focus in Advisory views stay native at '+width+'px',async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:900});
 const gates=await fixture(page,baseURL);
 try{
  gates.get(withVersions).release();
  await page.goto('/#/advisories/'+encodeURIComponent('fortinet:'+withVersions));
  const launcher=page.getByRole('tab',{name:'Vendor advisory',exact:true});
  const devices=page.getByRole('tab',{name:'Devices',exact:true});
  const panel=page.getByRole('tabpanel',{name:'Vendor advisory'});
  const focusVisible=node=>node.evaluate(el=>el.matches(':focus-visible'));
  await launcher.click();await expect(panel).toBeVisible();await expect(launcher).toBeFocused();
  expect(await focusVisible(launcher)).toBe(false);
  await page.mouse.move(1,1);
  await launcher.screenshot({path:info.outputPath('pointer-tab.png')});
  await devices.click();await expect(panel).toBeHidden();await expect(devices).toBeFocused();
  await devices.press('ArrowRight');await expect(launcher).toBeFocused();
  expect(await focusVisible(launcher)).toBe(true);
  await launcher.press('Enter');await expect(panel).toBeVisible();
  await launcher.screenshot({path:info.outputPath('keyboard-tab.png')});
 }finally{for(const gate of gates.values())gate.release();}
});
for(const width of [390,320]){
 test.describe('touch Advisory views at '+width+'px',()=>{
  test.use({hasTouch:true,isMobile:true,viewport:{width,height:844}});
  test('select tabs without retaining the pressed appearance',async({page,baseURL},testInfo)=>{
   const gates=await fixture(page,baseURL);
   try{
    await page.goto('/#/advisories');
    await page.getByRole('link',{name:'Open '+withVersions,exact:true}).tap();
    const details=page.getByRole('tab',{name:'Vendor advisory',exact:true});
    const devices=page.getByRole('tab',{name:'Devices',exact:true});
    const panel=page.getByRole('tabpanel',{name:'Vendor advisory'});
    for(let i=0;i<2;i++){
     await details.tap();await expect(panel.getByRole('heading',{name:'Vendor summary',exact:true})).toBeVisible();
     await devices.tap();await expect(panel).toBeHidden();
     expect(await devices.evaluate(node=>node.matches(':focus-visible'))).toBe(false);
    }
    await devices.screenshot({path:testInfo.outputPath('devices-touch.png')});
    await devices.press('ArrowRight');await expect(details).toBeFocused();
    await details.press('Enter');await expect(panel).toBeVisible();
    expect(await details.evaluate(node=>node.matches(':focus-visible'))).toBe(true);
    await details.screenshot({path:testInfo.outputPath('vendor-keyboard.png')});
   }finally{for(const gate of gates.values())gate.release();}
  });
 });
}
for(const width of [1512,1065,390,320])test('device multi-selection is opt in and releases table space at '+width+'px',async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:width>=1065?982:844});
 const gates=await fixture(page,baseURL);
 gates.get(withVersions).release();
 await page.goto('/#/advisories/'+encodeURIComponent('fortinet:'+withVersions));
 const table=page.getByRole('table',{name:'Devices and customers',exact:true});
 const first=table.locator('tbody input[type=checkbox]:enabled').first();
 const trigger=page.getByRole('button',{name:'Filter devices and customers',exact:true});
 const done=page.getByRole('button',{name:'Done selecting devices',exact:true});
 const hostCell=table.locator('tbody [data-table-column="host"]').first();
 await expect(hostCell).toBeVisible();
 await expect(first).toHaveCount(0);
 await expect(done).toHaveCount(0);
 const normal=await hostCell.boundingBox();
 await table.screenshot({path:info.outputPath('selection-off.png'),animations:'disabled'});
 await enableDeviceSelection(page);
 await expect(first).toBeFocused();
 const selecting=await hostCell.boundingBox();
 if(width<600)expect(normal.width).toBeGreaterThan(selecting.width);
 await first.press('Space');
 await expect(first).toBeChecked();
 const change=page.getByRole('button',{name:'Change status',exact:true});
 await expect(change).toBeVisible();
 const heading=page.getByRole('tab',{name:'Devices',exact:true});
 expect(await heading.evaluate(node=>node.getBoundingClientRect().width>=node.scrollWidth-1)).toBe(true);
 await change.click();
 const dialog=page.getByRole('dialog',{name:'Change status for '+host,exact:true});
 await expect(dialog).toBeVisible();
 await expect(dialog.getByRole('button',{name:'Save status',exact:true})).toBeDisabled();
 await dialog.screenshot({path:info.outputPath('batch-dialog.png'),animations:'disabled'});
 await page.keyboard.press('Escape');
 await expect(dialog).toHaveCount(0);
 await expect(change).toBeFocused();
 await table.screenshot({path:info.outputPath('selection-on.png'),animations:'disabled'});
 await done.press('Enter');
 await expect(first).toHaveCount(0);
 await expect(page.getByRole('button',{name:'Select devices',exact:true})).toBeFocused();
 await expect(page.getByRole('button',{name:'Change status',exact:true})).toHaveCount(0);
 await expect(trigger).toHaveAttribute('aria-expanded','false');
 await page.getByRole('button',{name:'Select devices',exact:true}).click();
 await expect(first).not.toBeChecked();
 await done.click();
 await expect(first).toHaveCount(0);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
});

for(const width of [1440,390])test('advisory identifiers deduplicate only a matching single CVE at '+width,async({page},testInfo)=>{
 await page.setViewportSize({width,height:900});
 const duplicate='CVE-2099-80001', multi='CVE-2099-80002', distinct='FG-IR-99-800';
 const source='https://example.test/vendor-advisory';
 const rows=[
  {vendor:'microsoft',advisory_id:duplicate,cves:[duplicate],title:'Synthetic Windows advisory',source_url:source,
   vendor_summary:'MSRC 2099-12 · Synthetic component',affected_products:['Windows Server 2022']},
  {vendor:'fortinet',advisory_id:distinct,cves:[duplicate],title:'Synthetic distinct vendor advisory',source_url:source,affected_products:['FortiOS']},
  {vendor:'cisco',advisory_id:multi,cves:[multi,duplicate],title:'Synthetic multiple CVEs',source_url:source,affected_products:['Cisco IOS']},
 ];
 await page.route(/\/(?:api|auth)\//,route=>{
  const path=new URL(route.request().url()).pathname;
  if(path==='/auth/session')return route.fulfill({json:{authenticated:true}});
  if(path==='/api/advisories')return route.fulfill({json:{items:rows,has_more:false}});
  if(path==='/api/context')return route.fulfill({json:{tenant_id:'a',name:'Synthetic customer'}});
  if(path.startsWith('/api/advisories/'))return route.fulfill({json:{source_format:'CVRF'}});
  return route.fulfill({json:{items:[],has_more:false}});
 });
 for(const entry of rows){
  const area=entry.vendor==='microsoft'?'?area=servers':'';
  await page.goto('/'+area+'#/advisories/'+encodeURIComponent(entry.vendor+':'+entry.advisory_id));
  const launcher=page.getByRole('tab',{name:'Vendor advisory',exact:true});
  if(width===1440)await launcher.press('Enter');else await launcher.click();
  const dialog=page.getByRole('tabpanel',{name:'Vendor advisory',exact:true});
  const sourceLink=page.getByRole('region',{name:'Advisory overview'}).getByRole('link',{name:entry.advisory_id,exact:true});
  if(entry.advisory_id===duplicate){
   await expect(sourceLink).toHaveAttribute('href',source);
   await expect(sourceLink).toHaveAttribute('target','_blank');
   await expect(dialog.getByText('MSRC 2099-12 · Synthetic component',{exact:true})).toBeVisible();
   await expect(dialog.getByText('Vendor advisory ID',{exact:true})).toHaveCount(0);
   await dialog.screenshot({path:testInfo.outputPath('identifiers-microsoft.png')});
  }else{
   await dialog.getByRole('button',{name:'CVSS and identifiers'}).press('Enter');
   if(entry.vendor==='fortinet')await expect(sourceLink).toHaveAttribute('href','https://fortiguard.fortinet.com/psirt/'+entry.advisory_id);
   else await expect(page.getByRole('region',{name:'Advisory overview'}).getByText(entry.advisory_id,{exact:true})).toBeVisible();
   await expect(dialog.getByText(entry.cves.length===1?'CVE ID':'CVE IDs',{exact:true})).toBeVisible();
  }
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  await page.getByRole('tab',{name:'Devices',exact:true}).press('Enter');
  await expect(page.getByRole('tab',{name:'Devices',exact:true})).toBeFocused();
 }
});

for(const width of [1512,390,320])test('one-time report and notification email preview is explicit at '+width+'px',async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:900});
 const gates=await fixture(page,baseURL);for(const gate of gates.values())gate.release();
 const requests=[],sent=[],statuses=new Map();
 await page.route('**/api/report-mail/**',async route=>{
  const request=route.request(),url=new URL(request.url()),path=url.pathname;
  if(path.endsWith('/recipients'))return route.fulfill({json:{smtp_ready:true,items:[
   {kind:'contact',id:'contact-1',name:'Synthetic customer contact',email_masked:'c***@example.test'},
   {kind:'account',id:'account-1',name:'Synthetic account',email_masked:'a***@example.test'}]}});
  if(path.endsWith('/preview')){
   const data=request.postDataJSON();requests.push(data);
   const report=data.kind==='internal'?formatAdvisoryEmail(reportFixture):formatCustomerEmail(customerReportFixture,data.locale);
   const html=report.html; // The API returns the identical wordmark as inline PNG for preview.
   const payload={subject:'Beacon: Synthetic advisory',html,plain:report.plain,expires_at:'2026-12-25T13:00:00Z'};
   if(data.kind==='notification')return route.fulfill({json:{...payload,batch_id:'batch-1',items:[{id:'one',status:'PREVIEW',recipient:'manual@example.test'},{id:'two',status:'PREVIEW',recipient:'contact@example.test'}]}});
   return route.fulfill({json:{...payload,id:'single',status:'PREVIEW',recipient:'manual@example.test'}});
  }
  if(path.endsWith('/batch-send')){
   sent.push(request.postDataJSON());statuses.set('one','ACCEPTED');statuses.set('two','UNCERTAIN');
   return route.fulfill({json:{items:[{id:'one',status:'PENDING'},{id:'two',status:'PENDING'}]}});
  }
  if(path.endsWith('/send')){sent.push(path);statuses.set('single','ACCEPTED');return route.fulfill({json:{id:'single',status:'PENDING'}});}
  const id=path.split('/').at(-1);return route.fulfill({json:{id,status:statuses.get(id)??'PREVIEW'}});
 });
 await page.goto('/#/advisories/'+encodeURIComponent('fortinet:'+withVersions));
 const launch=()=>page.getByRole('button',{name:'Reports & export',exact:true});
 const open=async(name)=>{if(width===1512)await launch().press('Enter');else await launch().click();await page.getByRole('menuitem',{name,exact:true}).click();return page.getByRole('dialog');};
 const internal=await open('Create internal report');
 await internal.getByRole('button',{name:'Send by email'}).click();
 await expect(internal.getByText('Preview internal work information before sending; verify the recipient. No subscription is created.',{exact:true})).toBeVisible();
 await internal.getByLabel('Email address').fill('manual@example.test');
 await internal.getByRole('button',{name:'Preview email'}).click();
 await expect(internal.getByText('manual@example.test',{exact:false})).toBeVisible();
 await expect(internal.getByRole('region',{name:'Formatted email preview'})).toContainText('Synthetic internal snapshot');
 expect(sent).toHaveLength(0);
 await internal.getByRole('button',{name:'Send email',exact:true}).click();
 await expect(internal.getByText('Email accepted by the mail server.')).toBeVisible();
 await internal.getByRole('button',{name:'Done'}).click();
 await expect(internal).toHaveCount(0);await expect(launch()).toBeFocused();
 const customerDialog=await open('Customer information');
 await customerDialog.getByText(customer,{exact:true}).click();
 await customerDialog.getByLabel('Report language').selectOption('sv');
 await customerDialog.getByRole('button',{name:'Show information'}).click();
 await customerDialog.getByRole('button',{name:'Send by email'}).click();
 await expect(customerDialog.getByText('Preview only the selected customer’s totals before sending (no device names or internal notes). No subscription is created.',{exact:true})).toBeVisible();
 await customerDialog.getByLabel('Recipient',{exact:true}).selectOption('contact:contact-1');
 await customerDialog.getByRole('button',{name:'Preview email'}).click();
 await expect(customerDialog.getByRole('region',{name:'Formatted email preview'})).toContainText('2 av 6 registrerade enheter');
 expect(requests[1].recipient).toEqual({contact_id:'contact-1'});expect(requests[1].locale).toBe('sv');
 await customerDialog.getByRole('button',{name:'Send email',exact:true}).click();
 await expect(customerDialog.getByText('Email accepted by the mail server.')).toBeVisible();
 await customerDialog.getByRole('button',{name:'Done'}).click();
 await expect(customerDialog).toHaveCount(0);await expect(launch()).toBeFocused();
 const notification=await open('Send notification');
 await notification.getByLabel('Customer scope').selectOption('a');
 await notification.getByLabel('Email language').selectOption('sv');
 await notification.getByRole('button',{name:'Choose recipients'}).click();
 await notification.getByLabel('Email address').fill('manual@example.test');
 await notification.getByRole('button',{name:'Add recipient'}).click();
 await notification.getByLabel('Email address').fill('MANUAL@example.test');
 await expect(notification.getByRole('button',{name:'Add recipient'})).toBeDisabled();
 await notification.getByLabel('Recipient',{exact:true}).selectOption('contact:contact-1');
 await notification.getByRole('button',{name:'Add recipient'}).click();
 await expect(notification.getByText('2 of 10 recipients')).toBeVisible();
 await notification.getByRole('button',{name:'Preview email'}).click();
 await expect(notification.getByText('manual@example.test',{exact:true})).toBeVisible();
 await expect(notification.getByText('contact@example.test',{exact:true})).toBeVisible();
 expect(sent).toHaveLength(2);
 expect(requests[2]).toMatchObject({kind:'notification',locale:'sv',customer_id:'a',recipients:[{address:'manual@example.test'},{contact_id:'contact-1'}]});
 await page.screenshot({path:info.outputPath('batch-preview.png'),animations:'disabled'});
 await notification.getByRole('button',{name:'Send email',exact:true}).click();
 await expect(notification.getByText(/manual@example.test — Email accepted/)).toBeVisible();
 await expect(notification.getByText(/contact@example.test — Delivery could not be confirmed/)).toBeVisible();
 expect(sent).toEqual(['/api/report-mail/single/send','/api/report-mail/single/send',{batch_id:'batch-1'}]);
 await page.screenshot({path:info.outputPath('batch-status.png'),animations:'disabled'});
 await notification.getByRole('button',{name:'Done'}).click();
 await expect(notification).toHaveCount(0);
});

for(const width of [1512,390,320])test('compact finding design preview at '+width,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:width===1512?1000:844});
 const gates=await fixture(page,baseURL,{designSample:true});
 gates.get(withVersions).release();
 await page.goto('/#/advisories/'+encodeURIComponent('fortinet:'+withVersions));
 await expect(page.locator('html')).toHaveClass('cds--g100');
 const table=page.getByRole('table',{name:'Devices and customers',exact:true});
 const first=table.getByRole('button',{name:'Details for '+host,exact:true});
 if(width===1512)await first.press('Enter');else await first.click();
 const active=table.locator('.advisory-row-details').first();
 await expect(active.getByRole('heading',{name:'Next step'})).toBeVisible();
 if(width<1056)await expect(active.getByRole('region',{name:'Next step'})).toContainText('7.4.13');
 await expect(active.getByText('Fortinet CSAF',{exact:true})).toBeVisible();
 const hostRow=first.locator('xpath=ancestor::tr');
 if(width===1512){
  await expect(hostRow.locator('[data-table-column="firmware"]')).toHaveText('7.4.9');
  await expect(hostRow.locator('[data-table-column="firstFixed"]')).toHaveText('7.4.13');
  const fixedRow=table.getByRole('button',{name:'Details for synthetic-device-002.example.test',exact:true}).locator('xpath=ancestor::tr');
  await expect(fixedRow.locator('[data-table-column="firstFixed"]')).toHaveText('7.4.13');
  const pendingRow=table.getByRole('button',{name:'Details for synthetic-device-001.example.test',exact:true}).locator('xpath=ancestor::tr');
  await expect(pendingRow.locator('[data-table-column="firstFixed"]')).toHaveText('Not confirmed');
 }
 else await expect(hostRow.getByText('7.4.9',{exact:true})).toBeVisible();
 await expect(active.getByText('FortiOS 7.4: 7.4.9 build 2800 confirmed in the vendor scope',{exact:false})).toBeVisible();
 await expect(table.getByText('FortiGate 60F next-generation branch edge appliance',{exact:true}).first()).toBeVisible();
 const technical=active.getByRole('button',{name:'Technical details'});
 await expect(technical).toHaveAttribute('aria-expanded','false');
 await expect(active.getByText('1'.repeat(64),{exact:true})).toBeHidden();
 await page.evaluate(()=>document.fonts.ready);
 if(width===1512){
  const a=active.getByRole('region',{name:'Assessment evidence'}),b=active.getByRole('region',{name:'Next step'});
  expect(Math.abs((await a.boundingBox()).y-(await b.boundingBox()).y)).toBeLessThan(2);
  await table.getByRole('button',{name:'Details for synthetic-device-001.example.test',exact:true}).click();
  await expect(table.getByText('Previous assessment',{exact:true})).toBeHidden();
  const current=table.locator('.advisory-row-details').filter({hasText:'Reassessment pending'}).getByRole('region',{name:'Current inventory'});
  await expect(current.getByRole('heading',{name:'Current inventory (recorded values)',exact:true})).toBeVisible();
  const regionLabels=await table.locator('.advisory-row-details section[aria-label]').evaluateAll(nodes=>nodes.map(node=>node.getAttribute('aria-label')));
  expect(new Set(regionLabels).size).toBe(regionLabels.length);
  expect(regionLabels.some(label=>label.startsWith('Assessment evidence for '+host))).toBe(true);
  expect(regionLabels.some(label=>label.startsWith('Next step for synthetic-device-001.example.test'))).toBe(true);
  await first.evaluate(node=>{node.closest('tr').scrollIntoView();window.scrollBy(0,-80);});
  await page.screenshot({path:info.outputPath('fortinet-two-expanded.png'),animations:'disabled'});
  await table.getByRole('button',{name:'Details for synthetic-device-002.example.test',exact:true}).click();
  const fixed=table.locator('.advisory-row-details').filter({hasText:'No further action for this advisory. The recorded firmware includes the fix.'});
  await expect(fixed.getByRole('region',{name:'Next step'})).toContainText('7.4.13');
  await fixed.screenshot({path:info.outputPath('fortinet-verified-fix.png'),animations:'disabled'});
 }else await active.screenshot({path:info.outputPath('fortinet-mobile-expanded.png'),animations:'disabled'});
 if(width===1512)await technical.press('Enter');else await technical.click();
 await expect(technical).toHaveAttribute('aria-expanded','true');
 await expect(active.getByText('1'.repeat(64),{exact:true})).toHaveCount(0);
 const basis=active.getByRole('region',{name:'Assessment basis (recorded inputs)'});
 await expect(basis.getByRole('heading',{name:'Assessment basis (recorded inputs)',exact:true})).toBeVisible();
 await expect(basis.locator('dt')).toContainText(['Vendor','Product','Model','Installed firmware']);
 await expect(basis.getByText('FG-60F',{exact:true})).toBeVisible();
 await expect(basis.getByText('v7.4.9-build2800',{exact:true})).toBeVisible();
 expect(await active.evaluate(node=>node.scrollWidth<=node.clientWidth+1)).toBe(true);
 await active.screenshot({path:info.outputPath('fortinet-technical-open.png'),animations:'disabled'});
});

test('matched comparison render',async({page,baseURL},info)=>{
 await page.setViewportSize({width:1512,height:1800});
 const gates=await fixture(page,baseURL,{designSample:true});
 gates.get(withVersions).release();
 await page.goto('/#/advisories/'+encodeURIComponent('fortinet:'+withVersions));
 await expect(page.locator('html')).toHaveClass('cds--g100');
 const table=page.getByRole('table',{name:'Devices and customers',exact:true});
 const first=table.getByRole('button',{name:'Details for '+host,exact:true});
 await first.click();
 await expect(table.locator('.advisory-row-details')).toHaveCount(1);
 await table.getByRole('button',{name:'Details for synthetic-device-001.example.test',exact:true}).click();
 await expect(table.locator('.advisory-row-details')).toHaveCount(2);
 await page.evaluate(async()=>{await document.fonts.ready;document.activeElement?.blur();});
 await page.evaluate(()=>window.scrollTo(0,0));
 const label=table.getByRole('columnheader',{name:'Customer / Site',exact:true});
 const fits=await label.evaluate(el=>{
  const span=el.querySelector('.cds--table-sort__flex');
  const walker=document.createTreeWalker(span,NodeFilter.SHOW_TEXT);
  let node;
  while((node=walker.nextNode())){
   if(!node.textContent.includes('Customer / Site'))continue;
   const range=document.createRange();range.selectNodeContents(node);
   return {lineCount:new Set([...range.getClientRects()].filter(rect=>rect.width>0).map(rect=>Math.round(rect.top))).size,
    buttonWidth:el.querySelector('button').getBoundingClientRect().width,cellWidth:el.getBoundingClientRect().width};
  }
  return null;
 });
 expect(fits?.lineCount,JSON.stringify(fits)).toBe(1);
 await page.mouse.move(1,1);
 await table.screenshot({path:info.outputPath('comparison.png'),animations:'disabled'});
});

for(const width of [390,320])test('compact light advisory guidance retains actual evidence at '+width,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:900});const gates=await fixture(page,baseURL,{designSample:true});
 try{
  for(const id of [withVersions,withoutVersions]){
   gates.get(id).release();await page.goto('/#/advisories/'+encodeURIComponent('fortinet:'+id));
   if(!(await page.locator('html').getAttribute('class')).includes('cds--white'))await page.getByRole('button',{name:'Light mode',exact:true}).click();
   await expect(page.locator('html')).toHaveClass('cds--white');
   const details=page.getByRole('tab',{name:'Vendor advisory',exact:true});await details.press('Enter');
   const dialog=page.getByRole('tabpanel',{name:'Vendor advisory',exact:true});
   await expect(dialog.getByText('Firmware matching does not verify the device configuration.',{exact:true})).toBeVisible();
   await expect(dialog.getByText('Compare affected and fixed versions by product in Vendor advisory details.',{exact:true})).toHaveCount(0);
   if(id===withVersions){await expect(dialog.getByRole('table',{name:'Affected and fixed versions'}).getByText('7.4.13 or later',{exact:true})).toBeVisible();}
   else{await expect(dialog.getByText('Check the source advisory for version information.',{exact:true})).toBeVisible();await expect(dialog.getByText('No affected or fixed versions could be displayed. Check the source advisory.',{exact:true})).toBeVisible();}
   await page.screenshot({path:info.outputPath('vendor-modal-'+id+'-light.png')});
   await page.getByRole('tab',{name:'Devices',exact:true}).press('Enter');await expect(page.getByRole('tab',{name:'Devices',exact:true})).toBeFocused();
   if(id===withVersions){
    const table=page.getByRole('table',{name:'Devices and customers'});await table.getByRole('button',{name:'Details for '+host,exact:true}).click();
    await table.locator('.advisory-row-details').first().getByRole('button',{name:'Technical details'}).press('Enter');
    const basis=table.getByRole('region',{name:'Assessment basis (recorded inputs)'});
    await expect(basis.getByText('v7.4.9-build2800',{exact:true})).toBeVisible();
    await expect(basis.locator('dt').filter({hasText:'(recorded input)'})).toHaveCount(0);
    await basis.scrollIntoViewIfNeeded();await page.screenshot({path:info.outputPath('recorded-assessment-light.png')});
    await table.getByRole('button',{name:'Details for synthetic-device-001.example.test',exact:true}).press('Enter');
    const current=table.getByRole('region',{name:'Current inventory (recorded values)'});
    await expect(current).toBeVisible();await current.scrollIntoViewIfNeeded();await page.screenshot({path:info.outputPath('current-inventory-light.png')});
   }
   expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  }
 }finally{for(const gate of gates.values())gate.release();}
});
