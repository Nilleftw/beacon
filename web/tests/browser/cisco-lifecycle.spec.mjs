
import {expect,test} from '@playwright/test';

for(const width of [1512,390,320])test('Cisco lifecycle evidence at '+width+'px',async({page},info)=>{
 await page.setViewportSize({width,height:900});
 await page.clock.setFixedTime(new Date('2026-12-17T21:00:00Z'));
 const support='https://www.cisco.com/c/en/us/products/collateral/security/asa-5505-adaptive-security-appliance/eos-eol-notice-c51-738642.html';
 const compatibility='https://www.cisco.com/c/en/us/td/docs/security/asa/upgrade/asa-upgrade/planning.html';
 await page.route(/\/(?:api|auth)\//,route=>{
  const q=route.request(),u=new URL(q.url());
  if(q.method()!=='GET')return route.abort();
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  if(u.pathname==='/auth/session')return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
  if(u.pathname==='/api/msp/workspaces')return items([{id:'fixture',name:'Synthetic customer'}]);
  if(u.pathname==='/api/model-catalogue')return items([
   {id:'old',vendor:'cisco',family:'Cisco ASA',name:'ASA 5505',devices:1,lifecycle:{
    state:'end_of_support',end_of_support:'2022-08-31',last_train:'9.2',support_source:support,compatibility_source:compatibility}},
   {id:'soon',vendor:'cisco',family:'Cisco ASA',name:'Synthetic Cisco model with a long name',devices:0,lifecycle:{
    state:'announced',end_of_support:'2027-01-31',support_source:support}},
   {id:'later',vendor:'cisco',family:'Cisco ASA',name:'Synthetic future support date',devices:0,lifecycle:{
    state:'announced',end_of_support:'2027-12-01',support_source:support,last_train:'17.9',last_release:'17.9.8',compatibility_source:compatibility}},
   {id:'new',vendor:'cisco',family:'Cisco ASA',name:'Synthetic new model',devices:0,lifecycle:{state:'pending'}},
   {id:'unverified',vendor:'cisco',family:'Cisco ASA',name:'Synthetic no source',devices:0,lifecycle:{state:'unverified'}},
   {id:'fortinet',vendor:'fortinet',family:'FortiGate',name:'FortiGate 60F',devices:0},
   {id:'ubiquiti',vendor:'ubiquiti',family:'UniFi Access Points',name:'UAP-Pro',devices:0,lifecycle:{
    state:'vendor_legacy',vendor_lifecycle:'legacy',lifecycle_retained:true,catalog_state:'success',
    documented_release_count:2,compatibility_source:'https://www.ui.com/download/software/uap-pro',
    support_source:'https://help.ui.com/hc/en-us/articles/1500001268521-Ubiquiti-s-Vintage-and-Legacy-Products'}},
   {id:'ubiquiti-fresh',vendor:'ubiquiti',family:'UniFi Switches',name:'US-L2-24-POE',devices:0,lifecycle:{
    state:'vendor_vintage',vendor_lifecycle:'vintage',catalog_state:'success'}},

  ]);
  return items([]);
 });
 await page.goto('/#/assets/models');
 const table=page.getByRole('table',{name:'Models',exact:true});
 const cisco=table.getByRole('row').filter({hasText:'ASA 5505'});
 await expect(cisco.getByText('Support ended',{exact:true})).toBeVisible();
 await expect(cisco.locator('time')).toHaveText('2022-08-31');
 await expect(cisco.locator('.model-compatibility-summary [aria-hidden=true]')).toHaveText('9.2 Last compatible branch',{useInnerText:true});
 await expect(table.getByText('Support ends soon',{exact:true})).toBeVisible();
 await expect(table.getByText('Support ends',{exact:true})).toBeVisible();
 await expect(table.locator('.model-compatibility-summary [aria-hidden=true]').filter({hasText:'17.9.8'})).toHaveText('17.9.8 Last compatible release',{useInnerText:true});
 await expect(table.locator('a[href^="https://"]')).toHaveCount(0);
 if(width===1512)await expect(table.getByRole('columnheader',{name:'Firmware compatibility',exact:true})).toBeVisible();
 const evidence=async model=>{
  const trigger=table.getByRole('button',{name:'Actions for '+model,exact:true});
  await trigger.press('Enter');
  const action=page.getByRole('menuitem',{name:'View evidence',exact:true});
  await expect(action).toBeFocused();
  const menu=page.getByRole('menu',{name:'Actions for '+model,exact:true});
  await expect.poll(async()=>{
   const box=await menu.boundingBox();
   return Boolean(box&&box.x>=0&&box.x+box.width<=width);
  }).toBe(true);
  await page.screenshot({path:info.outputPath('model-evidence-menu.png'),animations:'disabled'});
  await action.press('Enter');
  const panel=page.getByRole('dialog');
  await expect(panel.getByRole('heading',{name:'Model evidence',exact:true})).toBeVisible();
  return {trigger,panel};
 };
 const {trigger,panel}=await evidence('ASA 5505');
 await expect(panel.getByRole('region',{name:'Lifecycle',exact:true})).toContainText('2022-08-31');
 await expect(panel.getByRole('region',{name:'Firmware compatibility',exact:true})).toContainText('Last compatible branch9.2');
 await expect(panel.getByRole('link',{name:'Cisco support notice',exact:true})).toHaveAttribute('href',support);
 await expect(panel.getByRole('link',{name:'Cisco firmware compatibility',exact:true})).toHaveAttribute('href',compatibility);
 await page.screenshot({path:info.outputPath('model-evidence.png'),animations:'disabled'});
 await page.keyboard.press('Escape');
 await expect(panel).toHaveCount(0);
 await expect(trigger).toBeFocused();
 const replace=table.getByRole('button',{name:'Actions for ASA 5505',exact:true});
 await expect(replace.locator('svg')).toHaveCount(1);
 if(width===1512){
  await replace.press('Enter');
  await page.getByRole('menuitem',{name:'Replace model',exact:true}).press('Enter');
  const dialog=page.getByRole('dialog',{name:'Replace model',exact:true});
  await expect(dialog.getByRole('combobox',{name:'Replacement model'})).toBeFocused();
  await dialog.getByRole('button',{name:'Cancel',exact:true}).click();
  await expect(replace).toBeFocused();
 }
 await expect(table.getByText('Legacy (retained)',{exact:true})).toBeVisible();
 await expect(table.getByText('Vintage',{exact:true})).toBeVisible();
 const retained=await evidence('UAP-Pro');
 await expect(retained.panel.getByRole('region',{name:'Lifecycle',exact:true})).toContainText('Latest lookup failed.');
 await expect(retained.panel.getByRole('region',{name:'Firmware compatibility',exact:true})).not.toContainText('latest refresh failed');
 await expect(retained.panel.getByRole('link',{name:'Ubiquiti support notice',exact:true})).toHaveAttribute('href','https://help.ui.com/hc/en-us/articles/1500001268521-Ubiquiti-s-Vintage-and-Legacy-Products');
 await page.screenshot({path:info.outputPath('ubiquiti-retained-evidence.png'),animations:'disabled'});
 await page.keyboard.press('Escape');
 await expect(retained.trigger).toBeFocused();
 await expect(table.getByText('Lifecycle check pending',{exact:true})).toBeVisible();
 await expect(table.getByRole('row').filter({hasText:'Synthetic no source'}).getByText('Not verified',{exact:true})).toHaveCount(2);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('lifecycle.png'),animations:'disabled'});
});


test('lifecycle preserves unknown applicability and gives an actionable step',async({page},info)=>{
 const advisory='cisco-sa-synthetic-lifecycle';
 const revision='1'.repeat(64);
 const lifecycle={state:'end_of_support',end_of_support:'2022-08-31',last_train:'9.2',
  support_source:'https://www.cisco.com/c/en/us/products/collateral/security/asa-5505-adaptive-security-appliance/eos-eol-notice-c51-738642.html',
  compatibility_source:'https://www.cisco.com/c/en/us/td/docs/security/asa/upgrade/asa-upgrade/planning.html'};
 await page.setViewportSize({width:1512,height:982});
 await page.route(/\/(?:api|auth)\//,route=>{
  const q=route.request(),u=new URL(q.url());
  if(q.method()!=='GET')return route.abort();
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  if(u.pathname==='/auth/session')return route.fulfill({json:{authenticated:true}});
  if(u.pathname==='/api/msp/workspaces')return items([{id:'workspace',name:'Synthetic customer'}]);
  if(u.pathname==='/api/advisories')return items([{vendor:'cisco',advisory_id:advisory,
   title:'Synthetic Cisco lifecycle',content_sha256:revision,affected_products:['Cisco ASA']}]);
  if(u.pathname==='/api/findings')return items([
   {asset_id:'a',tenant_id:'workspace',site_id:'site',hostname:'review.example',model:'ASA 5505',
    vendor:'cisco',vendor_advisory_id:advisory,product:'asa',version:'9.2(4)33',match_state:'UNKNOWN',
    exposure_state:'UNKNOWN',evaluation_stale:false,workflow_state:'NEW',latest_revision_sha256:revision,
    lifecycle_action:'NO_COMPATIBLE_VENDOR_FIX_LISTED',model_lifecycle:lifecycle},
   {asset_id:'b',tenant_id:'workspace',site_id:'site',hostname:'affected.example',model:'ASA 5505',
    vendor:'cisco',vendor_advisory_id:advisory,product:'asa',version:'9.2(4)31',match_state:'AFFECTED',
    exposure_state:'UNKNOWN',evaluation_stale:false,workflow_state:'NEW',latest_revision_sha256:revision,
    lifecycle_action:'NO_COMPATIBLE_PATCH',model_lifecycle:lifecycle},
  ]);
  if(u.pathname.startsWith('/api/advisories/cisco/'))return route.fulfill({json:{source_format:'CSAF'}});
  return items([]);
 });
 await page.goto('/#/advisories/'+encodeURIComponent('cisco:'+advisory));
 const table=page.getByRole('table',{name:'Devices and customers',exact:true});
 const review=table.getByRole('row').filter({hasText:'review.example'});
 await expect(review.getByText('Needs verification',{exact:true})).toBeVisible();
 await review.getByRole('button',{name:'Details for review.example',exact:true}).press('Enter');
 await expect(table.getByRole('region',{name:'Next step'})).toContainText('Confirm whether the device is affected.');
 await expect(table.getByRole('region',{name:'Next step'})).toContainText('if affected, review replacement options.');
 await expect(table.getByRole('region',{name:'Firmware and support'})).toContainText('No compatible fix confirmed');
 await table.getByRole('button',{name:'Details for affected.example',exact:true}).click();
 await expect(table.getByRole('region',{name:'Next step'}).filter({hasText:'Plan replacement.'})).toContainText('Cisco does not list a compatible patch for this model.');
 await page.screenshot({path:info.outputPath('lifecycle-next-step.png'),animations:'disabled'});
});

for(const [width,light] of [[1512,false],[390,false],[320,true]])test('Meraki exact hardware lifecycle remains separate from firmware compatibility '+width,async({page},info)=>{
 const source='https://documentation.meraki.com/Platform_Management/Product_Information/End-of-Life_Notices/Meraki_End-of-Life_%28EOL%29_Products_and_Dates';
 await page.setViewportSize({width,height:900});
 await page.clock.setFixedTime(new Date('2026-12-30T12:00:00Z'));
 const evidence=(sale,support,state)=>({state,end_of_support:support,support_source:source,hardware_eos:sale,hardware_eol_source:source});
 await page.route(/\/(?:api|auth)\//,route=>{
  const q=route.request(),u=new URL(q.url());
  if(q.method()!=='GET')return route.abort();
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  if(u.pathname==='/auth/session')return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
  if(u.pathname==='/api/msp/workspaces')return items([{id:'fixture',name:'Synthetic customer'}]);
  if(u.pathname==='/api/model-catalogue')return items([
   {id:'mr',vendor:'cisco',family:'Meraki MR',name:'MR36',devices:1,lifecycle:evidence('2026-12-31','2031-12-31','announced')},
   {id:'mx',vendor:'cisco',family:'Meraki MX',name:'MX84',devices:1,lifecycle:evidence('2021-10-31','2026-10-31','end_of_support')},
   {id:'z',vendor:'cisco',family:'Meraki Z',name:'Z3C',devices:0,lifecycle:{state:'unverified'}},
  ]);
  return items([]);
 });
 await page.goto('/#/assets/models');
 if(light)await page.getByRole('button',{name:'Light mode',exact:true}).click();
 const table=page.getByRole('table',{name:'Models',exact:true});
 const row=name=>table.getByRole('row').filter({has:page.getByText(name,{exact:true})});
 await expect(row('MR36')).toContainText('2031-12-31');
 await expect(row('MR36')).toContainText('Hardware end of sale');
 await expect(row('MX84')).toContainText('Support ended');
 await expect(row('Z3C').getByText('Not verified',{exact:true})).toHaveCount(2);
 await expect(table.locator('a[href^="https://"]')).toHaveCount(0);
 await page.screenshot({path:info.outputPath('meraki-models.png'),animations:'disabled'});
 const trigger=table.getByRole('button',{name:'Actions for MR36',exact:true});
 await trigger.press('Enter');
 await page.getByRole('menuitem',{name:'View evidence',exact:true}).press('Enter');
 const panel=page.getByRole('dialog',{name:'MR36',exact:true});
 const lifecycle=panel.getByRole('region',{name:'Lifecycle',exact:true});
 await expect(lifecycle).toContainText('Hardware end of sale2026-12-31');
 await expect(lifecycle).toContainText('Support end date2031-12-31');
 await expect(lifecycle).toContainText('Hardware lifecycle dates do not establish software support or firmware compatibility.');
 await expect(panel.getByRole('region',{name:'Firmware compatibility',exact:true})).toContainText('Not verified');
 await expect(panel.getByRole('link',{name:'Cisco support notice',exact:true})).toHaveAttribute('href',source);
 await expect(panel.getByRole('region',{name:'Sources',exact:true}).getByRole('link')).toHaveCount(1);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('meraki-evidence.png'),animations:'disabled'});
 await page.keyboard.press('Escape');
 await expect(panel).toHaveCount(0);
 await expect(trigger).toBeFocused();
});
