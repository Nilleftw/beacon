
import {expect,test} from '@playwright/test';

for(const width of [1512,390,320])test('FortiGate lifecycle evidence at '+width+'px',async({page},info)=>{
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
   {id:'fortimanager',vendor:'fortinet',family:'FortiManager',name:'FortiManager-VM64',devices:1,lifecycle:{state:'sku_needed'}},
   {id:'vdom',vendor:'fortinet',family:'FortiGate',name:'FortiGate Virtual Domain',devices:1,lifecycle:{state:'not_applicable'}},
   {id:'fortinet',vendor:'fortinet',family:'FortiGate',name:'FortiGate 60F',devices:0,lifecycle:{
    state:'unverified',verified_release:'8.0.1',verified_release_source:'https://docs.fortinet.com/document/fortigate/8.0.1/fortios-release-notes/760203/introduction-and-supported-models'
   }},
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
 if(width===1512){
  // The earlier scanner compared a background count link with modal links.
  // Only current modal targets may receive pointer/focus; verify actual hit testing.
  const links=panel.getByRole('link');
  for(const a of await links.all()){
   expect(await a.evaluate(el=>{const r=el.getBoundingClientRect();return el.contains(document.elementFromPoint(r.left+r.width/2,r.top+r.height/2));})).toBe(true);
   await a.focus();await expect(a).toBeFocused();
  }
  const [a,b]=await Promise.all([links.nth(0).boundingBox(),links.nth(1).boundingBox()]);
  const vertical=Math.abs((b.y+b.height/2)-(a.y+a.height/2));
  const separation=Math.hypot((b.x+b.width/2)-(a.x+a.width/2),vertical);
  expect(separation).toBeGreaterThanOrEqual(24);
  const background=table.getByRole('link',{name:'1 device using FortiManager-VM64',exact:true});
  expect(await background.evaluate(el=>{const r=el.getBoundingClientRect();return el.contains(document.elementFromPoint(r.left+r.width/2,r.top+r.height/2));})).toBe(false);
 }
 await page.screenshot({path:info.outputPath('model-evidence.png'),animations:'disabled'});
 await page.keyboard.press('Escape');
 await expect(panel).toHaveCount(0);
 await expect(trigger).toBeFocused();
 const forti=table.getByRole('row').filter({has:page.getByText('FortiGate 60F',{exact:true})});
 await expect(forti.locator('.model-compatibility-summary [aria-hidden=true]')).toHaveText('8.0.1 Compatibility verified',{useInnerText:true});
 await expect(forti.getByText('Not verified',{exact:true})).toBeVisible();

 await expect(table.getByRole('row').filter({hasText:'FortiManager-VM64'}).getByText('Exact SKU needed',{exact:true})).toBeVisible();
 await expect(table.getByRole('row').filter({hasText:'FortiGate Virtual Domain'}).getByText('Not applicable',{exact:true})).toHaveCount(2);
 const fortinetEvidence=await evidence('FortiGate 60F');
 await expect(fortinetEvidence.panel.getByRole('region',{name:'Lifecycle',exact:true})).toContainText('Not verified');
 await expect(fortinetEvidence.panel.getByRole('region',{name:'Firmware compatibility',exact:true})).toContainText('Verified release8.0.1');
 await expect(fortinetEvidence.panel.getByRole('link',{name:'Fortinet release notes',exact:true}))
  .toHaveAttribute('href',/docs.fortinet.com.*fortios-release-notes/);
 await page.screenshot({path:info.outputPath('fortinet-model-evidence.png'),animations:'disabled'});
 await fortinetEvidence.panel.getByRole('button',{name:'Close',exact:true}).click();
 await expect(fortinetEvidence.trigger).toBeFocused();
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
 await expect(table.getByText('Lifecycle check pending',{exact:true})).toBeVisible();
 await expect(table.getByRole('row').filter({hasText:'Synthetic no source'}).getByText('Not verified',{exact:true})).toHaveCount(2);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await forti.scrollIntoViewIfNeeded();
 await page.screenshot({path:info.outputPath('lifecycle.png'),animations:'disabled'});
});
