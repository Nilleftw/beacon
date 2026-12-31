import {expect,test} from '@playwright/test';

const customerA='Synthetic Nordic Freight and Cold-Chain Logistics Operations';
const customerB='Synthetic Kestrel Research';
const team='Synthetic Nordic Operations';
const siteName='Huvudkontor';
const customers=Array.from({length:34},(_,index)=>({
 id:'customer-'+index,name:[customerA,customerB][index]??'Synthetic customer '+String(index).padStart(2,'0'),
 code:'LOCAL'+String(index).padStart(2,'0'),cmdb:index===0?'CMDB-SYN-009':null,
}));
const directory=customers.flatMap((customer,index)=>{
 const locationCount=index===0?28:index===1?1:index%4===0?2:0;
 const common={workspace_id:customer.id,workspace:customer.name,customer_code:customer.code,cmdb_id:customer.cmdb,responsible_team:index<2?team:null};
 return locationCount?Array.from({length:locationCount},(_,i)=>({...common,site_id:customer.id+'-site-'+i,
  site:i===0&&index<2?siteName:i===1?'West logistics distribution and incident-response operations centre':'Synthetic site '+String(i).padStart(2,'0'),
  site_code:i===0?'HQ2026':'SITE'+i,assets:i===0?(index===0?30:index===1?1:0):0,
 })): [{...common,site_id:null,assets:0}];
});
const assets=Array.from({length:31},(_,i)=>{
 const customer=i===30?customers[1]:customers[0];
 return {id:'device-'+i,hostname:i===0?'nordic-distribution-centre-primary-edge-firewall.example.test':
  (i===30?'kestrel-only.example.test':'synthetic-edge-'+i+'.example.test'),tenant_id:customer.id,
  site_id:customer.id+'-site-0',external_id:'DEVICE-LOCAL-'+i,vendor:'fortinet',product:'fortios',model:'FortiGate 200F',
  version:i===0?null:'v7.4.13-build2946',responsible_team:team};
});
const sitePath=i=>'/#/customers/customer-'+i+'/customer-'+i+'-site-0/details';
const table=(page,name)=>page.getByRole('table',{name,exact:true});
const rows=(page,name)=>table(page,name).locator('tbody > tr');
const link=(page,name)=>page.getByRole('link',{name,exact:true});
const button=(page,name)=>page.getByRole('button',{name,exact:true});
const search=(page,name)=>page.getByRole('searchbox',{name,exact:true});

async function fixture(page,baseURL,{readOnly=false,empty=false,forbiddenSite=false,technician=false,decommissioned=false,
 assignOnly=false,teamNames=()=>[team],customerTeams=row=>row.responsible_team,assetRows=assets,onAssets=()=>{}}={}){
 const origin=new URL(baseURL).origin;
 await page.route('**/*',route=>{
  const request=route.request(),url=new URL(request.url());
  if(url.origin!==origin||request.method()!=='GET')return route.abort();
  const offset=Number(url.searchParams.get('offset'))||0;
  const limit=Number(url.searchParams.get('limit'))||100;
  const items=data=>route.fulfill({json:{items:data.slice(offset,offset+limit),has_more:offset+limit<data.length,total:data.length}});
  switch(url.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true}});
   case '/api/customers/capabilities':return route.fulfill({json:{can_create:!readOnly}});
   case '/api/msp/workspaces':return items(customers.map(c=>({id:c.id,name:c.name,can_manage:!readOnly&&!technician,can_record:!readOnly})));
   case '/api/teams':return items(teamNames());
   case '/api/sites':return items(directory.filter(row=>row.site_id&&row.workspace_id===url.searchParams.get('workspace_id'))
    .map(row=>({id:row.site_id,name:row.site,site_code:row.site_code})));
   case '/api/msp/overview':return items(empty?[]:directory.map(row=>({...row,responsible_team:customerTeams(row),can_create:!readOnly&&!assignOnly,can_manage:!readOnly&&!technician&&!assignOnly,can_assign_customer_team:!readOnly,...(decommissioned?{customer_retired_at:"2026-12-01T10:00:00Z",retired_at:"2026-12-01T10:00:00Z"}:{})})));
   case '/api/assets':{
    if(forbiddenSite)return route.fulfill({status:403,json:{detail:{code:'ACCESS_DENIED'}}});
    onAssets(url);
    return items(assetRows.filter(row=>(!url.searchParams.has('site_id')||row.site_id===url.searchParams.get('site_id'))&&
     row.tenant_id===url.searchParams.get('workspace_id')&&
     (!url.searchParams.has('team_scope')||row.responsible_team===url.searchParams.get('team_scope'))));
   }
   default:return /^\/(?:api|auth)\//.test(url.pathname)?items([]):route.continue();
  }
 });
}
async function fit(page,width){
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 expect(await page.locator('.scenario-table-scroll').evaluateAll(tables=>tables.every(el=>el.scrollWidth<=el.clientWidth+1))).toBe(true);
}
async function capture(page,testInfo,name){
 await page.evaluate(async()=>{await document.fonts.ready;scrollTo(0,0);});
 await page.screenshot({path:testInfo.outputPath(name+'.png'),animations:'disabled'});
}
async function checkPanel(page,width,name){
 const pane=page.locator('.advisories-table-pane');
 const heading=(name==='Customers'?page:pane).getByRole('heading',{name,exact:true});
 await expect(heading).toBeVisible();
 const bounds=await pane.evaluate((el,name)=>[...(name==='Customers'?[]:['.advisories-table-heading, .page-head']),'.cds--table-toolbar','.scenario-table-scroll']
  .map(selector=>el.querySelector(selector).getBoundingClientRect().left),name);
 expect(Math.max(...bounds)-Math.min(...bounds)).toBeLessThanOrEqual(1);
 const panel=await page.locator('aside.advisory-filter-sidebar').boundingBox();
 if(width===1512)expect(bounds[0]).toBeGreaterThanOrEqual(panel.x+panel.width);
 else expect(bounds[0]).toBe(panel.x);
 await fit(page,width);
}
for(const width of [1512,1065,390]){
 test('directory context and duplicate site names at '+width+'px',async({page,baseURL},testInfo)=>{
  await page.setViewportSize({width,height:width===1512?982:844});
  await fixture(page,baseURL);
  await page.goto('/#/customers');
  await expect(page.locator('html')).toHaveClass('cds--g100');
  await expect(rows(page,'Customers')).toHaveCount(25);
  const customerCount=page.getByRole('status',{name:'Customers result count',exact:true});
  const range=page.locator('.cds--pagination__items-count').first();
  await expect(range).toHaveText('1–25 of 34');
  await expect(customerCount).toHaveCount(0);
  expect(await range.evaluate(el=>Boolean(el.closest('.cds--pagination')))).toBe(true);
  await expect(table(page,'Customers').getByRole('columnheader',{name:'CMDB ID',exact:true})).toHaveCount(0);
  await expect(table(page,'Customers').getByRole('link',{name:customerA,exact:true})).toHaveCount(0);
  await expect(link(page,'Open '+customerA).locator('svg')).toBeVisible();
  await expect(table(page,'Customers').getByRole('checkbox')).toHaveCount(0);
  await fit(page,width);
  await capture(page,testInfo,'customers');
  const customerSearch=search(page,'Search customers');
  const filter=button(page,'Filter customers');
  await filter.press('Enter');
  const sidebar=page.getByRole('complementary',{name:'Customers filters'});
  await expect(button(sidebar,'Reset filters')).toBeFocused();
  await expect(button(sidebar,'Apply')).toHaveCount(0);
  await sidebar.getByRole('checkbox',{name:team,exact:true}).press('Space');
  await expect(rows(page,'Customers')).toHaveCount(2);
  await expect(button(sidebar,'Reset Responsible team filter')).toBeVisible();
  await checkPanel(page,width,'Customers');
  await capture(page,testInfo,'customers-filter');
  await page.keyboard.press('Escape');
  await expect(filter).toBeFocused();
  await button(page,'Reset filters').click();
  await expect(rows(page,'Customers')).toHaveCount(25);
  await customerSearch.fill('Synthetic customer');
  await expect(range).toHaveText('1–25 of 32 (34 total)');
  await expect(customerCount).toHaveCount(0);
  await customerSearch.fill('nothing-matches');
  await expect(customerCount).toHaveCount(0);
  await expect(page.getByRole('table',{name:'Customers',exact:true})).toHaveCount(0);
  await expect(page.getByText('No records match this view.')).toBeVisible();
  await customerSearch.fill('CMDB-SYN-009');
  await expect(page.getByText('No records match this view.')).toBeVisible();
  await customerSearch.fill('LOCAL00');
  await expect(customerCount).toHaveText('1 matching customer (34 total)');
  await expect(rows(page,'Customers')).toHaveCount(1);
  expect(await customerCount.evaluate(el=>Boolean(el.previousElementSibling?.querySelector('table')))).toBe(true);
  await customerSearch.fill('LOCAL');
  if(width===390){
   await button(page,'Sort').press('Enter');
   const sort=page.getByLabel('Sort by',{exact:true});
   await sort.selectOption('deviceCount:ASC');
   await expect(rows(page,'Customers').first()).not.toContainText(customerA);
   await sort.selectOption('siteCount:DESC');
   await button(page,'Sort').click();
  }else{
   await table(page,'Customers').getByRole('columnheader',{name:/Devices/}).getByRole('button',{name:'Devices',exact:true}).click();
   await expect(rows(page,'Customers').first()).not.toContainText(customerA);
   await table(page,'Customers').getByRole('columnheader',{name:/Sites/}).getByRole('button',{name:'Sites',exact:true}).press('Enter');
   await table(page,'Customers').getByRole('columnheader',{name:/Sites/}).getByRole('button',{name:'Sites',exact:true}).press('Enter');
  }
  await expect(rows(page,'Customers').first()).toContainText(customerA);
  await link(page,'Open '+customerA).press('Enter');
  const summary=page.getByRole('region',{name:'Customer information'});
  await expect(summary).toContainText('LOCAL00');
  await expect(link(page,'Customer report')).toHaveCount(0);
  await expect(summary).not.toContainText('CMDB-SYN-009');
  await expect(summary.getByText('CMDB ID',{exact:true})).toHaveCount(0);
  await expect(summary).toContainText(team);
  await expect(rows(page,'Sites')).toHaveCount(25);
  await fit(page,width);
  await capture(page,testInfo,'customer-details');
  await button(page,'Filter Status').press('Enter');
  const status=page.getByRole('dialog',{name:'Filter Status'});
  await status.getByRole('radio',{name:'Active',exact:true}).press('Space');
  await expect(status).toBeHidden();
  await expect(page.getByText('Status: Active',{exact:true})).toBeVisible();
  await button(page,'Reset filters').click();
  await search(page,'Search sites').fill('HQ2026');
  await expect(rows(page,'Sites')).toHaveCount(1);
  await rows(page,'Sites').first().getByText('HQ2026',{exact:true}).click();
  await expect(page.getByRole('region',{name:'Site information'})).toContainText(customerA);
  await expect(rows(page,'Devices')).toHaveCount(25);
  await expect(rows(page,'Devices').first()).toContainText('DEVICE-LOCAL-0');
  await expect(rows(page,'Devices').first()).toContainText('Unknown');
  await expect(table(page,'Devices')).not.toContainText('kestrel-only');
  await expect(rows(page,'Devices').nth(1)).toContainText('7.4.13');
  await fit(page,width);
  await capture(page,testInfo,'site-details');
  await button(page,'Filter devices').click();
  await checkPanel(page,width,'Devices');
  await capture(page,testInfo,'site-devices-filter');
  await page.keyboard.press('Escape');
  await expect(button(page,'Filter devices')).toBeFocused();
  const hostname=assets[0].hostname;
  await search(page,'Search devices').fill('DEVICE-LOCAL-0');
  await expect(rows(page,'Devices')).toHaveCount(1);
  await link(page,hostname).press('Enter');
  await expect(page.getByRole('heading',{name:hostname,exact:true})).toBeVisible();
  await link(page,'Back').press('Enter');
  await expect(table(page,'Devices')).toBeVisible();
  await expect(search(page,'Search devices')).toHaveValue('DEVICE-LOCAL-0');
  await expect(rows(page,'Devices')).toHaveCount(1);
  await link(page,'Back to '+customerA).press('Enter');
  await expect(search(page,'Search sites')).toHaveValue('HQ2026');
  await expect(rows(page,'Sites')).toHaveCount(1);
  await link(page,'Back to Customers').press('Enter');
  await expect(customerSearch).toHaveValue('LOCAL');
  await expect(rows(page,'Customers').first()).toContainText(customerA);

  await button(page,'Next page').press('Enter');
  await expect(rows(page,'Customers')).toHaveCount(9);
  await expect(range).toHaveText('26–34 of 34');
  const pageTwoCustomer=rows(page,'Customers').first().getByRole('link').first();
  const pageTwoName=(await pageTwoCustomer.textContent()).trim().replace(/^Open /,'');
  await pageTwoCustomer.click();
  await link(page,'Back to Customers').press('Enter');
  await expect(rows(page,'Customers')).toHaveCount(9);
  await expect(rows(page,'Customers').first()).toContainText(pageTwoName);

  await link(page,'All sites').click();
  await button(page,'Filter sites').click();
  await checkPanel(page,width,'All sites');
  await capture(page,testInfo,'all-sites-filter');
  await search(page,'Search Customer values').fill('Kestrel');
  await page.getByRole('checkbox',{name:customerB,exact:true}).press('Space');
  await expect(rows(page,'Sites')).toHaveCount(1);
  await button(page,'Reset filters').click();
  await button(page,'Close filters').click();
  await search(page,'Search sites').fill(siteName);
  await capture(page,testInfo,'all-sites');
  const sameNamed=rows(page,'Sites');
  await expect(sameNamed).toHaveCount(2);
  await expect(sameNamed.filter({hasText:customerA})).toContainText('LOCAL00');
  const other=sameNamed.filter({hasText:customerB});
  await expect(other).toContainText('LOCAL01');
  await expect(other.getByRole('link').locator('svg')).toHaveCount(0);
  await link(other,[siteName,customerB,'LOCAL01'].join(', ')).press('Enter');
  await expect(page.getByRole('region',{name:'Site information'})).toContainText(customerB);
  await expect(rows(page,'Devices')).toHaveCount(1);
  await expect(rows(page,'Devices').first()).toContainText('kestrel-only');
 });
}
test('directory write controls are hidden for observers and denied site reads stay distinct',async({page,baseURL})=>{
 await page.setViewportSize({width:390,height:844});
 await fixture(page,baseURL,{readOnly:true,forbiddenSite:true});
 await page.goto('/#/customers');
 await expect(table(page,'Customers')).toBeVisible();
 await expect(link(page,'Import CSV')).toBeVisible();
 await expect(button(page,'Select customers')).toHaveCount(0);
 await expect(button(page,'New customer')).toHaveCount(0);
 await expect(table(page,'Customers').getByRole('checkbox')).toHaveCount(0);
 await link(page,'Open '+customerA).click();
 await expect(button(page,'New site')).toHaveCount(0);
 await expect(link(page,'Edit customer')).toHaveCount(0);
 await link(page,siteName).click();
 await expect(link(page,'Edit site')).toHaveCount(0);
 await expect(link(page,'New device')).toHaveCount(0);
 await expect(button(page,'Decommission')).toHaveCount(0);
 await expect(page.getByText('Access denied or session expired. Reload to check your sign-in.')).toBeVisible();
 await expect(page.getByText('This site has no devices.')).toHaveCount(0);
 await page.goto(sitePath(0).replace('/details',''));
 await expect(page.getByRole('region',{name:'Site information'})).toContainText(customerA);
});
test('directory distinguishes an empty scope from an empty search',async({page,baseURL})=>{
 await fixture(page,baseURL,{empty:true,readOnly:true});
 await page.goto('/#/customers');
 await expect(page.getByText('No customers are available.')).toBeVisible();
 await expect(button(page,'Filter customers')).toHaveCount(0);
 await expect(search(page,'Search customers')).toBeVisible();
 await link(page,'All sites').click();
 await expect(page.getByText('No sites are available.')).toBeVisible();
});

test('customer forms use Customer ID and preserve stored legacy references',async({page,baseURL})=>{
 await fixture(page,baseURL);
 let sent;
 await page.route('**/api/customers/customer-0?*',route=>{
  if(route.request().method()!=='PATCH')return route.fallback();
  sent=route.request().postDataJSON();
  return route.fulfill({status:204});
 });
 await page.goto('/#/customers');
 await button(page,'New customer').click();
 const create=page.getByRole('dialog',{name:'New customer'});
 await expect(create.getByLabel('Customer ID (optional)',{exact:true})).toBeVisible();
 await expect(create.getByLabel(/CMDB ID/)).toHaveCount(0);
 await create.getByRole('button',{name:'Cancel',exact:true}).press('Enter');
 await link(page,'Open '+customerA).click();
 await link(page,'Edit customer').press('Enter');
 const code=page.getByLabel('Customer ID (optional)',{exact:true});
 await expect(code).toHaveValue('LOCAL00');
 await expect(page.getByLabel(/CMDB ID/)).toHaveCount(0);
 await code.fill('NEWCODE');
 await button(page,'Save changes').click();
 await expect.poll(()=>sent).toMatchObject({customer_code:'NEWCODE',cmdb_id:'CMDB-SYN-009'});
});

for(const width of [1512,390]){
 test('technician reaches edit and danger confirmations for all inventory types at '+width,async({page,baseURL},testInfo)=>{
  await page.setViewportSize({width,height:width===390?844:982});
  await fixture(page,baseURL,{technician:true});
  await page.goto('/#/customers');
  await button(page,'Select customers').press('Enter');
  await expect(button(page,'Select customers')).toHaveAttribute('aria-pressed','true');
  await rows(page,'Customers').filter({hasText:customerA}).getByRole('checkbox').press('Space');
  await rows(page,'Customers').filter({hasText:customerB}).getByRole('checkbox').press('Space');
  await button(page,'Change team').press('Enter');
  const teamDialog=page.getByRole('dialog',{name:'Change team for selected customers'});
  await expect(teamDialog).toContainText(customerA);
  await expect(teamDialog).toContainText(customerB);
  await capture(page,testInfo,'technician-team-batch');
  await teamDialog.getByRole('button',{name:'Cancel',exact:true}).click();
  await page.goto('/#/customers/customer-0');
  await link(page,'Edit customer').press('Enter');
  await expect(page.getByLabel('Customer name',{exact:true})).toBeVisible();
  await button(page,'Cancel').click();
  async function checkDanger(trigger,dialogName,artifact){
   await expect(trigger).toHaveClass(/cds--btn--danger--ghost/);
   await trigger.click();
   const dialog=page.getByRole('dialog',{name:dialogName,exact:true});
   const primary=dialog.getByRole('button',{name:'Decommission',exact:true});
   await expect(primary).toHaveClass(/cds--btn--danger(?:\s|$)/);
   await expect(dialog.getByRole('textbox')).toHaveCount(0);
   await capture(page,testInfo,artifact);
   await dialog.getByRole('button',{name:'Cancel',exact:true}).press('Enter');
   await expect(dialog).toHaveCount(0);
  }
  await checkDanger(button(page,'Decommission'),'Decommission','customer-danger');
  await page.goto(sitePath(0));
  await link(page,'Edit site').press('Enter');
  await expect(page.getByLabel('Site name',{exact:true})).toBeVisible();
  await button(page,'Cancel').click();
  const siteAction=button(page,'Decommission site');
  await expect(page.getByRole('region',{name:'Site information'}).getByRole('button',{name:/Decommission/})).toHaveCount(0);
  await expect(siteAction).toHaveClass(/cds--btn--danger--ghost/);
  await page.mouse.move(8,95);
  await capture(page,testInfo,'site-actions-header');
  await checkDanger(siteAction,'Decommission site','site-danger');
  await expect(siteAction).toBeFocused();
  await siteAction.press('Enter');
  await expect(page.getByRole('dialog',{name:'Decommission site',exact:true}).getByRole('button',{name:'Decommission',exact:true})).toBeDisabled();
  await page.keyboard.press('Escape');
  await expect(siteAction).toBeFocused();
  await expect(link(page,'New device')).toHaveCount(0);
  await capture(page,testInfo,'site-without-new-device');
  const device=rows(page,'Devices').first();
  await device.getByRole('link',{name:/^Edit /}).press('Enter');
  await expect(page.getByLabel('Hostname',{exact:true})).toBeVisible();
  await button(page,'Cancel').click();
  await rows(page,'Devices').first().getByRole('link').first().click();
  await checkDanger(button(page,'Decommission'),'Decommission device','device-danger');
 });
}
test('permanent customer and site removal stays admin-only and requires exact typed name',async({browser,baseURL})=>{
 for(const technician of [true,false]){
  const page=await browser.newPage();
  try{
   await fixture(page,baseURL,{technician,decommissioned:true});
   for(const [route,name] of [['/#/customers/customer-0',customerA],[sitePath(0),siteName]]){
    await page.goto(route);
    const remove=button(page,'Delete permanently');
    if(technician){
     if(name===customerA)await expect(button(page,'Restore')).toBeVisible();
     else await expect(page.getByRole('region',{name:'Site information'})).toBeVisible();
     await expect(remove).toHaveCount(0);
    }else{
     await remove.click();
     const dialog=page.getByRole('dialog',{name:'Delete permanently',exact:true});
     const typed=dialog.getByRole('textbox');
     const submit=dialog.getByRole('button',{name:'Delete permanently',exact:true});
     await expect(submit).toHaveClass(/cds--btn--danger(?:\s|$)/);
     await expect(submit).toBeDisabled();
     await typed.fill(name+' ');
     await expect(submit).toBeDisabled();
     await typed.fill(name);
     await expect(submit).toBeEnabled();
     await dialog.getByRole('button',{name:'Cancel',exact:true}).click();
    }
   }
  }finally{await page.close();}
 }
});


test('customers assign existing teams without offering team creation',async({page,baseURL},testInfo)=>{
 await page.setViewportSize({width:1512,height:982});
 const existing='Synthetic infrastructure readiness team';
 let assigned=team;
 const writes=[];
 await fixture(page,baseURL,{teamNames:()=>[team,existing],customerTeams:row=>row.workspace_id==='customer-0'?assigned:row.responsible_team});
 await page.route('**/api/customers/customer-0?*',route=>{
  if(route.request().method()!=='PATCH')return route.fallback();
  const body=route.request().postDataJSON();writes.push(body);assigned=body.responsible_team;
  return route.fulfill({status:204});
 });
 await page.goto('/#/customers/customer-0/edit');
 const choice=page.getByLabel('Responsible team',{exact:true});
 await expect(choice.locator('option')).toHaveText(['Select a team','Unassigned',existing,team]);
 await expect(choice).toHaveValue('existing:'+team);
 await choice.selectOption({label:existing});
 await capture(page,testInfo,'existing-team-only');
 await button(page,'Save changes').press('Enter');
 await expect(page.getByRole('region',{name:'Customer information'})).toContainText(existing);
 expect(writes[0].responsible_team).toBe(existing);
});

test('bulk customer assignment does not offer team creation',async({page,baseURL},testInfo)=>{
 await page.setViewportSize({width:390,height:844});
 const existing='Synthetic infrastructure readiness team';
 await fixture(page,baseURL,{assignOnly:true,teamNames:()=>[team,existing]});
 let payload;
 await page.route('**/api/customers/team/batch',route=>{
  payload=route.request().postDataJSON();return route.fulfill({status:204});
 });
 await page.goto('/#/customers');
 await button(page,'Select customers').press('Enter');
  await expect(button(page,'Select customers')).toHaveAttribute('aria-pressed','true');
  await rows(page,'Customers').filter({hasText:customerA}).getByRole('checkbox').press('Space');
 await button(page,'Change team').press('Enter');
 const dialog=page.getByRole('dialog',{name:'Change team for selected customers'});
 const choice=dialog.getByLabel('Responsible team',{exact:true});
 await expect(choice.locator('option')).toHaveText(['Select a team','Unassigned',existing,team]);
 await choice.selectOption({label:existing});
 await capture(page,testInfo,'batch-existing-team-only');
 await dialog.getByRole('button',{name:'Change team',exact:true}).click();
 await expect.poll(()=>payload).toEqual({items:[{customer_id:'customer-0',expected_team:team}],team:existing});
 await expect(dialog).toHaveCount(0);
});

for(const width of [1512,390,320]){
 test('Back to top uses the page scroll and restores main focus at '+width+'px',async({page,baseURL},testInfo)=>{
  await page.setViewportSize({width,height:width===1512?720:640});
  await fixture(page,baseURL);
  await page.goto('/#/customers');
  await expect(page.locator('html')).toHaveClass('cds--g100');
  await expect(rows(page,'Customers')).toHaveCount(25);
  const top=button(page,'Back to top');
  await expect(top).toHaveCount(0);
  await page.evaluate(()=>scrollTo(0,innerHeight/2));
  await expect(top).toHaveCount(0);
  await page.evaluate(()=>scrollTo(0,document.documentElement.scrollHeight));
  await expect(top).toBeVisible();
  await expect(page.locator('.back-to-top')).toHaveCSS('position',width===1512?'fixed':'static');
  if(width!==1512){
   const footer=await page.locator('.back-to-top').boundingBox(),table=await page.getByRole('table',{name:'Customers'}).boundingBox();
   expect(footer.y).toBeGreaterThanOrEqual(table.y+table.height);
   await top.scrollIntoViewIfNeeded();
  }
  await fit(page,width);
  const hit=await top.boundingBox();
  expect(hit.width).toBe(hit.height);
  expect(await top.evaluate(node=>parseFloat(getComputedStyle(node).borderTopLeftRadius))).toBeGreaterThanOrEqual(hit.width/2);
  expect(hit.width).toBeGreaterThanOrEqual(44);
  expect(hit.height).toBeGreaterThanOrEqual(44);
  expect(hit.x+hit.width).toBeLessThan(width);
  await page.screenshot({path:testInfo.outputPath('back-to-top-dark.png')});
  await page.emulateMedia({reducedMotion:width===320?'reduce':'no-preference'});
  await page.evaluate(()=>{
   window.__backScrollSamples=[];
   document.addEventListener('click',event=>{
    if(!event.target.closest('.back-to-top'))return;
    window.__backScrollSamples.push(scrollY);
    const sample=()=>{
     window.__backScrollSamples.push(scrollY);
     if(scrollY>0&&window.__backScrollSamples.length<180)requestAnimationFrame(sample);
    };
    requestAnimationFrame(sample);
   },{capture:true,once:true});
  });
  if(width===1512){
   await page.keyboard.press('Shift+Tab');
   // The floating control is last in the page tab order.
   await expect(top).toBeFocused();
   await page.keyboard.press('Enter');
  }else if(width===320){
   await page.emulateMedia({reducedMotion:'reduce'});
   await top.click();
   expect(await page.evaluate(()=>scrollY)).toBe(0);
  }else await top.click();
  await expect.poll(()=>page.evaluate(()=>scrollY)).toBe(0);
  const samples=await page.evaluate(()=>window.__backScrollSamples);
  expect(samples[0]).toBeGreaterThan(0);
  if(width!==320)expect(samples.some(y=>y>0&&y<samples[0])).toBe(true);
  else expect(samples.slice(1).every(y=>y===0)).toBe(true);
  await expect(page.getByRole('main')).toBeFocused();
  await expect(top).toHaveCount(0);
  await search(page,'Search customers').fill('does not match');
  await expect(rows(page,'Customers')).toHaveCount(0);
  await page.evaluate(()=>scrollTo(0,document.documentElement.scrollHeight));
  await expect(top).toHaveCount(0);
 });
}

test('Back to top remains below overlays and follows Light Mode',async({page,baseURL},testInfo)=>{
 await page.setViewportSize({width:1512,height:720});
 await fixture(page,baseURL,{assignOnly:true});
 await page.goto('/#/customers');
 await button(page,'Select customers').press('Enter');
  await expect(button(page,'Select customers')).toHaveAttribute('aria-pressed','true');
  await rows(page,'Customers').filter({hasText:customerA}).getByRole('checkbox').press('Space');
 const change=button(page,'Change team');
 const top=button(page,'Back to top');
 await change.focus();
 await page.evaluate(()=>scrollTo(0,document.documentElement.scrollHeight));
 await expect(top).toBeVisible();
 await page.keyboard.press('Enter');
 const dialog=page.getByRole('dialog',{name:'Change team for selected customers'});
 await expect(dialog).toBeVisible();
 await expect(page.locator('.back-to-top')).toHaveCSS('visibility','hidden');
 await expect(top).toBeHidden();
 await page.screenshot({path:testInfo.outputPath('back-to-top-dark-modal.png')});
 await page.keyboard.press('Escape');
 await expect(dialog).toHaveCount(0);
 await page.evaluate(()=>scrollTo(0,document.documentElement.scrollHeight));
 await expect(top).toBeVisible();
 await button(page,'Light mode').click();
 await expect(page.locator('html')).toHaveClass('cds--white');
 await expect(top).toBeVisible();
 await page.screenshot({path:testInfo.outputPath('back-to-top-light.png')});
});

const customerInventoryPath='/#/assets/by-customer/customer-0';
const otherTeam='Synthetic field support';
const alternateDevice='cross-team-second-site.example.test';
const retiredDevice='retired-edge.example.test';
const customerInventoryRows=[
 assets[0],{...assets[1],hostname:alternateDevice,site_id:'customer-0-site-1',responsible_team:otherTeam,effective_team:otherTeam},
 {...assets[2],hostname:retiredDevice,retired_at:'2026-12-01T10:00:00Z'},assets[30],
];
for(const width of [1512,390,320]){
 test('All devices opens customer-only Inventory across teams and sites at '+width+'px',async({page,baseURL},testInfo)=>{
  await page.setViewportSize({width,height:width===1512?982:844});
  const requests=[];
  await page.addInitScript(name=>localStorage.setItem('beacon-workspace-team-v2',JSON.stringify(name)),team);
  await fixture(page,baseURL,{readOnly:width===390,assetRows:customerInventoryRows,
   teamNames:()=>[team,otherTeam],onAssets:url=>requests.push([url.searchParams.get('workspace_id'),url.searchParams.has('team_scope')])});
  await page.goto('/#/customers');
  await expect(page.locator('html')).toHaveClass('cds--g100');
  await link(page,'Open '+customerA).click();
  const allDevices=link(page,'All devices');
  await expect(allDevices).toBeVisible();
  if(width===390)await expect(link(page,'Edit customer')).toHaveCount(0);
  await fit(page,width);
  await capture(page,testInfo,'all-devices-customer');
  if(width===1512)await allDevices.press('Enter');else await allDevices.click();
  await expect(page).toHaveURL(new RegExp(customerInventoryPath+'$'));
  await expect(page.locator('#main-content')).toBeFocused();
  await expect(page.getByRole('heading',{name:'Inventory',exact:true})).toBeVisible();
  await expect(page.getByRole('tab',{name:'Devices',exact:true})).toHaveAttribute('aria-selected','true');
  await expect(page.getByRole('tab',{name:'Devices',exact:true})).toHaveAccessibleDescription('3 devices');
  await expect(page.getByText('All devices for this customer, across sites and teams.')).toBeVisible();
  await expect(page.getByRole('group',{name:'Active filters'})).toContainText('Customer: '+customerA);
  await expect(page.getByRole('table',{name:'Devices',exact:true})).toBeVisible();
  await expect(rows(page,'Devices')).toHaveCount(3);
  await expect(link(page,'Open '+alternateDevice)).toBeVisible();
  await expect(link(page,'Open '+retiredDevice)).toBeVisible();
  await expect(link(page,'Open kestrel-only.example.test')).toHaveCount(0);
  expect(requests.length).toBeGreaterThan(0);
  expect(requests.every(([customer,scoped])=>customer==='customer-0'&&!scoped)).toBe(true);
  const picker=page.getByRole('banner').getByRole('combobox',{name:/^Team(?:$|:)/});
  await expect(picker).toBeDisabled();
  if(width===1512)await expect(picker).toContainText('All teams');
  else await expect(picker).toHaveAccessibleName('Team: All teams');
  expect(await page.evaluate(()=>JSON.parse(localStorage.getItem('beacon-workspace-team-v2')))).toBe(team);
  await fit(page,width);
  await capture(page,testInfo,'all-devices-inventory');
  await link(page,'Back to '+customerA).click();
  await expect(allDevices).toBeVisible();
  await expect(picker).toBeEnabled();
  if(width===1512)await expect(picker).toContainText(team);
  else await expect(picker).toHaveAccessibleName('Team: '+team);
  await allDevices.click();
  const clear=page.getByRole('group',{name:'Active filters'}).getByRole('button',{name:'Remove customer filter',exact:true});
  await clear.press('Enter');
  await expect(page).toHaveURL(/#\/assets$/);
  await expect(link(page,'Open kestrel-only.example.test')).toBeVisible();
  await expect(link(page,'Open '+alternateDevice)).toHaveCount(0);
  await expect(picker).toBeEnabled();
 });
}
test('An unavailable customer Inventory URL does not request assets',async({page,baseURL})=>{
 const requests=[];
 await fixture(page,baseURL,{onAssets:url=>requests.push(url)});
 await page.goto('/#/assets/by-customer/unavailable');
 await expect(page.getByText('This customer is not available in Inventory.')).toBeVisible();
 await expect(table(page,'Devices')).toHaveCount(0);
 expect(requests).toEqual([]);
});

test('A customer without devices keeps the customer scope and an empty Devices view',async({page,baseURL},testInfo)=>{
 await page.setViewportSize({width:1512,height:982});
 await fixture(page,baseURL,{assetRows:[]});
 await page.goto('/#/customers/customer-2');
 await link(page,'All devices').press('Enter');
 await expect(page.getByRole('tab',{name:'Devices',exact:true})).toHaveAccessibleDescription('0 devices');
 await expect(page.getByRole('group',{name:'Active filters'})).toContainText('Customer: '+customers[2].name);
 await expect(page.getByText('No devices match this customer view.')).toBeVisible();
 await capture(page,testInfo,'all-devices-empty');
});

for(const width of [1512,390,320]){
 test('customer Sites overflow placement and actions at '+width+'px',async({page,baseURL},testInfo)=>{
  await page.setViewportSize({width,height:width===1512?982:844});
  await fixture(page,baseURL);
  await page.goto('/#/customers/customer-0');
  await expect(page.locator('html')).toHaveClass('cds--g100');
  const sites=table(page,'Sites');
  const first=rows(page,'Sites').first();
  const action=button(first,'Actions for '+siteName);
  await expect(action).toBeVisible();
  const column=sites.getByRole('columnheader',{name:'Actions',exact:true});
  if(width===1512){
   await expect(sites.getByRole('columnheader').last()).toHaveText('Actions');
   await expect(column.locator('.cds--table-header-label')).toHaveCSS('text-align','end');
   expect(await column.evaluate(th=>{
    const label=th.querySelector('.cds--table-header-label'),range=document.createRange();range.selectNodeContents(label);
    const right=th.getBoundingClientRect().right,expected=Number.parseFloat(getComputedStyle(th).paddingInlineEnd);
    return Math.abs(right-range.getBoundingClientRect().right-expected)<1;
   })).toBe(true);
   const [actionBounds,filterBounds]=await Promise.all([action.boundingBox(),button(page,'Filter Status').boundingBox()]);
   expect(filterBounds.x+filterBounds.width).toBeLessThanOrEqual((await button(page,'New site').boundingBox()).x+1);
  }else{
   await expect(column).toHaveCount(0);
   const [actionBounds,recordBounds]=await Promise.all([action.boundingBox(),first.locator('.directory-record').boundingBox()]);
   expect(Math.abs((actionBounds.x+actionBounds.width)-(recordBounds.x+recordBounds.width))).toBeLessThanOrEqual(1);
  }
  await fit(page,width);
  await capture(page,testInfo,'customer-sites-dark');
  await action.press('Enter');
  const edit=page.getByText('Edit site',{exact:true});
  await expect(edit).toBeVisible();
  await page.screenshot({path:testInfo.outputPath('customer-sites-overflow-dark.png'),animations:'disabled'});
  await page.keyboard.press('Escape');
  await expect(action).toBeFocused();
  await action.click();
  await edit.click();
  const editDialog=page.getByRole('dialog',{name:'Edit site',exact:true});
  await expect(editDialog).toBeVisible();
  await expect(editDialog.getByRole('heading',{name:'Edit site'})).toHaveCSS('text-align','start');
  await capture(page,testInfo,'customer-sites-edit-dark');
  await button(editDialog,'Cancel').press('Enter');
  await expect(editDialog).toHaveCount(0);
  const createSite=button(page,'New site');
  await expect(button(page,'New site')).toHaveCount(1);
  await createSite.press('Enter');
  const newSite=page.getByRole('dialog',{name:'New site for '+customerA,exact:true});
  await expect(newSite.getByLabel('Site name',{exact:true})).toBeFocused();
  await fit(page,width);
  await capture(page,testInfo,'customer-sites-create-dark');
  await button(newSite,'Cancel').press('Enter');
  await expect(newSite).toHaveCount(0);
  await expect(createSite).toBeFocused();
  await fit(page,width);
  if(width===1512){
   await button(page,'Light mode').click();
   await expect(page.locator('html')).toHaveClass('cds--white');
   await capture(page,testInfo,'customer-sites-light');
  }
 });
}

test('Inventory combines Customer and Site without losing sort, filter or export fields',async({page,baseURL})=>{
 await page.setViewportSize({width:1512,height:982});
 const sample=[assets[0],{...assets[1],site_id:'customer-0-site-1'},assets[30]];
 await fixture(page,baseURL,{assetRows:sample});
 await page.goto('/#/assets');
 const devices=table(page,'Devices');
 const cells=devices.locator('tbody [data-table-column="customer"]');
 await expect(cells).toHaveCount(3);
 await expect(devices.getByRole('columnheader',{name:'Site ID',exact:true})).toHaveCount(0);
 await devices.getByRole('button',{name:'Customer / Site',exact:true}).press('Enter');
 await expect(cells.first()).toContainText(customerB);
 const code=cells.first().getByRole('button',{name:'HQ2026',exact:true});
 await code.focus();
 await expect(cells.first().getByText(siteName,{exact:true})).toBeVisible();
 await page.keyboard.press('Escape');
 await button(page,'Filter devices').click();
 const panel=page.getByRole('complementary',{name:'Devices filters'});
 await expect(panel.getByRole('checkbox',{name:'HQ2026, '+customerA,exact:true})).toBeVisible();
 await expect(panel.getByRole('checkbox',{name:'HQ2026, '+customerB,exact:true})).toBeVisible();
 await panel.getByRole('checkbox',{name:customerA,exact:true}).press('Space');
 await expect(panel.getByRole('checkbox',{name:'HQ2026, '+customerB,exact:true})).toHaveCount(0);
 await panel.getByRole('checkbox',{name:'SITE1, '+customerA,exact:true}).press('Space');
 await expect(cells).toHaveCount(1);
 await expect(cells.first()).toContainText('SITE1');
 await button(panel,'Close filters').press('Enter');
 await button(page,'Import & export').press('Enter');
 await page.getByRole('menuitem',{name:'Export visible columns',exact:true}).press('Enter');
 const download=page.waitForEvent('download');
 await button(page,'Download CSV').click();
 const stream=await (await download).createReadStream();
 let csv='';for await(const chunk of stream)csv+=chunk;
 expect(csv.split('\r\n')[0]).toContain('"Customer","Site ID"');
 expect(csv).toContain('"'+customerA+'","SITE1"');
 expect(csv).not.toContain(customerB);
});

for(const width of [1512,1280,390,320])test('Customers header stays sticky with one page scroll at '+width,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:width>=1065?720:844});
 await fixture(page,baseURL);
 await page.goto('/#/customers');
 const region=page.getByRole('region',{name:'Customers table',exact:true});
 const head=region.locator('thead');
 await expect(head).toBeVisible();
 await expect(region).toHaveAttribute('data-page-sticky','true');
 await region.evaluate(el=>window.scrollTo(0,el.getBoundingClientRect().top+window.scrollY+250));
 await expect.poll(()=>head.evaluate(el=>el.getBoundingClientRect().top)).toBeCloseTo(48,0);
 expect(await region.evaluate(el=>[el.scrollTop,el.scrollHeight-el.clientHeight])).toEqual([0,0]);
 await page.screenshot({path:info.outputPath('customers-sticky.png'),animations:'disabled'});
 await fit(page,width);
 if(width===1280){
  // Optional wider columns need their horizontal scrollbar, never a vertical one.
  await region.locator('table').evaluate(el=>{el.style.minWidth='2000px';});
  await expect(region).toHaveAttribute('data-page-sticky','false');
  expect(await region.evaluate(el=>el.scrollWidth>el.clientWidth&&el.scrollHeight===el.clientHeight)).toBe(true);
  await region.locator('table').evaluate(el=>{el.style.removeProperty('min-width');});
  await expect(region).toHaveAttribute('data-page-sticky','true');
 }
});

test('approved directory toolbars, wrapped team names and blocked site decommission', async({page,baseURL},info)=>{
 await page.setViewportSize({width:1512,height:982});
 const longTeam='Network and Security Specialists Northern Region Infrastructure Operations';
 await fixture(page,baseURL,{customerTeams:()=>longTeam,assetRows:assets.slice(0,4).map((a,i)=>({...a,responsible_team:i?team:longTeam}))});
 await page.goto('/#/customers');
 await expect(button(page,'New customer')).toBeVisible();
 await expect(button(page,'New customer').locator('xpath=ancestor::*[contains(concat(" ",normalize-space(@class)," ")," cds--table-toolbar ")]')).toHaveCount(1);
 await expect(table(page,'Customers')).toContainText(longTeam);
 await capture(page,info,'approved-customers');
 await page.goto('/#/customers/customer-0');
 await expect(link(page,'Edit customer')).toHaveClass(/cds--btn--tertiary/);
 await expect(button(page,'New site').locator('xpath=ancestor::*[contains(concat(" ",normalize-space(@class)," ")," cds--table-toolbar ")]')).toHaveCount(1);
 await expect(page.getByRole('region',{name:'Customer information'})).toContainText(longTeam);
 await capture(page,info,'approved-customer-detail');
 const menu=button(rows(page,'Sites').first(),'Actions for '+siteName);
 await menu.press('Enter');
 await page.getByRole('menuitem',{name:'Decommission',exact:true}).press('Enter');
 const blocked=page.getByRole('dialog',{name:'Decommission site',exact:true});
 await expect(blocked).toContainText('has active devices');
 await expect(button(blocked,'Decommission')).toBeDisabled();
 await capture(page,info,'approved-blocked');
 await button(blocked,'Cancel').press('Enter');
 await expect(menu).toBeFocused();
 await page.goto(sitePath(0));
 await expect(table(page,'Devices')).toContainText(longTeam);
 await expect(table(page,'Devices')).toHaveClass(/cds--data-table--xl/);
 const teamCell=table(page,'Devices').locator('td[data-table-column=team]').first();
 expect(await teamCell.evaluate(el=>el.scrollHeight<=el.clientHeight+1&&el.scrollWidth<=el.clientWidth+1)).toBe(true);
 await expect(table(page,'Devices').getByRole('checkbox')).toHaveCount(0);
 await capture(page,info,'approved-site-long-team');
 await button(page,'Select devices').press('Enter');
 await expect(table(page,'Devices').getByRole('checkbox')).not.toHaveCount(0);
 await button(page,'Done selecting devices').press('Enter');
 await expect(button(page,'Select devices')).toBeFocused();
 await fit(page,1512);
});
