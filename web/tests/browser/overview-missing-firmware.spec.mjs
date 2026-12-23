import {expect,test} from '@playwright/test';

const asset={tenant_id:'lab',site_id:'test-site',vendor:'fortinet',product:'fortios',responsible_team:'East'};
const records=[
 {...asset,id:'a',hostname:'east-unknown.example.test',version:'UNKNOWN'},
 {...asset,id:'b',hostname:'east-no-version.example.test',version:null},
 {...asset,id:'c',hostname:'east-known.example.test',version:'7.4.13'},
 {...asset,id:'d',hostname:'retired-unknown.example.test',version:null,retired_at:'2026-01-01'},
 {...asset,id:'e',hostname:'west-unknown.example.test',version:null,responsible_team:'West'},
];

async function fixture(page,baseURL,{available=true,empty=false}={}){
 const origin=new URL(baseURL).origin;
 await page.addInitScript(()=>localStorage.setItem('fortiwatch-workspace-team-v2',JSON.stringify('East')));
 await page.route('**/*',route=>{
  const request=route.request(),u=new URL(request.url());
  if(u.origin!==origin||request.method()!=='GET')return route.abort();
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  switch(u.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true}});
   case '/api/context':return route.fulfill({json:{tenant_id:'lab',name:'Synthetic customer'}});
   case '/api/msp/workspaces':return items([{id:'lab',name:'Synthetic customer'}]);
   case '/api/teams':return items(['East','West']);
   case '/api/sites':return items([{id:'test-site',name:'Lab site'}]);
   case '/api/assets':{
    if(!available)return route.fulfill({status:503,json:{}});
    const scope=u.searchParams.get('team_scope');
    return items((empty?[records[2]]:records).filter(d=>(scope===null||d.responsible_team===scope)&&
     (!d.retired_at||u.searchParams.get('include_retired')==='true')));
   }
   default:return /^\/(?:api|auth)\//.test(u.pathname)?items([]):route.continue();
  }
 });
}
for(const width of [1512,390]){
 test('missing firmware opens exactly the active team devices at '+width,async({page,baseURL},testInfo)=>{
  await page.setViewportSize({width,height:width===390?844:982});
  await fixture(page,baseURL);
  await page.goto('/#/assets/missing-firmware');
  await expect(page).toHaveURL(/#\/assets\/missing-firmware$/);
  await expect(page.getByText('Firmware: Missing',{exact:true})).toBeVisible();
  const inventory=page.getByRole('table',{name:'Devices',exact:true});
  await expect(inventory.locator('tbody>tr')).toHaveCount(2);
  await expect(page.getByRole('status',{name:'Devices result count',exact:true})).toHaveText('2 matching devices · 3 total');
  await expect(inventory).toContainText('east-unknown.example.test');
  await expect(inventory).toContainText('east-no-version.example.test');
  await expect(inventory).not.toContainText('east-known.example.test');
  await expect(page.getByText('Team: East',{exact:true}).last()).toBeVisible();
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  await page.screenshot({path:testInfo.outputPath('inventory.png'),animations:'disabled'});
  await page.getByRole('button',{name:'Remove missing firmware filter',exact:true}).click();
  await expect(page).toHaveURL(/#\/assets$/);
  await expect(inventory.locator('tbody>tr')).toHaveCount(3);
  await expect(inventory).toContainText('east-known.example.test');
 });
}
for(const available of [true,false]){
 test('missing firmware is noninteractive with '+(available?'zero devices':'unavailable data'),async({page,baseURL})=>{
  await fixture(page,baseURL,{available,empty:true});
  await page.goto('/#/');
  await expect(page.locator('.overview-metric dt')).toHaveText(['Critical advisories','Work remaining','Needs review','My work']);
  if(available){
   await page.goto('/#/assets/missing-firmware');
   await expect(page.getByText('No active devices are missing firmware in this scope.')).toBeVisible();
  }
 });
}
