import {expect,test} from '@playwright/test';

const timestamp='2026-12-29T11:00:00Z';
const vendors=[
 {vendor:'fortinet',source_kind:'native',enabled:true,ready:true,retained:100,deployment_available:true,product_generation:1,selected_products:null,products:[{id:'fortios',name:'FortiOS',catalog:true,catalog_kind:'firmware'},{id:'fortiswitch',name:'FortiSwitchOS',catalog:true,catalog_kind:'firmware'}]},
 {vendor:'cisco',source_kind:'native',enabled:true,ready:true,retained:45,deployment_available:true,product_generation:1,selected_products:null,products:[{id:'asa',name:'Cisco ASA',catalog:true,catalog_kind:'firmware'}]},
 {vendor:'juniper',source_kind:'cvelist',enabled:true,ready:true,retained:471,deployment_available:true,product_generation:1,selected_products:null,products:[{id:'junos',name:'Junos OS',catalog:true,catalog_kind:'firmware'}],catalog_state:'success',release_count:40,model_count:15},
];
async function sourceFixture(page,{contextFailure=false,vendorFailure=false,historyFailure=false}={}){
 let contextFailed=contextFailure,vendorFailed=vendorFailure,historyFailed=historyFailure,legacy=false,reads=0;const writes=[];
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),path=new URL(request.url()).pathname;
  const json=value=>route.fulfill({json:value}),fail=()=>route.fulfill({status:503,json:{error:{code:'UNAVAILABLE'}}});
  if(path==='/auth/session')return json({authenticated:true,auth_mode:'local',username:'synthetic.operator',can_manage_accounts:true});
  if(path==='/api/context')return contextFailed?fail():json(legacy?{vendor_modules:false}:{vendor_modules:true,archive_modules:true});
  if(path==='/api/vendor-modules'){reads++;return vendorFailed?fail():json({items:vendors,can_manage:true,archive_status:{state:'success',git_commit:'c'.repeat(40),last_success_at:timestamp}});}
  if(path==='/api/sources/history')return historyFailed?fail():json({years:3,cutoff_year:2024,can_manage:true});
  if(path==='/api/sources/msrc')return json({available:true,module_paused:false,automatic_enabled:true});
  if(request.method()!=='GET'){writes.push(path);return route.abort();}
  return json({items:[],total:0,has_more:false});
 });
 return {writes,context:value=>{contextFailed=value;},vendor:value=>{vendorFailed=value;},history:value=>{historyFailed=value;},legacy:value=>{legacy=value;},reads:()=>reads};
}
for(const [width,theme] of [[1512,'dark'],[390,'light'],[320,'light']])test('Sources does not mistake a failed capability read for legacy mode '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});await page.addInitScript(theme=>localStorage.setItem('beacon-theme',theme),theme);
 const fixture=await sourceFixture(page,{contextFailure:true});
 await page.goto('/#/settings/sources');await expect(page.getByRole('heading',{name:'Sources',exact:true})).toBeVisible();
 await expect(page.getByText('Could not load source settings.',{exact:true})).toBeVisible({timeout:15000});
 await expect(page.getByRole('heading',{name:'Microsoft advisories',exact:true})).toHaveCount(0);
 await expect(page.getByRole('heading',{name:'Vendors',exact:true})).toHaveCount(0);
 await page.screenshot({path:info.outputPath('source-context-error.png'),animations:'disabled'});
 fixture.context(false);
 await page.getByRole('button',{name:'Retry',exact:true}).press('Enter');
 await expect(page.getByRole('table',{name:'Vendors',exact:true})).toBeVisible();
 await expect(page.getByRole('heading',{name:'Advisory history',exact:true})).toBeVisible();
 await expect(page.getByText('Could not load source settings.')).toHaveCount(0);
 await expect(page.getByRole('heading',{name:'Microsoft advisories',exact:true})).toHaveCount(0);
 expect(fixture.writes).toEqual([]);expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('source-context-recovered.png'),animations:'disabled',fullPage:true});
 fixture.legacy(true);await page.reload();await expect(page.getByRole('heading',{name:'Microsoft advisories',exact:true})).toBeVisible();
 await expect(page.getByRole('heading',{name:'Vendors',exact:true})).toHaveCount(0);
});
for(const [width,theme] of [[1512,'dark'],[390,'light'],[320,'light']])test('Sources retains last settings and recovers after the vendor list fails '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});await page.addInitScript(theme=>localStorage.setItem('beacon-theme',theme),theme);await page.clock.install();
 const fixture=await sourceFixture(page,{vendorFailure:true,historyFailure:true});
 await page.goto('/#/settings/sources');
 await expect(page.getByText('Could not load vendors.',{exact:true})).toBeVisible();
 await expect(page.getByText('Could not load history settings.',{exact:true})).toBeVisible();
 fixture.vendor(false);fixture.history(false);
 const section=page.getByRole('region',{name:'Vendors',exact:true}).first();
 await section.getByRole('button',{name:'Retry',exact:true}).press('Enter');
 await page.getByRole('region',{name:'Advisory history',exact:true}).getByRole('button',{name:'Retry',exact:true}).press('Enter');
 const table=page.getByRole('table',{name:'Vendors',exact:true});
 await expect(table).toBeVisible();await expect(page.getByLabel('Calendar years')).toHaveValue('3');
 await table.getByRole('button',{name:'Expand all',exact:true}).press('Enter');
 const group=page.getByRole('group',{name:'Product selection for Fortinet',exact:true});
 await expect(group).toBeVisible();await expect(page.getByRole('form',{name:'Product selection for Cisco',exact:true})).toBeVisible();
 await expect(page.getByRole('group',{name:'Product selection for Cisco',exact:true})).toBeVisible();
 await expect(page.getByText('Imports include advisories matching any selected product; available catalogs follow the selection. Unclear scope and retained evidence remain evaluated.',{exact:true})).toHaveCount(1);
 await page.getByRole('form',{name:'Product selection for Fortinet'}).getByRole('checkbox',{name:'Select all'}).press('Space');
 await group.getByRole('checkbox',{name:'FortiOS, Catalog supported',exact:true}).press('Space');
 const save=page.getByRole('form',{name:'Product selection for Fortinet',exact:true}).getByRole('button',{name:'Save products'});
 await expect(save).toBeEnabled();
 fixture.vendor(true);await page.clock.fastForward(31000);
 await expect(page.getByText('Could not load vendors.',{exact:true})).toBeVisible();
 await expect(page.getByText('Showing last loaded vendor settings. Refresh before making changes.',{exact:true})).toBeVisible();
 await expect(table.getByText('100',{exact:true})).toBeVisible();
 await expect(table.getByRole('switch',{name:'Automatic sync for Fortinet'})).toBeDisabled();
 await expect(group.getByRole('checkbox',{name:'FortiOS, Catalog supported',exact:true})).toBeChecked();
 await expect(save).toBeDisabled();
 // Archive recovery moved to System status; Sources must not offer a write action.
 await expect(page.getByRole('button',{name:'Full re-sync',exact:true})).toHaveCount(0);
 await expect(page.getByRole('link',{name:'View archive status',exact:true})).toBeVisible();
 await page.screenshot({path:info.outputPath('source-stale.png'),animations:'disabled',fullPage:true});
 fixture.vendor(false);const previous=fixture.reads();await page.clock.fastForward(31000);
 await expect(page.getByText('Could not load vendors.',{exact:true})).toHaveCount(0);
 expect(fixture.reads()).toBeGreaterThan(previous);
 await expect(save).toBeEnabled();await expect(group.getByRole('checkbox',{name:'FortiOS, Catalog supported',exact:true})).toBeChecked();
 await expect(table.getByRole('switch',{name:'Automatic sync for Fortinet'})).toBeEnabled();
 expect(fixture.writes).toEqual([]);expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('source-expanded-recovered.png'),animations:'disabled',fullPage:true});
});
for(const [width,theme] of [[1512,'dark'],[390,'light'],[320,'light']])test('SMTP and recipients recover the initial settings read without writes '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});await page.addInitScript(theme=>localStorage.setItem('beacon-theme',theme),theme);
 let fail=true;const writes=[];
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),path=new URL(request.url()).pathname;
  if(path==='/auth/session')return route.fulfill({json:{authenticated:true,auth_mode:'local',username:'synthetic.operator',can_manage_accounts:true}});
  if(path==='/api/settings/smtp')return fail?route.fulfill({status:503,json:{}}):route.fulfill({json:{managed:true,can_manage:true,source:'settings',enabled:true,worker_ready:true,host:'smtp.example.test',sender:'beacon@example.test',tls:'implicit',port:465}});
  if(path==='/api/settings/advisory-recipients')return route.fulfill({json:{items:[],customers:[]}});
  if(request.method()!=='GET'){writes.push(path);return route.abort();}
  return route.fulfill({json:{items:[],total:0,has_more:false}});
 });
 await page.goto('/#/settings/smtp');await expect(page.getByText('SMTP settings are unavailable.',{exact:true})).toBeVisible();
 await page.screenshot({path:info.outputPath('smtp-error.png'),animations:'disabled'});
 fail=false;await page.getByRole('button',{name:'Retry',exact:true}).press('Enter');
 await expect(page.getByRole('form',{name:'SMTP settings',exact:true})).toBeVisible();
 await expect(page.getByRole('form',{name:'Send a test email',exact:true})).toBeVisible();
 await page.screenshot({path:info.outputPath('smtp-recovered.png'),animations:'disabled',fullPage:true});
 fail=true;await page.goto('/#/settings/notifications/recipients');await expect(page.getByText('Notification settings are unavailable.',{exact:true})).toBeVisible();
 await page.screenshot({path:info.outputPath('recipient-error.png'),animations:'disabled'});
 fail=false;await page.getByRole('button',{name:'Retry',exact:true}).press('Enter');
 // The fixture has no recipients; the recovered empty state replaces the table.
 await expect(page.getByText('No advisory recipients configured.',{exact:true})).toBeVisible();
 await expect(page.getByRole('table',{name:'Advisory recipients',exact:true})).toHaveCount(0);
 await expect(page.getByRole('button',{name:'Add recipient',exact:true})).toBeVisible();
 await expect(page.getByText('Notification settings are unavailable.',{exact:true})).toHaveCount(0);
 expect(writes).toEqual([]);expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('recipient-recovered.png'),animations:'disabled',fullPage:true});
});
