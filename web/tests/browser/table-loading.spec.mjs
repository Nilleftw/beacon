import {expect,test} from '@playwright/test';

const customer={id:'customer-a',name:'Synthetic customer'};
const site={id:'site-a',name:'Synthetic site'};
const advisory={vendor:'fortinet',advisory_id:'FG-IR-26-900',title:'Synthetic advisory',advisory_severity:'HIGH',
 content_sha256:'a'.repeat(64),advisory_cvss_base_score:7.5};
const advisoryRoute='advisories/fortinet%3AFG-IR-26-900';
const routes=[
 {path:'customers',title:'Customers',url:'/api/msp/overview',label:'Loading customers',table:'Customers'},
 {path:'customers/sites',title:'All sites',url:'/api/msp/overview',label:'Loading sites',table:'Sites'},
 {path:'customers/customer-a/site-a/details',title:site.name,url:'/api/assets',label:'Loading devices',table:'Devices'},
 {path:'assets',title:'Inventory',url:'/api/assets',label:'Loading inventory devices',table:'Devices',tab:'Devices'},
 {path:'assets/firmware',title:'Inventory',url:'/api/assets',label:'Loading firmware inventory',empty:/No releases yet/,tab:'Firmware'},
 {path:advisoryRoute,title:advisory.title,url:'/api/findings',label:'Loading assessed devices',empty:/No devices have been assessed in this scope/,emptyTable:'Devices and customers'},
 {path:advisoryRoute,title:advisory.title,url:'/revisions/',label:'Loading vendor versions',openTab:'Vendor advisory',tab:'Vendor advisory',empty:/No affected or fixed versions could be displayed/},
 {path:'system',title:'System status',url:'/api/context',label:'Loading advisory sources',table:'Advisory sources',tab:'Sources'},
 {path:'system',title:'System status',url:'/api/sources/sync-history',label:'Loading sync history',openTab:'Sync history',empty:/No source runs have been recorded\./,emptyTable:'Sync history'},
 {path:'system',title:'System status',url:'/api/notifications',label:'Loading notification delivery',openTab:'Notification delivery',table:'Notification delivery'},
 {path:'system/audit',title:'Audit log',url:'/api/audit',label:'Loading audit events',table:'Audit events'},
];
for(const width of [1512,390])for(const entry of routes){
 test(entry.label+' at '+width+'px',async({page},testInfo)=>{
  await page.setViewportSize({width,height:width===1512?982:844});
  let release,seen;
  const waiting=new Promise(resolve=>{seen=resolve;});
  const hold=new Promise(resolve=>{release=resolve;});
  const items=rows=>({items:rows,has_more:false});
  await page.route(/\/(?:auth|api)\//,async route=>{
   const url=new URL(route.request().url());
   if(url.pathname===entry.url||entry.url==='/revisions/'&&url.pathname.includes(entry.url)){
    seen();await hold;
   }
   switch(url.pathname){
    case '/auth/session':return route.fulfill({json:{authenticated:true}});
    case '/api/msp/workspaces':return route.fulfill({json:items([customer])});
    case '/api/sites':return route.fulfill({json:items([site])});
    case '/api/msp/overview':return route.fulfill({json:items([{workspace_id:customer.id,workspace:customer.name,site_id:site.id,site:site.name,assets:1}])});
    case '/api/advisories':return route.fulfill({json:items([advisory])});
    case '/api/assets':return route.fulfill({json:items([{id:'device-a',site_id:site.id,tenant_id:customer.id,
     hostname:'synthetic.example.test',vendor:'fortinet',product:'fortios',version:'7.4.9'}])});
    case '/api/context':return route.fulfill({json:{tenant_id:customer.id,name:customer.name,source_health_by_vendor:{}}});
    case '/api/sources/sync-history':return route.fulfill({json:{items:[],total:0}});
    case '/api/audit':return route.fulfill({json:items([{id:'audit-a',action:'CREATED',created_at:'2026-01-10T10:00:00Z'}])});
    case '/api/notifications':return route.fulfill({json:items([{id:'notification-a',asset_hostname:'synthetic.example.test',status:'FAILED',created_at:'2026-01-10T10:00:00Z'}])});
    default:return route.fulfill({json:url.pathname.includes('/revisions/')?{}:items([])});
   }
  });
  const title=page.getByRole('heading',{name:entry.title,exact:true});
  const status=page.getByRole('status').filter({hasText:entry.label});
  // A different table may also be loading; assert this status's own skeleton.
  const skeleton=status.locator('xpath=following-sibling::*[1]').locator('table.cds--skeleton').filter({visible:true});
  try{
   await page.goto('/#/'+entry.path);
   if(entry.openTab)await page.getByRole('tab',{name:entry.openTab,exact:true}).press('Enter');
   if(entry.button)await page.getByRole('button',{name:entry.button,exact:true}).press('Enter');
   await waiting;
   await expect(title).toBeVisible();
   if(entry.tab)await expect(page.getByRole('tab',{name:entry.tab,exact:true})).toHaveAttribute('aria-selected','true');
   await expect(skeleton).toBeVisible();
   await expect(status).toHaveCount(1);
   await expect(page.getByText('Loading from Beacon…')).toHaveCount(0);
   expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
   await page.screenshot({path:testInfo.outputPath('loading.png'),animations:'disabled'});
   release();
   if(entry.table)await expect(page.getByRole('table',{name:entry.table,exact:true})).toBeVisible();
   else {
    await expect(page.getByText(entry.empty)).toBeVisible();
    // Carbon's empty-state pattern removes the empty table, but preserves results.
    if(entry.emptyTable){
     await expect(page.getByRole('table',{name:entry.emptyTable,exact:true})).toHaveCount(0);
     await expect(page.getByRole('region',{name:entry.emptyTable+' results',exact:true})).toBeVisible();
    }
   }
   await expect(skeleton).toHaveCount(0);
   await expect(status).toHaveCount(0);
  }finally{release();}
 });
}
