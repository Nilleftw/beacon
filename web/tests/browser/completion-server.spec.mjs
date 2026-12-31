import {expect,test} from '@playwright/test';
import {paintedContrast} from './completion-contrast.mjs';
const fixed='CVE-2099-99001',unknown='CVE-2099-99002';
const cases=[fixed,unknown].map((id,i)=>({vendor:'microsoft',advisory_id:id,title:'Synthetic Windows assessment '+id,cves:[id],advisory_severity:'HIGH',published_date:'2026-03-01'}));
const makeFinding=id=>({asset_id:'asset-'+id,tenant_id:'synthetic',site_id:'site',hostname:'lab-server-'+id+'.example',vendor:'microsoft',vendor_advisory_id:id,
 product:'11923',version:'20348.200',edition:'Datacenter',platform:'x64 LTSC',match_state:id===fixed?'NOT_AFFECTED':'UNKNOWN',workflow_state:'NEW',reason:'Synthetic Windows source evidence',
 fix_kb:'KB9999999',fixed_build:'20348.200',windows_evidence:{statuses:['Known affected'],severity:['Important'],scores:[]}});
for(const [width,light] of [[1512,false],[320,true]])test('shared server completion icon retains count and verified assessment '+width,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:900});const origin=new URL(baseURL).origin;
 await page.route(/\/(?:auth|api)\//,route=>{
  const u=new URL(route.request().url()),items=x=>route.fulfill({json:{items:x,has_more:false,total:x.length}});if(u.origin!==origin||route.request().method()!=='GET')return route.abort();
  switch(u.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true}});
   case '/api/advisories':return items(cases);
   case '/api/msp/workspaces':return items([{id:'synthetic',name:'Synthetic customer',can_record:false}]);
   case '/api/sites':return items([{id:'site',name:'Synthetic site'}]);
   case '/api/msp/advisory-status':return items(cases.map(a=>({vendor:a.vendor,advisory_id:a.advisory_id,open_decisions:a.advisory_id===fixed?0:1,unresolved_assets:a.advisory_id===fixed?0:1,completed_decisions:0,verified_fixed_assets:a.advisory_id===fixed?1:0})));
   case '/api/findings':return items(cases.filter(a=>u.searchParams.get('advisory_id')===a.advisory_id).map(a=>makeFinding(a.advisory_id)));
   default:return items([]);
  }
 });
 await page.goto('/?area=servers#/advisories');if(light)await page.getByRole('button',{name:'Light mode',exact:true}).click();
 await page.getByRole('tab',{name:'All',exact:true}).click();const table=page.getByRole('table',{name:'Advisories',exact:true});
 const full=table.getByRole('row').filter({hasText:'Synthetic Windows assessment '+fixed}),pending=table.getByRole('row').filter({hasText:'Synthetic Windows assessment '+unknown});
 const count=full.locator('[data-count-positive]'),countIcon=full.locator('.advisory-completion-icon');await expect(count).toHaveText('1');await expect(full.locator('.advisory-list-progress .cds--visually-hidden')).toHaveText('1 of 1 findings completed');
 await expect(countIcon).toBeVisible();await expect(pending.locator('.advisory-completion-icon')).toHaveCount(0);
 const verify=async(text,icon)=>{const a=await paintedContrast(text),b=await paintedContrast(icon,'fill');console.log('SERVER_COMPLETION',width,light,JSON.stringify({a,b}));expect(a.ratio).toBeGreaterThanOrEqual(4.5);expect(b.ratio).toBeGreaterThanOrEqual(3);};
 await verify(count,countIcon);await page.screenshot({path:info.outputPath('server-completion-list.png')});
 await page.goto('/?area=servers#/advisories/'+encodeURIComponent('microsoft:'+fixed));const device=page.getByRole('table',{name:'Devices and customers'});
 const label=device.locator('.advisory-completed-label');await expect(label).toHaveText('Fixed');await verify(label.locator('span'),label.locator('.advisory-completion-icon'));
 await device.getByRole('button',{name:/Details for lab-server/}).press('Enter');await expect(device.getByText('Patch covered',{exact:true})).toBeVisible();await verify(label.locator('span'),label.locator('.advisory-completion-icon'));
 await page.screenshot({path:info.outputPath('server-completion-detail.png')});expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
});
