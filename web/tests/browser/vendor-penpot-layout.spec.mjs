import {expect,test} from '@playwright/test';
import {createRequire} from 'node:module';
import fs from 'node:fs/promises';
const ace=process.env.ACE_MODULE?createRequire(import.meta.url)(process.env.ACE_MODULE):null;
if(ace){test.beforeAll(()=>ace.initialize());test.afterAll(()=>ace.close());}

// Synthetic representative fixture for the approved Penpot layout; counts are not live vendor evidence.
const names=['FortiADC','FortiAnalyzer','FortiAP','FortiAuthenticator','FortiExtender','FortiMail','FortiManager','FortiOS','FortiProxy','FortiSandbox','FortiSwitch','FortiWeb'];
const products=names.map(name=>({id:name,name,catalog:true,catalog_kind:'firmware'}));
const counts=Object.fromEntries(names.map(name=>[name,({FortiAnalyzer:2,FortiManager:1,FortiOS:3})[name]??0]));
const now='2026-12-31T09:00:00Z';
const health={status:'COMPLETE',completed_at:now,discovered:42,attempted:42,imported:42,pending_count:0,failure_count:0};
const row={vendor:'fortinet',source_kind:'native',enabled:true,ready:true,retained:1488,deployment_available:true,
 products,selected_products:names,excluded_products:[],product_generation:1,product_inventory_counts:counts,excluded_inventory:0,
 catalogs:[{id:'fortios',name:'FortiOS',selected:true,phase:'ready',last_success_at:now,last_result:'success',release_count:40,model_count:20}]};
for(const width of [1440,390,320])test('approved Sources layout '+width,async({page},info)=>{
 await page.setViewportSize({width,height:1000});await page.clock.setFixedTime(new Date('2026-12-31T09:10:00Z'));
 const writes=[],external=[];const origin=new URL(info.project.use.baseURL).origin;
 await page.route('**/*',route=>{
  const request=route.request(),u=new URL(request.url());
  if(u.origin!==origin){external.push(u.origin);return route.abort();}
  if(request.method()!=='GET'){writes.push(request.method());return route.abort();}
  const ok=json=>route.fulfill({json});
  if(u.pathname==='/auth/session')return ok({authenticated:true,role:'operator',auth_mode:'local',can_manage_accounts:true});
  if(u.pathname==='/api/context')return ok({vendor_modules:true,source_health_by_vendor:{fortinet:{latest_run:health,last_complete_sync:now}}});
  if(u.pathname==='/api/vendor-modules')return ok({items:[row],can_manage:true});
  if(u.pathname==='/api/sources/history')return ok({years:3,cutoff_year:2024,can_manage:true});
  if(/^\/(api|auth)\//.test(u.pathname))return ok({items:[],total:0,has_more:false});
  return route.continue();
 });
 await page.goto('/#/settings/sources');const table=page.getByRole('table',{name:'Vendors',exact:true});
 const record=table.locator('tr[data-parent-row=true]');
 await expect(record.getByText('12 products',{exact:true})).toBeVisible();
 await expect(record.getByText('40 releases, 20 models',{exact:true})).toHaveCount(0);
 if(width>=1065){const columns=await table.locator('thead th[class*="beacon-column-"]').evaluateAll(nodes=>nodes.map(node=>[...node.classList].find(name=>name.startsWith('beacon-column-'))));expect(columns).toEqual(['beacon-column-name','beacon-column-retained','beacon-column-catalog','beacon-column-available','beacon-column-automatic']);}
 await table.getByRole('button',{name:'Coverage for Fortinet'}).press('Enter');
 const panel=table.locator('#vendor-modules-row-fortinet');
 const heading=panel.getByRole('heading',{name:'Products',exact:true});
 const details=panel.getByRole('button',{name:'Coverage details',exact:true});
 const save=panel.getByRole('button',{name:'Save products'});
 await expect(details).toHaveAttribute('aria-expanded','false');
 await expect(save).toBeDisabled();
 await panel.getByRole('checkbox',{name:'FortiAnalyzer, Catalog supported',exact:true}).press('Space');
 await panel.getByText('FortiSandbox',{exact:true}).click();
 await expect(panel.getByRole('status',{name:'Product selection summary'})).toContainText('10 of 12 selected');
 await expect(panel.getByText('After saving, 2 active devices will use excluded products',{exact:true})).toBeVisible();
 const notice=panel.locator('.product-impact-notification');
 await expect(notice).toContainText('FortiAnalyzer (2)');
 await expect(notice).toContainText('Existing findings and revisions are retained.');
 const include=notice.getByRole('button',{name:'Include products in use'});
 const search=panel.getByRole('searchbox',{name:'Search products'});
 // Search is one contextual Carbon layer above the table, not a bespoke color override.
 expect(await search.evaluate(el=>{const style=getComputedStyle(el);return style.getPropertyValue('--cds-field').trim()===style.getPropertyValue('--cds-field-02').trim();})).toBe(true);
 const [headingBox,noticeBox,searchBox,saveBox,includeBox]=await Promise.all([heading,notice,search,save,include].map(e=>e.boundingBox()));
 expect(Math.abs(noticeBox.x-headingBox.x)).toBeLessThanOrEqual(1);
 expect(Math.abs(searchBox.x+searchBox.width-saveBox.x-saveBox.width)).toBeLessThanOrEqual(1);
 if(width>=1065){expect(noticeBox.width).toBeLessThan((await panel.boundingBox()).width*0.55);expect(includeBox.x).toBeGreaterThan(noticeBox.x+noticeBox.width/2);}
 await page.evaluate(()=>document.fonts.ready);await table.screenshot({path:info.outputPath('vendor-penpot.png'),animations:'disabled'});
 if(ace&&width!==390){const report=await ace.scan(page,'penpot-sources-'+width);await fs.writeFile(info.outputPath('native-ace.json'),JSON.stringify(report));console.log('ACE',width,JSON.stringify(report.summary.counts));expect(report.summary.counts.violation).toBe(0);}
 await include.press('Enter');await expect(panel.getByRole('checkbox',{name:'FortiAnalyzer, Catalog supported',exact:true})).toBeChecked();
 await expect(panel.getByRole('checkbox',{name:'FortiSandbox, Catalog supported',exact:true})).not.toBeChecked();
 await expect(save).toBeFocused();expect(writes).toEqual([]);
 await details.press('Enter');await expect(panel.getByText('40 releases, 20 models',{exact:true})).toBeVisible();
 await expect(panel.getByText('PSIRT',{exact:true})).toBeVisible();
 await details.press('Enter');await expect(details).toHaveAttribute('aria-expanded','false');
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 expect(external).toEqual([]);
});
