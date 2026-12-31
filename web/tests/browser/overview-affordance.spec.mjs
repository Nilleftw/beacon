import {expect,test} from '@playwright/test';
import path from 'node:path';
import fs from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import {createRequire} from 'node:module';

const ace=process.env.ACE_MODULE?createRequire(import.meta.url)(process.env.ACE_MODULE):null;
const dist=fileURLToPath(new URL('../../dist/',import.meta.url));
if(ace){test.beforeAll(()=>ace.initialize());test.afterAll(()=>ace.close());}
const time='2026-12-29T11:00:00Z';
const cases=[
 {vendor:'fortinet',product:'FortiOS',title:'Synthetic gateway exposure',advisory_id:'SYNTHETIC-1'},
 {vendor:'palo_alto',product:'PAN-OS',title:'An unusually long synthetic title for checking retained advisory and product context during filter selection',advisory_id:'SYNTHETIC-2'},
 {vendor:'microsoft',product:'Windows Server 2022',title:'Synthetic server exposure',advisory_id:'SYNTHETIC-3'},
 {vendor:'cisco',product:'Cisco IOS XE',title:'Synthetic switching vulnerability',advisory_id:'SYNTHETIC-4'},
 {vendor:'ubiquiti',product:'UniFi Network Application',title:'Synthetic controller vulnerability',advisory_id:'SYNTHETIC-5'},
].filter(x=>x.vendor!=='microsoft').map((a,i)=>({...a,cves:['CVE-2099-'+(10001+i)],published_date:'2026-12-29',affected_products:[a.product],advisory_severity:'CRITICAL',advisory_cvss_base_score:9.8,cisa_kev:i===0}));
const findings=cases.map((a,i)=>({vendor:a.vendor,advisory_id:a.advisory_id,open_decisions:i===0?19234:2,unresolved_assets:0,completed_decisions:i?1:0,open_kev_cves:i===0?a.cves:[]}));
async function record(page,label,info,scan){
 await page.evaluate(()=>document.fonts.ready);
 await page.screenshot({path:info.outputPath(label+'.png'),animations:'disabled',fullPage:true});
 if(ace&&scan){const report=await ace.scan(page,label);await fs.writeFile(info.outputPath(label+'.native.json'),JSON.stringify(report));console.log('ACE',label,JSON.stringify(report.summary.counts));}
}
async function fixture(page,info,{theme,viewer,empty=false}){
 await page.addInitScript(({theme})=>{localStorage.setItem('beacon-theme',theme);localStorage.setItem('beacon-workspace-team-v2',JSON.stringify('East'));},{theme});
 await page.clock.setFixedTime(new Date(time));
 const blocked=[],writes=[],reads=[];const origin=new URL(info.project.use.baseURL).origin;
 await page.route('**/*',async route=>{
  const req=route.request(),u=new URL(req.url());
  if(u.origin!==origin){blocked.push(u.origin);return route.abort();}
  if(req.method()!=='GET'){writes.push(req.method()+' '+u.pathname);return route.abort();}
  const ok=json=>route.fulfill({json});const items=(rows,extra={})=>ok({items:rows,has_more:false,total:rows.length,...extra});
  switch(u.pathname){
   case '/auth/session':return ok({authenticated:true,role:viewer?'viewer':'operator',auth_mode:'local',username:viewer?'viewer.fixture':'operator.fixture',account_label:'Synthetic account',can_manage_accounts:!viewer,restricted_features:true,feature_permissions:['overview_read','advisories_read','devices_read',...(!viewer?['settings_read']:[])]});
   case '/api/context':return ok({tenant_id:'lab',name:'Synthetic customer'});
   case '/api/msp/workspaces':return items([{id:'lab',name:'Synthetic customer'}]);
   case '/api/teams':return items(['East','West']);
   case '/api/assets/import/capabilities':return ok({single_customer:!viewer,directory:false});
   case '/api/assets':return items(empty?[]:[{id:'asset',hostname:'Synthetic edge',vendor:'fortinet',product:'fortios',version:'7.4.13'}]);
   case '/api/advisories':return items(cases);
   case '/api/msp/advisory-status':reads.push([u.pathname,u.searchParams.get('team_scope')]);return items(empty?[]:findings,{kev_catalog_released_at:'2026-12-29'});
   case '/api/my-work':reads.push([u.pathname,u.searchParams.get('team_scope')]);return items([],{total:empty?0:12345,needs_review:1});
  }
  if(/^\/(api|auth)\//.test(u.pathname))return items([]);
  if(!process.env.COVERAGE_OFFLINE)return route.continue();
  const relative=u.pathname==='/'?'index.html':decodeURIComponent(u.pathname.slice(1));const file=path.resolve(dist,relative);
  if(!file.startsWith(dist)||!await fs.stat(file).then(x=>x.isFile(),()=>false))return route.fulfill({status:404,body:''});
  return route.fulfill({path:file,headers:{'Content-Security-Policy':"frame-ancestors 'none'"}});
 });return {blocked,writes,reads};
}
const card=(page,label)=>page.locator('.overview-metric').filter({has:page.getByText(label,{exact:true})});
for(const [width,theme,viewer] of [[1512,'dark',false],[1065,'dark',false],[390,'dark',false],[320,'dark',false],[1512,'light',true],[1065,'light',true],[390,'light',true],[320,'light',true]])test(`Overview navigation affordance and priority filters ${width} ${theme}`,async({page},info)=>{
 test.setTimeout(120000);await page.setViewportSize({width,height:900});const f=await fixture(page,info,{theme,viewer});await page.goto('/#/');
 const work=card(page,'Work remaining'),mine=card(page,'My work'),critical=card(page,'Critical advisories'),review=card(page,'Needs review');
 const table=page.getByRole('table',{name:'Priority advisories',exact:true});await expect(table).toBeVisible();
 await expect(work.locator('.overview-compact-trigger')).toContainText('19.2K');await expect(mine.locator('.overview-compact-trigger')).toContainText('12.3K');
 for(const c of [work,mine]){const link=c.locator('.overview-metric-action');await expect(link).toHaveCount(1);{const arrow=link.locator('svg');await expect(arrow).toBeVisible();await expect(arrow).toHaveAttribute('aria-hidden','true');expect((await arrow.boundingBox()).width).toBe(16);const arrowBox=await arrow.boundingBox(),labelRight=await c.locator('dt').evaluate(e=>{const r=document.createRange();r.selectNodeContents(e);return Math.max(...Array.from(r.getClientRects()).map(x=>x.right));});expect(labelRight).toBeLessThanOrEqual(arrowBox.x+1);}}
 for(const c of [critical,review])await expect(c.locator('.overview-metric-action')).toHaveCount(0);
 await expect(mine.getByText('Assigned to you across teams',{exact:true})).toHaveCount(1);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await record(page,'overview-default',info,theme==='dark'&&width===1512);
 const count=work.locator('.overview-compact-trigger');await count.focus();await expect(page.getByRole('tooltip',{name:'19,240'})).toBeVisible();
 await record(page,'exact-count',info,false);await page.keyboard.press('Escape');
 const filter=page.getByRole('button',{name:'Filter priority advisories',exact:true});await filter.click();
 const options=page.getByRole('complementary',{name:'Priority advisories filters'});await expect(options.getByText('Fortinet',{exact:true})).toBeVisible();
 if(width>=1065){
  const cell=table.locator('[data-table-column="vendor"]').filter({hasText:/^Fortinet$/});
  const lines=await cell.evaluate(e=>{const r=document.createRange();r.selectNodeContents(e);return Array.from(r.getClientRects()).filter(x=>x.width>0&&x.height>0).map(x=>({x:x.x,y:x.y,w:x.width}));});
  console.log('VENDOR LINE GEOMETRY',width,theme,JSON.stringify(lines));
  expect(new Set(lines.map(x=>Math.round(x.y))).size).toBe(1);
  await expect(table).toContainText('An unusually long synthetic title');
  await expect(table.locator('.overview-priority-label').filter({hasText:'An unusually long synthetic title'})).toHaveAttribute('title',cases[1].title);
  console.log('VENDOR WIDTH',width,theme,await cell.evaluate(e=>e.getBoundingClientRect().width));
  await expect(table).toContainText('CVE-2099-10001');await expect(table).toContainText('19,234');
 }
 await record(page,'overview-filter-open',info,theme==='dark'&&width===1512);
 await options.getByRole('checkbox',{name:'Fortinet',exact:true}).press('Space');
 await expect(table.locator('tbody>tr')).toHaveCount(1);await expect(table).toContainText('Synthetic gateway exposure');
 await options.getByRole('button',{name:'Reset filters'}).press('Enter');await expect(table.locator('tbody>tr')).toHaveCount(cases.length);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 expect(await table.evaluate(e=>{const region=e.closest('.scenario-table-scroll');return e.scrollWidth<=region.clientWidth+1;})).toBe(true);
 await options.getByRole('button',{name:'Close filters'}).press('Enter');await work.locator('.overview-metric-action').press('Enter');
 await expect(page).toHaveURL(/#\/advisories\/overview\/attention/);await expect(page.getByRole('table',{name:'Advisories',exact:true})).toBeVisible();
 await page.goto('/#/');await mine.locator('.overview-metric-action').click();await expect(page).toHaveURL(/#\/my-work/);await expect(page.getByRole('heading',{name:'My work',exact:true})).toBeVisible();
 expect(f.reads.filter(r=>r[0]==='/api/my-work').every(r=>r[1]===null)).toBe(true);expect(f.reads.filter(r=>r[0]==='/api/msp/advisory-status').every(r=>r[1]==='East')).toBe(true);
 expect(f.blocked).toEqual([]);expect(f.writes).toEqual([]);
});
for(const [width,theme] of [[1512,'dark'],[320,'light']])test(`Overview empty scoped inventory and valid personal queue ${width} ${theme}`,async({page},info)=>{
 await page.setViewportSize({width,height:900});const f=await fixture(page,info,{theme,viewer:true,empty:true});await page.goto('/#/');
 const work=card(page,'Work remaining'),mine=card(page,'My work');await expect(page.getByText('No active devices in this team scope.',{exact:false})).toBeVisible();await expect(work.locator('.overview-metric-value')).toHaveText('—');
 await expect(work.locator('.overview-metric-action')).toHaveCount(0);
 await expect(mine.locator('.overview-metric-value')).toHaveText('0');await expect(mine.locator('.overview-metric-action')).toBeVisible();
 await expect(mine.getByText('Assigned to you across teams',{exact:true})).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);await record(page,'overview-empty',info,width===320);
 await mine.locator('.overview-metric-action').press('Enter');await expect(page).toHaveURL(/#\/my-work/);expect(f.writes).toEqual([]);expect(f.blocked).toEqual([]);
});
