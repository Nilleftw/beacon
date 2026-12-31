import {expect,test} from '@playwright/test';
import {assertBlankToggleArea} from './toggle-hitarea.mjs';
import fs from 'node:fs/promises';
import {createRequire} from 'node:module';
const ace=process.env.ACE_MODULE?createRequire(import.meta.url)(process.env.ACE_MODULE):null;
if(ace){test.beforeAll(()=>ace.initialize());test.afterAll(()=>ace.close());}
async function scan(page,info,label){if(!ace)return;const report=await ace.scan(page,label);await fs.writeFile(info.outputPath(label+'.native.json'),JSON.stringify(report));console.log('ACE',label,JSON.stringify(report.summary.counts));}


const base={configured:true,can_configure:true,enabled:true,phase:'available',running_version:'0.1.2',latest_version:'0.1.3',
 last_checked_at:'2026-12-27T09:00:00Z',available_notice:'0.1.3',installed_notice:null,release_kind:'patch',release_summary:[],interactive_demo:false};
async function fixture(page,baseURL,{operator=true,override={}}={}){
 const origin=new URL(baseURL).origin;
 let state={...base,...override},reads=0,backupReads=0,fail=false;
 const writes=[],external=[];
 const items=rows=>({items:rows,has_more:false,total:rows.length});
 await page.route('**/*',route=>{
  const request=route.request(),url=new URL(request.url()),method=request.method();
  if(url.origin!==origin){external.push(url.href);return route.abort();}
  if(url.pathname==='/auth/session')return route.fulfill({json:{authenticated:true,auth_mode:'local',username:operator?'synthetic-operator':'synthetic-reader',can_manage_accounts:operator}});
  if(url.pathname==='/api/release-notices'||url.pathname==='/api/release-notices/dismiss'){
   if(method==='GET'){reads++;return route.fulfill({json:state});}
   const body=request.postDataJSON();writes.push({method,path:url.pathname,body});
   if(fail)return route.fulfill({status:503,json:{error:{code:'RELEASE_NOTICES_UNAVAILABLE'}}});
   if(method==='PUT')state={...state,enabled:body.enabled,phase:body.enabled?(state.latest_version?'available':'pending'):'disabled',available_notice:body.enabled?state.available_notice:null};
   if(method==='POST')state={...state,[body.kind+'_notice']:null};
   return route.fulfill({json:state});
  }
  if(url.pathname==='/api/settings/maintenance/online'){backupReads++;return route.fulfill({json:{status:'idle'}});}
  if(url.pathname==='/api/about')return route.fulfill({json:{running_version:state.running_version,running_build_revision:'a'.repeat(40),interactive_demo:state.interactive_demo}});
  if(url.pathname==='/api/context')return route.fulfill({json:{source_health_by_vendor:{},running_build_revision:'a'.repeat(40)}});
  if(url.pathname==='/api/msp/workspaces')return route.fulfill({json:items([{id:'synthetic',name:'Synthetic customer'}])});
  if(/^\/(api|auth)\//.test(url.pathname))return route.fulfill({json:items([])});
  return route.continue();
 });
 return {writes,external,reads:()=>reads,backupReads:()=>backupReads,setFailure:value=>fail=value};
}

for(const width of [1512,1065,390,320])test('Available release, dismiss, retained Maintenance updates and disable at '+width,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:width===1512?950:844});
 const api=await fixture(page,baseURL);
 await page.goto('/#/');
 const banner=page.getByRole('status').filter({hasText:'Beacon v0.1.3 is available'});
 await expect(banner).toBeVisible();
 await expect(banner.getByRole('button',{name:'How to update',exact:true})).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('available-dark.png'),fullPage:true,animations:'disabled'});
 const close=banner.getByRole('button',{name:'Dismiss available update',exact:true});
 api.setFailure(true);await close.press('Enter');
 await expect(page.getByText('Could not save release notice settings. Try again.')).toBeVisible();
 await expect(banner).toBeVisible();
 api.setFailure(false);await close.click();await expect(banner).toHaveCount(0);
 expect(api.writes.at(-1)).toEqual({method:'POST',path:'/api/release-notices/dismiss',body:{kind:'available',version:'0.1.3'}});
 await page.reload();await expect(page.getByRole('heading',{name:'Overview',exact:true})).toBeVisible();await expect(banner).toHaveCount(0);
 await page.goto('/#/system');
 const statusTab=page.getByRole('tab',{name:'Sources',exact:true});
 await expect(statusTab).toBeVisible();
 for(const name of ['Sources','Sync history','Notification delivery','Assessment jobs']){
  await page.getByRole('tab',{name,exact:true}).click();
  await expect(page.getByRole('region',{name:'Beacon updates',exact:true})).toHaveCount(0);
 }
 await page.goto('/#/settings');
 await page.getByRole('link',{name:'Maintenance',exact:true}).press('Enter');
 await expect(page.getByRole('heading',{name:'Maintenance',exact:true})).toBeVisible();
 const nav=page.getByRole('navigation',{name:'Maintenance views',exact:true});
 await expect(nav.getByRole('link',{name:'Backup',exact:true})).toHaveAttribute('aria-current','page');
 await expect(page.getByRole('heading',{name:'Application backup',exact:true})).toBeVisible();
 await expect.poll(api.backupReads).toBe(1);
 await nav.getByRole('link',{name:'Updates',exact:true}).press('Enter');
 await expect(page).toHaveURL(/#\/settings\/maintenance\/updates$/);
 await expect(nav.getByRole('link',{name:'Updates',exact:true})).toHaveAttribute('aria-current','page');
 await expect(nav.getByRole('link',{name:'Updates',exact:true})).toBeFocused();
 await expect(page.getByRole('navigation',{name:'Settings navigation: Operations'}).getByRole('link',{name:'Maintenance'})).toHaveAttribute('aria-current','page');
 await expect(page.getByRole('heading',{name:'Application backup',exact:true})).toHaveCount(0);
 const update=page.getByRole('region',{name:'Beacon updates',exact:true});
 await expect(update).toBeVisible();
 expect(api.backupReads()).toBe(1);
 await expect(update.getByText('v0.1.3',{exact:true})).toBeVisible();
 await expect(update.getByRole('link',{name:'How to update',exact:true})).toHaveAttribute('href','https://github.com/Nilleftw/beacon/blob/main/docs/RELEASING.md#existing-installations');
 const notes=update.getByRole('link',{name:'Latest verified release notes'});
 await expect(notes).toHaveAttribute('href','https://github.com/Nilleftw/beacon/releases/tag/v0.1.3');
 await notes.focus();
 await expect(notes).toBeFocused();
 expect(await notes.evaluate(el=>el.getBoundingClientRect().width<el.parentElement.getBoundingClientRect().width)).toBe(true);
 expect(await notes.evaluate(el=>{const box=el.getBoundingClientRect(),parent=el.parentElement.getBoundingClientRect();return el.contains(document.elementFromPoint(parent.right-4,box.top+box.height/2));})).toBe(false);
 await page.screenshot({path:info.outputPath('maintenance-updates-dark.png'),fullPage:true,animations:'disabled'});
 if(width===1512)await scan(page,info,'updates-dark');
 const toggle=page.getByRole('switch',{name:'Check for new releases',exact:true});
 await toggle.press('Space');await expect(toggle).not.toBeChecked();
 expect(api.writes.at(-1)).toEqual({method:'PUT',path:'/api/release-notices',body:{enabled:false}});
 await page.reload();await expect(update.getByText('v0.1.3',{exact:true})).toBeVisible();await expect(toggle).not.toBeChecked();
 await page.getByRole('button',{name:'Light mode',exact:true}).click();
 await page.screenshot({path:info.outputPath('maintenance-updates-light.png'),fullPage:true,animations:'disabled'});
 if(width===320)await scan(page,info,'updates-light');
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 expect(api.external).toEqual([]);
});

for(const width of [1512,1065,390,320])test('Patch uses banner; explicit feature release uses dialog at '+width,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:width===1512?950:844});
 const api=await fixture(page,baseURL,{override:{running_version:'0.1.3',latest_version:'0.1.3',available_notice:null,installed_notice:'0.1.3',phase:'current',release_kind:'feature',release_summary:['Synthetic new feature with a long description that must wrap without obscuring other controls at narrow mobile widths.']}});
 await page.goto('/#/');
 const dialog=page.getByRole('dialog',{name:'Beacon updated to v0.1.3'});
 await expect(dialog).toBeVisible();await expect(dialog.getByText(/Synthetic new feature with a long description/)).toBeVisible();
 await expect(dialog.getByRole('link',{name:'Release notes'})).toHaveAttribute('href','https://github.com/Nilleftw/beacon/releases/tag/v0.1.3');
 await page.screenshot({path:info.outputPath('feature-dialog.png'),fullPage:true,animations:'disabled'});
 await dialog.getByRole('button',{name:'Got it'}).press('Enter');await expect(dialog).toHaveCount(0);
 await page.reload();await expect(page.getByRole('heading',{name:'Overview',exact:true})).toBeVisible();await expect(dialog).toHaveCount(0);
 expect(api.writes.at(-1).body).toEqual({kind:'installed',version:'0.1.3'});
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
});

test('Patch and deployment-disabled local update still show one lightweight banner',async({page,baseURL})=>{
 const api=await fixture(page,baseURL,{override:{enabled:false,can_configure:false,phase:'deployment_disabled',available_notice:null,installed_notice:'0.1.3',running_version:'0.1.3'}});
 await page.goto('/#/');
 const notice=page.getByRole('status').filter({hasText:'Beacon updated to v0.1.3'});
 await expect(notice).toBeVisible();
 await expect(page.getByRole('dialog',{name:'Beacon updated to v0.1.3'})).toHaveCount(0);
 await notice.getByRole('button',{name:'Dismiss update confirmation'}).click();await expect(notice).toHaveCount(0);
 await page.goto('/#/settings/maintenance/updates');await expect(page.getByRole('switch',{name:'Check for new releases',exact:true})).toBeDisabled();
 expect(api.writes.at(-1).body).toEqual({kind:'installed',version:'0.1.3'});
});

test('Viewer cannot receive notices and never requests the Operator endpoint',async({page,baseURL})=>{
 const api=await fixture(page,baseURL,{operator:false});
 await page.goto('/#/');await expect(page.getByRole('heading',{name:'Overview',exact:true})).toBeVisible();
 await expect(page.getByText('Beacon v0.1.3 is available')).toHaveCount(0);
 await page.goto('/#/system');await expect(page.getByRole('heading',{name:'System status',exact:true})).toBeVisible();
 await expect(page.getByRole('heading',{name:'Beacon updates',exact:true})).toHaveCount(0);
 await page.goto('/#/settings/maintenance/updates');
 await expect(page.getByText('Only Operators can view maintenance information.')).toBeVisible();
 await expect(page.getByRole('switch',{name:'Check for new releases'})).toHaveCount(0);
 expect(api.reads()).toBe(0);
});


for(const width of [1512,320])test('First install is opt-in; pending, stale and unavailable states are honest at '+width,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:900});
 const api=await fixture(page,baseURL,{override:{enabled:false,phase:'disabled',latest_version:null,last_checked_at:null,available_notice:null}});
 await page.goto('/#/');
 await expect(page.getByRole('heading',{name:'Overview'})).toBeVisible();
 await expect(page.getByText('Beacon v0.1.3 is available')).toHaveCount(0);
 await page.goto('/#/settings/maintenance/updates');
 const region=page.getByRole('region',{name:'Beacon updates'});
 const toggle=region.getByRole('switch',{name:'Check for new releases'});
 await expect(toggle).not.toBeChecked();
 await expect(region.locator('dd').getByText('Off',{exact:true})).toBeVisible();
 await page.screenshot({path:info.outputPath('opt-in-dark.png'),fullPage:true,animations:'disabled'});
 await region.locator('label[for="beacon-release-check-toggle"] .cds--toggle__switch').click({timeout:4000});
 await expect(toggle).toBeChecked();
 await expect(region).toContainText('Waiting for the first check');
 expect(api.writes).toEqual([{method:'PUT',path:'/api/release-notices',body:{enabled:true}}]);
 await page.reload();
 await expect(toggle).toBeChecked();
 expect(api.external).toEqual([]);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
});

for(const phase of ['pending','stale','unavailable','version_unknown','not_configured'])test('Release status '+phase+' never invents a version or update',async({page,baseURL})=>{
 const api=await fixture(page,baseURL,{override:{phase,enabled:!['not_configured','version_unknown'].includes(phase),can_configure:phase!=='not_configured',latest_version:phase==='stale'?'0.1.3':null,last_checked_at:phase==='stale'?base.last_checked_at:null,running_version:phase==='version_unknown'?null:base.running_version,available_notice:null}});
 await page.goto('/#/');
 await expect(page.getByRole('heading',{name:'Overview'})).toBeVisible();
 await expect(page.getByText('Beacon v0.1.3 is available')).toHaveCount(0);
 await page.goto('/#/settings/maintenance/updates');
 const region=page.getByRole('region',{name:'Beacon updates'});
 await expect(region).toContainText({pending:'Waiting for the first check',stale:'Last check failed; showing last verified result',unavailable:'Release check unavailable',version_unknown:'Running version not recorded',not_configured:'Not configured by this deployment'}[phase]);
 if(phase==='stale')await expect(region.getByText('v0.1.3',{exact:true})).toBeVisible();
 else await expect(region.getByRole('link',{name:'Latest verified release notes'})).toHaveCount(0);
 expect(api.writes).toEqual([]);
 expect(api.external).toEqual([]);
});

for(const width of [1512,1065,390,320])test('stack toggle hit area does not include blank row at '+width,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:950});
 const api=await fixture(page,baseURL,{override:{enabled:false,phase:'disabled',latest_version:null,last_checked_at:null,available_notice:null}});
 await page.goto('/#/settings/maintenance/updates');
 const region=page.getByRole('region',{name:'Beacon updates'});
 const toggle=region.getByRole('switch',{name:'Check for new releases'});
 await expect(toggle).not.toBeChecked();
 for(const theme of ['dark','light']){
  if(theme==='light')await page.getByRole('button',{name:'Light mode',exact:true}).click();
  const count=api.writes.length;
  const geometry=await assertBlankToggleArea(page,toggle,{far:width>=1065});
  expect(api.writes).toHaveLength(count);
  if(width===1512&&theme==='dark')console.log('Release toggle intrinsic geometry:',geometry);
  await expect(toggle).not.toBeChecked();
  await region.screenshot({path:info.outputPath('hit-area-'+theme+'.png'),animations:'disabled'});
  // The actual visible label and appearance remain pointer targets.
  await region.locator('label[for="beacon-release-check-toggle"] .cds--toggle__label-text').click();
  await expect(toggle).toBeChecked();
  expect(api.writes.slice(count)).toEqual([{method:'PUT',path:'/api/release-notices',body:{enabled:true}}]);
  await toggle.press('Space');await expect(toggle).not.toBeChecked();
  expect(api.writes.slice(count)).toEqual([
   {method:'PUT',path:'/api/release-notices',body:{enabled:true}},
   {method:'PUT',path:'/api/release-notices',body:{enabled:false}},
  ]);
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 }
 expect(api.external).toEqual([]);
});
