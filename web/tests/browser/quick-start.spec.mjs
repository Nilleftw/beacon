import {notes} from './fortios-fixture.mjs';
import {expect,test} from '@playwright/test';

const aid='FG-SYNTHETIC-GUIDE',vendor='fortinet',workspace='lab';
const host='edge-lab-01',alternate='edge-lab-02',old='7.4.9',next='7.4.13';
const entry={vendor,advisory_id:aid,title:'Fiktiv advisory för teknikerguiden',advisory_severity:'HIGH',
 cisa_kev:false,affected_products:['FortiOS'],cves:['CVE-2099-32001'],published_date:'2026-12-01'};
async function fixture(page,baseURL,{authenticated=true}={}){
 const origin=new URL(baseURL).origin;
 const base={tenant_id:workspace,site_id:'test-site',vendor,vendor_advisory_id:aid,product:'fortios',version:old,
  model:'FortiGate 60F',match_state:'AFFECTED',workflow_state:'NEW',evaluation_stale:false,
  latest_revision_sha256:'a'.repeat(64),latest_asset_fingerprint:'b'.repeat(64)};
 const records=[{...base,asset_id:'patch',hostname:host},{...base,asset_id:'resolve',hostname:alternate},
  {...base,asset_id:'unknown',hostname:'edge-lab-03',version:null,match_state:'UNKNOWN'}];
 let history=[],patched=false,pendingReads=0;
 const writes=[];
 await page.route('**/*',r=>{
  const q=r.request(),url=new URL(q.url());
  if(url.origin!==origin)return r.abort();
  const send=json=>r.fulfill({json});
  const list=items=>send({items,has_more:false});
  if(q.method()==='PATCH'&&url.pathname==='/api/assets/patch/version'){
   writes.push(q.postDataJSON());patched=true;
   records[0]={...records[0],version:'v7.4.13-build2933',evaluation_stale:true,workflow_state:'RECHECK_PENDING'};
   return send({queued_jobs:1});
  }
  if(url.pathname==='/api/findings/resolve/fortinet/'+aid+'/workflow'){
   if(q.method()==='GET')return list(history);
   if(q.method()==='POST'){
    const event=q.postDataJSON();writes.push(event);
    records[1]={...records[1],workflow_state:event.state};
    history=[{...event,id:'synthetic-event',actor_label:'Synthetic technician',created_at:'2026-12-15T10:00:00Z'}];
    return send(history[0]);
   }
  }
  if(q.method()!=='GET')return r.abort();
  switch(url.pathname){
   case '/api/fortios-releases':return list(notes);
   case '/auth/session':return send({authenticated,auth_mode:'local'});
   case '/api/context':return send({tenant_id:workspace,name:'Labbkund'});
   case '/api/msp/workspaces':return list([{id:workspace,name:'Labbkund',can_record:true,can_manage:true}]);
   case '/api/msp/overview':return list([{workspace_id:workspace,workspace:'Labbkund',site_id:'test-site',site:'Labbsite'}]);
   case '/api/advisories':return list([entry]);
   case '/api/msp/advisory-status':return list([{vendor,advisory_id:aid,open_decisions:2,unresolved_assets:2}]);
   case '/api/findings':
    if(patched&&pendingReads++>0)
     records[0]={...records[0],evaluation_stale:false,workflow_state:'NEW',match_state:'NOT_AFFECTED',fixed_firmware_from:'7.4.13'};
    return list(records);
   default:return /^\/(api|auth)\//.test(url.pathname)?list([]):r.continue();
  }
 });
 return writes;
}

for(const width of [1512,1065,390,320])test('guide links and documented workflows at '+width,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:width>=1065?982:844});
 const writes=await fixture(page,baseURL);
 const button=(name)=>page.getByRole('button',{name,exact:true});
 await page.goto('/#/');
 if(width>=1065)await page.getByRole('link',{name:'Help',exact:true}).press('Enter');
 else{
  await button('Open navigation').click();
  await page.getByRole('navigation',{name:'Beacon navigation'}).getByRole('link',{name:'Help',exact:true}).click();
 }
 await expect(page.getByRole('heading',{name:'Network & Security quick guide'})).toBeVisible();
 await page.getByRole('combobox',{name:'Language',exact:true}).selectOption('sv');
 await expect(page.getByRole('heading',{name:'Snabbguide för nätverk och säkerhet'})).toBeVisible();
 await expect(page.locator('article')).toHaveAttribute('lang','sv');
 await expect(page.getByText('Beacon uppgraderar inte enheten.',{exact:true})).toBeVisible();
 await expect(page.getByText('Exempel: Labbrandväggen',{exact:false})).toBeVisible();
 await expect(page.getByRole('heading',{name:'Underlag saknas → utred vidare',exact:true})).toBeVisible();
 const guide=page.getByRole('region',{name:'Network & Security',exact:true});
 for(const label of ['Priority advisories','Assessment evidence','Select devices','My work','Assign to me','Change assignee','Reassign','Change model','Save model']){
  await expect(guide.getByText(label,{exact:true}).first()).toBeVisible();
 }
 await expect(guide.getByText('All advisories',{exact:true})).toHaveCount(0);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 const left=await page.locator('article').evaluate(article=>[...article.querySelectorAll('h1,h2')].filter(el=>el.getClientRects().length).map(heading=>heading.getBoundingClientRect().left));
 expect(new Set(left).size).toBe(1);
 await page.evaluate(()=>document.fonts.ready);
 await page.screenshot({path:info.outputPath('guide.png'),animations:'disabled',fullPage:true});
 const advisories=guide.getByRole('link',{name:'Advisories',exact:true});
 if(width>=1065)await advisories.press('Enter');else await advisories.click();
 await page.getByRole('link',{name:'Open '+aid,exact:true}).click();
 const table=page.getByRole('table',{name:'Devices and customers',exact:true});
 const row=name=>table.getByRole('button',{name:'Details for '+name,exact:true}).locator('xpath=ancestor::tr');
 const expand=table.getByRole('button',{name:'Details for '+host,exact:true});
 const filter=async name=>{
  if(width<600){
   const select=page.getByRole('combobox',{name:'Filter by device status',exact:true});
   const value=await select.locator('option').filter({hasText:new RegExp('^'+name+' \\(')}).getAttribute('value');
   await select.selectOption(value);
  }else await page.getByRole('tab',{name:new RegExp('^'+name+' \\(')}).click();
 };

 await filter('Work remaining');
 const patchStatus=row(host).getByRole('combobox',{name:'Change status for '+host});
 await expect(patchStatus.locator('.cds--list-box__label')).toHaveText('Unresolved');
 await expand.press('Enter');
 await expect(table.getByRole('heading',{name:'Next step',exact:true})).toHaveCSS('font-size','20px');
 await expect(table.getByRole('heading',{name:'Assessment evidence',exact:true})).toBeVisible();
 await button('Actions for '+host).click();
 await page.getByRole('menuitem',{name:'Change model',exact:true}).click();
 const modelDialog=page.getByRole('dialog',{name:'Change model for '+host,exact:true});
 await expect(modelDialog.getByRole('button',{name:'Save model',exact:true})).toBeVisible();
 await modelDialog.getByRole('button',{name:'Cancel',exact:true}).click();
 await expect(modelDialog).toHaveCount(0);
 await expect(button('Actions for '+host)).toBeFocused();
 const selector=table.locator('tbody input[type=checkbox]:enabled').first();
 const filters=button('Filter devices and customers');
 await expect(selector).toHaveCount(0);
 await button('Select devices').press('Enter');
 await expect(filters).toHaveAttribute('aria-expanded','false');
 await expect(selector).toBeFocused();
 await selector.press('Space');
 await button('Change status').click();
 const batch=page.getByRole('dialog',{name:'Change status for '+host,exact:true});
 await expect(batch).toBeVisible();
 await page.keyboard.press('Escape');
 await expect(batch).toHaveCount(0);
 await button('Done selecting devices').click();
 await expect(selector).toHaveCount(0);
 await button('Actions for '+host).click();
 await page.getByRole('menuitem',{name:'Change firmware',exact:true}).click();
 const firmware=page.getByRole('combobox',{name:'Installed firmware version'});
 await firmware.fill(next);
 await page.getByRole('option',{name:next+' build 2933',exact:true}).click();
 await button('Save firmware').click();
 await expect(button('Save firmware')).toHaveCount(0);
 await expect(row(host)).toContainText('Reassessment pending');
 await expect(row(host).getByRole('combobox')).toHaveCount(0);
 await button('Reload device status').click();
 await filter('Completed');
 await expect(row(host).getByText('Fixed',{exact:true})).toBeVisible();
 await filter('Work remaining');
 const resolution=row(alternate).getByRole('combobox',{name:'Change status for '+alternate});
 await resolution.click();
 await page.getByRole('option',{name:'Resolved',exact:true}).click();
 const dialog=page.getByRole('dialog',{name:'Change status for '+alternate});
 await dialog.getByLabel('Reason (required)').fill('Verifierade den fiktiva mitigeringen.');
 await dialog.getByLabel('Change or ticket reference (optional)').fill('LAB-32');
 await button('Save status').click();
 await expect(dialog).toHaveCount(0);
 await filter('Completed');
 await expect(resolution.locator('.cds--list-box__label')).toHaveText('Resolved');
 await table.getByRole('button',{name:'Details for '+alternate,exact:true}).press('Enter');
 await button('Actions for '+alternate).press('Enter');
 await page.getByRole('menuitem',{name:'View work history',exact:true}).press('Enter');
 await expect(page.getByRole('dialog',{name:'Work history'}).getByText('Reference: LAB-32',{exact:true})).toBeVisible();
 expect(writes).toHaveLength(2);
 expect(writes[0]).toEqual({expected_version:old,new_version:'v7.4.13-build2933'});
 expect(writes[1]).toMatchObject({state:'RESOLVED',ticket_reference:'LAB-32'});
});

test('direct guide link preserves the sign-in boundary',async({page,baseURL})=>{
 await fixture(page,baseURL,{authenticated:false});
 await page.goto('/#/help');
 await expect(page.getByRole('button',{name:'Sign in',exact:true})).toBeVisible();
 await expect(page.getByRole('heading',{name:'Network & Security quick guide'})).toHaveCount(0);
 await expect(page.getByRole('heading',{name:'Snabbguide för nätverk och säkerhet'})).toHaveCount(0);
});

for(const width of [1512,1065,390,320])test('Help language stays local to the guide at '+width,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:width>=1065?982:844});
 const writes=await fixture(page,baseURL);
 await page.goto('/#/help');
 const article=page.locator('article');
 const picker=article.locator('#help-language');
 const choose=async(index,name)=>article.getByRole('navigation',{name:/Help guides|Hjälpguider/}).getByRole('link',{name,exact:true}).click();
 const guide=article.getByRole('region',{name:'Network & Security',exact:true});
 await expect(article).toHaveAttribute('lang','en');
 await choose(0,'General');
 await expect(article.getByText('Your session can renew automatically during use.',{exact:false})).toBeVisible();
 await expect(picker).toHaveAccessibleName('Language');
 await expect(article.getByRole('link',{name:'Project repository',exact:true})).toHaveCount(0);
 await expect(article.getByRole('link',{name:'Release notes',exact:true})).toHaveCount(0);
 await expect(article.getByRole('link',{name:'Report an issue',exact:true})).toHaveCount(0);
 await picker.selectOption('sv');
 await expect(article).toHaveAttribute('lang','sv');
 await expect(article.getByText('Sessionen kan förnyas automatiskt vid aktivitet.',{exact:false})).toBeVisible();
 await expect(picker).toHaveAccessibleName('Språk');
 if(width>=1065){
  await picker.focus();
  await picker.press('End');
  await picker.press('Tab');
 }else await picker.selectOption('en');
 await expect(picker).toHaveValue('en');
 await expect(picker).toHaveAccessibleName('Language');
 await expect(article).toHaveAttribute('lang','en');
 await choose(1,'Network & Security');
 await expect(article.getByRole('heading',{name:'Network & Security quick guide',exact:true})).toBeVisible();
 for(const label of ['My work','Assign to me','Change assignee','Reassign','Change model','Save model'])
  await expect(guide.getByText(label,{exact:true}).first()).toBeVisible();
 await expect(article.getByRole('heading',{name:'Missing evidence → Investigate further',exact:true})).toBeVisible();
 await expect(article.getByText('Beacon does not upgrade the device.',{exact:true})).toBeVisible();
 await expect(guide.getByRole('link',{name:'Advisories',exact:true})).toHaveAttribute('href','#/advisories');
 await expect(page.locator('html')).toHaveAttribute('lang','en');
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.evaluate(()=>document.fonts.ready);
 await page.screenshot({path:info.outputPath('guide-en.png'),animations:'disabled',fullPage:true});
 if(width===1512||width===390){
  await page.getByRole('button',{name:'Light mode',exact:true}).click();
  await expect(page.locator('html')).toHaveClass(/cds--white/);
  await page.screenshot({path:info.outputPath('guide-en-light.png'),animations:'disabled',fullPage:true});
 }
 await expect(article.getByRole('link',{name:'Back to Overview',exact:true}).locator('svg')).toHaveAttribute('aria-hidden','true');
 await article.getByRole('link',{name:'Back to Overview',exact:true}).click();
 await expect(page.getByRole('heading',{name:'Overview',exact:true})).toBeVisible();
 await page.goto('/#/help');
 await page.reload();
 await expect(picker).toHaveValue('en');
 await picker.selectOption('sv');
 await expect(article.getByRole('heading',{name:'Snabbguide för nätverk och säkerhet',exact:true})).toBeVisible();
 await expect(article.getByRole('link',{name:'Tillbaka till Overview',exact:true})).toBeVisible();
 expect(writes).toEqual([]);
});

for(const width of [1512,390,320])test('all help guides share layout and language in Servers at '+width,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:844});
 const writes=await fixture(page,baseURL);
 await page.goto('/?area=servers#/help');
 const article=page.locator('article');
 const nav=article.getByRole('navigation',{name:/Help guides|Hjälpguider/});
 const link=name=>nav.getByRole('link',{name,exact:true});
 const current=name=>article.getByRole('region',{name,exact:true});
 const choose=async(index,name)=>link(name).click();
 const selected=async(index,name)=>expect(link(name)).toHaveAttribute('aria-current','page');
 await selected(2,'Servers');
 for(const name of ['General','Network & Security','Servers'])await expect(link(name)).toBeVisible();
 await expect(current('Servers').getByRole('heading',{name:'Windows Server quick guide'})).toBeVisible();
 await expect(current('Servers').getByRole('link',{name:'Server updates'})).toHaveAttribute('href','#/server-updates');
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('servers-dark.png'),fullPage:true,animations:'disabled'});
 await choose(0,'General');
 await expect(page).toHaveURL(/#\/help\/general$/);
 await expect(current('General').getByRole('heading',{name:'About Beacon'})).toHaveCount(0);
 await expect(current('General').getByText('Sign in with Microsoft',{exact:true})).toBeVisible();
 await expect(current('General').getByRole('link',{name:'Security',exact:true})).toHaveAttribute('href','#/settings/security');
 await expect(current('General').getByText('Activity renews the idle timeout only.',{exact:false})).toBeVisible();
 await expect(current('General').getByText('SMTP',{exact:true})).toBeVisible();
 await expect(current('General').getByRole('link',{name:'System status',exact:true})).toHaveAttribute('href','#/system');
 await expect(current('General').getByText('Palo Alto Networks, Juniper and Ubiquiti',{exact:false})).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('general-dark.png'),fullPage:true,animations:'disabled'});
 await link('Network & Security').press('Enter');
 await selected(1,'Network & Security');
 await expect(current('Network & Security').getByRole('link',{name:'Advisories'})).toHaveAttribute('href','/?area=network#/advisories');
 await article.getByRole('combobox',{name:'Language'}).selectOption('sv');
 await expect(current('Network & Security').getByRole('heading',{name:'Snabbguide för nätverk och säkerhet'})).toBeVisible();
 await choose(2,'Servers');
 await expect(current('Servers').getByRole('heading',{name:'Snabbguide för Windows Server'})).toBeVisible();
 await choose(0,'Allmänt');
 await expect(current('Allmänt').getByRole('heading',{name:'Om Beacon'})).toHaveCount(0);
 await expect(current('Allmänt').getByText('Palo Alto Networks, Juniper och Ubiquiti',{exact:false})).toBeVisible();
 await expect(current('Allmänt').getByRole('link',{name:'System status',exact:true})).toHaveAttribute('href','#/system');
 await page.getByRole('button',{name:'Light mode',exact:true}).click();
 await page.screenshot({path:info.outputPath('general-light.png'),fullPage:true,animations:'disabled'});
 await choose(2,'Servers');
 await page.screenshot({path:info.outputPath('servers-light.png'),fullPage:true,animations:'disabled'});
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.reload();
 await selected(2,'Servers');
 await page.goBack();
 await selected(0,'Allmänt');
 await page.goForward();
 await selected(2,'Servers');
 await expect(article.getByRole('combobox',{name:'Språk'})).toHaveValue('sv');
 expect(writes).toEqual([]);
});

for(const width of [1512,320])test('Help navigation stays at the same position in both languages at '+width,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:900});
 const writes=await fixture(page,baseURL);
 await page.goto('/#/help/general');
 const article=page.locator('article');
 const picker=article.locator('#help-language');
 for(const language of ['en','sv']){
  await picker.selectOption(language);
  const names=language==='sv'?['Allmänt','Om']:['General','About'];
  const nav=article.getByRole('navigation',{name:language==='sv'?'Hjälpguider':'Help guides',exact:true});
  await nav.getByRole('link',{name:names[0],exact:true}).press('Enter');
  await expect(nav.getByRole('link',{name:names[0],exact:true})).toHaveAttribute('aria-current','page');
  await expect(article.getByRole('link',{name:language==='sv'?'Tillbaka till Overview':'Back to Overview',exact:true})).toBeVisible();
  const bounds=()=>nav.getByRole('link').evaluateAll(nodes=>nodes.map(el=>{
   const {x,y,width,height}=el.getBoundingClientRect();return [x,y,width,height];
  }));
  const baseline=await bounds();
  if(width===320)expect(baseline.every(rect=>rect[3]>=44)).toBe(true);
  await page.screenshot({path:info.outputPath(language+'-general.png'),animations:'disabled'});
  await nav.getByRole('link',{name:names[1],exact:true}).click();
  await expect(nav.getByRole('link',{name:names[1],exact:true})).toHaveAttribute('aria-current','page');
  await expect(article.getByRole('link',{name:language==='sv'?'Tillbaka till Hjälp':'Back to Help',exact:true})).toBeVisible();
  await expect(article.getByRole('heading',{name:language==='sv'?'Om Beacon':'About Beacon',level:1,exact:true})).toBeVisible();
  const after=await bounds();
  after.forEach((rect,index)=>rect.forEach((value,k)=>expect(Math.abs(value-baseline[index][k])).toBeLessThan(1)));
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  await page.screenshot({path:info.outputPath(language+'-about.png'),animations:'disabled'});
 }
 expect(writes).toEqual([]);
});
