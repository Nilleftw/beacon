import {notes} from './fortios-fixture.mjs';
import {expect,test} from '@playwright/test';

for(const width of [1512,1065,390,320])test('firmware support and source at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 await page.clock.setFixedTime(new Date('2026-12-17T21:00:00Z'));
 await page.route(/\/(?:api|auth)\//,route=>{
  const q=route.request(),u=new URL(q.url());
  if(q.method()!=='GET')return route.abort();
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  if(u.pathname==='/api/fortios-releases')return items(notes);
  if(u.pathname==='/api/fortinet-lifecycle')return route.fulfill({json:{FortiOS:{'7.2':'2026-09-30','7.4':'2033-02-01'}}});
  if(u.pathname==='/auth/session')return route.fulfill({json:{authenticated:true}});
  if(u.pathname==='/api/msp/workspaces')return items([{id:'fixture',name:'Synthetic customer'}]);
  return items([]);
 });
 await page.goto('/#/assets/firmware');
 const table=page.getByRole('table',{name:'Firmware releases',exact:true});
 const searchbox=page.getByRole('searchbox',{name:'Search firmware releases',exact:true});
 await searchbox.fill('FG-90G');
 await expect(table).toContainText('7.4.13');
 await expect(page.getByRole('button',{name:/Supported models/})).toHaveCount(0);
 await searchbox.fill('');
 const browseVendor=table.getByRole('link',{name:'Browse Fortinet products',exact:true});
 if(width===1512)await browseVendor.press('Enter');else await browseVendor.click();
 await expect(table.getByRole('columnheader',{name:'Product',exact:true})).toBeVisible();
 await table.getByRole('link',{name:'Browse FortiOS branches',exact:true}).press('Enter');
 await expect(table.getByRole('columnheader',{name:'Branch',exact:true})).toBeVisible();
 if(width>=1065)await expect(table.getByRole('columnheader',{name:'Lifecycle',exact:true})).toBeVisible();
 else await expect(table.getByText('Lifecycle',{exact:true})).toHaveCount(3);
 const branchRow=branch=>table.getByRole('row').filter({has:page.getByRole('link',{name:'Browse FortiOS '+branch+' releases',exact:true})});
 await expect(branchRow('7.2')).toContainText('Standard support ended');
 await expect(branchRow('7.2').getByRole('link',{name:'FortiCare Elite extended support: 2028-03-31',exact:true})).toBeVisible();
 await expect(branchRow('7.4')).toContainText('2033-02-01');
 await expect(branchRow('7.6')).toContainText('Not verified');
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('branch-table.png'),animations:'disabled'});
 await table.getByRole('link',{name:'Browse FortiOS 7.4 releases',exact:true}).press('Enter');
 await expect(page).toHaveURL(/#\/assets\/firmware\/Fortinet\/FortiOS\/7\.4$/);
 await expect(page.getByText('Branch 7.4',{exact:true})).toBeFocused();
 await expect(table.locator('tbody>tr')).toHaveCount(3);
 await expect(table).not.toContainText('7.6.8');
 const lifecycle=page.getByRole('region',{name:'Branch lifecycle',exact:true});
 await expect(lifecycle.getByText('2033-02-01',{exact:true})).toHaveCount(1);
 await expect(table.getByText('2033-02-01',{exact:true})).toHaveCount(0);
 await expect(table.getByRole('link',{name:/Release notes for FortiOS 7\.4/})).toHaveCount(3);
 await expect(table.getByRole('link',{name:'Release notes for FortiOS 7.4.13 build 2933',exact:true})).toHaveText('Release notes');
 const modelsButton=page.getByRole('button',{name:'Supported models for FortiOS 7.4',exact:true});
 await modelsButton.click();
 const models=page.getByRole('dialog');
 await expect(models).toContainText('FG-60F, FG-90G');
 await expect(models.getByRole('button',{name:'Close',exact:true})).toBeFocused();
 await page.keyboard.press('Escape');
 await expect(models).toHaveCount(0);
 await expect(modelsButton).toBeFocused();
 await page.screenshot({path:info.outputPath('branch.png'),animations:'disabled'});
 await searchbox.fill('7.2.2');
 await expect(lifecycle).toHaveCount(0);
 await table.getByRole('link',{name:'Browse FortiOS 7.2 releases',exact:true}).press('Enter');
 await expect(lifecycle.getByText('Standard support ended',{exact:true})).toBeVisible();
 await expect(lifecycle.getByText('Extended support (FortiCare Elite)',{exact:true})).toBeVisible();
 await expect(lifecycle.getByRole('link',{name:'FortiCare Elite extended support: 2028-03-31',exact:true})).toHaveText('2028-03-31');
 const source=lifecycle.getByRole('link',{name:'Fortinet support notice: 2026-09-30',exact:true});
 await source.focus();
 await expect(source).toBeFocused();
 await expect(source).toHaveAttribute('href','https://support.fortinet.com/rss/Software.xml');
 await page.screenshot({path:info.outputPath('fortios.png'),animations:'disabled'});
 await searchbox.fill('FortiOS');
 await expect(table.getByRole('link',{name:/Release notes for FortiOS/})).toHaveCount(notes.length);
 await expect(lifecycle).toHaveCount(0);
 await searchbox.fill('');
 await expect(table.locator('tbody>tr')).toHaveCount(1);
 await page.getByRole('navigation',{name:'Firmware catalog hierarchy'}).getByRole('link',{name:'All vendors',exact:true}).click();
 // A one-row branch and a one-row vendor directory are both possible. Wait
 // for the navigation to finish before typing a new search.
 await expect(page).toHaveURL(/#\/assets\/firmware$/);
 await expect(table.getByRole('columnheader',{name:'Vendor',exact:true})).toBeVisible();
 await expect(table.getByRole('link',{name:'Browse Fortinet products',exact:true})).toBeVisible();
 await expect(table.locator('tbody>tr')).toHaveCount(1);
 await expect(table).not.toContainText('Cisco');
 await searchbox.fill('2933');
 await table.getByRole('link',{name:'Browse FortiOS 7.4 releases',exact:true}).press('Enter');
 await expect(searchbox).toHaveValue('');
 await expect(table.locator('tbody>tr')).toHaveCount(3);
 await page.reload();
 await expect(table.locator('tbody>tr')).toHaveCount(3);
 await searchbox.fill('nothing-matches-firmware');
 await expect(page.getByText('No firmware releases match this view.')).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
});

test('desktop Dark shows the exact FTD reference build, scope, date and source without device usage',async({page},info)=>{
 await page.setViewportSize({width:1512,height:900});
 const source='https://www.cisco.com/c/en/us/td/docs/security/secure-firewall/roadmap/device-manager-new-features-by-release.html';
 const compatibility='https://www.cisco.com/c/en/us/td/docs/security/secure-firewall/compatibility/threat-defense-compatibility.html';
 const release={product:'Cisco FTD',vendor:'Cisco',version:'7.6.10',build:'30',models:['FPR1010','FPR1120'],
  source,compatibility_source:compatibility,kind:'standard',published_at:'2026-03-01'};
 await page.route(/\/(?:api|auth)\//,route=>{
  const q=route.request(),u=new URL(q.url());
  if(q.method()!=='GET')return route.abort();
  if(u.pathname==='/api/product-releases')return route.fulfill({json:{items:[release]}});
  if(u.pathname==='/auth/session')return route.fulfill({json:{authenticated:true}});
  return route.fulfill({json:{items:[],has_more:false,total:0}});
 });
 await page.goto('/#/assets/firmware');
 await expect(page.locator('html')).toHaveClass('cds--g100');
 const table=page.getByRole('table',{name:'Firmware releases'});
 await table.getByRole('link',{name:'Browse Cisco products',exact:true}).click();
 await table.getByRole('link',{name:'Browse Cisco FTD branches',exact:true}).click();
 await expect(table.getByRole('row').filter({has:page.getByRole('link',{name:'Browse Cisco FTD 7.6 releases',exact:true})})
  .locator('[data-table-column="installed"]')).toHaveText('0');
 await table.getByRole('link',{name:'Browse Cisco FTD 7.6 releases',exact:true}).click();
 const row=table.getByRole('row').filter({hasText:'7.6.10'});
 await expect(row).toContainText('Reference only · 7.6 Firepower 1000');
 await expect(row).toContainText('7.6.10 build 30');
 await expect(row).toContainText('Not tracked');
 await expect(row.getByRole('link',{name:/installed device/})).toHaveCount(0);
 await page.screenshot({path:info.outputPath('ftd-reference.png'),animations:'disabled'});
 await expect(row.getByText('Published: 2026-03-01')).toBeVisible();
 await expect(row.getByRole('link',{name:/Release notes for/})).toHaveAttribute('href',source);
 await expect(row.getByRole('link',{name:/Release notes for/})).toHaveText('Release notes');
 await expect(page.getByRole('region',{name:'Branch lifecycle'})).toContainText('Not verified');
 await page.getByRole('button',{name:'Supported models for Cisco FTD 7.6',exact:true}).press('Enter');
 const dialog=page.getByRole('dialog');
 await expect(dialog).toContainText('Model lists reflect vendor-documented release compatibility. PAN-OS lists reflect train compatibility. Neither verifies an upgrade path.');
 await expect(dialog).toContainText('FPR1010, FPR1120');
 await expect(dialog).toContainText('7.6.10 build 30');
 await expect(dialog.getByRole('link',{name:'Vendor compatibility data'})).toHaveAttribute('href',compatibility);
 await page.screenshot({path:info.outputPath('ftd-reference-models.png'),animations:'disabled'});
 await dialog.getByRole('button',{name:'Close',exact:true}).click();
 await expect(dialog).toHaveCount(0);
});

for(const width of [1512,320])test('archive vendor source links name their actual evidence at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 const source='https://example.test/vendor-evidence/';
 const catalogs=[
  {vendor:'palo_alto',payload:{models:[{name:'PA-220',trains:{'10.2':null}}],
   releases:[{version:'10.2.7-h42',models:['PA-220'],kind:'release-notes',source:source+'panos'}]}},
  {vendor:'juniper',payload:{models:[{name:'SRX300',product:'Junos OS'}],
   releases:[{product:'Junos OS',version:'26.2R1',kind:'feature-explorer',models:['SRX300'],source:source+'junos'}]}},
  {vendor:'ubiquiti',payload:{models:[{name:'UDM-Pro',product:'UniFi OS'}],
   releases:[{product:'UniFi OS',version:'6.0.19',kind:'vendor-download-list',models:['UDM-Pro'],source:source+'unifi'}]}},
 ];
 await page.route(/\/(?:api|auth)\//,route=>{
  const u=new URL(route.request().url());
  if(route.request().method()!=='GET')return route.abort();
  if(u.pathname==='/api/vendor-catalogs')return route.fulfill({json:{items:catalogs}});
  if(u.pathname==='/auth/session')return route.fulfill({json:{authenticated:true}});
  return route.fulfill({json:{items:[],has_more:false,total:0}});
 });
 await page.goto('/#/assets/firmware');
 const table=page.getByRole('table',{name:'Firmware releases',exact:true});
 const search=page.getByRole('searchbox',{name:'Search firmware releases',exact:true});
 for(const [version,label,product,path] of [
  ['10.2.7-h42','Release notes','PAN-OS','panos'],
  ['26.2R1','Feature Explorer','Junos OS','junos'],
  ['6.0.19','Vendor release data','UniFi OS','unifi'],
 ]){
  await search.fill(version);
  const link=table.getByRole('link',{name:label+' for '+product+' '+version,exact:true});
  await expect(link).toHaveText(label);
  await expect(link).toHaveAttribute('href',source+path);
  await link.focus();
  await expect(link).toBeFocused();
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  await page.screenshot({path:info.outputPath(path+'.png'),animations:'disabled'});
 }
 await search.fill('no matching release');
 await expect(page.getByText('No firmware releases match this view.')).toBeVisible();
});


for(const width of [1512,1065,390,320]) for(const light of [false,true])test('FortiAnalyzer lifecycle link hit area follows content at '+width+' '+(light?'light':'dark'),async({page},info)=>{
 await page.setViewportSize({width,height:900});
 const source='https://support.fortinet.com/rss/Software.xml';
 const compatibility='https://example.test/compatibility';
 const date='2033-02-01';
 await page.context().route('https://support.fortinet.com/rss/Software.xml',route=>route.fulfill({body:'Synthetic support notice'}));
 await page.route(/\/(?:api|auth)\//,route=>{
  const u=new URL(route.request().url());
  if(route.request().method()!=='GET')return route.abort();
  if(u.pathname==='/api/product-releases')return route.fulfill({json:{items:[{vendor:'Fortinet',product:'FortiAnalyzer',version:'7.4.11',kind:'standard',models:['FAZ-200F'],source:'https://example.test/release',compatibility_source:compatibility}]}});
  if(u.pathname==='/api/fortinet-lifecycle')return route.fulfill({json:{FortiAnalyzer:{'7.4':date}}});
  if(u.pathname==='/auth/session')return route.fulfill({json:{authenticated:true}});
  return route.fulfill({json:{items:[],has_more:false,total:0}});
 });
 await page.goto('/#/assets/firmware/Fortinet/FortiAnalyzer/7.4');
 if(light)await page.getByRole('button',{name:'Light mode',exact:true}).click();
 await expect(page.locator('html')).toHaveClass(light?'cds--white':'cds--g100');
 const lifecycle=page.getByRole('region',{name:'Branch lifecycle'});
 const link=lifecycle.getByRole('link',{name:'Fortinet support notice: '+date});
 await expect(link).toHaveAttribute('href',source);
 await link.scrollIntoViewIfNeeded();
 const hit=await link.evaluate(a=>{
  const box=a.getBoundingClientRect(),parent=a.parentElement.getBoundingClientRect();
  const farX=Math.min(parent.right,document.documentElement.clientWidth)-4,y=box.top+box.height/2;
  return {width:box.width,parentWidth:parent.width,farX,y,farIsLink:a.contains(document.elementFromPoint(farX,y))};
 });
 expect(hit.width).toBeLessThan(hit.parentWidth);
 expect(hit.farIsLink).toBe(false);
 const before=page.context().pages().length;
 await page.mouse.click(hit.farX,hit.y);
 expect(page.context().pages()).toHaveLength(before);
 await page.screenshot({path:info.outputPath('lifecycle.png'),animations:'disabled'});
 await link.focus();
 await expect(link).toBeFocused();
 const popupPromise=page.waitForEvent('popup');
 if(width===1512)await link.press('Enter');else await link.click();
 const popup=await popupPromise;
 await popup.waitForURL(source);
 await popup.close();
 await page.getByRole('button',{name:'Supported models for FortiAnalyzer 7.4'}).click();
 const dialog=page.getByRole('dialog');
 const evidence=dialog.getByRole('link',{name:'Vendor compatibility data'});
 await expect(evidence).toHaveAttribute('href',compatibility);
 expect(await evidence.evaluate(a=>a.getBoundingClientRect().width<a.parentElement.getBoundingClientRect().width)).toBe(true);
 await evidence.focus();
 await expect(evidence).toBeFocused();
 await page.screenshot({path:info.outputPath('compatibility.png'),animations:'disabled'});
 await page.keyboard.press('Escape');
 await expect(dialog).toHaveCount(0);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
});
