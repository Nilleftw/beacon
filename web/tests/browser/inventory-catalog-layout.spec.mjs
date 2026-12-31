import {expect,test} from '@playwright/test';
import {notes} from './fortios-fixture.mjs';

const asaSource='https://www.cisco.com/c/en/us/td/docs/security/asa/asa916/release/notes/asarn916.html';
const asa={vendor:'Cisco',product:'Cisco ASA',version:'9.16.4',build:'',models:['ASA5506-X'],kind:'standard',source:asaSource};
const models=[
 {id:'m1',vendor:'fortinet',family:'FortiGate',name:'FortiGate 90G',devices:2,active_devices:1,
  lifecycle:{state:'supported',end_of_support:'2030-07-14',support_source:'https://support.fortinet.com/rss/Software.xml',verified_release:'7.4.13',verified_release_source:notes[3].source}},
 {id:'m2',vendor:'fortinet',family:'FortiGate',name:'FortiGate VM',devices:3,active_devices:0},
 {id:'m3',vendor:'cisco',family:'Cisco ASA',name:'ASA 5506-X',devices:4,active_devices:4,
  lifecycle:{state:'end_of_support',end_of_support:'2026-08-31',support_source:asaSource,last_train:'9.16',compatibility_source:asaSource}},
 {id:'m4',vendor:'cisco',family:'Catalyst',name:'Catalyst 9300',devices:0,active_devices:0},
 {id:'m5',vendor:'fortinet',family:'FortiGate',name:'Synthetic chassis with an unusually long hardware model name',devices:0,active_devices:0},
];
const device={vendor:'fortinet',product:'fortios',model:'FG-90G',tenant_id:'a',site_id:'hq',hostname:'synthetic.example.test'};
const assets=[
 {...device,id:'d1',version:'v7.4.13-build2933'},
 {...device,id:'d2',version:'v7.4.9-build2800'},
 {...device,id:'d3',version:'v7.4.12-build0001'},
 {...device,id:'d4',vendor:'cisco',product:'asa',model:'ASA 5506-X',version:'9.16(4)103'},
];
async function prepare(page,{operator=true,empty=false}={}){
 await page.clock.setFixedTime(new Date('2026-12-21T18:00:00Z'));
 const writes=[];
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),u=new URL(request.url());
  if(request.method()!=='GET'){writes.push(request.method());return route.abort();}
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  switch(u.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true,can_manage_accounts:operator}});
   case '/api/msp/workspaces':return items([{id:'a',name:'Synthetic customer',can_manage:operator,can_record:operator}]);
   case '/api/msp/overview':return items([{workspace_id:'a',workspace:'Synthetic customer',site_id:'hq',site:'Synthetic site',site_code:'LAB-HQ'}]);
   case '/api/sites':return items([{id:'hq',name:'Synthetic site',site_code:'LAB-HQ'}]);
   case '/api/assets':return items(empty?[]:assets);
   case '/api/fortios-releases':return items(empty?[]:notes);
   case '/api/product-releases':return items(empty?[]:[asa]);
   case '/api/fortinet-lifecycle':return route.fulfill({json:{FortiOS:{'7.2':'2026-09-30','7.4':'2033-02-01'}}});
   case '/api/model-catalogue':return items(empty?[]:models);
   default:return items([]);
  }
 });
 return writes;
}
const main=page=>page.getByRole('main');
const widths=[1512,1440,1065,390,320];
async function shot(page,info,name,width){
 await page.evaluate(()=>document.fonts.ready);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath(name+'.png'),animations:'disabled'});
}
for(const width of widths)test('Inventory catalog uses actual lists, evidence and row controls at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 const writes=await prepare(page);
 await page.goto('/#/assets/firmware');
 await expect(page.locator('html')).toHaveClass('cds--g100');
 const heading=main(page).getByRole('heading',{name:'Inventory',exact:true});
 const table=main(page).getByRole('table',{name:'Firmware releases',exact:true});
 await expect(heading).toBeVisible();
 const sourcesLink=main(page).getByRole('link',{name:'Settings → Sources',exact:true});
 await expect(sourcesLink).toBeVisible();
 await expect(sourcesLink).toHaveAttribute('href','#/settings/sources');
 await expect(table).toBeVisible();
 expect((await sourcesLink.boundingBox()).y).toBeGreaterThan((await table.boundingBox()).y);
 await expect(main(page).getByRole('navigation',{name:'Firmware catalog hierarchy'})).toHaveCount(0);
 await expect(table.getByRole('link',{name:'Browse Cisco products',exact:true})).toBeVisible();
 await shot(page,info,'01-firmware-vendors',width);
 await table.getByRole('link',{name:'Browse Fortinet products',exact:true}).press('Enter');
 await table.getByRole('link',{name:'Browse FortiOS branches',exact:true}).click();
 await expect(table.getByRole('row').filter({has:page.getByRole('link',{name:'Browse FortiOS 7.4 releases'})})).toContainText('2033-02-01');
 await shot(page,info,'02-firmware-branches',width);
 await table.getByRole('link',{name:'Browse FortiOS 7.4 releases',exact:true}).press('Enter');
 await expect(page.getByText('Branch 7.4',{exact:true})).toBeFocused();
 if(width<=390)for(const link of await main(page).getByRole('navigation',{name:'Firmware catalog hierarchy'}).getByRole('link').all())expect((await link.boundingBox()).height).toBeGreaterThanOrEqual(24);
 const releaseRow=table.getByRole('row').filter({hasText:'7.4.13'});
 await expect(releaseRow.getByRole('link',{name:'Release notes for FortiOS 7.4.13 build 2933',exact:true})).toHaveAttribute('href',notes[3].source);
 await expect(releaseRow.getByRole('link',{name:'1 installed device using FortiOS 7.4.13 build 2933'})).toBeVisible();
 await expect(table.getByText('Inventory only',{exact:true})).toBeVisible();
 await expect(table.getByText('2033-02-01',{exact:true})).toHaveCount(0);
 await shot(page,info,'03-firmware-releases',width);
 const compatibility=main(page).getByRole('button',{name:'Supported models for FortiOS 7.4',exact:true});
 await compatibility.press('Enter');
 const dialog=page.getByRole('dialog');
 await expect(dialog).toContainText('FG-60F, FG-90G');
 await shot(page,info,'04-firmware-compatibility',width);
 await page.keyboard.press('Escape');
 await expect(compatibility).toBeFocused();
 await main(page).getByRole('tab',{name:'Models',exact:true}).click();
 const modelsTable=main(page).getByRole('table',{name:'Models',exact:true});
 await expect(main(page).getByRole('heading',{name:'Inventory',exact:true})).toBeVisible();
 await expect(main(page).getByRole('heading',{name:'Supported models',exact:true})).toHaveCount(0);
 await expect(main(page).getByRole('region',{name:'Model catalog',exact:true})).toHaveAccessibleDescription(
  'Device counts include all customers and decommissioned devices. In use counts active devices only.');
 await expect(modelsTable.locator('tbody tr')).toHaveCount(models.length);
 const modelFooter=main(page).getByRole('status',{name:'Models result count',exact:true});
 await expect(modelFooter.locator('..')).toContainText('Device counts include all customers and decommissioned devices.');
 if(width>=1440){
  const labels=await modelsTable.locator('thead .cds--table-header-label').evaluateAll(elements=>elements.map(el=>{const r=document.createRange();r.selectNodeContents(el);return Math.round(r.getBoundingClientRect().top);}));
  expect(Math.max(...labels)-Math.min(...labels)).toBeLessThanOrEqual(2);
  const note=await main(page).locator('#model-catalog-count-scope').boundingBox(),count=await modelFooter.boundingBox();
  expect(note.x).toBeGreaterThan(count.x+count.width);
 }
 await expect(modelFooter).toHaveText('5 models');
 expect(await modelFooter.evaluate(el=>{
  const style=getComputedStyle(el);
  return parseFloat(style.marginBlockStart)>0&&parseFloat(style.paddingBlockEnd)===parseFloat(style.marginBlockStart);
 })).toBe(true);
 await expect(modelsTable.getByRole('link',{name:'4 devices using ASA 5506-X'})).toBeVisible();
 if(width>=1065){
  const column=modelsTable.getByRole('columnheader',{name:'Actions',exact:true});
  await expect(column).toBeVisible();
  expect(await column.evaluate(th=>{
   const range=document.createRange(),label=th.querySelector('.cds--table-header-label');range.selectNodeContents(label);
   const header=th.getBoundingClientRect(),text=range.getBoundingClientRect();
   const td=th.closest('table').querySelector('tbody td[data-table-column=action]');
   const button=td.querySelector('button').getBoundingClientRect();
   const inset=parseFloat(getComputedStyle(th).paddingInlineEnd);
   const center=rectangle=>(rectangle.left+rectangle.right)/2;
   return header.right-text.right>=inset-1&&text.left-header.left>=inset-1&&
    Math.abs(center(header)-center(button))<1&&Math.abs(center(header)-center(text))<1;
  })).toBe(true);
 }
 await shot(page,info,'05-model-catalog',width);
 const filter=main(page).getByRole('button',{name:'Filter models',exact:true});
 await filter.press('Enter');
 const vendor=main(page).getByRole('checkbox',{name:'Cisco',exact:true});
 await expect(vendor).toBeVisible();
 await vendor.press('Space');
 await expect(modelsTable.locator('tbody tr')).toHaveCount(2);
 await shot(page,info,'06-model-filters',width);
 await page.keyboard.press('Escape');
 const modelAction=modelsTable.getByRole('button',{name:'Actions for ASA 5506-X',exact:true});
 await modelAction.press('Enter');
 await expect(page.getByRole('menuitem',{name:'Edit model',exact:true})).toBeVisible();
 const evidence=page.getByRole('menuitem',{name:'View evidence',exact:true});
 await expect(evidence).toBeVisible();
 expect(await evidence.evaluate(element=>{
  const label=element.querySelector('.cds--overflow-menu-options__option-content')??element;
  return label.scrollWidth<=label.clientWidth+1;
 })).toBe(true);
 await shot(page,info,'07-model-actions',width);
 await page.getByRole('menuitem',{name:'Replace model',exact:true}).press('Enter');
 const replace=page.getByRole('dialog',{name:'Replace model',exact:true});
 await expect(replace).toBeVisible();
 await page.keyboard.press('Escape');
 await expect(modelAction).toBeFocused();
 if(width===1512){
  await page.getByRole('button',{name:'Light mode',exact:true}).click();
  await shot(page,info,'08-model-catalog-light',width);
  await modelAction.click();
  await expect(page.getByRole('menuitem',{name:'View evidence',exact:true})).toBeVisible();
  await shot(page,info,'09-model-actions-light',width);
  await page.keyboard.press('Escape');
 }
 expect(writes).toEqual([]);
});

test('read-only and empty catalog stay explicit',async({page})=>{
 await prepare(page,{operator:false,empty:true});
 await page.goto('/#/assets/firmware');
 await expect(main(page).getByText('No releases yet from vendor sources')).toBeVisible();
 await expect(main(page).getByRole('tab',{name:'Models',exact:true})).toHaveCount(0);
 await expect(main(page).getByRole('link',{name:'Devices',exact:true})).toHaveAttribute('href','#/assets');
 await expect(main(page).getByRole('link',{name:'Settings → Sources',exact:true})).toHaveCount(0);
});

for(const width of [1512,1065,390,320])test('Firmware source link is discreet, authorized and available before catalog population at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 const writes=await prepare(page,{operator:true,empty:true});
 await page.goto('/#/assets/firmware');
 await expect(page.locator('html')).toHaveClass('cds--g100');
 const link=main(page).getByRole('link',{name:'Settings → Sources',exact:true});
 await expect(link).toHaveCount(1);
 await expect(link).toHaveAttribute('href','#/settings/sources');
 await expect(link).toHaveClass(/cds--link/);
 await expect(main(page).getByText('No releases yet from vendor sources')).toBeVisible();
 await shot(page,info,'firmware-source-link',width);
 if(width>670){await link.focus();await expect(link).toBeFocused();await page.keyboard.press('Enter');}
 else await link.click();
 await expect(main(page).getByRole('heading',{name:'Sources',exact:true})).toBeVisible();
 await page.goBack();
 await expect(link).toBeVisible();
 await main(page).getByRole('tab',{name:'Devices',exact:true}).click();
 await expect(link).toHaveCount(0);
 expect(writes).toEqual([]);
});

for(const width of [1512,390])test('Models In use excludes retired-only and unused models '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 const writes=await prepare(page);
 await page.goto('/#/assets/models');
 const rows=page.getByRole('table',{name:'Models',exact:true}).locator('tbody>tr');
 await expect(rows).toHaveCount(5);
 await page.getByRole('button',{name:'Filter models',exact:true}).press('Enter');
 await page.getByRole('radio',{name:'In use',exact:true}).press('Space');
 await expect(rows).toHaveCount(2);
 for(const name of ['FortiGate 90G','ASA 5506-X'])await expect(rows.filter({hasText:name})).toHaveCount(1);
 await expect(page.getByRole('link',{name:'2 devices using FortiGate 90G'})).toBeVisible();
 await shot(page,info,'models-in-use',width);
 await page.getByRole('group',{name:'Installed devices',exact:true}).getByRole('radio',{name:'All',exact:true}).press('Space');
 await expect(rows).toHaveCount(5);
 expect(writes).toEqual([]);
});
