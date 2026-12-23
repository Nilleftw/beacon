import {expect,test} from '@playwright/test';

const source='https://www.cisco.com/c/en/us/td/docs/security/asa/asa916/release/notes/asarn916.html';
const release={vendor:'Cisco',product:'Cisco ASA',version:'9.16.4',build:'',models:['ASA5506-X'],kind:'standard',source};
const common={vendor:'cisco',product:'asa',model:'ASA 5506-X',tenant_id:'a',site_id:'site-a',hostname:'synthetic-asa'};
const assets=[
 {...common,id:'1',hostname:'edge-one.example.test',version:'9.16(4)103'},
 {...common,id:'2',hostname:'edge-two.example.test',version:'9.16.4.103'},
 {...common,id:'3',version:'9.16(4)'},
 {...common,id:'4',version:'9.1(6)11'},
 {...common,id:'5',version:'unknown'},
 {...common,id:'6',version:'9.16(4)103',retired_at:'2026-01-01'},
];

for(const width of [1512,320])test('observed ASA rows group exact numbers and merge once catalog evidence arrives at '+width,async({page},info)=>{
 let catalog=[release];
 await page.setViewportSize({width,height:900});
 await page.route(/\/\b(?:api|auth)\//,route=>{
  const u=new URL(route.request().url());
  if(route.request().method()!=='GET')return route.abort();
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  switch(u.pathname){
   case '/api/product-releases':return items(catalog);
   case '/auth/session':return route.fulfill({json:{authenticated:true}});
   case '/api/msp/workspaces':return items([{id:'a',name:'Synthetic customer'}]);
   case '/api/assets':return items(assets);
   case '/api/sites':return items([{id:'site-a',name:'Synthetic site'}]);
   default:return items([]);
  }
 });
 await page.goto('/#/assets/firmware/Cisco/Cisco%20ASA/9.16');
 const table=page.getByRole('table',{name:'Firmware releases',exact:true});
 const rows=table.locator('tbody>tr');
 const observed=rows.filter({hasText:'9.16.4.103'});
 await expect(rows).toHaveCount(2);
 await expect(observed.getByText('Inventory only',{exact:true})).toBeVisible();
 await expect(observed.getByRole('link',{name:/Release notes for/})).toHaveCount(0);
 const observedCount=width===1512?observed.locator('[data-table-column="installed"]'):
  observed.locator('dt').filter({hasText:'Installed devices'}).locator('xpath=following-sibling::dd');
 await expect(observedCount).toHaveText('2');
 const inventoryLink=observedCount.getByRole('link',{name:'2 installed devices using Cisco ASA 9.16.4.103',exact:true});
 await inventoryLink.press('Enter');
 const devices=page.getByRole('table',{name:'Devices',exact:true});
 const deviceRows=devices.locator('tbody>tr');
 await expect(deviceRows).toHaveCount(2);
 await expect(devices).toContainText('edge-one.example.test');
 await expect(devices).toContainText('edge-two.example.test');
 await expect(deviceRows.filter({hasText:'9.16.4.103'})).toHaveCount(2);
 await page.getByRole('searchbox',{name:'Search devices',exact:true}).fill('9.16.4.103');
 await expect(deviceRows).toHaveCount(2);
 await page.getByRole('searchbox',{name:'Search devices',exact:true}).fill('');
 await page.screenshot({path:info.outputPath('normalized-devices.png'),animations:'disabled'});
 await page.goBack();
 await expect(observedCount).toHaveText('2');
 await expect(table.getByRole('link',{name:'1 installed device using Cisco ASA 9.16.4',exact:true})).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('inventory-only.png'),animations:'disabled'});
 await page.getByRole('searchbox',{name:'Search firmware releases',exact:true}).fill('9.16(4)103');
 await expect(rows).toHaveCount(1);
 await table.getByRole('link',{name:'Browse Cisco ASA 9.16 releases',exact:true}).press('Enter');
 await expect(rows).toHaveCount(2);
 const breadcrumb=page.getByRole('navigation',{name:'Firmware catalog hierarchy'});
 await breadcrumb.getByRole('link',{name:'Cisco ASA',exact:true}).click();
 await expect(table.getByRole('link',{name:'Browse Cisco ASA 9.1 releases',exact:true})).toBeVisible();
 await table.getByRole('link',{name:'3 installed devices using Cisco ASA 9.16 branch',exact:true}).click();
 await expect(deviceRows).toHaveCount(3);
 await expect(devices).toContainText('9.16.4.103');
 await expect(devices).toContainText('9.16.4');
 await page.goBack();
 await expect(table.getByRole('link',{name:'Browse Cisco ASA 9.1 releases',exact:true})).toBeVisible();
 await table.getByRole('link',{name:'Browse Cisco ASA Unknown releases',exact:true}).click();
 await expect(rows).toHaveCount(1);
 await expect(rows).toContainText('Inventory only');
 await expect(page.getByRole('region',{name:'Branch lifecycle'})).toHaveCount(0);
 await breadcrumb.getByRole('link',{name:'Cisco ASA',exact:true}).click();
 await table.getByRole('link',{name:'Browse Cisco ASA 9.16 releases',exact:true}).press('Enter');
 catalog=[release,{...release,version:'9.16.4.103'}];
 await page.reload();
 await expect(table.getByRole('link',{name:'2 installed devices using Cisco ASA 9.16.4.103',exact:true})).toBeVisible();
 await expect(table.getByRole('link',{name:'Release notes for Cisco ASA 9.16.4.103',exact:true})).toHaveAttribute('href',source);
 await expect(table.getByText('Inventory only',{exact:true})).toHaveCount(0);
 await expect(rows).toHaveCount(2);
 await page.getByRole('searchbox',{name:'Search firmware releases',exact:true}).fill('9.16(4)103');
 await expect(rows).toHaveCount(1);
 await expect(table.getByRole('link',{name:'2 installed devices using Cisco ASA 9.16.4.103',exact:true})).toBeVisible();
});
