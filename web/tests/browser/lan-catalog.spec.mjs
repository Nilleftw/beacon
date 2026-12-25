import {expect,test} from '@playwright/test';

const source='https://docs.fortinet.com/document/fortiswitch/7.6.4/fortiswitchos-release-notes/784383/introduction';
const catalog=[
 {vendor:'Fortinet',product:'FortiSwitchOS',version:'7.4.99',build:'0007',models:['FS-199F-POE'],kind:'standard',source},
 {vendor:'Fortinet',product:'FortiAP',version:'7.4.99',build:'0007',models:['FAP-999F'],kind:'standard',source},
 {vendor:'Fortinet',product:'FortiAP',version:'7.4.99',build:'0079',models:['FAP-998F'],kind:'special',source},
 {vendor:'Fortinet',product:'FortiAP-W2',version:'7.4.99',build:'0007',models:['FAP-997E'],kind:'standard',source},
 {vendor:'Cisco',product:'Cisco ISE',version:'3.4 patch 7',build:'',models:[],kind:'family',source:'https://www.cisco.com/c/en/us/td/docs/security/ise/3-4/release_notes/cisco-identity-services-engine-release-notes-34.html'},
];
const common={vendor:'fortinet',product:'fortiswitch',model:'FortiSwitch 199F-POE',tenant_id:'a',site_id:'site-a'};
const assets=[
 {...common,id:'1',hostname:'switch-one.example.test',version:'v7.4.99-build0007'},
 {...common,id:'2',hostname:'switch-new.example.test',version:'7.4.99'},
 {...common,id:'3',hostname:'switch-other.example.test',model:'FS-199F',version:'7.4.99.0007'},
 {...common,id:'4',hostname:'ap-other.example.test',product:'fortiap',model:'FAP-998F',version:'v7.4.99-build0079'},
 {...common,id:'5',hostname:'ise-a.example.test',vendor:'cisco',product:'Cisco ISE',model:'Synthetic SNS',version:'3.4 P7'},
 {...common,id:'6',hostname:'ise-b.example.test',vendor:'cisco',product:'ise',model:'Synthetic SNS',version:'3.4 Patch 7'},
 {...common,id:'7',hostname:'ise-build.example.test',vendor:'cisco',product:'ise',model:'Synthetic SNS',version:'3.4.0.608'},
];

for(const width of [1512,390,320])test('LAN catalog exact installed filtering and separate AP branches at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 await page.route(/\/(?:api|auth)\//,route=>{
  const u=new URL(route.request().url());
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  switch(u.pathname){
   case '/api/product-releases':return items(catalog);
   case '/api/fortinet-lifecycle':return route.fulfill({json:{FortiSwitchOS:{'7.4':'2029-01-01'}}});
   case '/auth/session':return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
   case '/api/msp/workspaces':return items([{id:'a',name:'Synthetic customer'}]);
   case '/api/assets':return items(assets);
   case '/api/sites':return items([{id:'site-a',name:'Synthetic site'}]);
   default:return items([]);
  }
 });
 await page.goto('/#/assets/firmware/Fortinet/FortiSwitchOS/7.4');
 const table=page.getByRole('table',{name:'Firmware releases',exact:true});
 await expect(table.getByRole('link',{name:'Release notes for FortiSwitchOS 7.4.99 · build 0007',exact:true})).toHaveAttribute('href',source);
 const count=table.getByRole('row').filter({has:page.getByRole('link',{name:'Release notes for FortiSwitchOS 7.4.99 · build 0007',exact:true})})
  .getByRole('link',{name:'1 installed device using FortiSwitchOS 7.4.99 · build 0007',exact:true});
 await expect(count).toBeVisible();
 await expect(table.getByText('Inventory only',{exact:true})).toHaveCount(2);
 await expect(page.getByRole('region',{name:'Branch lifecycle'})).toContainText('2029-01-01');
 await page.screenshot({path:info.outputPath('switch-catalog.png'),animations:'disabled'});
 if(width===1512)await count.press('Enter');else await count.click();
 const devices=page.getByRole('table',{name:'Devices',exact:true});
 await expect(devices.locator('tbody>tr')).toHaveCount(1);
 await expect(devices).toContainText('switch-one.example.test');
 await expect(devices).not.toContainText('switch-other.example.test');
 await page.screenshot({path:info.outputPath('exact-filtered-devices.png'),animations:'disabled'});
 await page.goBack();
 await expect(count).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.goto('/#/assets/firmware/Fortinet/FortiAP/7.4');
 await expect(table.getByText('Special branch',{exact:true})).toHaveCount(0);
 await page.screenshot({path:info.outputPath('ap-catalog.png'),animations:'disabled'});
 await page.goto('/#/assets/firmware/Cisco/Cisco%20ISE/3.4');
 await expect(table).toContainText('3.4 patch 7');
 await expect(table).toContainText('Model compatibility not verified');
 await expect(table).toContainText('Not tracked');
 const iseCount=table.getByRole('link',{name:'2 installed devices using Cisco ISE 3.4 patch 7',exact:true});
 await expect(iseCount).toBeVisible();
 if(width===1512)await iseCount.press('Enter');else await iseCount.click();
 await expect(devices.locator('tbody>tr')).toHaveCount(2);
 await expect(devices).toContainText('ise-a.example.test');
 await expect(devices).toContainText('ise-b.example.test');
 await expect(devices).not.toContainText('ise-build.example.test');
 await expect(devices).toContainText('3.4 P7');
 await expect(devices).toContainText('3.4 Patch 7');
 await page.screenshot({path:info.outputPath('ise-patch-filter.png'),animations:'disabled'});
 await page.goBack();
 await expect(iseCount).toBeVisible();
 if(width===1512){
  await page.getByRole('button',{name:'Light mode',exact:true}).click();
  await expect(page.locator('html')).toHaveClass('cds--white');
  await page.screenshot({path:info.outputPath('ise-light.png'),animations:'disabled'});
 }
});
