import {chooseDeviceProduct,chooseDeviceSite} from './device-form-helpers.mjs';
import {expect,test} from '@playwright/test';
const source='https://example.test/vendor-lifecycle';
const models=[
 {id:'netgate',vendor:'netgate',family:'pfSense Plus',name:'Netgate 1100',devices:1,lifecycle:{state:'unverified',hardware_eos:'2024-01-01',hardware_eol:'2026-01-01',hardware_eol_source:source+'/netgate'}},
 {id:'new',vendor:'netgate',family:'pfSense Plus',name:'Netgate 8300',devices:0,lifecycle:{state:'unverified'}},
 {id:'juniper',vendor:'juniper',family:'Junos OS',name:'Synthetic Juniper SKU with a long hardware identity',devices:1,lifecycle:{state:'announced',end_of_support:'2028-01-01',support_source:source+'/juniper'}},
 {id:'unifi',vendor:'ubiquiti',family:'UniFi OS',name:'Synthetic legacy model',devices:0,lifecycle:{state:'vendor_legacy',vendor_lifecycle:'legacy',support_source:source+'/unifi'}},
 {id:'pan',vendor:'palo_alto',family:'PAN-OS',name:'PA-220',devices:1,lifecycle:{state:'announced',end_of_support:'2028-01-01',vendor_last_supported_train:'10.2',support_source:source+'/pan'}},
];
const catalogs=[
 {vendor:'netgate',payload:{models:[{product:'pfSense Plus',name:'Netgate 1100'},{product:'pfSense Plus',name:'Netgate 8300'}],releases:[{product:'pfSense Plus',version:'26.03',kind:'release-notes',models:[],source:source+'/plus'},{product:'pfSense CE',version:'2.8.1',kind:'release-notes',models:[],source:source+'/ce'}]}},
 {vendor:'juniper',payload:{models:[{product:'Junos OS',name:'MX204'}],releases:[{product:'Junos OS',version:'22.4R1',kind:'feature-explorer',models:['MX204'],source:source+'/release'}],software_lifecycle:[{scope:'general',product:'Junos OS',branch:'22.4',source:source+'/general',release_date:'2022-12-01',general_end_of_engineering:'2026-06-01',general_end_of_support:'2027-01-01'}]}},
];
for(const [width,light] of [[1512,false],[1065,false],[390,false],[320,false],[1512,true],[390,true],[320,true]])test('public lifecycle evidence '+width+' '+(light?'light':'dark'),async({page},info)=>{
 await page.setViewportSize({width,height:900});await page.clock.setFixedTime(new Date('2026-12-29T11:00:00Z'));
 await page.route(/\/(?:api|auth)\//,route=>{
  const path=new URL(route.request().url()).pathname;
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  if(path==='/auth/session')return route.fulfill({json:{authenticated:true,auth_mode:'local',can_manage_accounts:true}});
  if(path==='/api/msp/workspaces')return items([{id:'lab',name:'Synthetic customer',can_manage:true,can_record:true}]);
  if(path==='/api/model-catalogue')return items(models);
  if(path==='/api/vendor-catalogs')return items(catalogs);
  if(path==='/api/sites')return items([{id:'site',name:'Synthetic site'}]);
  return items([]);
 });
 await page.goto('/#/assets/models');
 if(light)await page.getByRole('button',{name:'Light mode',exact:true}).click();
 const table=page.getByRole('table',{name:'Models',exact:true});
 const row=table.getByRole('row').filter({hasText:'Netgate 1100'});
 await expect(row).toContainText('Hardware EOL');await expect(row).toContainText('Software support not verified');await expect(row).not.toContainText('Support ended');
 await expect(table.getByRole('row').filter({hasText:'Synthetic legacy model'})).toContainText('Legacy');
 const pan=table.getByRole('row').filter({hasText:'PA-220'});await expect(pan.locator('.model-lifecycle-summary')).toContainText('Last supported OS: 10.2');await expect(pan).toContainText('Not verified');
 const shot=async(name)=>{await page.evaluate(()=>document.fonts.ready);expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);await page.screenshot({path:info.outputPath(name+'.png'),animations:'disabled'});};
 await row.scrollIntoViewIfNeeded();await shot('models');
 const trigger=table.getByRole('button',{name:'Actions for Netgate 1100',exact:true});await trigger.press('Enter');await page.getByRole('menuitem',{name:'View evidence',exact:true}).press('Enter');
 const modal=page.getByRole('dialog');await expect(modal).toContainText('Hardware end of sale');await expect(modal).toContainText('2024-01-01');await expect(modal).toContainText('Hardware end of life');await expect(modal).toContainText('2026-01-01');
 await expect(modal).toContainText('Hardware lifecycle dates do not establish software support or firmware compatibility.');
 await expect(modal.getByRole('link',{name:'Netgate hardware lifecycle notice',exact:true})).toHaveAttribute('href',source+'/netgate');
 await expect(modal.getByRole('region',{name:'Firmware compatibility',exact:true})).toContainText('Not verified');await shot('hardware-evidence');
 await page.keyboard.press('Escape');await expect(trigger).toBeFocused();
 await page.goto('/#/assets/firmware/Juniper/Junos%20OS/22.4');
 const lifecycle=page.getByRole('region',{name:'Branch lifecycle',exact:true});await expect(lifecycle).toContainText('General schedule; device-specific support may differ.');await expect(lifecycle).toContainText('2027-01-01');await expect(lifecycle).toContainText('2026-06-01');
 await expect(lifecycle.getByRole('link',{name:'Juniper general support end: 2027-01-01'})).toHaveAttribute('href',source+'/general');await shot('general-lifecycle');
 await page.goto('/#/assets/firmware/Netgate/pfSense%20Plus/26.03');const firmware=page.getByRole('table',{name:'Firmware releases',exact:true});
 await expect(firmware).toContainText('Model compatibility not verified');await expect(firmware).toContainText('Not tracked');await expect(page.getByRole('button',{name:/Supported models/})).toHaveCount(0);await shot('netgate-releases');
 await page.goto('/#/assets/new');await chooseDeviceSite(page);await chooseDeviceProduct(page,'Netgate','pfSense Plus');
 const model=page.getByRole('combobox',{name:'Model (optional)',exact:true});await model.fill('Netgate');await expect(page.getByRole('option',{name:'Netgate 1100',exact:true})).toBeVisible();await page.getByRole('option',{name:'Netgate 1100',exact:true}).click();
 await expect(model).toHaveValue('Netgate 1100');await shot('netgate-device');
});

for(const [width,light] of [[1512,false],[390,false],[320,false],[320,true]])test('hardware lifecycle never changes finding applicability '+width+' '+light,async({page},info)=>{
 const advisory='SYN-NETGATE-EOL';
 await page.setViewportSize({width,height:900});await page.clock.setFixedTime(new Date('2026-12-29T11:00:00Z'));
 await page.route(/\/(?:api|auth)\//,route=>{
  const path=new URL(route.request().url()).pathname;
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  if(path==='/auth/session')return route.fulfill({json:{authenticated:true}});
  if(path==='/api/msp/workspaces')return items([{id:'lab',name:'Synthetic customer'}]);
  if(path==='/api/advisories')return items([{vendor:'netgate',advisory_id:advisory,title:'Synthetic Netgate advisory',affected_products:['pfSense Plus']}]);
  if(path==='/api/findings')return items([{asset_id:'a',tenant_id:'lab',site_id:'site',hostname:'netsynthetic.example',model:'Netgate 1100',vendor:'netgate',vendor_advisory_id:advisory,product:'pfsense plus',version:'26.03',match_state:'UNKNOWN',exposure_state:'UNKNOWN',evaluation_stale:false,workflow_state:'NEW',model_lifecycle:models[0].lifecycle}]);
  return items([]);
 });
 await page.goto('/#/advisories/'+encodeURIComponent('netgate:'+advisory));if(light)await page.getByRole('button',{name:'Light mode',exact:true}).click();
 const table=page.getByRole('table',{name:'Devices and customers',exact:true});const row=table.getByRole('row').filter({hasText:'netsynthetic.example'});
 await expect(row.getByText('HW EOL',{exact:true})).toBeVisible();await expect(row.getByText(width>=1065?'Needs verification':'Needs review',{exact:true})).toBeVisible();await expect(row.getByText('EoS',{exact:true})).toHaveCount(0);
 const button=row.getByRole('button',{name:'Details for netsynthetic.example',exact:true});if(width===1512)await button.press('Enter');else await button.click();
 const firmware=table.getByRole('region',{name:'Firmware and support'});await expect(firmware).toContainText('Software support not verified');await expect(firmware.getByRole('link',{name:'Netgate hardware end-of-life notice: 2026-01-01'})).toHaveAttribute('href',source+'/netgate');
 await expect(firmware.getByRole('link',{name:'Netgate hardware end-of-sale notice: 2024-01-01'})).toHaveAttribute('href',source+'/netgate');
 await expect(table.getByRole('region',{name:'Next step'})).not.toContainText('Plan replacement');expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await firmware.scrollIntoViewIfNeeded();await page.screenshot({path:info.outputPath('finding-evidence.png'),animations:'disabled'});
});
