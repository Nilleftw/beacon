import {expect,test} from '@playwright/test';
import {createRequire} from 'node:module';
import fs from 'node:fs/promises';
const ace=process.env.ACE_MODULE?createRequire(import.meta.url)(process.env.ACE_MODULE):null;
if(ace){test.beforeAll(()=>ace.initialize());test.afterAll(()=>ace.close());}
const source='https://example.test/vendor';
const juniper=[['25.2','2030-12-30'],['24.4','2030-06-29'],['22.4','2026-06-22'],['21.4','2025-06-20'],['19.1',null]];
const catalogs=[{vendor:'juniper',payload:{models:[],releases:juniper.map(([branch])=>({product:'Junos OS Evolved',version:branch+'R1',models:['MX204'],source,kind:'feature-explorer'})),software_lifecycle:juniper.filter(([,date])=>date).map(([branch,date])=>({product:'Junos OS Evolved',scope:'general',branch,source,general_end_of_support:date}))}},
 {vendor:'netgate',payload:{models:[],releases:[{product:'pfSense CE',version:'2.7.1',source,support_source:source,kind:'release-notes',models:[],vendor_eol:true},{product:'pfSense CE',version:'2.7.2',source,support_source:source,kind:'release-notes',models:[],vendor_eol:false}]}}];
const models=[
 ['Old model',{state:'end_of_support',end_of_support:'2025-01-01',support_source:source},1],
 ['Unknown model',{state:'unverified'},1],
 ['Supported model',{state:'announced',end_of_support:'2030-01-01',support_source:source},0],
 ['Extended support model',{state:'end_of_support',end_of_support:'2025-01-01',support_source:source,extended_support:'2030-01-01',extended_support_source:source},0],
 ['Hardware EOL model',{hardware_eol:'2024-01-01',hardware_eol_source:source},0],
 ['A model with a very long inventory name that is vintage',{state:'vendor_vintage',vendor_lifecycle:'vintage',support_source:source},0],
 ['Legacy model',{state:'vendor_legacy',vendor_lifecycle:'legacy',support_source:source},0],
].map(([name,lifecycle,active_devices],i)=>({id:String(i),name,vendor:'juniper',family:'Junos OS',lifecycle,active_devices,devices:active_devices}));
const href='/#/assets/firmware/Juniper/Junos%20OS%20Evolved';
for(const [width,theme] of [[1512,'dark'],[1065,'dark'],[320,'light']])test('EoS/EoL filtering uses evidence and retains unknowns '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});await page.clock.setFixedTime(new Date('2026-12-30T12:00:00Z'));await page.addInitScript(theme=>localStorage.setItem('beacon-theme',theme),theme);
 const writes=[];
 await page.route(/\/(?:api|auth)\//,route=>{
  const q=route.request(),u=new URL(q.url()),items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  if(q.method()!=='GET'){writes.push(q.method());return route.abort();}
  if(u.pathname==='/auth/session')return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
  if(u.pathname==='/api/msp/workspaces')return items([{id:'lab',name:'Synthetic customer'}]);
  if(u.pathname==='/api/vendor-catalogs')return items(catalogs);
  if(u.pathname==='/api/model-catalogue')return items(models);
  return items([]);
 });
 const shot=async label=>{await page.evaluate(()=>document.fonts.ready);expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);await page.screenshot({path:info.outputPath(label+'.png'),animations:'disabled'});};
 const pick=async (sidebar,name)=>{const radio=sidebar.getByRole('radio',{name,exact:true});if(width===1512)await radio.press('Space');else await sidebar.getByText(name,{exact:true}).click();await expect(radio).toBeChecked();};
 const scan=async label=>{if(ace&&width===1512){const report=await ace.scan(page,label);await fs.writeFile(info.outputPath(label+'.json'),JSON.stringify(report));console.log('ACE',label,report.summary.counts);expect(report.summary.counts.violation).toBe(0);}};
 await page.goto(href);
 const firmware=page.getByRole('table',{name:'Firmware releases',exact:true});
 const rows=firmware.locator('tbody>tr');
 const filter=page.getByRole('button',{name:'Filter firmware releases',exact:true});
 const sidebar=page.getByRole('complementary',{name:'Firmware releases filters',exact:true});
 await expect(rows).toHaveCount(5);
 await shot('firmware-all');
 await filter.press('Enter');await pick(sidebar,'Hide EoS/EoL');
 await expect(rows).toHaveCount(3);await expect(firmware).toContainText('19.1');await expect(firmware).toContainText('Not verified');await expect(firmware).not.toContainText('22.4');
 await shot('firmware-hide-panel');await scan('firmware-filter');
 await page.keyboard.press('Escape');await expect(filter).toBeFocused();
 await shot('firmware-hide');
 await filter.press('Enter');await pick(sidebar,'EoS/EoL only');
 await expect(rows).toHaveCount(2);await expect(firmware).not.toContainText('19.1');
 await page.keyboard.press('Escape');
 await firmware.getByRole('link',{name:'Browse Junos OS Evolved 22.4 releases'}).press('Enter');
 await expect(rows).toHaveCount(1);await expect(firmware).toContainText('22.4R1');
 await page.getByRole('searchbox',{name:'Search firmware releases'}).fill('Junos');
 await expect(rows).toHaveCount(2);await expect(firmware).not.toContainText('19.1R1');
 await page.getByRole('searchbox',{name:'Search firmware releases'}).fill('19.1R1');
 await expect(rows).toHaveCount(0);await expect(page.getByText('No firmware releases match this view.')).toBeVisible();
 await filter.press('Enter');await sidebar.getByRole('button',{name:'Reset filters'}).click();await expect(rows).toHaveCount(1);await page.keyboard.press('Escape');
 await page.getByRole('searchbox',{name:'Search firmware releases'}).fill('');
 await page.goto('/#/assets/firmware/Netgate/pfSense%20CE');
 await expect(rows).toHaveCount(1);await filter.press('Enter');await pick(sidebar,'Hide EoS/EoL');await page.keyboard.press('Escape');
 await firmware.getByRole('link',{name:'Browse pfSense CE 2.7 releases'}).press('Enter');
 await expect(rows).toHaveCount(1);await expect(firmware).toContainText('2.7.2');await expect(firmware).not.toContainText('2.7.1');
 await page.goto('/#/assets/models');
 const modelTable=page.getByRole('table',{name:'Models',exact:true}),modelRows=modelTable.locator('tbody>tr');
 const modelFilter=page.getByRole('button',{name:'Filter models',exact:true});
 const modelSidebar=page.getByRole('complementary',{name:'Models filters',exact:true});
 await expect(modelRows).toHaveCount(7);
 await shot('models-all');
 await modelFilter.press('Enter');await pick(modelSidebar,'Hide EoS/EoL');
 await expect(modelRows).toHaveCount(3);await expect(modelTable).toContainText('Unknown model');await expect(modelTable).not.toContainText('Extended support model');await expect(modelTable).not.toContainText('Old model');
 await shot('models-hide-panel');await scan('models-filter');
 await pick(modelSidebar,'In use');await expect(modelRows).toHaveCount(1);await expect(modelTable).toContainText('Unknown model');
 await page.keyboard.press('Escape');await expect(modelFilter).toBeFocused();
 await modelFilter.press('Enter');await modelSidebar.getByRole('button',{name:'Reset filters'}).click();await pick(modelSidebar,'EoS/EoL only');
 await expect(modelRows).toHaveCount(4);await expect(modelTable).toContainText('Extended support model');await expect(modelTable).toContainText('Hardware EOL model');await expect(modelTable).toContainText('Legacy model');
 await page.keyboard.press('Escape');await shot('models-eos-only');
 await modelTable.getByRole('button',{name:'Actions for Old model'}).press('Enter');
 await page.getByRole('menuitem',{name:'View evidence'}).press('Enter');
 await expect(page.getByRole('dialog').getByRole('heading',{name:'Model evidence',exact:true})).toBeVisible();
 await page.keyboard.press('Escape');await expect(modelTable.getByRole('button',{name:'Actions for Old model'})).toBeFocused();
 expect(writes).toEqual([]);
});
