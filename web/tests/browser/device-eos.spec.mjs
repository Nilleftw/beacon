import {expect,test} from '@playwright/test';
import {notes} from './fortios-fixture.mjs';
import {createRequire} from 'node:module';
import fs from 'node:fs/promises';

const ace=process.env.ACE_MODULE?createRequire(import.meta.url)(process.env.ACE_MODULE):null;
if(ace){test.beforeAll(()=>ace.initialize());test.afterAll(()=>ace.close());}

const source='https://support.fortinet.com/rss/Hardware.xml';
const ended={state:'end_of_support',end_of_support:'2025-01-31',support_source:source};
const firmwareSource='https://support.fortinet.com/rss/Software.xml';
const advisory='FG-SYNTHETIC-EOS';
const affected={tenant_id:'workspace',site_id:'site',vendor:'fortinet',vendor_advisory_id:advisory,
 match_state:'AFFECTED',evaluation_stale:false,workflow_state:'NEW'};
const records=[
 {...affected,asset_id:'a',hostname:'old-both.example',product:'fortiap',version:'7.0.7',model:'FortiAP 231F',
  model_lifecycle:ended},
 {...affected,asset_id:'b',hostname:'extended.example',product:'fortios',version:'7.2.2',model:'FortiGate 60F',
  model_lifecycle:{...ended,extended_support:'2028-03-31',extended_support_source:source}},
 {...affected,asset_id:'c',hostname:'unknown.example',product:'fortiap',version:'Unknown',model:'Unverified model',
  model_lifecycle:{state:'unverified'}},
 {...affected,asset_id:'d',hostname:'supported-fixed.example',product:'fortios',version:'7.4.13',model:'FG-60F',
  match_state:'NOT_AFFECTED',fixed_firmware_from:'7.4.11',matched_firmware_scopes:['7.4.11'],
  model_lifecycle:{state:'announced',end_of_support:'2032-01-13',support_source:source,
    verified_release:'8.0.1',verified_release_source:'https://example.test/fortios-release',
    firmware_branch:'7.4',firmware_end_of_support:'2028-11-11',firmware_support_source:firmwareSource}},
];
for(const width of [1440,390,320])test('EoS badges identify model and installed firmware without changing status at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 await page.clock.setFixedTime(new Date('2026-12-18T07:00:00Z'));
 await page.route(/\/(?:api|auth)\//,route=>{
  const q=route.request(),u=new URL(q.url());
  if(q.method()!=='GET')return route.abort();
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  if(u.pathname==='/auth/session')return route.fulfill({json:{authenticated:true}});
  if(u.pathname==='/api/msp/workspaces')return items([{id:'workspace',name:'Synthetic customer'}]);
  if(u.pathname==='/api/advisories')return items([{vendor:'fortinet',advisory_id:advisory,title:'Synthetic lifecycle'}]);
  if(u.pathname==='/api/fortios-releases')return items(notes);
  if(u.pathname==='/api/fortinet-lifecycle')return route.fulfill({json:{FortiAP:{'7.0':'2025-10-20'},FortiOS:{'7.2':'2026-09-30','7.4':'2028-11-11'}}});
  if(u.pathname==='/api/findings')return items(records);
  return items([]);
 });
 await page.goto('/#/advisories/'+encodeURIComponent('fortinet:'+advisory));
 const table=page.getByRole('table',{name:'Devices and customers',exact:true});
 const old=table.getByRole('row').filter({hasText:'old-both.example'});
 const extended=table.getByRole('row').filter({hasText:'extended.example'});
 await expect(old.getByText('EoS',{exact:true})).toHaveCount(2);
 await expect(old.getByText('Model end of support',{exact:true})).toHaveCount(1);
 await expect(old.getByText('Installed firmware end of support',{exact:true})).toHaveCount(1);
 await expect(old.getByRole('link',{name:/EoS/})).toHaveCount(0);
 await expect(old.getByRole('button',{name:/EoS/})).toHaveCount(0);
 await expect(extended.getByText('EoS',{exact:true})).toHaveCount(0);
 await expect(table.getByRole('row').filter({hasText:'unknown.example'}).getByText('EoS',{exact:true})).toHaveCount(0);
 const control=old.getByRole('button',{name:'Details for old-both.example'});
 if(width===1440)await control.press('Enter');else await control.click();
 await expect(table.getByRole('link',{name:'Fortinet support notice: 2025-01-31'})).toHaveAttribute('href',source);
 await expect(table.getByRole('link',{name:'Fortinet support notice: 2025-10-20'})).toHaveAttribute('href',firmwareSource);
 await expect(table.getByText('Affected',{exact:true}).last()).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('advisory-device-eos.png'),animations:'disabled',fullPage:true});
 // Supported devices must keep remediation and assessment evidence, but not a
 // distant model/software support date or unrelated compatible firmware.
 const fixed=table.getByRole('row').filter({hasText:'supported-fixed.example'});
 const fixedControl=fixed.getByRole('button',{name:'Details for supported-fixed.example'});
 if(width===1440)await fixedControl.press('Enter');else await fixedControl.click();
 const plan=table.getByRole('region',{name:/Next step for supported-fixed.example/});
 await expect(plan).toContainText('No further action for this advisory');
 await expect(plan).toContainText('7.4.11');
 const fixedEvidence=table.getByRole('region',{name:/Assessment evidence for supported-fixed.example/});
 await expect(fixedEvidence).toContainText('Vendor’s unaffected versions');
 const fixedDetails=fixedEvidence.locator('xpath=ancestor::div[contains(@class,"advisory-row-details")]');
 await expect(fixedDetails.getByRole('heading',{name:'Model lifecycle'})).toHaveCount(0);
 await expect(fixedDetails.getByRole('heading',{name:'Installed firmware lifecycle'})).toHaveCount(0);
 for(const value of ['2032-01-13','2028-11-11','8.0.1'])await expect(fixedDetails.getByText(value,{exact:true})).toHaveCount(0);
 await fixedEvidence.scrollIntoViewIfNeeded();
 await page.screenshot({path:info.outputPath('advisory-supported-no-lifecycle.png'),animations:'disabled',fullPage:true});
 if(ace){const report=await ace.scan(page,'advisory-lifecycle-'+width);await fs.writeFile(info.outputPath('advisory-lifecycle.native.json'),JSON.stringify(report));console.log('ACE advisory-lifecycle-'+width,JSON.stringify(report.summary.counts));}
 const extendedControl=extended.getByRole('button',{name:'Details for extended.example'});
 if(width===1440)await extendedControl.press('Enter');else await extendedControl.click();
 const extendedEvidence=table.getByRole('region',{name:/Firmware and support for extended.example/});
 await expect(extendedEvidence).toContainText('Standard support ended');
 await expect(extendedEvidence).toContainText('Extended support (FortiCare Elite)');
 await expect(extendedEvidence).toContainText('2028-03-31');
 const unknown=table.getByRole('button',{name:'Details for unknown.example'});
 if(width===1440)await unknown.press('Enter');else await unknown.click();
 await expect(table.getByRole('region',{name:/Next step for unknown.example/})).toBeVisible();
 await expect(table.getByRole('region',{name:/Firmware and support for unknown.example/}).getByRole('heading',{name:'Model lifecycle'})).toHaveCount(0);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
});
