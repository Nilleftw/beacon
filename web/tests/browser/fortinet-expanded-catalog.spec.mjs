import {chooseDeviceProduct,chooseDeviceSite} from './device-form-helpers.mjs';
import {expect,test} from '@playwright/test';
import fs from 'node:fs/promises';
import {createRequire} from 'node:module';
const ace=process.env.ACE_MODULE?createRequire(import.meta.url)(process.env.ACE_MODULE):null;
if(ace){test.beforeAll(()=>ace.initialize());test.afterAll(()=>ace.close());}

// Synthetic release records reproduce exact product/model/build boundaries,
// not vendor pages or an assertion of complete support.
const source='https://example.invalid/synthetic-fortinet-release';
const catalog=[
 {product:'FortiMail',version:'7.6.3',build:'792',models:['FML-900F']},
 {product:'FortiMail',version:'7.6.4',build:'818',models:['FML-900F','FML-900G']},
 {product:'FortiProxy',version:'7.6.7',build:'1663',models:['FPX-400G']},
 {product:'FortiWeb',version:'8.0.8',build:'0140',models:['FWB-400F']},
 {product:'FortiADC',version:'8.0.4',build:'0136',models:['FAD-100F']},
 {product:'FortiPAM',version:'7.0.1',build:'0034',models:['FPA-400G']},
 {product:'FortiDeceptor',version:'6.3.1',build:'0516',models:['FDR-100G']},
].map(row=>({...row,kind:'standard',vendor:'Fortinet',source}));
const cases=[['FortiMail','fortimail','FML-900G','7.6.4 build 818','v7.6.4-build818'],
 ['FortiProxy','fortiproxy','FPX-400G','7.6.7 build 1663','v7.6.7-build1663'],
 ['FortiWeb','fortiweb','FWB-400F','8.0.8 build 0140','v8.0.8-build0140'],
 ['FortiADC','fortiadc','FAD-100F','8.0.4 build 0136','v8.0.4-build0136'],
 ['FortiPAM','fortipam','FPA-400G','7.0.1 build 0034','v7.0.1-build0034'],
 ['FortiDeceptor','fortideceptor','FDR-100G','6.3.1 build 0516','v6.3.1-build0516']];
for(const [width,light] of [[1512,false],[1512,true],[320,false],[390,true]])test('Fortinet exact published models and firmware '+width+(light?' light':' dark'),async({page},info)=>{
 await page.setViewportSize({width,height:900});const writes=[];
 if(light)await page.addInitScript(()=>localStorage.setItem('beacon-theme','light'));
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),path=new URL(request.url()).pathname;
  const json=value=>route.fulfill({json:value}),items=rows=>json({items:rows,has_more:false,total:rows.length});
  if(path==='/auth/session')return json({authenticated:true,auth_mode:'local',can_manage_accounts:true});
  if(path==='/api/msp/workspaces')return items([{id:'lab',name:'Synthetic customer',can_manage:true,can_record:true}]);
  if(path==='/api/sites')return items([{id:'site',name:'Synthetic site'}]);
  if(path==='/api/product-releases')return items(catalog);
  if(path==='/api/device-models')return json({items:[],can_edit:false});
  if(path==='/api/assets'&&request.method()==='POST'){writes.push(request.postDataJSON());return json({id:'synthetic-'+writes.length});}
  return items([]);
 });
 for(const [product,key,model,label,raw] of cases){
  await page.goto('/#/assets/new');
  await chooseDeviceSite(page);
  await page.getByLabel('Hostname',{exact:true}).fill('synthetic-'+writes.length);
  await chooseDeviceProduct(page,'Fortinet',product);
  const modelInput=page.getByRole('combobox',{name:'Model (optional)',exact:true});
  await modelInput.fill(model.slice(0,-1));const modelOption=page.getByRole('option',{name:model,exact:true});
  await expect(modelOption).toBeVisible();
  if(width===1512){await modelInput.press('ArrowDown');if(!await modelInput.getAttribute('aria-activedescendant'))await modelInput.press('ArrowDown');await modelInput.press('Enter');}
  else await modelOption.click();
  await expect(modelInput).toHaveValue(model);expect(writes.length).toBe(cases.findIndex(x=>x[0]===product));
  const firmware=page.getByRole('combobox',{name:'Installed firmware version'});
  if(product==='FortiMail'){await firmware.fill('7.6.3');await expect(page.getByRole('option',{name:'7.6.3 build 792',exact:true})).toHaveCount(0);}
  await firmware.fill(label.split(' build ')[0]);const option=page.getByRole('option',{name:label,exact:true});
  await expect(option).toBeVisible();
  if(width===1512){if(!await firmware.getAttribute('aria-activedescendant'))await firmware.press('ArrowDown');await firmware.press('Enter');}
  else await option.click();
  await expect(firmware).toHaveValue(label);
  await expect(page.getByRole('button',{name:'Add device',exact:true})).toBeEnabled();
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  await page.screenshot({path:info.outputPath(key+'.png'),animations:'disabled'});
  if(ace&&product==='FortiMail'){const report=await ace.scan(page,key+'-'+width+(light?'-light':'-dark'));await fs.writeFile(info.outputPath(key+'.native.json'),JSON.stringify(report));console.log('ACE',key,width,JSON.stringify(report.summary.counts));}
  await page.getByRole('button',{name:'Add device',exact:true}).click();
  await expect.poll(()=>writes.length).toBe(cases.findIndex(x=>x[0]===product)+1);
  expect(writes.at(-1)).toMatchObject({vendor:'fortinet',product:key,model,version:raw,site_id:'site'});
  await expect(page).toHaveURL(new RegExp('/device/synthetic-'+writes.length+'$'));

 }
});
