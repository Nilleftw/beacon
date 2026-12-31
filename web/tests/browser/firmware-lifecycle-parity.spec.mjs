import {expect,test} from '@playwright/test';
import fs from 'node:fs/promises';
import {createRequire} from 'node:module';
import {notes} from './fortios-fixture.mjs';

const ace=process.env.ACE_MODULE?createRequire(import.meta.url)(process.env.ACE_MODULE):null;
if(ace){test.beforeAll(()=>ace.initialize());test.afterAll(()=>ace.close());}
const source='https://example.test/vendor-lifecycle';
const release=(product,version,models=[],kind='standard')=>({product,version,models,kind,source});
const timeline=(product,branch,data)=>({scope:'general',product,branch,source,...data});
const publicCatalogs=[
 {vendor:'palo_alto',payload:{models:[{name:'PA-220',trains:{'10.2':null,'11.1':null}}],releases:[release('PAN-OS','10.2.7',['PA-220'],'release-notes'),release('PAN-OS','11.1.1',['PA-220'],'release-notes')],
  software_lifecycle:[timeline('PAN-OS','10.2',{release_date:'2022-01-01',standard_support_end:'2024-12-31',extended_support_end:'2027-01-31'}),timeline('PAN-OS','11.1',{release_date:'2024-01-01',standard_support_end:'2030-01-01'})]}},
 {vendor:'juniper',payload:{models:[{product:'Junos OS',name:'MX204'}],releases:[release('Junos OS','22.4R1',['MX204'],'feature-explorer')],software_lifecycle:[timeline('Junos OS','22.4',{release_date:'2022-01-01',general_end_of_engineering:'2026-01-01',general_end_of_support:'2027-01-31'})]}},
 ...[['ubiquiti','UniFi OS','4.0.1'],['mikrotik','RouterOS','7.16.1'],['netgate','pfSense Plus','26.03'],['hpe','AOS-CX','10.16.1006']].map(([vendor,product,version])=>({vendor,payload:{models:[],releases:[release(product,version)]}})),
];
const products=[{vendor:'Cisco',...release('Cisco IOS XE','17.15.7',['C9200L-24P-4G']),platform:'Catalyst 9200',build:''},{vendor:'Cisco',...release('Cisco IOS','15.2(7)E14',['WS-C2960X-24TS-L']),platform:'Catalyst 2960-X',build:''},{vendor:'Cisco',...release('Meraki MR','32.2.6',[],'family'),build:''}];
const cases=[
 ['Fortinet','FortiOS','7.4','Support ends','2033-02-01'],
 ['Cisco','Cisco IOS XE','17.15','Support ends','2029-03-31'],
 ['Palo Alto Networks','PAN-OS','10.2','Standard support ended','2024-12-31'],
 ['Palo Alto Networks','PAN-OS','11.1','Standard support ends','2030-01-01'],
 ['Juniper','Junos OS','22.4','General support ends soon','2027-01-31'],
 ['Cisco','Cisco IOS','15.2(7)E','Not verified',null],
 ['Cisco','Meraki MR','32.2','Not verified',null],
 ['Ubiquiti','UniFi OS','4.0','Not verified',null],
 ['MikroTik','RouterOS','7.16','Not verified',null],
 ['Netgate','pfSense Plus','26.03','Not verified',null],
 ['HPE Aruba','AOS-CX','10.16','Not verified',null],
];
const href=(...segments)=>'/#/assets/firmware/'+segments.map(encodeURIComponent).join('/');
for(const [width,theme] of [[1512,'dark'],[1065,'dark'],[320,'light']])test('Firmware lifecycle parity '+width+' '+theme,async({page},info)=>{
 await page.setViewportSize({width,height:900});await page.clock.setFixedTime(new Date('2026-12-30T12:00:00Z'));await page.addInitScript(theme=>localStorage.setItem('beacon-theme',theme),theme);
 const writes=[];
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),path=new URL(request.url()).pathname;const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  if(request.method()!=='GET'){writes.push(path);return route.abort();}
  if(path==='/auth/session')return route.fulfill({json:{authenticated:true,can_manage_accounts:false}});
  if(path==='/api/msp/workspaces')return items([{id:'lab',name:'Synthetic customer'}]);
  if(path==='/api/fortios-releases')return items(notes);
  if(path==='/api/product-releases')return items(products);
  if(path==='/api/vendor-catalogs')return items(publicCatalogs);
  if(path==='/api/fortinet-lifecycle')return route.fulfill({json:{FortiOS:{'7.4':'2033-02-01'}}});
  return items([]);
 });
 for(const [vendor,product,branch,status,date] of cases){
  await page.goto(href(vendor,product));
  const table=page.getByRole('table',{name:'Firmware releases',exact:true});
  const link=table.getByRole('link',{name:'Browse '+product+' '+branch+' releases',exact:true});
  const row=table.getByRole('row').filter({has:page.getByRole('link',{name:'Browse '+product+' '+branch+' releases',exact:true})});
  await expect(row.getByText(status,{exact:true})).toBeVisible();
  await expect(row.getByText(status,{exact:true})).toHaveClass(/cds--tag/);
  if(date)await expect(row.getByRole('link',{name:new RegExp(date)})).toBeVisible();
  await expect(row).not.toContainText('General software lifecycle');
  if(branch==='10.2')await expect(row.getByRole('link',{name:'Palo Alto Networks extended support end: 2027-01-31'})).toHaveAttribute('href',source);
  if(product==='Junos OS')await expect(row.getByRole('link',{name:'Juniper general end of engineering: 2026-01-01'})).toHaveAttribute('href',source);
  const label=vendor.replaceAll(' ','-')+'-'+branch;
  await page.evaluate(()=>document.fonts.ready);
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  await page.screenshot({path:info.outputPath(label+'.png'),animations:'disabled'});
  if(ace&&width===1512&&['PAN-OS','Junos OS','FortiOS'].includes(product)){
   const report=await ace.scan(page,label);await fs.writeFile(info.outputPath(label+'.native.json'),JSON.stringify(report));console.log('ACE',label,JSON.stringify(report.summary.counts));
  }
  if(width===1512)await link.press('Enter');else await link.click();
  const scope=page.getByRole('region',{name:'Branch lifecycle',exact:true});
  await expect(scope.getByText(status,{exact:true})).toBeVisible();
  if(date)await expect(scope.getByRole('link',{name:new RegExp(date)})).toBeVisible();
  if(product==='PAN-OS'||product==='Junos OS'){
   await expect(scope).toContainText('General schedule; device-specific support may differ.');
   if(branch==='10.2')await expect(scope.getByRole('link',{name:'Palo Alto Networks extended support end: 2027-01-31'})).toHaveAttribute('href',source);
   if(product==='Junos OS')await expect(scope.getByRole('link',{name:'Juniper general end of engineering: 2026-01-01'})).toHaveAttribute('href',source);
   await page.screenshot({path:info.outputPath(label+'-details.png'),animations:'disabled'});
  }
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 }
 expect(writes).toEqual([]);
});
