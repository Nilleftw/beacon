// Exercise the actual built static Pages entry, without API interception or live traffic.
import {chromium,expect} from '@playwright/test';
import {createServer} from 'node:http';
import {readFile,mkdir} from 'node:fs/promises';
import {resolve,extname} from 'node:path';
import {demoBuildInfo} from '../demo-build-info.mjs';
const root=resolve('pages-dist'),output=process.env.DEMO_REVIEW_DIR||'/tmp/beacon-expanded-pages-review';
const build=demoBuildInfo();
const mime={'.html':'text/html','.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml','.txt':'text/plain','.csv':'text/csv'};
await mkdir(output,{recursive:true});
const server=createServer(async(req,res)=>{
 try{
  const path=new URL(req.url,'http://127.0.0.1').pathname;
  if(!path.startsWith('/beacon/')||req.method!=='GET')throw Error('Unexpected request');
  const file=resolve(root,path.slice('/beacon/'.length)||'index.html');
  if(!file.startsWith(root+'/'))throw Error('Outside demo');
  const body=await readFile(file);res.writeHead(200,{'Content-Type':mime[extname(file)]||'application/octet-stream'});res.end(body);
 }catch{res.writeHead(404);res.end('Not found');}
});
await new Promise(r=>server.listen(0,'127.0.0.1',r));
const base='http://127.0.0.1:'+server.address().port+'/beacon/';
const browser=await chromium.launch({headless:true,...(process.env.DEMO_CHROMIUM_PATH?{executablePath:process.env.DEMO_CHROMIUM_PATH}:{}),args:['--no-sandbox','--disable-dev-shm-usage','--disable-gpu']});
const vendors=[['Juniper',3,2],['Palo Alto Networks',3,2],['Ubiquiti',6,3]];
try{
 for(const width of [1512,390,320]){
  const page=await browser.newPage({viewport:{width,height:900},colorScheme:'dark'}),errors=[],network=[],failed=[];
  page.on('pageerror',e=>errors.push(e.message));
  page.on('request',req=>{if(!req.url().startsWith(base)||req.method()!=='GET')network.push(req.method()+' '+req.url());});
  page.on('response',response=>{if(response.status()>=400)failed.push(response.status()+' '+response.url());});
  await page.route('**/*',r=>r.request().url().startsWith(base)&&r.request().method()==='GET'?r.continue():r.abort());
  const main=page.getByRole('main');
  const shot=async(name)=>{
   await page.evaluate(()=>document.fonts.ready);
   expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
   await page.screenshot({path:output+'/'+width+'-'+name+'.png',animations:'disabled'});
  };
  const navigate=async(path,heading)=>{
   await page.goto(base+path);await expect(main.getByRole('heading',{name:heading,exact:true})).toBeVisible();
  };
  const choose=async(button)=>width===1512?button.press('Enter'):button.click();
  const filterVendors=async(tableName,panelName,vendor,expected)=>{
   await choose(main.getByRole('button',{name:'Filter '+tableName.toLowerCase(),exact:true}));
   const panel=main.getByRole('complementary',{name:panelName,exact:true}),group=panel.getByRole('group',{name:'Vendor',exact:true});
   await group.getByRole('checkbox',{name:vendor,exact:true}).press('Space');
   await expect(main.getByRole('table',{name:tableName,exact:true}).locator('tbody>tr')).toHaveCount(expected);
   await choose(panel.getByRole('button',{name:'Close filters',exact:true}));
  };
  await navigate('#/','Overview');await expect(page.locator('html')).toHaveClass('cds--g100');
  const summary=main.getByRole('region',{name:'Assessment overview',exact:true});
  await expect(summary.locator('.overview-metric').filter({hasText:'Work remaining'}).locator('.overview-metric-value')).toHaveText('15');
  await expect(summary.locator('.overview-metric').filter({hasText:'Critical advisories'}).locator('.overview-metric-value')).toHaveText('2');
  await expect(summary.locator('.overview-metric').filter({hasText:'Needs review'}).locator('.overview-metric-value')).toHaveText('1');
  await expect(main.getByRole('table',{name:'Priority advisories'}).getByRole('link',{name:'Open CVE-2099-91011',exact:true})).toBeVisible();
  await shot('home');
  await navigate('#/advisories','Advisories');
  const table=main.getByRole('table',{name:'Advisories',exact:true});
  await expect(main.getByRole('tab',{name:'Work remaining',exact:true})).toHaveAttribute('aria-selected','true');
  await expect(table.locator('tbody>tr')).toHaveCount(9);
  for(let i=91010;i<=91014;i++)await expect(table.getByRole('link',{name:'Open CVE-2099-'+i,exact:true})).toBeVisible();
  await shot('work-remaining');
  await choose(main.getByRole('tab',{name:'All',exact:true}));
  await expect(table.locator('tbody>tr')).toHaveCount(11);
  await filterVendors('Advisories','Advisory filters','Palo Alto Networks',1);
  await shot('all-palo-filter');
  await choose(table.getByRole('link',{name:'Open CVE-2099-91011',exact:true}));
  await expect(main.getByRole('heading',{name:'Synthetic PAN-OS gateway service vulnerability',exact:true})).toBeVisible();
  const devices=main.getByRole('table',{name:'Devices and customers',exact:true});
  const row=host=>devices.getByRole('row').filter({hasText:host});
  if(width===1512){
   await expect(row('lab-1-pan-edge.example').getByText('Affected',{exact:true}).first()).toBeVisible();
   await expect(row('lab-2-pan-edge.example').getByText('Not affected',{exact:true}).first()).toBeVisible();
   await expect(row('lab-3-pan-edge.example').getByText('Needs verification',{exact:true}).first()).toBeVisible();
  }else{
   const status=main.getByRole('combobox',{name:'Filter by device status'});
   await status.selectOption('remaining');
   await expect(devices.locator('tbody>tr')).toHaveCount(2);
   await expect(row('lab-1-pan-edge.example')).toBeVisible();
   await expect(row('lab-3-pan-edge.example')).toBeVisible();
   await expect(row('lab-2-pan-edge.example')).toHaveCount(0);
   await status.selectOption('all');
  }
  await expect(row('lab-1-pan-edge.example').getByText('11.1.4-h1',{exact:true})).toBeVisible();
  await expect(row('lab-2-pan-edge.example').getByText('11.1.6-h2',{exact:true})).toBeVisible();
  await expect(row('lab-2-pan-edge.example')).toBeVisible();
  await shot('pan-assessments');
  const affected=devices.getByRole('button',{name:'Details for lab-1-pan-edge.example',exact:true});
  await choose(affected);const detail=devices.locator('.advisory-row-details').first();
  await expect(detail.getByRole('region',{name:'Next step'})).toContainText('11.1.6-h2');
  await expect(detail).toContainText('CVE List CNA (model compatibility not verified)');
  await shot('pan-fix');await choose(affected);
  const unknown=devices.getByRole('button',{name:'Details for lab-3-pan-edge.example',exact:true});
  await choose(unknown);await expect(detail).toContainText('does not establish a version status');
  await expect(detail.getByRole('region',{name:'Next step'})).not.toContainText('11.1.6-h2');
  await shot('pan-unknown');await choose(unknown);
  const details=main.getByRole('button',{name:'Details',exact:true});await choose(details);
  const dialog=page.getByRole('dialog',{name:'Vendor advisory details'});
  await expect(dialog.getByText('CVE List evidence',{exact:true})).toBeVisible();
  await expect(dialog).toContainText('11.1.0 to < 11.1.6-h2 (affected)');
  await expect(dialog).toContainText('11.1.6-h2 (unaffected)');
  await expect(dialog.getByText(/Do not use this sample for remediation/)).toBeVisible();
  await shot('pan-source-evidence');await page.keyboard.press('Escape');await expect(details).toBeFocused();
  for(const [vendor,key,host,fixed] of [['juniper','CVE-2099-91010','lab-1-juniper-ex.example','22.4R3-S3.3'],['ubiquiti','CVE-2099-91012','lab-1-unifi-gateway.example','4.0.20'],['ubiquiti','CVE-2099-91013','lab-2-unifi-switch.example','7.0.50'],['ubiquiti','CVE-2099-91014','lab-1-unifi-ap.example','6.6.77']]){
   await page.goto(base+'#/advisories/'+encodeURIComponent(vendor+':'+key));
   const trigger=main.getByRole('button',{name:'Details for '+host,exact:true});await choose(trigger);
   const opened=main.locator('.advisory-row-details').first();await expect(opened.getByRole('region',{name:'Next step'})).toContainText(fixed);
   await expect(opened).toContainText('CVE List CNA');await shot(key+'-assessment');
  }
  for(const [vendor,count] of vendors){
   await navigate('#/assets','Inventory');
   await filterVendors('Devices','Devices filters',vendor,count);await shot('inventory-'+vendor.replaceAll(' ','-'));
   // Reset the route's independent filter before the next vendor.
   await page.goto(base+'#/');
  }
  await navigate('#/assets/firmware','Inventory');
  const firmware=main.getByRole('table',{name:'Firmware releases',exact:true});
  for(const [vendor] of vendors)await expect(firmware.getByRole('link',{name:'Browse '+vendor+' products',exact:true})).toBeVisible();
  await shot('firmware-vendors');
  await page.goto(base+'#/assets/firmware/Juniper/Junos%20OS/22.4');
  await expect(firmware.getByRole('link',{name:'1 installed device using Junos OS 22.4R3-S3.3',exact:true})).toBeVisible();await shot('juniper-firmware');
  for(const [vendor,,count] of vendors){
   await navigate('#/assets/models','Inventory');await filterVendors('Models','Models filters',vendor,count);
   await expect(main.getByRole('table',{name:'Models',exact:true}).getByText('Not verified',{exact:true}).first()).toBeVisible();
   await shot('models-'+vendor.replaceAll(' ','-'));await page.goto(base+'#/');
  }
  await navigate('#/settings/sources','Sources');await expect(main.getByText('Unavailable in offline mode',{exact:true})).toBeVisible();await shot('sources-offline');
  await navigate('#/help/about','About Beacon');await expect(main.getByText(build.running_version,{exact:true})).toBeVisible();
  if(build.running_build_revision)await expect(main.getByText(build.running_build_revision,{exact:true})).toBeVisible();
  await navigate('?area=servers#/assets','Inventory');await expect(main.getByRole('table',{name:'Devices',exact:true}).locator('tbody>tr')).toHaveCount(6);
  await expect(main.getByRole('link',{name:'Open lab-1-srv.example',exact:true})).toBeVisible();
  await expect(main.getByRole('link',{name:'Open lab-1-pan-edge.example',exact:true})).toHaveCount(0);await shot('servers');
  await navigate('?area=network#/','Overview');await page.getByRole('button',{name:'Light mode',exact:true}).click();
  await expect(page.locator('html')).toHaveClass('cds--white');await shot('light-home');
  await navigate('#/advisories','Advisories');await expect(main.getByRole('link',{name:'Open CVE-2099-91011',exact:true})).toBeVisible();await shot('light-advisories');
  expect(network).toEqual([]);expect(errors).toEqual([]);expect(failed).toEqual([]);
  await page.close();console.log(width+'px: expanded synthetic demo, evidence, filters, counts and zero external requests verified.');
 }
}finally{await browser.close();await new Promise(r=>server.close(r));}
