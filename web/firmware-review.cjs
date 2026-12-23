const {chromium,expect}=require('@playwright/test');
const base=process.env.REVIEW_URL||'http://127.0.0.1:9454/';
(async()=>{
 const {firmwareReleases,versionsForProduct,catalogVersion}=await import('./lab-firmware.mjs');
 const keys=firmwareReleases.map(release=>[release.vendor,release.product,release.version].join('/'));
 if(new Set(keys).size!==keys.length)throw Error('Duplicate releases');
 if(!firmwareReleases.every(release=>/^\d+\.\d+\.\d+(?:\.\d+)?$/.test(release.version)&&release.source.startsWith('https://')))throw Error('Unusable release record');
 if(catalogVersion('Fortinet','FortiClient EMS','7.4.8.2245')!=='7.4.8'||catalogVersion('Fortinet','FortiManager','7.4.8.2245.123')!==null)throw Error('Build grouping inconsistent');
 if(versionsForProduct('Fortinet','FortiOS').length||versionsForProduct('Cisco','FortiOS').length)throw Error('Picker is not vendor and product scoped');
 const browser=await chromium.launch();
 try{
  for(const width of [1440,390]){
   const page=await browser.newPage({viewport:{width,height:950},reducedMotion:'reduce'});
   page.setDefaultTimeout(7500);
   const failures=[];page.on('pageerror',err=>failures.push(err.message));
   const nav=page.getByRole('navigation',{name:'Beacon navigation'});
   await page.goto(base);
   if(width<1056)await page.getByRole('button',{name:'Open navigation',exact:true}).click();
   await nav.getByRole(width<1056?'button':'link',{name:'Assets',exact:true}).click();
   await nav.getByRole('link',{name:'Firmware inventory',exact:true}).click();
   await expect(page.getByRole('heading',{name:'Firmware inventory',exact:true})).toBeVisible();
   await expect(page.getByRole('heading',{level:1})).toHaveText(['Firmware inventory']);
   const table=page.getByRole('table',{name:'Firmware releases',exact:true});
   const search=page.getByRole('searchbox',{name:'Search firmware releases',exact:true});
   await search.fill('FortiClient EMS');
   const ems=version=>table.getByRole('row').filter({has:page.getByRole('link',{name:'Vendor documentation for FortiClient EMS '+version,exact:true})});
   for(const v of ['7.4.4','7.4.5','7.4.6','7.4.7','7.4.8','7.4.9']){
    await expect(ems(v)).toBeVisible();
    await expect(ems(v).getByRole('cell',{name:'0',exact:true})).toBeVisible();
   }
   await expect(table.getByRole('link',{name:/Vendor documentation for FortiOS/})).toHaveCount(0);
   if(process.env.FIRMWARE_SCREENSHOT)await page.screenshot({path:process.env.FIRMWARE_SCREENSHOT+'-'+width+'.png'});
   await page.goto(base+'#/assets/lab-device-001-01/edit');
   const version=page.getByRole('combobox',{name:'Installed firmware version',exact:true});
   await expect(version).toHaveValue('7.2.2');
   await version.fill('99.99.99');
   await page.getByRole('button',{name:'Save changes',exact:true}).click();
   await expect(page.getByRole('region',{name:'Device information'})).toContainText('7.2.2');
   await page.goto(base+'#/assets/lab-device-001-01/edit');
   const family=page.getByRole('combobox',{name:'Software family',exact:true});
   await family.click();
   await page.getByRole('option',{name:'FortiClient EMS',exact:true}).click();
   await expect(version).toHaveValue('');
   await version.fill('7.4');
   await expect(page.getByRole('option',{name:'7.4.4',exact:true})).toBeVisible();
   await expect(page.getByRole('option',{name:'7.4.9',exact:true})).toBeVisible();
   await version.fill('7.4.8');
   await expect(page.getByRole('option',{name:'7.4.13',exact:true})).toHaveCount(0);
   await page.getByRole('option',{name:'7.4.8',exact:true}).click();
   await page.getByRole('button',{name:'Save changes',exact:true}).click();
   await expect(page.getByRole('region',{name:'Device information'})).toContainText('7.4.8');
   await page.goto(base+'#/assets/firmware');
   await search.fill('FortiClient EMS');
   await expect(ems('7.4.8').getByRole('cell',{name:'1',exact:true})).toBeVisible();
   if(failures.length)throw Error(failures.join('\n'));
   await page.close();
  }
  console.log('Firmware passed: catalog, vendor sources, build grouping, uninstalled versions, product-scoped picker and inventory count at 1440/390.');
 }finally{await browser.close();}
})().catch(err=>{console.error(err.message,err.stack.split('\n').filter(line=>line.includes('firmware-review.cjs')).join('\n'));process.exit(1)});
