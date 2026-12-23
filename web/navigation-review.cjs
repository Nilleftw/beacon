const {chromium,expect}=require('@playwright/test');
const base=process.env.REVIEW_URL||'http://127.0.0.1:9454/';
const disallowed=new Set(['Vulnerabilities','Actions','Catalog','Overview','Finding details','View finding','Show all actions','Open workflow scenarios']);
(async()=>{
 const browser=await chromium.launch();
 try{
  for(const width of [1440,390]){
   const page=await browser.newPage({viewport:{width,height:900},reducedMotion:'reduce'});
   const errors=[];page.on('pageerror',err=>errors.push(err.message));
   async function audit(hash,title,crumbs){
    await page.goto(base+hash);
    await expect(page.getByRole('heading',{name:title,level:1,exact:true})).toBeVisible();
    const links=await page.locator('header a, main a, main button, main h1').evaluateAll(nodes=>nodes.filter(n=>n.getClientRects().length).map(n=>n.textContent.trim()));
    if(links.some(label=>disallowed.has(label)))throw Error(hash+' still shows legacy navigation: '+links.filter(label=>disallowed.has(label)));
    if(crumbs)await expect(page.getByRole('navigation',{name:'Breadcrumb'}).getByRole('link')).toHaveText(crumbs);
    const old=await page.locator('header a[href], main a[href]').evaluateAll(nodes=>nodes.map(a=>a.getAttribute('href')).filter(h=>/^#\/work(?:\/|$)/.test(h)&&!/^#\/work\/scenarios(?:\/|$)/.test(h)));
    if(old.length)throw Error(hash+' links to retired routes: '+old);
   }
   await audit('','Vulnerability overview');
   await audit('#/work/scenarios','Advisories');
   await audit('#/work/scenarios/severity/High','Advisories');
   const sample=require('./archive-fixture.json').advisories.find(item=>item[0]==='fortinet:FG-IR-26-229');
   const {advisoryTitle}=await import('./advisory-titles.mjs');
   const title=advisoryTitle({title:sample[1],vendor:'Fortinet'});
   await audit('#/work/scenarios/advisory/'+sample[0],title);
   await expect(page.getByRole('link',{name:'Back to Advisories'})).toBeVisible();
   await audit('#/work/scenarios/advisory/'+sample[0]+'/from/home',title);
   await expect(page.getByRole('link',{name:'Back to Vulnerability overview'})).toBeVisible();
   for(const old of ['#/work','#/work/catalog','#/work/devices','#/work/impact/devices','#/work/upgrade-74/device/n1','#/work/scenarios/customer/DEMO-104/northline']){
    await audit(old,'Advisories');
    if(!new URL(page.url()).hash.startsWith('#/work/scenarios'))throw Error('Legacy URL not replaced: '+old);
   }
   await audit('#/work/scenarios/inventory','Inventory');
   await expect(page).toHaveURL(base+'#/assets');
   const device='#/assets/lab-device-001-01';
   await audit(device,'tal-ene-fw01.example',['Inventory']);
   const assignment=page.getByRole('region',{name:'Assignment',exact:true});
   const customer=await assignment.getByRole('link',{name:'Tallviks Energi',exact:true}).getAttribute('href');
   const site=await assignment.getByRole('link',{name:'Driftcentral',exact:true}).getAttribute('href');
   await audit(device+'/edit','Edit tal-ene-fw01.example');
   await expect(page.getByRole('link',{name:'Back to tal-ene-fw01.example'})).toBeVisible();
   await audit('#/assets/new','New asset');
   await audit('#/assets/import','Import assets');
   await audit('#/assets/customers','Customers');
   await expect(page.getByRole('navigation',{name:'Breadcrumb'})).toHaveCount(0);
   await audit(customer,'Tallviks Energi',['Customers']);
   await audit(customer.replace('/customers/','/edit-customer/'),'Edit customer');
   await audit('#/assets/new-customer','New customer');
   await audit('#/assets/sites','Sites');
   await expect(page.getByRole('link',{name:'Back to Customers'})).toBeVisible();
   await audit(site,'Driftcentral',['Customers','Tallviks Energi']);
   await expect(page.getByRole('region',{name:'Devices',exact:true})).toContainText('14 active devices');
   await audit(site.replace('/sites/','/edit-site/'),'Edit site');
   await audit(customer.replace('/customers/','/new-site/'),'New site');
   await audit(site.replace('/sites/','/site/'),'Devices at Driftcentral');
   await expect(page.getByText('14 devices / Tallviks Energi',{exact:true})).toBeVisible();
   await expect(page.getByText('Driftcentral · Tallviks Energi',{exact:true})).toHaveCount(0);
   await expect(page.getByRole('button',{name:/^Filter (Customer|Site)$/})).toHaveCount(0);
   await expect(page.getByRole('link',{name:'Back to Driftcentral'})).toBeVisible();
   await audit('#/assets/site/unknown','Site unavailable');
   await audit('#/assets/edit-customer/unknown','Customer unavailable');
   await audit('#/assets/unknown-device','Asset unavailable');
   await audit('#/system','System overview');
   await audit('#/system/audit','Audit history',['System overview']);
   await audit('#/system/unknown','Page unavailable');
   await audit('#/unknown','Page unavailable');
   if(errors.length)throw Error(errors.join('\n'));
   await page.close();
  }
  console.log('Navigation passed: current screens, row actions, nested forms, empty routes and retired bookmarks at 1440 and 390 px.');
 }finally{await browser.close();}
})().catch(err=>{console.error(err.message,err.stack.split('\n').filter(line=>line.includes('navigation-review.cjs')).join('\n'));process.exit(1)});
