const {chromium,expect}=require('@playwright/test');
const base=process.env.REVIEW_URL||'http://127.0.0.1:9454/';
const snapshot=require('./archive-fixture.json');
(async()=>{
 const browser=await chromium.launch();
 try{
  for(const width of [1440,390]){
   const page=await browser.newPage({viewport:{width,height:950},reducedMotion:'reduce'});
   page.setDefaultTimeout(7500);
   const errors=[];page.on('pageerror',err=>errors.push(err.message));
   const table=page.getByRole('table',{name:'Devices',exact:true});
   const row=host=>table.getByRole('row').filter({has:page.getByRole('link',{name:host,exact:true})});
   const names=snapshot.assets.filter(a=>a[2]==='lab-customer-001'&&a[7]==='fortios').map(a=>a[1]);
   const other=snapshot.assets.find(a=>a[2]==='lab-customer-002')[1];
   const different=snapshot.assets.find(a=>a[2]==='lab-customer-001'&&a[7]!=='fortios')[1];
   const [first,second]=names;
   const moveSite='Backup facility';
   const headers=table.getByRole('columnheader');
   const btn=n=>page.getByRole('button',{name:n,exact:true});
   const select=host=>row(host).getByRole('checkbox').press('Space');
   const visible=(name)=>expect(row(name)).toBeVisible();
   async function load(hash,heading){
    await page.goto(base+hash);
    await expect(page.getByRole('heading',{name:heading,level:1,exact:true})).toBeVisible();
   }
   await load('#/work/scenarios/inventory','Inventory'); // Old URL resolves to the same inventory.
   await expect(page).toHaveURL(base+'#/assets');
   const count=page.getByText('228 devices',{exact:true});
   await expect(count).toBeVisible();
   const order=await count.evaluate(el=>{
    const title=document.querySelector('#page-title').getBoundingClientRect();
    const status=document.querySelector('#assets-search').getBoundingClientRect();
    const counter=el.getBoundingClientRect();
    return Math.abs(title.x-counter.x)<1&&title.bottom<=counter.top&&counter.bottom<=status.top;
   });
   if(!order)throw Error('Inventory count is not directly below the title and above the filters.');
   await expect(headers).toHaveText([/Select eligible rows on this page$/,...['Device','Customer','Site','Vendor','Product','Model','Firmware','ID','Status','Actions'].map(n=>new RegExp(n+'$'))]);
   await expect(page.getByRole('combobox',{name:'Status',exact:true})).toHaveCount(0);
   await expect(table.getByRole('button',{name:'Filter Status',exact:true})).toHaveCSS('opacity','1');
   await expect(page.getByText('Status: Active',{exact:true})).toBeVisible();
   await expect(page.getByRole('heading',{name:'Demo inventory'})).toHaveCount(0);
   await expect(page.getByRole('combobox',{name:'Installed software',exact:true})).toHaveCount(0);
   await expect(row(second).getByRole('cell',{name:'7.4.13',exact:true})).toBeVisible();
   await expect(row(second).getByRole('link',{name:'Edit '+second,exact:true})).toBeVisible();
   await row(second).getByRole('link',{name:second,exact:true}).click();
   await expect(page.getByRole('link',{name:'Tallviks Energi',exact:true})).toBeVisible();
   await page.getByRole('link',{name:'Tallviks Energi',exact:true}).click();
   await page.getByRole('link',{name:'New site',exact:true}).click();
   await page.getByLabel('Site name',{exact:true}).fill(moveSite);
   await btn('Create site').click();
   await expect(page.getByRole('link',{name:moveSite,exact:true})).toBeVisible();
   await load('#/assets','Inventory');
   await select(second);
   await expect(btn('Move to site')).toBeEnabled();
   const batch=page.locator('.cds--batch-actions').filter({has:btn('Move to site')});
   await expect.poll(()=>batch.getByRole('button').evaluateAll(buttons=>buttons.flatMap(button=>{
    const rect=button.getBoundingClientRect();return rect.left>=-1&&rect.right<=innerWidth+1?[]:
     [{left:rect.left,right:rect.right,width:innerWidth,label:button.textContent}];
   }))).toEqual([]);
   if(process.env.INVENTORY_SCREENSHOT){
    await batch.scrollIntoViewIfNeeded();
    await page.screenshot({path:process.env.INVENTORY_SCREENSHOT+'-'+width+'.png'});
   }
   await btn('Move to site').click();
   let dialog=page.getByRole('dialog',{name:'Move selected devices',exact:true});
   await dialog.getByRole('combobox',{name:'Destination site'}).click();
   await dialog.getByRole('option',{name:moveSite,exact:true}).click();
   await dialog.getByRole('button',{name:'Move devices',exact:true}).click();
   await expect(row(second).getByRole('cell',{name:moveSite,exact:true})).toBeVisible();
   await select(first);
   await select(other);
   await btn('Decommission').click();
   dialog=page.getByRole('dialog',{name:'Decommission selected devices',exact:true});
   await expect(dialog.getByText('Select devices from one customer.')).toBeVisible();
   await expect(dialog.getByRole('button',{name:'Decommission devices',exact:true})).toBeDisabled();
   await dialog.getByRole('button',{name:'Cancel',exact:true}).click();
   await select(other);
   await select(different);
   await btn('Edit').click();
   dialog=page.getByRole('dialog',{name:'Edit selected devices',exact:true});
   await expect(dialog.getByText('Select devices with the same vendor and product.')).toBeVisible();
   await dialog.getByRole('button',{name:'Cancel',exact:true}).click();
   await select(different);
   await select(second);
   await btn('Edit').click();
   dialog=page.getByRole('dialog',{name:'Edit selected devices',exact:true});
   const picker=dialog.getByRole('combobox',{name:'Installed firmware version',exact:true});
   await picker.fill('9.9.9');
   await expect(dialog.getByRole('button',{name:'Save changes',exact:true})).toBeDisabled();
   await picker.fill('7.4');
   await expect(dialog.getByRole('option',{name:'7.2.2',exact:true})).toHaveCount(0);
   await picker.fill('7.4.13');
   await dialog.getByRole('option',{name:'7.4.13',exact:true}).click();
   await dialog.getByRole('button',{name:'Save changes',exact:true}).click();
   for(const host of [first,second])await expect(row(host).getByRole('cell',{name:'7.4.13',exact:true})).toBeVisible();
   const advisory=snapshot.advisories.find(item=>item[7].some(([i,state])=>snapshot.assets[i][1]===first&&state===0));
   await load('#/work/scenarios/advisory/'+advisory[0],await (async()=>{
    const {advisoryTitle}=await import('./advisory-titles.mjs');
    return advisoryTitle({title:advisory[1],vendor:'Fortinet'});
   })());
   const affected=page.getByRole('table',{name:'Devices and customers'});
   await page.getByRole('searchbox',{name:'Search devices and customers'}).fill(first);
   await expect(affected.getByRole('row').filter({hasText:first}).getByRole('cell',{name:'Needs verification',exact:true})).toBeVisible();
   await load('#/assets','Inventory');
   await select(first);
   await select(second);
   await btn('Decommission').click();
   dialog=page.getByRole('dialog',{name:'Decommission selected devices',exact:true});
   await dialog.getByRole('button',{name:'Decommission devices',exact:true}).click();
   for(const host of [first,second])await expect(row(host)).toHaveCount(0);
   await table.getByRole('button',{name:'Filter Status',exact:true}).click();
   await page.getByRole('dialog',{name:'Filter Status',exact:true}).getByText('Decommissioned',{exact:true}).click();
   for(const host of [first,second])await visible(host);
   await page.reload();
   await table.getByRole('button',{name:'Filter Status',exact:true}).click();
   await page.getByRole('dialog',{name:'Filter Status',exact:true}).getByText('Decommissioned',{exact:true}).click();
   for(const host of [first,second])await visible(host);
   if(errors.length)throw Error(errors.join('\n'));
   await page.close();
  }
  console.log('Inventory passed: one dataset, real-version fixtures, single move, scoped bulk edits, reassessment gate and decommission at 1440/390.');
 }finally{await browser.close();}
})().catch(err=>{console.error(err.message,err.stack.split('\n').filter(line=>line.includes('inventory-review.cjs')).join('\n'));process.exit(1)});
