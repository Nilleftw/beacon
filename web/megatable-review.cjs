const {chromium,devices,expect}=require('@playwright/test');
const fs=require('node:fs/promises');
const base=(process.env.REVIEW_URL||'http://127.0.0.1:9454/')+'?dataset=sample';
const detail='#/work/scenarios/advisory/DEMO-101';
async function pick(scope,name,value){
 const box=scope.getByRole('combobox',{name,exact:true});
 await box.click();
 const option=scope.getByRole('option',{name:value,exact:true});
 if(await option.count())await option.click();
 else await scope.getByText(value,{exact:true}).last().click();
}
(async()=>{
 const browser=await chromium.launch();
 try{
  const c=await browser.newContext({viewport:{width:1440,height:1000},reducedMotion:'reduce'});
  const p=await c.newPage();
  p.setDefaultTimeout(7500);const errors=[];p.on('pageerror',e=>errors.push(e.message));
  await p.goto(base+'#/work/scenarios');
  await pick(p,'Team','Network & Security East');
  await expect(p.getByRole('heading',{name:'Advisories'})).toBeVisible();
  const advisory=p.getByRole('row').filter({hasText:'Management interface access'});
  const chevron=advisory.getByRole('button',{name:'Summary for Management interface access'});
  await advisory.getByRole('cell',{name:/Fortinet.*FortiOS/}).click();
  await expect(chevron).toHaveAttribute('aria-expanded','true');
  await expect(p.getByText('A session validation flaw',{exact:false})).toBeVisible();
  await advisory.getByText('Management interface access',{exact:true}).click();
  await expect(chevron).toHaveAttribute('aria-expanded','false');
  await chevron.press('Enter');
  await expect(chevron).toHaveAttribute('aria-expanded','true');
  await chevron.press('Enter');
  await expect(chevron).toHaveAttribute('aria-expanded','false');
  const openAdvisory=advisory.getByRole('link',{name:'Open device findings: Management interface access',exact:true});
  await expect(openAdvisory).toHaveClass(/cds--btn--primary/);
  await expect(openAdvisory.locator('svg')).toBeVisible();
  const openSize=await openAdvisory.boundingBox();
  if(!openSize||Math.abs(openSize.width-openSize.height)>1)throw Error('Advisory icon button is not square');
  await openAdvisory.press('Enter');
  await expect(p.getByRole('heading',{name:'Management interface access'})).toBeVisible();
  await expect(p.getByText('3 of 6')).toBeVisible();
  await p.getByRole('button',{name:'Vendor guidance'}).click();
  await expect(p.getByRole('heading',{name:'Affected software',exact:true})).toBeVisible();
  await expect(p.getByText('Upgrade to FortiOS 7.4.103 or later',{exact:false})).toBeVisible();
  await expect.poll(async()=>p.getByText('Synthetic advisory DEMO-101 / revision 1. No public vendor source.').evaluate(
   note=>note.getBoundingClientRect().bottom<=document.querySelector('#megatable-devices-search').getBoundingClientRect().top
  )).toBe(true);
  if(process.env.SCREENSHOT){
   await p.mouse.move(0,0);
   await p.screenshot({path:process.env.SCREENSHOT,animations:'disabled'});
  }
  // Mixed customers are blocked without touching either record.
  await p.getByRole('checkbox',{name:'Select edge-n01 / Northline Health'}).press('Space');
  await p.getByRole('checkbox',{name:'Select edge-s01 / Sundby Logistics'}).press('Space');
  await p.getByRole('button',{name:'Change status',exact:true}).click();
  let dialog=p.getByRole('dialog',{name:'Change status'});
  await expect(dialog.getByText('Select devices from one customer.')).toBeVisible();
  await expect(dialog.getByRole('button',{name:'Save',exact:true})).toBeDisabled();
  await dialog.getByRole('button',{name:'Cancel',exact:true}).click();
  await p.getByRole('checkbox',{name:'Select edge-s01 / Sundby Logistics'}).press('Space');
  await p.getByRole('checkbox',{name:'Select edge-n02 / Northline Health'}).press('Space');
  await p.getByRole('button',{name:'Change status',exact:true}).click();
  dialog=p.getByRole('dialog',{name:'Change status'});
  await pick(dialog,'Status','Fixed');
  await expect(dialog.getByText('Enter the version installed on every selected device.')).toBeVisible();
  for(const label of ['Verified by','How was it verified?','Evidence source']) await expect(dialog.getByLabel(label,{exact:true})).toHaveCount(0);
  await dialog.getByLabel('Installed firmware version').fill('7.6.8');
  await expect(dialog.getByText('The advisory data cannot confirm',{exact:false})).toBeVisible();
  await expect(dialog.getByRole('button',{name:'Save',exact:true})).toBeDisabled();
  await dialog.getByLabel('Installed firmware version').fill('7.4.101');
  await expect(dialog.getByText('This version is affected. The finding stays open.')).toBeVisible();
  await expect(dialog.getByRole('button',{name:'Save',exact:true})).toBeDisabled();
  await dialog.getByLabel('Installed firmware version').fill('7.4.104');
  await dialog.getByRole('button',{name:'Save',exact:true}).click();
  await expect(p.getByText('5 of 6')).toBeVisible();
  // Update a missing observation directly, without calling it a fix.
  await pick(p,'Status for edge-s01','Not affected');
  dialog=p.getByRole('dialog',{name:'Change status'});
  await dialog.getByLabel('Installed firmware version').fill('7.4.105');
  await dialog.getByLabel('Change ticket (optional)').fill('CHG-321');
  await dialog.getByRole('button',{name:'Save',exact:true}).click();
  await expect(p.getByText('6 of 6')).toBeVisible();
  // Closing a finding without a fix does not change the assessment; newer evidence can reopen a fixed device.
  const row=p.getByRole('row').filter({hasText:'edge-s03'});
  await expect(row.getByRole('cell',{name:'Affected',exact:true})).toBeVisible();
  await expect(row.getByRole('combobox',{name:'Status for edge-s03'})).toHaveAttribute('title','No action');
  await p.getByRole('button',{name:'Actions for edge-n01',exact:true}).click();
  await p.getByRole('menuitem',{name:'Record firmware',exact:true}).click();
  dialog=p.getByRole('dialog',{name:'Record installed firmware'});
  await dialog.getByLabel('Installed firmware version').fill('7.4.101');
  await dialog.getByRole('button',{name:'Save',exact:true}).click();
  await expect(p.getByText('5 of 6')).toBeVisible();
  await p.getByRole('button',{name:'Actions for edge-s01',exact:true}).click();
  await p.getByRole('menuitem',{name:'Assign to me'}).click();
  await expect(p.getByRole('row').filter({hasText:'edge-s01'}).getByRole('cell',{name:'Alex',exact:true})).toBeVisible();
  await p.getByRole('button',{name:'Actions for edge-s01',exact:true}).click();
  await p.getByRole('menuitem',{name:'Status history'}).click();
  dialog=p.getByRole('dialog',{name:'Status history'});
  await expect(dialog.getByText('Change ticket: CHG-321')).toBeVisible();
  await expect(dialog.getByText(/revision 1/).first()).toBeVisible();
  await dialog.getByRole('button',{name:'Close',exact:true}).press('Space');
  await expect(dialog).toHaveCount(0);
  await p.getByRole('button',{name:'Columns',exact:true}).click();
  const selectColumns=p.getByRole('checkbox',{name:'Select all columns',exact:true});
  await expect(selectColumns).toHaveJSProperty('indeterminate',true);
  await selectColumns.press('Space');
  await expect(selectColumns).toBeChecked();
  await expect(p.getByRole('checkbox',{name:'Evidence source',exact:true})).toBeChecked();
  await selectColumns.press('Space');
  await expect(p.getByRole('checkbox',{name:'Evidence source',exact:true})).not.toBeChecked();
  await expect(p.getByRole('checkbox',{name:'Hostname',exact:true})).toBeChecked();
  await expect(p.getByRole('checkbox',{name:'Status',exact:true})).toBeChecked();
  await p.getByRole('button',{name:'Use default columns',exact:true}).click();
  await p.getByRole('checkbox',{name:'Evidence source',exact:true}).press('Space');
  await p.getByRole('button',{name:'Apply columns'}).click();
  await expect(p.getByRole('columnheader',{name:'Evidence source'})).toBeVisible();
  await p.getByRole('searchbox',{name:'Search devices and customers'}).fill('Northline');
  await expect(p.getByRole('row').filter({hasText:'edge-s01'})).toHaveCount(0);
  await expect(p.getByText('5 of 6')).toBeVisible();
  await p.getByRole('button',{name:'Export',exact:true}).click();
  dialog=p.getByRole('dialog',{name:'Export findings'});
  const [download]=await Promise.all([p.waitForEvent('download'),dialog.getByRole('button',{name:'Export shown results'}).click()]);
  const csv=await fs.readFile(await download.path(),'utf8');
  if(!csv.includes('Northline Health')||csv.includes('Sundby')||csv.includes('Ridgeway')||csv.includes('Status note'))throw Error(csv);
  await p.reload();
  await expect(p.getByRole('columnheader',{name:'Evidence source'})).toBeVisible();
  await expect(p.getByRole('searchbox',{name:'Search devices and customers'})).toHaveValue('Northline');
  await expect(p.getByText('5 of 6')).toBeVisible();
  await pick(p,'Team','Network & Security West');
  await expect(p.getByText('0 of 1')).toBeVisible();
  await expect(p.getByRole('row').filter({hasText:'edge-w01'})).toBeVisible();
  await expect(p.getByRole('row').filter({hasText:'edge-n01'})).toHaveCount(0);
  for(const width of [1056,1055,390,320]){
   await p.setViewportSize({width,height:900});
   await expect(p.getByRole('button',{name:'Export',exact:true})).toBeVisible();
   const overflow=await p.evaluate(()=>document.documentElement.scrollWidth>innerWidth);
   if(overflow)throw Error('Page overflow at '+width);
  }
  const peer=await browser.newPage();
  await peer.goto(base+detail);
  await pick(peer,'Team','Network & Security East');
  await expect(peer.getByText('3 of 6')).toBeVisible();
  await expect(peer.getByRole('columnheader',{name:'Evidence source'})).toHaveCount(0);
  // Dismissing an advisory cannot silently close work or affect a different team.
  await p.setViewportSize({width:1440,height:1000});
  await pick(p,'Team','Network & Security East');
  await p.getByRole('link',{name:'Back to Advisories'}).click();
  await p.getByRole('row').filter({hasText:'Management interface access'}).getByRole('button',{name:'Summary for Management interface access'}).click();
  await expect(p.getByRole('button',{name:'Dismiss for this team'})).toBeDisabled();
  await p.getByRole('link',{name:'Open device findings: Management interface access',exact:true}).click();
  await pick(p,'Status for edge-n01','No action');
  dialog=p.getByRole('dialog',{name:'Change status'});
  await dialog.getByLabel('Why is no action needed?').fill('Synthetic fixture: decommissioned.');
  await dialog.getByRole('button',{name:'Save',exact:true}).click();
  await p.getByRole('link',{name:'Back to Advisories'}).click();
  await pick(p,'View','All advisories');
  await p.getByRole('row').filter({hasText:'Management interface access'}).getByRole('button',{name:'Summary for Management interface access'}).click();
  await p.getByRole('button',{name:'Dismiss for this team',exact:true}).click();
  dialog=p.getByRole('dialog',{name:'Dismiss for this team'});
  await dialog.getByLabel('Reason',{exact:true}).fill('East has finished its review.');
  await dialog.getByRole('button',{name:'Dismiss advisory',exact:true}).click();
  await expect(p.getByRole('row',{name:/Summary for Management interface access/})).toContainText('Dismissed');
  await pick(p,'Team','Network & Security West');
  await expect(p.getByRole('row',{name:/Summary for Management interface access/})).toContainText('1 affected');
  // Menus rendered outside the scroll region must retain the application's layers.
  for(const [profile,settings] of [['desktop',{viewport:{width:1440,height:1000}}],['Android',devices['Pixel 7']]]){
   const menuPage=await browser.newPage(settings);
   await menuPage.goto(base+detail);
   const actions=menuPage.getByRole('button',{name:'Actions for edge-n02',exact:true});
   const menu=menuPage.getByRole('menu',{name:'Actions for edge-n02',exact:true});
   async function menuBackground(theme){
    if(profile==='Android')await actions.tap();else await actions.click();
    await expect(menu).toBeVisible();
    const result=await menu.evaluate(el=>{
     const root=el.closest('[data-floating-menu-container]');
     if(!root)return {theme:null,bg:getComputedStyle(el).backgroundColor};
     const probe=document.createElement('span');
     probe.style.backgroundColor='var(--cds-layer)';
     root.append(probe);
     const expected=getComputedStyle(probe).backgroundColor;
     probe.remove();
     return {theme:root.classList.contains('dark')?'dark':'light',bg:getComputedStyle(el).backgroundColor,expected};
    });
    if(result.theme!==theme||result.bg!==result.expected)throw Error(profile+' '+JSON.stringify(result));
    const option=menu.getByRole('menuitem',{name:'Record firmware',exact:true});
    await expect(option).toBeVisible();
    const fits=await option.evaluate(el=>el.scrollWidth<=el.clientWidth+1);
    if(!fits)throw Error(profile+' truncates firmware action');
    await menuPage.keyboard.press('Escape');
    await expect(menu).toBeHidden();
    return result.bg;
   }
   const dark=await menuBackground('dark');
   await menuPage.getByRole('button',{name:'Light mode',exact:true}).click();
   const light=await menuBackground('light');
   if(dark===light)throw Error(profile+' did not change menu theme');
   await menuPage.getByRole('button',{name:'Dark mode',exact:true}).click();
   for(const width of (profile==='Android'?[390,320]:[1440])){
    await menuPage.setViewportSize({width,height:900});
    await pick(menuPage,'Status for edge-n02','Fixed');
    const form=menuPage.getByRole('dialog',{name:'Change status'});
    await expect(form.getByLabel('Installed firmware version')).toBeVisible();
    await expect(form.getByLabel('Change ticket (optional)')).toBeVisible();
    await expect(form.getByRole('button',{name:'Save',exact:true})).toBeVisible();
    const box=await form.boundingBox();
    if(!box||box.x<0||box.x+box.width>width+1)throw Error('Decision form is clipped at '+width);
    if(process.env.DIALOG_SCREENSHOT)await menuPage.screenshot({path:process.env.DIALOG_SCREENSHOT+'-'+width+'.png'});
    await form.getByRole('button',{name:'Cancel',exact:true}).click();
   }
  await menuPage.close();
  }
  const touch=await browser.newPage(devices['Pixel 7']);
  await touch.goto(base+'#/work/scenarios');
  const touchRow=touch.getByRole('row',{name:/Summary for Management interface access/});
  await touchRow.getByText('Management interface access',{exact:true}).tap();
  await expect(touch.getByRole('button',{name:'Summary for Management interface access'})).toHaveAttribute('aria-expanded','true');
  await touchRow.getByText('Management interface access',{exact:true}).tap();
  await expect(touch.getByRole('button',{name:'Summary for Management interface access'})).toHaveAttribute('aria-expanded','false');
  const touchOpen=touchRow.getByRole('link',{name:'Open device findings: Management interface access',exact:true});
  await touchOpen.tap();
  await expect(touch.getByRole('heading',{name:'Management interface access'})).toBeVisible();
  await touch.close();
  // A workaround closes the work without falsifying software applicability.
  await p.goto(base+'#/work/scenarios/advisory/DEMO-201');
  await pick(p,'Team','All teams');
  await pick(p,'Status for asa-s01','Mitigated');
  dialog=p.getByRole('dialog',{name:'Change status'});
  await expect(dialog.getByRole('button',{name:'Save',exact:true})).toBeDisabled();
  await dialog.getByLabel('What did you change?').fill('Disabled the affected lab feature.');
  await dialog.getByRole('button',{name:'Save',exact:true}).click();
  const mitigated=p.getByRole('row').filter({hasText:'asa-s01'});
  await expect(mitigated.getByRole('combobox',{name:'Status for asa-s01'})).toHaveAttribute('title','Mitigated');
  await expect(mitigated.getByRole('cell',{name:'Needs verification',exact:true})).toBeVisible();
  await p.goto(base+'#/system');
  const delivery=p.getByRole('row').filter({hasText:'edge-n01'});
  await delivery.getByText('Failed',{exact:true}).click();
  await expect(p.getByText('DestinationTimeout',{exact:true})).toBeVisible();
  if(errors.length)throw Error(errors.join('\n'));
  console.log('Megatable passed: advisory entry / evidence / batch and tenant scope / outcome / history / export / browser preferences / reflow.');
 } finally {await browser.close();}
})().catch(err=>{console.error(err);process.exit(1)});
