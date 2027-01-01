import {expect,test} from '@playwright/test';

for(const [width,light] of [[1512,false],[1512,true],[390,false],[390,true],[320,true]])test(`maintenance download ${width} ${light?'light':'dark'}`,async({page},info)=>{
 await page.setViewportSize({width,height:960});
 let requested=false;
 await page.route(/\/(?:api|auth)\//,route=>{
  const path=new URL(route.request().url()).pathname;
  if(path==='/auth/session')return route.fulfill({json:{authenticated:true,auth_mode:'local',can_manage_accounts:true}});
  if(path==='/api/settings/maintenance/online/job/download'){
   expect(route.request().method()).toBe('POST');
   return route.fulfill({contentType:'application/octet-stream',body:'synthetic'});
  }
  if(path==='/api/settings/maintenance/online'){
   if(route.request().method()==='POST'){
    expect(route.request().postDataJSON().mode).toBe('full');requested=true;
    return route.fulfill({status:202,json:{status:'running',job:'job',mode:'full'}});
   }
   return route.fulfill({json:requested?{status:'ready',job:'job',mode:'full'}:{status:'idle'}});
  }
  return route.fulfill({json:{items:[],total:0,has_more:false}});
 });
 await page.goto('/#/settings');
 if(light)await page.getByRole('button',{name:'Light mode',exact:true}).click();
 const link=page.getByRole('link',{name:'Maintenance',exact:true});
 if(width===1512)await link.press('Enter');else await link.click();
 await expect(page.getByRole('heading',{name:'Maintenance',exact:true})).toBeVisible();
 const docsGuide=page.getByRole('link',{name:'Backup and recovery guide',exact:true});
 await expect(docsGuide).toHaveAccessibleDescription('Opens in a new tab');
 await expect(docsGuide).toHaveAttribute('target','_blank');
 await expect(docsGuide).toHaveAttribute('href','https://github.com/Nilleftw/beacon/blob/main/docs/OPERATIONS.md#online-application-backup');
 await expect(docsGuide.locator('svg')).toHaveCount(1);
 if(width===1512&&!light){
  await page.context().route('https://github.com/Nilleftw/beacon/blob/main/docs/OPERATIONS.md',route=>route.fulfill({body:'Synthetic documentation target'}));
  await docsGuide.focus();await expect(docsGuide).toBeFocused();
  const [popup]=await Promise.all([page.context().waitForEvent('page'),docsGuide.press('Enter')]);
  await popup.waitForLoadState();expect(popup.url()).toBe('https://github.com/Nilleftw/beacon/blob/main/docs/OPERATIONS.md#online-application-backup');await popup.close();
  await expect(page).toHaveURL(/#\/settings\//);
 }

 await expect(page.getByText('No backup in progress', {exact:false})).toBeVisible();
 await expect(page.getByText('Deployment-managed TLS certificate/key, API tokens, external secrets, Docker and host settings, and source caches.',{exact:true})).toBeVisible();
 await expect(page.getByText(/stored local TLS certificate\/key/)).toBeVisible();
 await expect(page.getByText(/Review integration credentials and delivery settings before going online/)).toBeVisible();
 await expect(page.getByText(/issue new API tokens/i)).toHaveCount(0);
 await expect(page.getByText('Back up Beacon while people continue working.',{exact:true})).toHaveCount(0);
 await page.screenshot({path:info.outputPath('maintenance.png'),animations:'disabled'});
 await page.getByRole('button',{name:'Create backup',exact:true}).click();
 const dialog=page.getByRole('dialog',{name:'Create backup'});
 await expect(dialog).toBeVisible();
 await dialog.getByLabel('Backup passphrase',{exact:true}).fill('only-for-this-test');
 await dialog.getByLabel('Confirm passphrase',{exact:true}).fill('only-for-this-test');
 await dialog.getByRole('button',{name:'Start backup',exact:true}).press('Enter');
 await expect(page.getByText('Ready for one download.',{exact:false})).toBeVisible();
 const downloaded=page.waitForEvent('download');
 await page.getByRole('button',{name:'Download full Beacon backup'}).click();
 expect((await downloaded).suggestedFilename()).toBe('beacon-full.backup');
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('maintenance-pending.png'),animations:'disabled'});
});

test('viewer cannot access maintenance route or request',async({page})=>{
 await page.route(/\/(?:api|auth)\//,route=>{
  const path=new URL(route.request().url()).pathname;
  if(path==='/auth/session')return route.fulfill({json:{authenticated:true,auth_mode:'local',can_manage_accounts:false}});
  expect(path).not.toContain('/api/settings/maintenance');
  return route.fulfill({json:{items:[],total:0,has_more:false}});
 });
 await page.goto('/#/settings/maintenance');
 await expect(page.getByText('Only Operators can view maintenance information.')).toBeVisible();
 await expect(page.getByRole('button',{name:'Create backup',exact:true})).toHaveCount(0);
});
