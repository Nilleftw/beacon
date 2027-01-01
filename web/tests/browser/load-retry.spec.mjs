import {expect,test} from '@playwright/test';

const record={vendor:'fortinet',advisory_id:'SYNTHETIC-RETRY',title:'Synthetic advisory after reconnect',advisory_severity:'HIGH'};
async function fixture(page,mode,fail){
 const calls={advisories:0,teams:0};let failures=fail;
 await page.route(/\/(?:auth|api)\//,route=>{
  const {pathname}=new URL(route.request().url());
  const items=rows=>route.fulfill({json:{items:rows,has_more:false}});
  if(pathname==='/auth/session')return route.fulfill({json:{authenticated:true,auth_mode:mode,username:'synthetic.operator',account_label:'S. Operator'}});
  if(pathname==='/api/msp/workspaces')return items([{id:'lab',name:'Synthetic lab'}]);
  if(pathname==='/api/teams'||pathname==='/api/advisories'){
   const key=pathname==='/api/teams'?'teams':'advisories',count=++calls[key];
   if(failures==='temporary'&&count===1)return route.abort('failed');
   if(failures==='temporary'&&count===2||failures==='unavailable')return route.fulfill({status:503,json:{}});
   if(failures==='denied')return route.fulfill({status:403,json:{}});
   return items(key==='teams'?['Synthetic Network Team']:[record]);
  }
  return items([]);
 });
 return {calls,recover:()=>failures=null};
}
for(const mode of ['local','entra'])test('temporary failed reads recover without browser reload for '+mode,async({page},info)=>{
 await page.setViewportSize({width:1512,height:982});
 const {calls}=await fixture(page,mode,'temporary');
 await page.goto('/#/advisories');
 await expect(page.getByRole('heading',{name:'Advisories',exact:true})).toBeVisible();
 // The default Work remaining scope is empty for this unassessed fixture.
 // Its empty state keeps the scope selector available, but not a blank table.
 await page.getByRole('tab',{name:'All',exact:true}).click();
 await expect(page.getByRole('table',{name:'Advisories',exact:true})).toBeVisible();
 await expect(page.getByText(record.title,{exact:true})).toBeVisible();
 const team=page.getByRole('combobox',{name:'Team',exact:true});
 await expect(team).toBeEnabled();
 expect(calls).toEqual({advisories:3,teams:3});
 await expect(page.getByText('The request failed. Refresh and retry.')).toHaveCount(0);
 await page.screenshot({path:info.outputPath('recovered.png'),animations:'disabled'});
});
for(const width of [1512,390])test('persistent outage allows retry without reloading at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 const {calls,recover}=await fixture(page,'entra','unavailable');
 await page.goto('/#/advisories');
 const retry=page.getByRole('button',{name:'Retry',exact:true});
 await expect(retry).toBeVisible({timeout:8000});
 expect(calls.advisories).toBe(4);
 await page.screenshot({path:info.outputPath('retry.png'),animations:'disabled'});
 recover();
 await retry.press('Enter');
 // The default Work remaining scope is empty for this unassessed fixture.
 // Its empty state keeps the scope selector available, but not a blank table.
 await page.getByRole('tab',{name:'All',exact:true}).click();
 await expect(page.getByRole('table',{name:'Advisories',exact:true})).toBeVisible();
 await expect(page.getByText(record.title,{exact:true})).toBeVisible();
 expect(calls.advisories).toBe(5);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
});
test('permission denial is never automatically retried',async({page})=>{
 const {calls}=await fixture(page,'entra','denied');
 await page.goto('/#/advisories');
 await expect(page.getByText('Access denied or session expired. Reload to check your sign-in.')).toBeVisible();
 expect(calls.advisories).toBe(1);
 expect(calls.teams).toBe(1);
});
