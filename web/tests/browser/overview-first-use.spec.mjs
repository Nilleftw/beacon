import {expect,test} from '@playwright/test';

async function fixture(page,baseURL,{devices=0,advisories=1,team=null,canImport=false,failedCoverage=false}={}){
 const origin=new URL(baseURL).origin;
 const writes=[];
 let capabilitiesReads=0;
 if(team!==null)await page.addInitScript(team=>localStorage.setItem('fortiwatch-workspace-team-v2',JSON.stringify(team)),team);
 await page.route('**/*',route=>{
  const request=route.request(),url=new URL(request.url());
  if(url.origin!==origin)return route.abort();
  if(request.method()!=='GET'){writes.push(request.method());return route.abort();}
  const send=json=>route.fulfill({json});
  const list=items=>send({items,has_more:false,total:items.length});
  switch(url.pathname){
   case '/auth/session':return send({authenticated:true,username:'operator.fixture',account_label:'Synthetic Operator with a particularly long name'});
   case '/api/context':return send({tenant_id:'lab',name:'Synthetic customer'});
   case '/api/msp/workspaces':return list([{id:'lab',name:'Synthetic customer'}]);
   case '/api/teams':return list(['East','An unusually long synthetic team name for desktop layout']);
   case '/api/assets/import/capabilities':
    capabilitiesReads++;
    return send({single_customer:canImport,directory:false});
   case '/api/assets':
    if(failedCoverage)return route.fulfill({status:503,json:{}});
    return list(Array.from({length:devices},(_,n)=>({id:String(n),hostname:'edge-'+n,version:'7.4.13',vendor:'fortinet',product:'fortios'})));
   case '/api/advisories':return list(advisories?[{vendor:'fortinet',advisory_id:'FG-SYNTHETIC',title:'Synthetic advisory',advisory_severity:'HIGH'}]:[]);
   default:return /^\/(?:api|auth)\//.test(url.pathname)?list([]):route.continue();
  }
 });
 return {writes,capabilitiesReads:()=>capabilitiesReads};
}

for(const width of [1512,1065,390,320])test('Overview setup and Help link at '+width,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:900});
 const f=await fixture(page,baseURL,{canImport:true});
 await page.goto('/#/');
 const importLink=page.getByRole('link',{name:'Import devices',exact:true});
 await expect(importLink).toBeVisible();
 await expect(page.getByText('No active devices in inventory. Add devices to start assessing advisories.')).toBeVisible();
 await page.evaluate(()=>document.fonts.ready);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('overview-empty.png'),animations:'disabled'});
 if(width>=1056){
  const label=page.getByText('All teams',{exact:true}).filter({visible:true}).first();
  await expect(label).toHaveAttribute('title','Team: All teams');
  const labelBounds=await label.boundingBox();
  const helpBounds=await page.getByRole('link',{name:'Help',exact:true}).boundingBox();
  expect(labelBounds.width).toBeGreaterThan(0);
  expect(labelBounds.x+labelBounds.width).toBeLessThan(helpBounds.x);
 }
 if(width<1056)await page.getByRole('button',{name:'Open navigation'}).click();
 const help=page.getByRole('link',{name:'Help',exact:true});
 if(width>=1056){await help.hover();await expect(page.getByRole('tooltip',{name:'Help',exact:true})).toBeVisible();await help.press('Enter');}
 else await help.click();
 await expect(page.getByRole('heading',{name:'Quick guide for technicians'})).toBeVisible();
 if(width>=1056){await expect(help).toHaveAttribute('aria-current','page');await expect(page.locator('#main-content')).toBeFocused();}
 await page.screenshot({path:info.outputPath('help.png'),animations:'disabled'});
 await page.getByRole('link',{name:'Overview',exact:true}).filter({visible:true}).last().click();
 await importLink.press('Enter');
 await expect(page.getByRole('heading',{name:'Import devices',exact:true})).toBeVisible();
 expect(f.writes).toEqual([]);
});

for(const [name,settings,message,checkCapabilities] of [
 ['viewer',{},'No active devices in inventory.',true],
 ['scoped empty',{team:'East',canImport:true},'No active devices in this team scope.',false],
 ['no catalog',{devices:1,advisories:0},'No advisories are available yet.',false],
 ['historical assessments unavailable',{devices:3},'This does not confirm that all devices have been assessed.',false],
 ['coverage failed',{failedCoverage:true},'Device coverage is unavailable.',false],
])test(name+' never offers import or implies complete assessment',async({page,baseURL},info)=>{
 const f=await fixture(page,baseURL,settings);
 await page.goto('/#/');
 await expect(page.getByText(message,{exact:false})).toBeVisible();
 if(checkCapabilities)await expect.poll(f.capabilitiesReads).toBe(1);
 else expect(f.capabilitiesReads()).toBe(0);
 await expect(page.getByRole('link',{name:'Import devices',exact:true})).toHaveCount(0);
 await page.screenshot({path:info.outputPath('overview.png'),animations:'disabled'});
});
