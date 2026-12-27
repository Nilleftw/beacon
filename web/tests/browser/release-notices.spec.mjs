import {expect,test} from '@playwright/test';

const base={configured:true,can_configure:true,enabled:true,phase:'available',running_version:'0.1.2',latest_version:'0.1.3',
 last_checked_at:'2026-12-27T09:00:00Z',available_notice:'0.1.3',installed_notice:null,release_kind:'patch',release_summary:[],interactive_demo:false};
async function fixture(page,baseURL,{operator=true,override={}}={}){
 const origin=new URL(baseURL).origin;
 let state={...base,...override},reads=0,fail=false;
 const writes=[],external=[];
 const items=rows=>({items:rows,has_more:false,total:rows.length});
 await page.route('**/*',route=>{
  const request=route.request(),url=new URL(request.url()),method=request.method();
  if(url.origin!==origin){external.push(url.href);return route.abort();}
  if(url.pathname==='/auth/session')return route.fulfill({json:{authenticated:true,auth_mode:'local',username:operator?'synthetic-operator':'synthetic-reader',can_manage_accounts:operator}});
  if(url.pathname==='/api/release-notices'||url.pathname==='/api/release-notices/dismiss'){
   if(method==='GET'){reads++;return route.fulfill({json:state});}
   const body=request.postDataJSON();writes.push({method,path:url.pathname,body});
   if(fail)return route.fulfill({status:503,json:{error:{code:'RELEASE_NOTICES_UNAVAILABLE'}}});
   if(method==='PUT')state={...state,enabled:body.enabled,phase:body.enabled?'available':'disabled',available_notice:body.enabled?state.available_notice:null};
   if(method==='POST')state={...state,[body.kind+'_notice']:null};
   return route.fulfill({json:state});
  }
  if(url.pathname==='/api/context')return route.fulfill({json:{source_health_by_vendor:{},running_build_revision:'a'.repeat(40)}});
  if(url.pathname==='/api/msp/workspaces')return route.fulfill({json:items([{id:'synthetic',name:'Synthetic customer'}])});
  if(/^\/(api|auth)\//.test(url.pathname))return route.fulfill({json:items([])});
  return route.continue();
 });
 return {writes,external,reads:()=>reads,setFailure:value=>fail=value};
}

for(const width of [1512,390,320])test('Available release, dismiss, retained system status and disable at '+width,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:width===1512?950:844});
 const api=await fixture(page,baseURL);
 await page.goto('/#/');
 const banner=page.getByRole('status').filter({hasText:'Beacon v0.1.3 is available'});
 await expect(banner).toBeVisible();
 await expect(banner.getByRole('button',{name:'How to update',exact:true})).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('available-dark.png'),fullPage:true,animations:'disabled'});
 const close=banner.getByRole('button',{name:'Dismiss available update',exact:true});
 api.setFailure(true);await close.press('Enter');
 await expect(page.getByText('Could not save release notice settings. Try again.')).toBeVisible();
 await expect(banner).toBeVisible();
 api.setFailure(false);await close.click();await expect(banner).toHaveCount(0);
 expect(api.writes.at(-1)).toEqual({method:'POST',path:'/api/release-notices/dismiss',body:{kind:'available',version:'0.1.3'}});
 await page.reload();await expect(page.getByRole('heading',{name:'Overview',exact:true})).toBeVisible();await expect(banner).toHaveCount(0);
 await page.goto('/#/system');
 // The Tile has the heading and link labels, even if a browser treats it as an ordinary div.
 const update=page.getByRole('region',{name:'Beacon updates',exact:true});
 await expect(update.getByText('v0.1.3',{exact:true})).toBeVisible();
 await expect(update.getByRole('link',{name:'How to update',exact:true})).toHaveAttribute('href','https://github.com/Nilleftw/beacon/blob/main/docs/RELEASING.md#existing-installations');
 await expect(update.getByRole('link',{name:'Latest verified release notes'})).toHaveAttribute('href','https://github.com/Nilleftw/beacon/releases/tag/v0.1.3');
 await page.screenshot({path:info.outputPath('system-dark.png'),fullPage:true,animations:'disabled'});
 const toggle=page.getByRole('switch',{name:'Check for new releases',exact:true});
 await toggle.press('Space');await expect(toggle).not.toBeChecked();
 expect(api.writes.at(-1)).toEqual({method:'PUT',path:'/api/release-notices',body:{enabled:false}});
 await page.reload();await expect(update.getByText('v0.1.3',{exact:true})).toBeVisible();await expect(toggle).not.toBeChecked();
 await page.getByRole('button',{name:'Light mode',exact:true}).click();
 await page.screenshot({path:info.outputPath('system-light.png'),fullPage:true,animations:'disabled'});
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 expect(api.external).toEqual([]);
});

for(const width of [1512,390])test('Patch uses banner; explicit feature release uses dialog at '+width,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:width===1512?950:844});
 const api=await fixture(page,baseURL,{override:{running_version:'0.1.3',latest_version:'0.1.3',available_notice:null,installed_notice:'0.1.3',phase:'current',release_kind:'feature',release_summary:['Synthetic new feature with a long description that must wrap without obscuring other controls at narrow mobile widths.']}});
 await page.goto('/#/');
 const dialog=page.getByRole('dialog',{name:'Beacon updated to v0.1.3'});
 await expect(dialog).toBeVisible();await expect(dialog.getByText(/Synthetic new feature with a long description/)).toBeVisible();
 await expect(dialog.getByRole('link',{name:'Release notes'})).toHaveAttribute('href','https://github.com/Nilleftw/beacon/releases/tag/v0.1.3');
 await page.screenshot({path:info.outputPath('feature-dialog.png'),fullPage:true,animations:'disabled'});
 await dialog.getByRole('button',{name:'Got it'}).press('Enter');await expect(dialog).toHaveCount(0);
 await page.reload();await expect(page.getByRole('heading',{name:'Overview',exact:true})).toBeVisible();await expect(dialog).toHaveCount(0);
 expect(api.writes.at(-1).body).toEqual({kind:'installed',version:'0.1.3'});
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
});

test('Patch and deployment-disabled local update still show one lightweight banner',async({page,baseURL})=>{
 const api=await fixture(page,baseURL,{override:{enabled:false,can_configure:false,phase:'deployment_disabled',available_notice:null,installed_notice:'0.1.3',running_version:'0.1.3'}});
 await page.goto('/#/');
 const notice=page.getByRole('status').filter({hasText:'Beacon updated to v0.1.3'});
 await expect(notice).toBeVisible();
 await expect(page.getByRole('dialog',{name:'Beacon updated to v0.1.3'})).toHaveCount(0);
 await notice.getByRole('button',{name:'Dismiss update confirmation'}).click();await expect(notice).toHaveCount(0);
 await page.goto('/#/system');await expect(page.getByRole('switch',{name:'Check for new releases',exact:true})).toBeDisabled();
 expect(api.writes.at(-1).body).toEqual({kind:'installed',version:'0.1.3'});
});

test('Viewer cannot receive notices and never requests the Operator endpoint',async({page,baseURL})=>{
 const api=await fixture(page,baseURL,{operator:false});
 await page.goto('/#/');await expect(page.getByRole('heading',{name:'Overview',exact:true})).toBeVisible();
 await expect(page.getByText('Beacon v0.1.3 is available')).toHaveCount(0);
 await page.goto('/#/system');await expect(page.getByRole('heading',{name:'System status',exact:true})).toBeVisible();
 await expect(page.getByRole('heading',{name:'Beacon updates',exact:true})).toHaveCount(0);
 expect(api.reads()).toBe(0);
});
