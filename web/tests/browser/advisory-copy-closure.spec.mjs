import {targetGeometry} from './standalone-target.mjs';
import {expect,test} from '@playwright/test';

const unknown='FG-IR-99-900',partial='FG-IR-99-901',actual='FG-IR-99-902',failed='FG-IR-99-903';
const cases=[unknown,partial,actual,failed].map((id,i)=>({vendor:'fortinet',advisory_id:id,content_sha256:String(i+1).repeat(64),
 title:i===1?'Synthetic remote code execution advisory':'Synthetic source advisory '+id,
 vendor_summary:'Synthetic source summary',affected_products:['FortiOS'],cves:['CVE-2099-99001'],advisory_severity:'HIGH',published_date:'2026-03-01'}));
const brief='Type, authentication and impact not specified in the source.';
async function fixture(page,baseURL){
 let release;const delay=new Promise(r=>release=r);const origin=new URL(baseURL).origin;
 await page.route(/\/(?:auth|api)\//,async route=>{
  const u=new URL(route.request().url()),items=x=>route.fulfill({json:{items:x,has_more:false,total:x.length}});
  if(u.origin!==origin||route.request().method()!=='GET')return route.abort();
  switch(u.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true}});
   case '/api/advisories':return items(cases);
   case '/api/msp/workspaces':return items([{id:'synthetic',name:'Synthetic customer',can_record:false}]);
   case '/api/msp/advisory-status':return items(cases.map(a=>({vendor:a.vendor,advisory_id:a.advisory_id,open_decisions:0,completed_decisions:0,verified_fixed_assets:0})));
   default:
    if(u.pathname.includes('/revisions/')){
     if(u.pathname.includes(failed))return route.fulfill({status:404,json:{error:{code:'SYNTHETIC'}}});
     if(u.pathname.includes(unknown))await delay;
     return route.fulfill({json:{source_format:'CVRF',advisory_facts:u.pathname.includes(actual)?{impacts:['An authenticated attacker may cause a denial of service']}:{}}});
    }
    return items([]);
  }
 });return release;
}
for(const [width,light] of [[1512,false],[1065,false],[390,true],[320,true]])test('advisory source facts are summarized only when resolved '+width,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:900});const release=await fixture(page,baseURL),errors=[];page.on('pageerror',e=>errors.push(String(e)));
 try{
  await page.goto('/#/advisories');await expect(page.getByRole('heading',{name:'Advisories',exact:true})).toBeVisible();
  await expect(page.getByText('Track security advisories and the work they require.',{exact:true})).toHaveCount(0);
  if(light)await page.getByRole('button',{name:'Light mode',exact:true}).click();
  await page.getByRole('tab',{name:'All',exact:true}).click();await expect(page.getByRole('table',{name:'Advisories',exact:true})).toContainText('Synthetic source advisory '+unknown);
  await page.screenshot({path:info.outputPath('advisory-list.png')});
  const visit=async id=>{await page.goto('/#/advisories/'+encodeURIComponent('fortinet:'+id));await expect(page.getByRole('heading',{name:cases.find(a=>a.advisory_id===id).title,exact:true})).toBeVisible();await page.getByRole('tab',{name:'Vendor advisory',exact:true}).click();return page.getByRole('tabpanel',{name:'Vendor advisory'});};
  const sourceFacts=panel=>panel.locator('.advisory-source-facts dd');
  const panel=await visit(unknown);await expect(sourceFacts(panel)).toHaveText(['Not specified','Not specified','Not specified']);await expect(panel.getByText(brief,{exact:true})).toHaveCount(0);
  await page.screenshot({path:info.outputPath('source-pending.png')});release();
  await expect(panel.getByText(brief,{exact:true})).toBeVisible();await expect(sourceFacts(panel)).toHaveCount(0);
  const back=page.getByRole('link',{name:/^Back(?: to (?:Advisories|Overview))?$/});const backGeometry=await targetGeometry(back);expect(backGeometry.pass).toBe(true);
  await page.screenshot({path:info.outputPath('source-absent.png')});
  await expect(panel.getByText('Check the source advisory for version information.',{exact:true})).toBeVisible();
  await panel.getByRole('button',{name:'CVSS and identifiers'}).press('Enter');
  for(const name of [unknown,'CISA Known Exploited Vulnerabilities catalog']){
   const link=page.getByRole('link',{name,exact:true});const g=await targetGeometry(link);expect(g.pass).toBe(true);
  }
  await page.screenshot({path:info.outputPath('source-details.png')});
  const p=await visit(partial);await expect(sourceFacts(p)).toHaveText(['Remote code execution','Not specified','Not specified']);await expect(p.getByText(brief,{exact:true})).toHaveCount(0);
  const a=await visit(actual);await expect(sourceFacts(a)).toHaveText(['Denial of service','Required','An authenticated attacker may cause a denial of service']);await expect(a.getByText(brief,{exact:true})).toHaveCount(0);
  await page.screenshot({path:info.outputPath('source-actual.png')});
  const f=await visit(failed);await expect(f.getByText('Guidance could not be loaded. Check the source advisory.',{exact:true})).toBeVisible();await expect(sourceFacts(f)).toHaveText(['Not specified','Not specified','Not specified']);await expect(f.getByText(brief,{exact:true})).toHaveCount(0);
  await page.screenshot({path:info.outputPath('source-failed.png')});
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);expect(errors).toEqual([]);
 }finally{release();}
});
