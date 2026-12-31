import {expect,test} from '@playwright/test';
import {advisoryTitle} from '../../advisory-titles.mjs';

const original='Cisco Secure Firewall Adaptive Security Appliance Software and Secure Firewall Threat Defense Software VPN Web Server Remote Code Execution Vulnerability';
const short='Cisco ASA and FTD VPN Web Server Remote Code Execution';
const ise='Cisco Identity Services Engine (ISE) Authentication Bypass Vulnerability';
const iseShort='Cisco ISE Authentication Bypass';
const ftd='Cisco Firepower Threat Defense Software Denial of Service Vulnerability';
const rows=[
 {vendor:'cisco',advisory_id:'cisco-sa-asaftd-title-example',title:original,advisory_severity:'CRITICAL',cves:['CVE-2099-1111']},
 {vendor:'cisco',advisory_id:'cisco-sa-ise-title-example',title:ise,advisory_severity:'HIGH',cves:['CVE-2099-1112']},
 {vendor:'fortinet',advisory_id:'FG-IR-29-111',title:'FortiOS Authentication Bypass Vulnerability',advisory_severity:'HIGH',cves:['CVE-2099-1113']},
];
test('abbreviations preserve product scope, title meaning, and the original source',()=>{
 expect(advisoryTitle({vendor:'Cisco',title:original,product:'Unknown'})).toBe(short);
 expect(advisoryTitle({vendor:'Cisco',title:ise})).toBe(iseShort);
 expect(advisoryTitle({vendor:'cisco',title:ftd})).toBe('Cisco FTD Denial of Service');
 expect(advisoryTitle({vendor:'Fortinet',title:original})).toBe(original);
 expect(advisoryTitle({vendor:'Cisco',title:'Cisco Identity Services Engine and Cisco Secure Firewall Threat Defense Software Authentication Bypass Vulnerability'})).toBe('Cisco ISE and FTD Authentication Bypass');
});
for(const width of [1512,844,390,320])test('short Cisco titles across advisory views at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:width===844?390:900});
 await page.route(/\/(?:auth|api)\//,route=>{
  const u=new URL(route.request().url()),items=items=>route.fulfill({json:{items,has_more:false,total:items.length}});
  switch(u.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true}});
   case '/api/msp/workspaces':return items([{id:'lab'}]);
   case '/api/advisories':return items(rows);
   case '/api/msp/advisory-status':return items(rows.map(r=>({vendor:r.vendor,advisory_id:r.advisory_id,open_decisions:1,completed_assets:0})));
   case '/api/my-work':return route.fulfill({json:{total:1,needs_review:1,items:[{vendor:'cisco',vendor_advisory_id:rows[0].advisory_id,advisory_title:original,tenant_id:'lab',asset_id:'lab-device',hostname:'lab-device',workflow_state:'INVESTIGATING'}]}});
   default:return items([]);
  }
 });
 await page.goto('/#/advisories');
 const table=page.getByRole('table',{name:'Advisories',exact:true});
 await expect(table.getByText(short,{exact:true})).toHaveAttribute('title',original);
 await expect(table.getByText(iseShort,{exact:true})).toBeVisible();
 await expect(table.getByText(rows[2].title,{exact:true})).toBeVisible();
 await page.screenshot({path:info.outputPath('advisories.png'),animations:'disabled'});
 const search=page.getByRole('searchbox',{name:'Search advisories'});
 await search.fill(original);await expect(table.getByText(short,{exact:true})).toBeVisible();
 await search.fill('ASA and FTD');await expect(table.getByText(short,{exact:true})).toBeVisible();
 await page.goto('/#/');
 const priority=page.getByRole('table',{name:'Priority advisories'});
 await expect(priority.getByText(short,{exact:true})).toHaveAttribute('title',original);
 await page.screenshot({path:info.outputPath('overview.png'),animations:'disabled'});
 await page.goto('/#/advisories/'+encodeURIComponent('cisco:'+rows[0].advisory_id));
 await expect(page.getByRole('heading',{name:short,exact:true})).toBeVisible();
 await page.screenshot({path:info.outputPath('detail.png'),animations:'disabled'});
 await page.getByRole('tab',{name:'Vendor advisory',exact:true}).press('Enter');
 const dialog=page.getByRole('tabpanel',{name:'Vendor advisory',exact:true});
 await dialog.getByRole('button',{name:'CVSS and identifiers'}).press('Enter');
 await expect(dialog.getByText(original,{exact:true})).toBeVisible();
 await page.screenshot({path:info.outputPath('original-title.png'),animations:'disabled'});
 await page.keyboard.press('Escape');
 await page.goto('/#/my-work');
 const link=page.getByRole('link',{name:short,exact:true});
 await expect(link).toHaveAttribute('title',original);
 expect(await link.evaluate(el=>{
  const r=document.createRange(),cell=el.closest('td,th').getBoundingClientRect();r.selectNodeContents(el);
  return [...r.getClientRects()].every(b=>b.right<=cell.right+1&&b.right<=innerWidth+1);
 })).toBe(true);
 await page.screenshot({path:info.outputPath('my-work.png'),animations:'disabled'});
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
});
