import {expect,test} from '@playwright/test';

const vector='CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:P/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:U';
const pan={vendor:'palo_alto',advisory_id:'CVE-2099-111111',title:'Synthetic gateway assessment',
 affected_products:['PAN-OS long product label'],advisory_severity:'MEDIUM',advisory_cvss_base_score:null,
 advisory_cvss_rating:{cvss_version:'4.0',kind:'CVSS-BT',severity:'MEDIUM',score:5.2,vector,source_pointer:'/containers/cna/metrics/0/cvssV4_0'}};
const unifi={vendor:'ubiquiti',advisory_id:'CVE-2099-111112',title:'Synthetic wireless assessment',
 affected_products:['UniFi Mobile Router'],advisory_severity:'HIGH',advisory_cvss_base_score:7.2,
 advisory_cvss_rating:{cvss_version:'3.1',kind:'CVSS-B',severity:'HIGH',score:7.2,vector:'CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H',source_pointer:'/containers/cna/metrics/0/cvssV3_1'}};
const cases=[pan,unifi,{vendor:'ubiquiti',advisory_id:'CVE-2099-111113',title:'Synthetic unscored record',
 affected_products:['UniFi OS'],advisory_severity:null,advisory_cvss_base_score:null}].map((item,i)=>({
 ...item,source_url:'https://www.cve.org/CVERecord?id='+item.advisory_id,cves:[item.advisory_id],
 published_date:'2026-12-01',content_sha256:String(i+1).repeat(64),vendor_summary:'Synthetic advisory.',
}));
for(const width of [1512,1065,390,320])test('archive severity and vendor names at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 await page.route(/\/(?:auth|api)\//,route=>{
  const {pathname}=new URL(route.request().url());
  if(pathname==='/auth/session')return route.fulfill({json:{authenticated:true}});
  if(pathname==='/api/advisories')return route.fulfill({json:{items:cases,has_more:false}});
  if(pathname.includes(cases[0].content_sha256))return route.fulfill({json:{...cases[0],affected_version_groups:[],cvelist_solutions:[]}});
  return route.fulfill({json:{items:[],has_more:false}});
 });
 await page.goto('/#/advisories');
 await expect(page.locator('html')).toHaveClass('cds--g100');
 await page.getByRole('tab',{name:'All',exact:true}).click();
 const table=page.getByRole('table',{name:'Advisories',exact:true});
 const panRow=table.getByRole('row').filter({hasText:pan.title});
 const unifiRow=table.getByRole('row').filter({hasText:unifi.title});
 await expect(panRow.locator('.severity-pill')).toContainText('5.2');
 await expect(panRow.locator('.severity-pill').getByTitle(/Vendor CVSS 4.0 CVSS-BT \(Base \+ Threat\): 5.2/)).toBeVisible();
 await expect(unifiRow.locator('.severity-pill')).toContainText('7.2');
 await expect(unifiRow.locator('.severity-pill').getByTitle(/Vendor CVSS 3.1 CVSS-B/)).toBeVisible();
 await expect(table.getByRole('row').filter({hasText:cases[2].title}).locator('.severity-pill')).toHaveText('Unscored');
 if(width>=1065){
  const vendor=panRow.locator('td[data-table-column="vendor"]');
  await expect(vendor).toHaveText('Palo Alto Networks');
  expect(await vendor.evaluate(el=>{
   const range=document.createRange(),cell=el.getBoundingClientRect();
   range.selectNodeContents(el);
   return [...range.getClientRects()].filter(r=>r.width>0).every(r=>r.right<=cell.right+1&&r.left>=cell.left-1);
  })).toBe(true);
 }
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('archive-advisories.png'),animations:'disabled'});
 await page.goto('/#/advisories/'+encodeURIComponent('palo_alto:'+pan.advisory_id));
 await expect(page.getByText('CVSS 4.0 Base + Threat',{exact:true})).toBeVisible();
 await expect(page.getByLabel('Severity',{exact:true}).locator('.severity-pill')).toContainText('5.2');
 await page.getByRole('button',{name:'Details',exact:true}).press('Enter');
 const dialog=page.getByRole('dialog',{name:'Vendor advisory details'});
 await expect(dialog.getByText('CVSS vector',{exact:true})).toBeVisible();
 await expect(dialog.getByText(vector,{exact:true})).toBeVisible();
 await page.screenshot({path:info.outputPath('archive-rating-details.png'),animations:'disabled'});
});
