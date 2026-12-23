import {expect,test} from '@playwright/test';

const asa='Cisco Secure Firewall Adaptive Security Appliance (ASA) Software';
const ftd='Cisco Secure Firewall Threat Defense (FTD) Software';
const ise='Cisco Identity Services Engine (ISE) Software';
const cases=[
 {title:'Synthetic critical gateway advisory',products:[asa,ftd,ise],severity:'CRITICAL',score:10,kev:true},
 {title:'Synthetic high gateway advisory',products:[ftd],severity:'HIGH',score:8.7,kev:null},
 {title:'Synthetic medium gateway advisory',products:[ise],severity:'MEDIUM',score:5.7,kev:false},
 {title:'Synthetic low gateway advisory',products:[asa],severity:'LOW',score:2.1,kev:false},
 {title:'Synthetic unscored gateway advisory',products:['Cisco product qualifier stays intact'],severity:'UNSCORED',kev:false},
].map((item,i)=>({
 vendor:'cisco',advisory_id:'cisco-synthetic-'+i,title:item.title,affected_products:item.products,
 advisory_severity:item.severity,advisory_cvss_base_score:item.score,cisa_kev:item.kev,
 cves:['CVE-2099-'+(131525+i),...(i===0?['CVE-2099-131530']:[])],published_date:'2026-03-01',
}));
const assessed=cases.map(({advisory_id,vendor})=>({advisory_id,vendor,unresolved_assets:2,open_decisions:2,completed_decisions:1,open_kev_cves:[]}));

async function fixture(page,baseURL){
 const origin=new URL(baseURL).origin;
 await page.route(/\/(?:auth|api)\//,route=>{
  const request=route.request(),u=new URL(request.url());
  if(u.origin!==origin||request.method()!=='GET')return route.abort();
  const items=items=>route.fulfill({json:{items,total:items.length,has_more:false}});
  switch(u.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true}});
   case '/api/advisories':return items(cases);
   case '/api/msp/workspaces':return items([{id:'lab',name:'Synthetic customer'}]);
   case '/api/msp/advisory-status':return items(assessed);
   default:return items([]);
  }
 });
}
async function cveFits(row,expected){
 const cve=row.locator('.advisory-cve-id');
 await expect(cve).toHaveText(expected);
 const fits=await cve.evaluate(element=>{
  const range=document.createRange(),cell=element.closest('td').getBoundingClientRect();
  range.selectNodeContents(element);
  const fragments=[...range.getClientRects()].filter(r=>r.width>0);
  return fragments.length===1&&fragments[0].left>=cell.left-1&&fragments[0].right<=cell.right+1;
 });
 expect(fits).toBe(true);
}
async function kevStates(row){
 await expect(row(0).locator('.advisory-kev-tag.cds--tag--cool-gray')).toBeVisible();
 const notListed=row(2).getByTitle('Not listed',{exact:true});
 await expect(notListed.locator('[aria-hidden="true"]')).toHaveText('—');
 await expect(notListed.locator('.cds--assistive-text')).toHaveText('Not listed');
 await expect(row(1).getByText('Unavailable',{exact:true})).toBeVisible();
}
for(const width of [1698,1440,390,320])test('advisory labels, filters and evidence fit at '+width,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:width>=1065?960:844});
 await fixture(page,baseURL);
 await page.goto('/#/advisories');
 await expect(page.locator('html')).toHaveClass('cds--g100');
 const desktop=width>=1065;
 const list=page.getByRole('table',{name:'Advisories',exact:true});
 const rowFor=table=>i=>table.getByRole('row').filter({hasText:cases[i].title});
 const row=rowFor(list);
 await expect(list.locator('tbody > tr')).toHaveCount(5);
 await expect(row(0).locator('.severity-pill.cds--tag--red')).toBeVisible();
 await expect(row(1).locator('.severity-pill-high')).toBeVisible();
 for(const i of [2,3])await expect(row(i).locator('.severity-pill.cds--tag--gray')).toBeVisible();
 if(desktop){
  await cveFits(row(0),cases[0].cves[0]);
  await expect(row(0).getByTitle(cases[0].cves.join(', '),{exact:true}).getByText('+1 more',{exact:true})).toBeVisible();
  await kevStates(row);
  await expect(row(0).locator('[data-table-column="product"] .megatable-product-preview')).toHaveText('Cisco ASA / FTD');
  await expect(row(0).locator('[data-table-column="product"]').getByTitle([asa,ftd,ise].join(', '),{exact:true})).toBeVisible();
  if(width===1698)expect(await row(0).locator('.megatable-product-preview').evaluate(el=>el.scrollWidth<=el.clientWidth)).toBe(true);
  await expect(row(4).locator('[data-table-column="product"]')).toHaveText(cases[4].affected_products[0]);
 }
 await page.screenshot({path:info.outputPath('advisories-dark.png'),animations:'disabled'});
 await row(0).getByRole('button',{name:'Summary for '+cases[0].advisory_id}).press('Enter');
 await expect(list.getByRole('region',{name:'Affected products'}).getByText(asa,{exact:true})).toBeVisible();
 await expect(list.getByRole('region',{name:'Affected products'}).getByText(ftd,{exact:true})).toBeVisible();
 await row(0).getByRole('button',{name:'Summary for '+cases[0].advisory_id}).press('Enter');
 await page.getByRole('button',{name:'Filter advisories',exact:true}).click();
 const panel=page.getByRole('complementary',{name:'Advisory filters'});
 const product=panel.getByRole('group',{name:'Product',exact:true});
 await product.getByRole('searchbox',{name:'Search products'}).fill('Cisco ASA');
 await expect(product.getByRole('checkbox',{name:asa,exact:true})).toBeVisible();
 await product.getByRole('searchbox',{name:'Search products'}).fill('Adaptive Security Appliance');
 await product.getByRole('checkbox',{name:asa,exact:true}).press('Space');
 await expect(row(1)).toHaveCount(0);
 await expect(row(3)).toBeVisible();
 await panel.getByRole('button',{name:'Close filters',exact:true}).press('Enter');
 await page.getByRole('button',{name:'Reset filters',exact:true}).click();
 const search=page.getByRole('searchbox',{name:'Search advisories',exact:true});
 await search.click();await search.fill('Cisco ISE');
 await expect(row(2)).toBeVisible();await expect(row(3)).toHaveCount(0);
 await search.fill('does not match');
 await expect(page.getByText('No advisories match these filters.',{exact:true})).toBeVisible();
 await page.goto('/#/');
 const overview=page.getByRole('table',{name:'Priority advisories',exact:true});
 const priority=rowFor(overview);
 await cveFits(priority(0),cases[0].cves[0]);
 await kevStates(priority);
 for(const i of [2,3])await expect(priority(i).locator('.severity-pill.cds--tag--gray')).toBeVisible();
 if(desktop)await expect(priority(0).locator('[data-table-column="product"]').getByTitle([asa,ftd,ise].join(', '),{exact:true})).toHaveText('Cisco ASA / FTD / ISE');
 const extra=priority(0).getByRole('button',{name:'Show all 2 CVEs for '+cases[0].advisory_id});
 await extra.press('Enter');
 await expect(page.getByRole('list',{name:'CVE IDs'}).getByText(cases[0].cves[1],{exact:true})).toBeVisible();
 await page.keyboard.press('Escape');
 await page.screenshot({path:info.outputPath('overview-dark.png'),animations:'disabled'});
 await page.getByRole('button',{name:'Light mode',exact:true}).click();
 await expect(page.locator('html')).toHaveClass('cds--white');
 await kevStates(priority);
 await expect(priority(2).locator('.severity-pill.cds--tag--gray')).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:info.outputPath('overview-light.png'),animations:'disabled'});
 await page.goto('/#/advisories/'+encodeURIComponent('cisco:'+cases[2].advisory_id));
 await expect(page.getByLabel('Severity',{exact:true}).locator('.severity-pill.cds--tag--gray')).toBeVisible();
 await page.getByRole('button',{name:'Details',exact:true}).press('Enter');
 await expect(page.getByRole('dialog',{name:'Vendor advisory details'}).getByText('CISA KEV status: Not listed',{exact:true})).toBeVisible();
});
