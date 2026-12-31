import {expect,test} from '@playwright/test';

const titles=['Regional gateway exposure','Another listed advisory with no open KEV match','Review pending','Completed KEV','West only'];
const cases=titles.map((title,i)=>({vendor:'fortinet',advisory_id:'FG-IR-26-'+(800+i),title,published_date:'2026-03-01',cisa_kev:i!==2,advisory_severity:['CRITICAL','HIGH','MEDIUM','LOW','UNSCORED'][i],advisory_cvss_base_score:[10,8.5,4.2,2.1,undefined][i]}));
const findings=cases.map(({advisory_id,vendor},i)=>({
 advisory_id,vendor,open_decisions:[1,1,0,0,1][i],unresolved_assets:i===2?1:0,
 workflow_review_assets:i===0?1:0,completed_decisions:i===3?1:0,verified_fixed_assets:0,
 open_kev_cves:i===0||i===4?['CVE-2026-1234']:[],
}));
for(const width of [1512,390])test('Overview cards keep advisory count and team at '+width,async({page,baseURL},testInfo)=>{
 await page.setViewportSize({width,height:width===390?844:982});
 await page.addInitScript(()=>localStorage.setItem('beacon-workspace-team-v2',JSON.stringify('East')));
 const origin=new URL(baseURL).origin;
 const scopeReads=[];
 await page.route('**/*',route=>{
  const request=route.request(),u=new URL(request.url());
  if(u.origin!==origin||request.method()!=='GET')return route.abort();
  const items=(rows,extra={})=>route.fulfill({json:{items:rows,has_more:false,total:rows.length,...extra}});
  switch(u.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true}});
   case '/api/msp/workspaces':return items([{id:'lab',name:'Synthetic customer'}]);
   case '/api/teams':return items(['East','West']);
   case '/api/advisories':return items(cases);
   case '/api/msp/advisory-status':{
    const scope=u.searchParams.get('team_scope');scopeReads.push(scope);
    return items(scope==='East'?findings.slice(0,4):findings,{kev_catalog_released_at:'2026-03-01'});
   }
   default:return /^\/(?:api|auth)\//.test(u.pathname)?items([]):route.continue();
  }
 });
 const table=page.getByRole('table',{name:'Advisories',exact:true});
 const rows=table.locator('tbody>tr');
 const resultCount=page.getByRole('status',{name:'Advisories result count',exact:true});
 const panel=page.getByRole('complementary',{name:'Advisory filters'});
 const work=panel.getByRole('combobox',{name:/^Work/});
 const menu=panel.getByRole('listbox',{name:/^Work/});
 const choice=name=>menu.getByRole('option',{name,exact:true});
 const choose=async name=>choice(name).click();
 const closeWork=async()=>{await work.press('Escape');await work.press('Escape');};
 const tableFilter=page.getByRole('button',{name:'Filter advisories',exact:true});
 await page.goto('/#/advisories');
 await expect(rows).toHaveCount(3);
 await expect(resultCount).toHaveText('3 matching advisories (5 total)');
 const badgeSignature=async locator=>locator.evaluate(el=>({variant:el.className,text:el.querySelector('.cds--tag__label span:not(.cds--assistive-text)').textContent,hasIcon:!!el.querySelector('svg')}));
 const listBadge=await badgeSignature(rows.filter({hasText:titles[0]}).locator('.advisory-kev-tag'));
 await expect(rows.filter({hasText:titles[0]}).locator('.severity-pill.cds--tag--red')).toBeVisible();
 await page.getByRole('searchbox').fill('Review pending');
 await expect(rows).toHaveCount(1);
 await page.goto('/#/');
 const card=label=>page.locator('.overview-metric').filter({has:page.getByText(label)});
 const open=card(/^Work remaining$/);
 await expect(page.locator('.overview-metric dt')).toHaveText(['Critical advisories','Work remaining','Needs review','My work']);
 await expect(open.locator('.overview-metric-value')).toHaveText('3');
 await expect(card(/^Needs review$/).locator('.overview-metric-value')).toHaveText('2');
 const priority=page.getByRole('table',{name:'Priority advisories',exact:true});
 if(width===1512)await expect(priority.locator('thead .cds--table-header-label')).toHaveText([
  'CVE ID','Advisory title','Severity','CISA KEV','Vendor','Product','Work remaining','Completed','Open',
 ]);
 await expect(priority.getByText('KEV',{exact:true}).first()).toBeVisible();
 const priorityRow=priority.getByRole('row').filter({hasText:titles[0]});
 expect(await badgeSignature(priorityRow.locator('.advisory-kev-tag'))).toEqual(listBadge);
 await expect(priorityRow.locator('.severity-pill.cds--tag--red')).toBeVisible();
 await page.screenshot({path:testInfo.outputPath('overview-status-language.png'),animations:'disabled'});
 await page.goto('/#/advisories/overview/kev');
 await tableFilter.click();
 await work.press('Enter');
 await expect(choice(/^(Open KEV matches|KEV work remaining)$/)).toHaveAttribute('aria-selected','true');
 await expect(resultCount).toHaveText('1 matching advisory (5 total)');
 await expect(rows).toHaveCount(1);
 await expect(table).toContainText(titles[0]);
 await choose('Unresolved');
 await expect(rows).toHaveCount(2);
 await expect(table).toContainText(titles[1]);
 await choose('Unresolved');
 await expect(rows).toHaveCount(1);
 await expect(table).toContainText(titles[0]);
 await closeWork();
 await expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await page.screenshot({path:testInfo.outputPath('overview-kev-list.png'),animations:'disabled'});
 await table.getByRole('link',{name:'Open FG-IR-26-800',exact:true}).click();
 await page.getByRole('link',{name:'Back to Advisories',exact:true}).click();
 await tableFilter.click();
 await work.press('Enter');
 await expect(choice(/^(Open KEV matches|KEV work remaining)$/)).toHaveAttribute('aria-selected','true');
 await expect(resultCount).toHaveText('1 matching advisory (5 total)');
 await expect(rows).toHaveCount(1);
 await closeWork();
 await page.getByRole('searchbox').fill('does not match');
 await expect(resultCount).toHaveCount(0);
 await expect(table).toHaveCount(0);
 await expect(page.getByText('No advisories match these filters.',{exact:true})).toBeVisible();
 await page.getByRole('searchbox').fill('');
 await page.goto('/#/');
 await page.goto('/#/advisories/overview/kev');
 await expect(rows).toHaveCount(1);
 await page.goto('/#/');
 await open.getByRole('link').press('Enter');
 await tableFilter.click();
 await work.press('Enter');
 await expect(menu.getByRole('option')).toHaveCount(4);
 await expect(choice('Needs attention')).toHaveCount(0);
 await expect(choice('Unresolved')).toHaveAttribute('aria-selected','true');
 await expect(choice('Needs review')).toHaveAttribute('aria-selected','true');
 await closeWork();
 await expect(rows).toHaveCount(3);
 await expect(resultCount).toHaveText('3 matching advisories (5 total)');
 for(const title of titles.slice(0,3))await expect(table).toContainText(title);
 await expect(table).not.toContainText(titles[4]);
 expect(scopeReads.every(scope=>scope==='East')).toBe(true);
 await page.goto('/#/advisories');
 await expect(page.getByRole('searchbox')).toHaveValue('Review pending');
 await expect(rows).toHaveCount(1);
 await expect(resultCount).toHaveText('1 matching advisory (5 total)');
 await page.getByRole('searchbox').fill('');
 await tableFilter.click();
 await expect(work.getByText('All',{exact:true})).toBeVisible();
 await expect(resultCount).toHaveText('3 matching advisories (5 total)');
});

test('Approved severity and gray KEV palette in both Carbon themes',async({page,baseURL},testInfo)=>{
 const width=1512;
 await page.setViewportSize({width,height:width===390?844:982});
 await page.addInitScript(()=>localStorage.setItem('beacon-workspace-team-v2',JSON.stringify('East')));
 const origin=new URL(baseURL).origin;
 const scopeReads=[];
 await page.route('**/*',route=>{
  const request=route.request(),u=new URL(request.url());
  if(u.origin!==origin||request.method()!=='GET')return route.abort();
  const items=(rows,extra={})=>route.fulfill({json:{items:rows,has_more:false,total:rows.length,...extra}});
  switch(u.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true}});
   case '/api/msp/workspaces':return items([{id:'lab',name:'Synthetic customer'}]);
   case '/api/teams':return items(['East','West']);
   case '/api/advisories':return items(cases);
   case '/api/msp/advisory-status':{
    const scope=u.searchParams.get('team_scope');scopeReads.push(scope);
    return items(scope==='East'?findings.slice(0,4):findings,{kev_catalog_released_at:'2026-03-01'});
   }
   default:return /^\/(?:api|auth)\//.test(u.pathname)?items([]):route.continue();
  }
 });

 await page.goto('/#/advisories');
 await page.getByRole('tab',{name:'All',exact:true}).click();
 const table=page.getByRole('table',{name:'Advisories',exact:true});
 const rows=table.locator('tbody>tr');
 await expect(rows).toHaveCount(5);
 const palette=async()=>Promise.all(titles.map(title=>rows.filter({hasText:title}).locator('.severity-pill').evaluate(el=>({bg:getComputedStyle(el).backgroundColor,fg:getComputedStyle(el).color,score:el.querySelector('.advisory-cvss-score')?getComputedStyle(el.querySelector('.advisory-cvss-score')).color:null}))));
 const rgb=value=>value.match(/\d+/g).map(Number);
 const luminance=value=>rgb(value).map(v=>{v/=255;return v<=.04045?v/12.92:((v+.055)/1.055)**2.4}).reduce((a,v,i)=>a+v*[.2126,.7152,.0722][i],0);
 for(const theme of ['Dark','Light']){
  if(theme==='Light')await page.getByRole('button',{name:'Light mode',exact:true}).click();
  const colors=await palette();
  expect(new Set(colors.map(c=>c.bg)).size).toBe(3);
  expect(colors[2].bg).toBe(colors[3].bg);
  expect(colors[3].bg).toBe(colors[4].bg);
  for(const {bg,fg,score} of colors){if(score)expect(score).toBe(fg);const a=luminance(bg),b=luminance(fg);expect((Math.max(a,b)+.05)/(Math.min(a,b)+.05)).toBeGreaterThan(4.5);}
  await expect(rows.filter({hasText:titles[0]}).locator('.advisory-kev-tag')).toHaveClass(/cds--tag--cool-gray/);
  await expect(rows.filter({hasText:titles[0]}).locator('.advisory-kev-tag').getByText('KEV',{exact:true})).toBeVisible();
  await page.screenshot({path:testInfo.outputPath('palette-'+theme+'.png'),animations:'disabled'});
 }
});
