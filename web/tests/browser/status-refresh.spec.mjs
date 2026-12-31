import {expect,test} from '@playwright/test';

for(const width of [1440,1056,390,320])for(const overview of [true,false]){
 test((overview?'Overview':'Advisories')+' preserves the reader during status refresh at '+width,async({page},testInfo)=>{
  await page.setViewportSize({width,height:width<1056?720:760});
  if(width<1056)await page.addInitScript(()=>localStorage.setItem('beacon-theme','light'));
  const team='Synthetic network operations and customer incident coordination';
  await page.addInitScript(name=>localStorage.setItem('beacon-workspace-team-v2',JSON.stringify(name)),team);
  const catalog=Array.from({length:45},(_,i)=>({vendor:'fortinet',advisory_id:'FG-IR-26-'+(900+i),
   title:'Synthetic advisory '+(900+i)+' affecting multiple remote access and network management products',advisory_severity:'HIGH'}));
  const items=rows=>({items:rows,has_more:false});
  let status=catalog.map(({vendor,advisory_id})=>({vendor,advisory_id,open_decisions:1}));
  let hold,code=200;
  await page.route(/\/(?:auth|api)\//,async route=>{
   switch(new URL(route.request().url()).pathname){
    case '/auth/session':return route.fulfill({json:{authenticated:true,auth_mode:'entra',username:'operator@example.test',account_label:'Synthetic Operator with a long display name'}});
    case '/api/teams':return route.fulfill({json:items([team])});
    case '/api/msp/workspaces':return route.fulfill({json:items([{id:'synthetic',name:'Synthetic customer'}])});
    case '/api/advisories':return route.fulfill({json:items(catalog)});
    case '/api/msp/advisory-status':
     await hold;
     return route.fulfill({status:code,json:items(status)});
    default:return route.fulfill({json:items([])});
   }
  });
  await page.goto(overview?'/#/':'/#/advisories');
  const table=page.getByRole('table',{name:overview?'Priority advisories':'Advisories',exact:true});
  await expect(table).toContainText('Synthetic advisory');
  if(!overview){
   await page.getByRole('button',{name:'Filter advisories',exact:true}).click();
   await page.getByRole('combobox',{name:/^Vendor Total items selected/}).click();
   await page.getByRole('option',{name:'Fortinet',exact:true}).click();
   await page.getByRole('combobox',{name:/^Vendor Total items selected/}).press('Escape');
   await page.getByRole('button',{name:'Close filters'}).click();
   await page.getByRole('searchbox').fill('Synthetic');
   if(width>=1056)await table.getByRole('button',{name:'Advisory title',exact:true}).press('Enter');
   await page.getByRole('button',{name:/Next page/i}).click();
  }
  const row=table.locator('tbody tr').nth(overview?3:12);
  const target=row.locator('a').first();
  await target.focus();
  await page.keyboard.press('Shift+Tab');
  await page.keyboard.press('Tab');
  await expect(target).toBeFocused();
  await row.scrollIntoViewIfNeeded();
  const original=await row.elementHandle();
  const position=()=>original.evaluate(el=>[el.isConnected,el.getBoundingClientRect().top,window.scrollY,el.closest('[role=region]')?.scrollTop]);
  await page.evaluate(()=>document.fonts.ready);
  // Let Carbon finish expanding the search input before measuring the toolbar.
  await page.locator('main .cds--table-toolbar').evaluate(el=>Promise.allSettled(
   el.getAnimations({subtree:true}).filter(a=>a instanceof CSSTransition).map(a=>a.finished)
  ));
  const layout=()=>page.evaluate(()=>Array.from(document.querySelectorAll(
   'header button, header [role=combobox], main .cds--table-toolbar, main .cds--table-toolbar input, main .advisory-toolbar-filter'
  ),el=>{
   const {x,y,width,height}=el.getBoundingClientRect();
   return [x,y,width,height];
  }));
  const toolbar=page.locator('main .cds--table-toolbar');
  const aligned=async()=>toolbar.evaluate(el=>{
   const bar=el.getBoundingClientRect();
   const slot=el.querySelector('.status-update-slot').getBoundingClientRect();
   const search=el.querySelector('.cds--search').getBoundingClientRect();
   const last=Array.from(el.querySelectorAll('button')).at(-1)?.getBoundingClientRect();
   return {slotBeforeSearch:slot.right<=search.left+1,filterAtEnd:!!last&&Math.abs(last.right-bar.right)<=1&&search.right<=last.left+1};
  });
  expect(await aligned()).toEqual({slotBeforeSearch:true,filterAtEnd:true});
  const baseline=await layout();
  const before=await position();
  const check=async()=>{
   expect(await position()).toEqual(before);
   expect(await layout()).toEqual(baseline);
   await expect(target).toBeFocused();
   if(!overview)await expect(page.getByRole('searchbox')).toHaveValue('Synthetic');
  };
  async function refresh(){
   let release;
   hold=new Promise(resolve=>{release=resolve;});
   const request=page.waitForRequest(/advisory-status/);
   await page.evaluate(()=>document.dispatchEvent(new Event('visibilitychange')));
   await request;
   try{await check();}finally{release();}
   await (await request).response();
   await page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(()=>resolve()))));
   await check();
  }
  await refresh();
  code=503;
  await refresh();
  code=200;
  status=status.slice(1);
  status.at(-1).open_decisions=9;
  await refresh();
  const apply=page.getByRole('button',{name:'Show updated results'});
  await expect(apply).toBeVisible();
  await expect(page.getByRole('banner').getByRole('button',{name:'Show updated results'})).toHaveCount(0);
  await expect(page.locator('main .cds--table-toolbar').getByRole('status')).toContainText('Updated results available');
  await check();
  expect(await aligned()).toEqual({slotBeforeSearch:true,filterAtEnd:true});
  await apply.focus();
  await expect(apply).toBeFocused();
  await apply.scrollIntoViewIfNeeded();
  await apply.hover();
  const tooltip=page.getByRole('tooltip').filter({hasText:'Show updated results'}).locator('.cds--tooltip-content');
  await expect(tooltip).toBeVisible();
  await expect.poll(()=>tooltip.evaluate(el=>{
   const style=getComputedStyle(el),b=el.getBoundingClientRect();
   return style.opacity==='1'&&b.width>1&&b.height>1&&b.right<=innerWidth+1&&b.bottom<=innerHeight+1;
  })).toBe(true);


  expect(await tooltip.evaluate(el=>Number(getComputedStyle(el.closest('.cds--table-toolbar')).zIndex))).toBeGreaterThan(1);
  await page.screenshot({path:testInfo.outputPath('pending.png')});
  await apply.press('Enter');
  await expect(apply).toHaveCount(0);
  await expect(page.locator('main .scenario-table-scroll')).toBeFocused();
  await expect(table).toContainText('Synthetic advisory 944');
  await expect(table).not.toContainText('Synthetic advisory 900');
  await expect(table.locator('tbody tr').filter({hasText:'Synthetic advisory 944'})).toContainText(width<1056?'Work remaining: 9':/\b9\b/);
  if(!overview)await expect(page.getByRole('button',{name:/Remove Vendor.*Fortinet/i})).toBeVisible();
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 });
}

test('idle minute poll updates only the matching vendor and keeps unchanged rows mounted',async({page})=>{
 await page.clock.install();
 const items=rows=>({items:rows,has_more:false});
 const catalog=['fortinet','cisco'].map(vendor=>({vendor,advisory_id:'SYN-900',title:'Synthetic '+vendor}));
 let reads=0;
 await page.route(/\/(?:auth|api)\//,route=>{
  switch(new URL(route.request().url()).pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true}});
   case '/api/msp/workspaces':return route.fulfill({json:items([{id:'synthetic'}])});
   case '/api/advisories':return route.fulfill({json:items(catalog)});
   case '/api/msp/advisory-status':
    reads++;
    return route.fulfill({json:items([{...catalog[0],open_decisions:reads},{...catalog[1],open_decisions:7}])});
   default:return route.fulfill({json:items([])});
  }
 });
 await page.goto('/#/advisories');
 const row=vendor=>page.locator('tbody tr').filter({hasText:'Synthetic '+vendor});
 const count=vendor=>row(vendor).locator('.advisory-remaining-positive');
 await expect(count('fortinet')).toHaveText('1');
 const original=await row('cisco').elementHandle();
 await page.clock.fastForward(60000);
 await expect(count('fortinet')).toHaveText('2');
 await expect(count('cisco')).toHaveText('7');
 expect(await original.evaluate(el=>el.isConnected)).toBe(true);
 expect(reads).toBe(2);
 const expand=row('cisco').locator('button[aria-expanded]').first();
 await expand.press('Enter');
 await expect(expand).toHaveAttribute('aria-expanded','true');
 await page.clock.fastForward(60000);
 await expect(page.getByRole('button',{name:'Show updated results'})).toBeVisible();
 await expect(expand).toHaveAttribute('aria-expanded','true');
 await expect(count('fortinet')).toHaveText('2');
 await page.route(/advisory-status/,route=>route.fulfill({status:403,json:{}}));
 await page.clock.fastForward(60000);
 await expect(page.getByText('Status unavailable.',{exact:false})).toBeVisible();
 await expect(page.getByRole('button',{name:'Show updated results'})).toHaveCount(0);
});

test('empty Overview keeps a local update action when the first match arrives',async({page},testInfo)=>{
 await page.setViewportSize({width:320,height:720});
 const item={vendor:'fortinet',advisory_id:'SYN-900',title:'Synthetic first match'};
 const items=rows=>({items:rows,has_more:false});
 let reads=0;
 await page.route(/\/(?:auth|api)\//,route=>{
  switch(new URL(route.request().url()).pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true}});
   case '/api/msp/workspaces':return route.fulfill({json:items([{id:'synthetic'}])});
   case '/api/advisories':return route.fulfill({json:items([item])});
   case '/api/msp/advisory-status':return route.fulfill({json:items(reads++?[{...item,open_decisions:1}]:[])});
   default:return route.fulfill({json:items([])});
  }
 });
 await page.goto('/#/');
 const section=page.getByRole('region',{name:'Priority advisories'});
 const browse=section.getByRole('link',{name:'Browse all advisories'});
 await expect(section).toContainText('No active devices');
 await browse.focus();
 const before=await browse.boundingBox();
 await page.evaluate(()=>document.dispatchEvent(new Event('visibilitychange')));
 const apply=section.getByRole('button',{name:'Show updated results'});
 await expect(apply).toBeVisible();
 await expect(browse).toBeFocused();
 expect(await browse.boundingBox()).toEqual(before);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(320);
 await page.screenshot({path:testInfo.outputPath('empty.png')});
 await page.keyboard.press('Tab');
 await expect(apply).toBeFocused();
 await page.keyboard.press('Enter');
 await expect(section.getByRole('table')).toContainText('Synthetic first match');
 await expect(page.locator('main .scenario-table-scroll')).toBeFocused();
});
