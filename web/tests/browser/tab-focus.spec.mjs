import {expect,test} from '@playwright/test';

for(const [path,label,target] of [
 ['assets','Inventory views','Firmware'],
 ['system','System status views','Sync history'],
 ['notifications','Notification view','Unread'],
 ['advisories','Advisory view','Completed']
])for(const width of [1512,390])for(const theme of ['dark','light']){
 test('tab focus '+label+' '+width+' '+theme,async({page},info)=>{
  await page.setViewportSize({width,height:900});
  await page.addInitScript(theme=>localStorage.setItem('beacon-theme',theme),theme);
  await page.route(/\/(auth|api)\//,route=>{
   const url=new URL(route.request().url());
   if(url.pathname==='/auth/session')return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
   const items=url.pathname==='/api/msp/workspaces'?[{id:'lab',name:'Lab',can_manage:true}]:[];
   return route.fulfill({json:{items,has_more:false}});
  });
  await page.goto('/#/'+path);
  const list=page.getByRole('tablist',{name:label});
  const tab=list.getByRole('tab',{name:target,exact:true});
  await expect(tab).toBeVisible();
  await expect(page.locator('html')).toHaveClass(theme==='dark'?'cds--g100':'cds--white');
  const selected=list.getByRole('tab',{selected:true});
  const indicator=async item=>item.evaluate(el=>el.classList.contains('cds--tabs__nav-link')
   ?getComputedStyle(el).borderBottom:getComputedStyle(el,'::after').boxShadow);
  await page.evaluate(()=>document.fonts.ready);
  const selection=await indicator(selected);
  const underline=path==='assets'||path==='system';
  expect(selection).toContain(underline?'2px solid':'1px');
  const keyboardFocus=async item=>{
   await expect(item).toBeFocused();
   await expect(item).toHaveJSProperty('ariaSelected','true');
   expect(await item.evaluate(el=>el.matches(':focus-visible'))).toBe(true);
   if(underline){
    await expect(item).toHaveCSS('outline-style','solid');
    await expect(item).toHaveCSS('outline-width','2px');
    await expect(item).not.toHaveCSS('outline-color','rgba(0, 0, 0, 0)');
   }else await expect.poll(()=>indicator(item)).toContain('2px');
  };
  await tab.hover();
  await page.mouse.down();
  if(underline)await expect(tab).toHaveCSS('outline-width','2px');
  await page.mouse.up();
  await expect(tab).toHaveAttribute('aria-selected','true');
  await expect(tab).toBeFocused();
  await expect.poll(()=>indicator(tab)).toBe(selection);
  if(underline)await expect(tab).toHaveCSS('outline-style','none');
  await page.mouse.move(1,1);
  await expect.poll(()=>indicator(tab)).toBe(selection);
  if(underline){
   await expect(tab).toHaveCSS('outline-style','none');
   await expect(page.getByRole('tabpanel',{name:target})).toBeVisible();
  }
  if(path==='assets')await expect(page).toHaveURL(/#\/assets\/firmware$/);
  await list.screenshot({path:info.outputPath('pointer.png'),animations:'disabled'});
  await page.keyboard.press('Shift+Tab');
  await expect(tab).not.toBeFocused();
  await page.keyboard.press('Tab');
  await keyboardFocus(tab);
  await page.keyboard.press('ArrowLeft');
  await keyboardFocus(list.getByRole('tab').nth(path==='advisories'?1:0));
  await page.keyboard.press('ArrowRight');
  await keyboardFocus(tab);
  await list.screenshot({path:info.outputPath('keyboard.png'),animations:'disabled'});
 });
}
