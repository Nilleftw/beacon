import {expect,test} from '@playwright/test';

for(const width of [1512,1065,390,320])test('CSV preview and local accounts fit at '+width+'px',async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:width===1512?982:844});
 const writes=[];
 await page.route('**/*',route=>{
  const request=route.request(),url=new URL(request.url());
  if(url.origin!==new URL(baseURL).origin)return route.abort();
  const send=json=>route.fulfill({json});
  const list=items=>send({items,total:items.length,has_more:false});
  if(url.pathname==='/api/assets/import/directory/preview')return send({
   rows:[2,3].map(row=>({row,hostname:'synthetic-distribution-edge-'+row+'.example.test',site:'Synthetic site',customer:'Synthetic customer',
    product:'fortios',vendor:'fortinet',version:'7.4.3',issue:row===3?'DUPLICATE_IN_FILE':null})),
   review_customers:[],site_proposals:[],customer_proposals:[],sha256:'synthetic',
  });
  if(request.method()!=='GET'){writes.push(url.pathname);return route.abort();}
  switch(url.pathname){
   case '/auth/session':return send({authenticated:true,can_manage_accounts:true});
   case '/api/assets/import/capabilities':return send({single_customer:true,directory:true});
   case '/api/context':return send({tenant_id:'a',name:'Synthetic customer',can_assign_team:true});
   case '/api/msp/workspaces':return list([{id:'a',name:'Synthetic customer',can_manage:true}]);
   case '/api/system/accounts':return list([true,false].map((locked,i)=>({id:String(i),username:'synthetic.operator.'+i,roles:['operator'],protected:locked,status:'Active'})));
   default:return /^\/(?:api|auth)\//.test(url.pathname)?list([]):route.continue();
  }
 });
 const button=name=>page.getByRole('button',{name,exact:true});
 async function check(name){
  await page.evaluate(()=>document.fonts.ready);
  await page.screenshot({path:info.outputPath(name+'.png'),animations:'disabled',fullPage:true});
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  if(width<672)expect(await page.locator('table').evaluateAll(tables=>tables.every(t=>t.getBoundingClientRect().right<=innerWidth))).toBe(true);
 }
 await page.goto('/#/assets/import');
 await page.locator('input[type=file]').setInputFiles({name:'sample.csv',mimeType:'text/csv',buffer:Buffer.from('customer_code,hostname\nLAB,lab\nLAB,lab')});
 await button('Preview CSV').click();
 await page.locator('#import-only-problems').press('Space');
 await expect(page.locator('tbody tr')).toHaveCount(1);
 await expect(page.locator('tbody')).toContainText('Remove repeated devices');
 await check('import');
 await button('Edit device fields on row 3').press('Enter');
 await expect(page.getByRole('dialog')).toBeVisible();
 await page.keyboard.press('Escape');
 await expect(button('Import 1 approved device')).toBeEnabled();
 await page.goto('/#/system/users');
 await expect(button('Assign roles')).toHaveCount(0);
 await expect(button('Actions for synthetic.operator.1')).toBeVisible();
 await expect(button('Actions for synthetic.operator.0')).toHaveCount(0);
 const createAccount=button('Create account'),createRole=button('Create role');
 await expect(createAccount).toHaveClass(/cds--btn--primary/);
 await expect(createRole).toHaveClass(/cds--btn--primary/);
 await expect(page.locator('.page-head').getByRole('button',{name:'Create role',exact:true})).toHaveCount(0);
 const roles=page.getByRole('region',{name:'Roles',exact:true});
 await expect(roles.getByRole('button',{name:'Create role',exact:true})).toBeVisible();
 await expect(roles).toContainText('No custom roles created yet.');
 await expect(roles.getByRole('table',{name:'Roles',exact:true}).locator('tbody tr')).toHaveCount(3);
 if(width>=1065)for(const title of ['Local accounts']){
  const table=page.getByRole('table',{name:title,exact:true});
  await expect(table.getByRole('columnheader',{name:'Actions',exact:true})).toBeVisible();
  expect(await table.evaluate(el=>{
   const th=el.querySelector('thead th.beacon-column-action'),td=[...el.querySelectorAll('tbody td[data-table-column=action]')].find(cell=>cell.querySelector('button'));
   const label=th.querySelector('.cds--table-header-label'),range=document.createRange();range.selectNodeContents(label);
   const right=th.getBoundingClientRect().right,expected=Number.parseFloat(getComputedStyle(th).paddingInlineEnd);
   return Math.abs(right-range.getBoundingClientRect().right-expected)<1&&
    Math.abs(right-td.querySelector('button').getBoundingClientRect().right-expected)<1;
  })).toBe(true);
 }
 await expect(createAccount.locator('svg')).toHaveCount(1);
 await expect(createRole.locator('svg')).toHaveCount(1);
 expect(await createAccount.locator('svg').innerHTML()).toBe(await createRole.locator('svg').innerHTML());
 await expect(page.getByRole('navigation',{name:'Settings navigation'}).getByRole('link',{name:'Users & roles',exact:true})).toHaveAttribute('aria-current','page');
 await check('accounts');
 await roles.scrollIntoViewIfNeeded();
 await page.screenshot({path:info.outputPath('roles.png'),animations:'disabled'});
 await createAccount.press('Enter');
 await expect(page.getByRole('dialog',{name:'Create account',exact:true})).toBeVisible();
 await page.keyboard.press('Escape');
 await expect(createAccount).toBeFocused();
 await button('Create role').click();
 await expect(page.getByRole('dialog')).toBeVisible();
 await page.keyboard.press('Escape');
 await expect(button('Create role')).toBeFocused();
 expect(writes).toEqual([]);
});
