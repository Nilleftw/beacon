import {expect,test} from '@playwright/test';

const own='6eeac910-4655-4877-9e09-489c74ed82be',other='6eeac910-4655-4877-9e09-489c74ed82bf';
const a={id:'a',tenant_id:own,site_id:'a-site',hostname:'lab-fw01.example.test',vendor:'fortinet',product:'fortios',version:'v7.4.13-build2933',model:'FG-60F',model_display:'FortiGate 60F',external_id:'LAB01'};
const b={id:'b',tenant_id:other,site_id:'b-site',hostname:'lab-fw02.example.test',vendor:'cisco',product:'asa',version:'9.16(4)84',model:'ASA 5506-X',external_id:'LAB02'};
const customers=[{id:own,name:'Synthetic Å, "Lab"',customer_code:'LAB',cmdb_id:'CMDB-A',can_manage:true,can_record:true},{id:other,name:'Synthetic other',can_manage:true,can_record:true}];
const sites=[{workspace_id:own,site_id:a.site_id,site:'LAB01 - exact site label',site_code:'S1'},{workspace_id:other,site_id:b.site_id,site:'Second site',site_code:'S2'}];
const legacy='"Device","Customer","Site ID","Vendor","Model","Installed firmware"\n"lab-fw01","Lab","S1","Fortinet","FortiGate 60F","7.4.13"\n';

for(const width of [1512,390,320])test('portable inventory CSV and legacy error at '+width,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:width===1512?950:844});
 const origin=new URL(baseURL).origin;
 let submitted=null;
 await page.route('**/*',async r=>{
  const q=r.request(),u=new URL(q.url());if(u.origin!==origin)return r.abort();
  const reply=items=>r.fulfill({json:{items,has_more:false,total:items.length}});
  if(u.pathname==='/api/assets/import/directory/preview'&&q.method()==='POST'){
   submitted=q.postDataJSON().csv;
   return r.fulfill({status:422,json:{detail:{code:'INVALID_DIRECTORY_HEADER'}}});
  }
  if(q.method()!=='GET')return r.abort();
  switch(u.pathname){
   case '/auth/session':return r.fulfill({json:{authenticated:true}});
   case '/api/context':return r.fulfill({json:{tenant_id:own,name:customers[0].name}});
   case '/api/msp/workspaces':return reply(customers);
   case '/api/msp/overview':return reply(sites);
   case '/api/assets':return reply(u.searchParams.get('workspace_id')===other?[b]:[a]);
   case '/api/assets/import/capabilities':return r.fulfill({json:{single_customer:true,directory:true}});
   default:return /^\/(api|auth)\//.test(u.pathname)?reply([]):r.continue();
  }
 });
 await page.goto('/#/assets');
 const launcher=page.getByRole('button',{name:'Import & export',exact:true});
 await expect(launcher).toBeVisible();
 const search=page.getByRole('searchbox',{name:'Search devices',exact:true});
 await expect(search).toBeVisible();
 await search.fill('does-not-exist');
 await launcher.press('Enter');
 await expect(page.getByRole('menuitem',{name:'Export devices',exact:true})).toBeDisabled();
 await page.keyboard.press('Escape');
 await search.fill('');
 if(width===1512)await launcher.press('Enter');else await launcher.click();
 await expect(page.getByRole('menuitem',{name:'Export visible columns',exact:true})).toBeVisible();
 if(width===1512)await page.getByRole('menuitem',{name:'Export devices',exact:true}).press('Enter');
 else await page.getByRole('menuitem',{name:'Export devices',exact:true}).click();
 const modal=page.getByRole('dialog',{name:'Export devices for import',exact:true});
 await expect(modal).toBeVisible();
 await expect(modal).toContainText('2 matching devices');
 await expect(modal).toContainText('recorded inventory fields');
 await modal.screenshot({path:info.outputPath('portable-export-dark-'+width+'.png')});
 const next=page.waitForEvent('download');
 await modal.getByRole('button',{name:'Download CSV',exact:true}).click();
 let csv='';for await(const chunk of await (await next).createReadStream())csv+=chunk;
 expect(csv).toContain('"customer_code","customer_cmdb_id","source_customer_id","customer_name"');
 expect(csv).toContain('"LAB","CMDB-A","","Synthetic Å, ""Lab""","LAB01 - exact site label"');
 expect(csv).toContain('"fortinet","fortios","v7.4.13-build2933","","","FG-60F"');
 expect(csv).toContain('"","","'+other+'","Synthetic other"');
 expect(csv).not.toContain('FortiGate 60F');
 await expect(launcher).toBeFocused();
 await launcher.click();await page.getByRole('menuitem',{name:'Import devices',exact:true}).click();
 const file=page.locator('input[type=file]'),preview=page.getByRole('button',{name:'Preview CSV',exact:true});
 await file.setInputFiles({name:'legacy.csv',mimeType:'text/csv',buffer:Buffer.from(legacy)});
 await preview.click();
 await expect(page.getByText(/This is a visible-column inventory report/)).toBeVisible();
 expect(submitted).toBeNull();
 await page.screenshot({path:info.outputPath('legacy-import-error-dark-'+width+'.png')});
 await file.setInputFiles({name:'portable.csv',mimeType:'text/csv',buffer:Buffer.from(csv)});
 await preview.press('Enter');
 await expect.poll(()=>submitted).toBe(csv);
 await expect(page.getByText(/Use the CSV template with customer references/)).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
});
