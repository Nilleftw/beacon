import {notes} from './fortios-fixture.mjs';
import {test,expect} from '@playwright/test';

for(const width of [1512,390,320])test('CMDB approvals survive edits but do not cover new destinations at '+width,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:width===1512?982:844});
 const csv='customer_code,customer_name,site_name,hostname,vendor,product,version\n'+
  'SAMPLE,A synthetic customer with a long inventory name,Shared site,keep.example.test,fortinet,fortios,v7.4.13-build0000\n'+
  ',,,,,,\nOTHER,Another synthetic customer,New site,fix.example.test,fortinet,fortios,invalid\n';
 let committed;
 await page.route('**/*',async r=>{
  const q=r.request(),u=new URL(q.url());
  if(u.origin!==new URL(baseURL).origin)return r.abort();
  const send=json=>r.fulfill({json});
  if(u.pathname.endsWith('/import/directory/commit')){
   committed=q.postDataJSON();return send({imported_count:1});
  }
  if(u.pathname.endsWith('/import/directory/preview')){
   const input=q.postDataJSON();
   const corrected=Boolean(input.edits['4']);
   const listed=[
    {key:'kept-customer',code:'SAMPLE',name:'A synthetic customer with a long inventory name'},
    ...(corrected?[{key:'new-customer',code:'OTHER',name:'Another synthetic customer'}]:[]),
   ];
   return send({sha256:corrected?'new-digest':'original-digest',
    rows:[
     {row:2,customer:'SAMPLE (A synthetic customer with a long inventory name)',destination_group:'kept',destination_reference:'kept-customer',new_customer:'kept-customer',new_site:'kept-site',site:'Shared site',hostname:'keep.example.test',vendor:'fortinet',product:'fortios',version:'v7.4.13-build0000',model:'FG-60F',issue:null},
     {row:4,customer:'OTHER (Another synthetic customer)',destination_group:'new',destination_reference:'new-customer',new_customer:corrected?'new-customer':null,new_site:corrected?'new-site':null,site:'New site',hostname:'fix.example.test',vendor:'fortinet',product:'fortios',model:'FG-60F',version:corrected?'7.2.11':'invalid',issue:corrected?null:'UNSUPPORTED_VERSION_FORMAT'},
    ],customer_options:[],review_customers:listed,customer_proposals:listed,
    site_proposals:[{key:'kept-site',name:'Shared site'},...(corrected?[{key:'new-site',name:'New site'}]:[])]});
  }
  if(q.method()!=='GET')return r.abort();
  if(u.pathname==='/api/fortios-releases')return send({items:notes});
  if(u.pathname==='/auth/session')return send({authenticated:true});
  if(u.pathname==='/api/assets/import/capabilities')return send({single_customer:true,directory:true});
  if(u.pathname==='/api/context')return send({tenant_id:'a',name:'Synthetic customer',can_assign_team:true});
  if(u.pathname==='/api/msp/workspaces')return send({items:[{id:'a',name:'Synthetic customer',can_manage:true}],has_more:false});
  return /^\/(api|auth)\//.test(u.pathname)?send({items:[],total:0,has_more:false}):r.continue();
 });
 const button=name=>page.getByRole('button',{name,exact:true});
 await page.goto('/#/assets/import');
 await page.locator('input[type=file]').setInputFiles({name:'lab.csv',mimeType:'text/csv',buffer:Buffer.from(csv)});
 await button('Preview CSV').click();
 await expect(page.getByText('7.4.13 build 0000',{exact:true})).toBeVisible();
 await expect(button('Preview CSV')).toHaveClass(/cds--btn--primary/);
 await expect(button('Import 0 approved devices')).toHaveClass(/cds--btn--secondary/);
 await expect(page.locator('html')).toHaveClass(/cds--g100/);
 await page.screenshot({path:info.outputPath('cmdb-build.png'),fullPage:true,animations:'disabled'});
 await page.locator('label[for="import-all-customers"]').click();
 const sites=page.locator('#import-all-sites');
 await sites.press('Space');
 await expect(button('Import 1 approved device')).toBeEnabled();
 await expect(button('Import 1 approved device')).toHaveClass(/cds--btn--primary/);
 await expect(button('Preview CSV')).toHaveClass(/cds--btn--secondary/);
 // Edit the actual device row and return to what was already approved.
 await button('Edit fields on row 4').press('Enter');
 await expect(page.getByRole('dialog')).toBeVisible();
 const picker=page.locator('#import-firmware-picker');
 await picker.fill('2933');
 await page.getByRole('option',{name:'7.4.13 build 2933'}).click();
 await expect(page.locator('#import-edit-version')).toHaveValue('v7.4.13-build2933');
 await page.locator('#import-edit-version').fill('7.2.11');
 await button('Update preview').click();
 await expect(page.getByRole('dialog')).toBeHidden();
 await expect(page.getByRole('checkbox',{name:'Approve all new customers in this file (2)',exact:true})).toBeVisible();
 expect(await page.locator('#import-all-customers').evaluate(e=>e.indeterminate)).toBe(true);
 expect(await sites.evaluate(e=>e.indeterminate)).toBe(true);
 await page.getByRole('button',{name:/^SAMPLE /}).click();
 await expect(page.getByRole('checkbox',{name:'Create Shared site',exact:true})).toBeChecked();
 await page.getByRole('button',{name:/^OTHER /}).click();
 await expect(page.getByRole('checkbox',{name:'Create New site',exact:true})).not.toBeChecked();
 await expect(page.getByRole('group',{name:/^New sites for SAMPLE/})).toBeVisible();
 await expect(page.getByRole('group',{name:/^New sites for OTHER/})).toBeVisible();
 await page.screenshot({path:info.outputPath('destination-review.png'),fullPage:true,animations:'disabled'});
 await expect(button('Import 1 approved device')).toBeEnabled();
 await button('Import 1 approved device').click();
 await expect(page.getByText('1 device imported. Advisory evaluation is queued.',{exact:true})).toBeVisible();
 expect(committed.sha256).toBe('new-digest');
 expect(committed.approved_customers).toEqual(['kept-customer']);
 expect(committed.approved_sites).toEqual(['kept-site']);
});
