import {test,expect} from '@playwright/test';
for(const width of [1512,1065,390,320])test('CMDB fields and partial import at '+width,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:width===1512?982:844});
 const csv='customer_code,customer_name,site_name,hostname,vendor,product,version,platform,edition,model,external_id,site_code,observed_at\n'+
 'LAB,Synthetic distribution and network services customer,Main office,edge-one.example.test,,asa,,,,ASA 5512-X,REF2,SITE1,2026-12-01T10:00:00Z\n'+
 'LAB,,Main office,edge-two.example.test,cisco,asa,not-a-version,,,,REF3,SITE1,\n'+
 'LAB,,Main office,edge_three.example.test,cisco,asa,,,,,,SITE1,\n'+
 'LAB,,Main office,edge four.example.test,cisco,asa,,,,,,SITE1,\n';
 const payloads=[];
 await page.route('**/*',async r=>{
  const q=r.request(),u=new URL(q.url());
  if(u.origin!==new URL(baseURL).origin)return r.abort();
  const send=json=>r.fulfill({json});
  if(u.pathname.startsWith('/api/assets/import/directory/')){
   const input=q.postDataJSON();payloads.push(input);
   if(process.env.PG_API){
    if(new URL(process.env.PG_API).hostname!=='127.0.0.1')return r.abort();
    const res=await page.request.post(process.env.PG_API+u.pathname,{data:input,maxRedirects:0});
    return r.fulfill({response:res});
   }
   if(u.pathname.endsWith('/commit'))return send({imported_count:2});
   const keys=csv.split('\n')[0].split(',');
   const rows=csv.trim().split('\n').slice(1).map((line,i)=>{
    const row=i+2,values={...Object.fromEntries(keys.map((k,j)=>[k,line.split(',')[j]])),...input.edits[row]};
    return {...values,row,site:values.site_name,customer:'LAB (Synthetic customer)',version:values.version||'UNKNOWN',
     issue:!values.vendor||values.hostname.includes(' ')?'INVALID_ASSET_FIELD':values.version==='not-a-version'?'UNSUPPORTED_VERSION_FORMAT':null,
     issue_field:!values.vendor?'vendor':values.hostname.includes(' ')?'hostname':null};
   });
   return send({rows,sha256:'synthetic',review_customers:[],site_proposals:[],customer_proposals:[],template_fields:keys});
  }
  if(q.method()!=='GET')return r.abort();
  if(u.pathname==='/auth/session')return send({authenticated:true});
  if(u.pathname==='/api/assets/import/capabilities')return send({single_customer:true,directory:true});
  if(u.pathname==='/api/context')return send({tenant_id:'a',name:'Synthetic customer',can_assign_team:true});
  if(u.pathname==='/api/msp/workspaces')return send({items:[{id:'a',name:'Synthetic customer',can_manage:true}],has_more:false});
  return /^\/(api|auth)\//.test(u.pathname)?send({items:[],total:0,has_more:false}):r.continue();
 });
 const button=name=>page.getByRole('button',{name,exact:true});
 const table=page.getByRole('table',{name:'Import preview'});
 const snap=async name=>{await page.evaluate(()=>document.fonts.ready);await page.screenshot({path:info.outputPath(name+'-'+width+'.png'),animations:'disabled'});};
 await page.goto('/#/assets/import');
 await expect(page.getByText('Existing devices are skipped unless selected in the CMDB preview.',{exact:true})).toBeVisible();
 await page.locator('input[type=file]').setInputFiles({name:'lab.csv',mimeType:'text/csv',buffer:Buffer.from(csv)});
 await button('Preview CSV').click();
 await expect(table).toContainText('Vendor is required.');
 await expect(table).toContainText('Invalid installed version.');
 await expect(table).toContainText('Invalid hostname.');
 await expect(table).toContainText('Unknown');
 await expect(page.getByText('Identify customers by Customer ID, customer CMDB ID or a Beacon export’s source customer ID. Customer names are required only for new customers; blank versions become Unknown.',{exact:true})).toBeVisible();
 await expect(page.getByText(/Rows with errors will be skipped/)).toBeVisible();
 await expect(button('Import 1 approved device')).toBeEnabled();
 await expect(button('Import 1 approved device')).toHaveClass(/cds--btn--primary/);
 await expect(button('Preview CSV')).toHaveClass(/cds--btn--secondary/);
 await page.locator('#import-only-problems').evaluate(el=>el.scrollIntoView({block:'center'}));
 await table.locator('tbody tr').first().evaluate(el=>el.scrollIntoView({block:'center'}));
 await snap('preview');
 expect(await table.evaluate(t=>t.offsetWidth<=t.parentElement.clientWidth)).toBe(true);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await expect(table).toContainText(/Vendor.*Software family/s);
 const expandAll=table.getByRole('button',{name:'Expand all',exact:true});
 const collapseAll=table.getByRole('button',{name:'Collapse all',exact:true});
 const visibleCount=await table.locator('tbody tr[data-parent-row=true]').count();
 await expandAll.press('Enter');
 await expect(table.locator('[id^="directory-csv-rows-row-"]')).toHaveCount(visibleCount);
 await expect(collapseAll).toBeFocused();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await collapseAll.press('Space');
 await expect(table.locator('[id^="directory-csv-rows-row-"]')).toHaveCount(0);
 const expand=page.getByRole('button',{name:'CSV fields for row 2',exact:true});
 await expand.press('Enter');
 await expect(table).toContainText('REF2');
 await expect(table).toContainText('ASA 5512-X');
 await expect(table).toContainText('Platform (optional)');
 await expect(table).toContainText('Site ID (optional)');
 await expect(table).toContainText('Observed at (optional)');
 await expect(table).toContainText('2026-12-01T10:00:00Z');
 await expect(table).not.toContainText('undefined');
 await table.locator('tr[data-child-row]').first().evaluate(e=>e.scrollIntoView({block:'center'}));
 await snap('details');
 await expand.click();
 await expect(table).toContainText('edge_three.example.test');
 await button('Edit fields on row 5').press('Enter');
 await expect(page.locator('#import-edit-hostname')).toHaveAttribute('aria-invalid','true');
 await expect(page.getByRole('dialog')).toContainText('Use letters, numbers, periods, hyphens or underscores.');
 await snap('hostname');
 await page.keyboard.press('Escape');
 await button('Edit fields on row 3').click();
 const version=page.locator('#import-edit-version');
 await expect(version).toBeFocused();
 await expect(version).toHaveAttribute('aria-invalid','true');
 await snap('version');
 await page.keyboard.press('Escape');
 await button('Edit fields on row 2').press('Enter');
 const vendor=page.locator('#import-edit-vendor');
 await expect(vendor).toBeFocused();
 await expect(vendor).toHaveAttribute('aria-invalid','true');
 await expect(vendor).toHaveAttribute('required','');
 await expect(version).toHaveValue('');
 await expect(version).not.toHaveAttribute('aria-invalid','true');
 await expect(page.getByRole('dialog')).toContainText('Vendor is required.');
 await snap('vendor');
 await page.keyboard.type('Cisco');
 await expect(vendor).not.toHaveAttribute('aria-invalid','true');
 await button('Update preview').click();
 await expect(button('Import 2 approved devices')).toBeEnabled();
 await page.locator('#import-only-problems').press('Space');
 await expect(table.locator('tbody tr')).toHaveCount(2);
 await button('Import 2 approved devices').click();
 await expect(page.getByText(/2 devices imported/)).toBeVisible();
 expect(payloads[2].sha256).toBeTruthy();
 expect(payloads[2].edits['2'].vendor).toBe('Cisco');
 expect(payloads[2].approved_customers).toEqual([]);
 expect(payloads[2].approved_sites).toEqual([]);
});
