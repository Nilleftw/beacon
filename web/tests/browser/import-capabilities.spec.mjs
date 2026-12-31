import {test,expect} from '@playwright/test';

const csv='customer_code,site_name,hostname,vendor,product,version\nLAB,Lab,synthetic.example.test,fortinet,fortios,7.4.13\n';
const singleFile='site_name,hostname,vendor,product,version,platform,edition,model\nLab,synthetic.example.test,fortinet,fortios,7.4.13,,,\n';
const denied={single_customer:false,directory:false};
const single={single_customer:true,directory:false};
const directory={single_customer:true,directory:true};

async function fixture(page,baseURL,width,capabilities,customerDirectory){
 await page.setViewportSize({width,height:width>=1065?982:844});
 const writes=[];
 await page.route('**/*',async r=>{
  const q=r.request(),u=new URL(q.url());
  if(u.origin!==new URL(baseURL).origin)return r.abort();
  const send=json=>r.fulfill({json});
  if(u.pathname==='/api/assets/import/capabilities'){
   const response=await capabilities();
   return response===null?r.fulfill({status:503,json:{}}):send(response);
  }
  if(q.method()==='POST'&&u.pathname.startsWith('/api/assets/import/')){
   writes.push(u.pathname);
   return send({valid_count:1,row_count:1,problems:[],sha256:'synthetic'});
  }
  if(q.method()!=='GET')return r.abort();
  if(u.pathname==='/auth/session')return send({authenticated:true});
  if(u.pathname==='/api/msp/overview'&&customerDirectory)return send(await customerDirectory);
  if(u.pathname==='/api/context')return send({tenant_id:'a',name:'Synthetic customer'});
  if(u.pathname==='/api/msp/workspaces')return send({items:[{id:'a',name:'Synthetic customer'}],has_more:false});
  return /^\/(api|auth)\//.test(u.pathname)?send({items:[],total:0,has_more:false}):r.continue();
 });
 return {
  writes,
  title:page.getByRole('heading',{name:'Import devices',exact:true}),
  input:page.locator('input[type=file]'),
  // A rendering check, not a screenshot step that can wait for fonts under CI load.
  fits:()=>expect.poll(()=>page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width),
 };
}

for(const width of [1512,1065,390,320]){
 test('opens customer CSV import with the keyboard after the directory loads at '+width,async({page,baseURL})=>{
  let finishDirectory;
  const pendingDirectory=new Promise(resolve=>{finishDirectory=resolve;});
  const {title,input}=await fixture(page,baseURL,width,async()=>directory,pendingDirectory);
  await page.goto('/#/customers');
  const importer=page.getByRole('link',{name:'Import CSV',exact:true});
  try{
   await expect(importer).toBeVisible();
   await importer.focus();
   await expect(importer).toBeFocused();
  }finally{
   finishDirectory({items:[],total:0,has_more:false});
  }
  await expect(page.getByText('No customers are available.',{exact:true})).toBeVisible();
  await expect(importer).toBeFocused();
  await importer.press('Enter');
  await expect(page).toHaveURL(/#\/assets\/import\/customers$/);
  await test.step('Verify the import screen rendered',async()=>{
   await expect(title).toBeVisible();
   await expect(input).toHaveCount(1);
  });
 });

 test('upload stays hidden while access is pending or denied at '+width,async({page,baseURL})=>{
  let release;
  const gate=new Promise(resolve=>{release=resolve;});
  const {title,input,writes,fits}=await fixture(page,baseURL,width,()=>gate);
  try{
   await page.goto('/#/assets/import/customers');
   await expect(title).toBeVisible();
   await expect(page.getByRole('status').filter({hasText:'Checking import permissions…'})).toBeVisible();
   await expect(input).toHaveCount(0);
  }finally{
   release(denied);
  }
  await expect(page.getByText('This account does not have permission to import devices from a file.',{exact:true})).toBeVisible();
  await expect(input).toHaveCount(0);
  expect(writes).toEqual([]);
  await fits();
 });

 test('single-customer access rejects a directory file and previews the right CSV at '+width,async({page,baseURL})=>{
  const {input,writes,fits}=await fixture(page,baseURL,width,()=>single);
  const upload=buffer=>input.setInputFiles({name:'synthetic.csv',mimeType:'text/csv',buffer:Buffer.from(buffer)});
  const preview=page.getByRole('button',{name:'Preview CSV',exact:true});
  await page.goto('/#/assets');
  await page.getByRole('button',{name:'Import & export',exact:true}).click();
  await page.getByRole('menuitem',{name:'Import devices',exact:true}).click();
  await expect(page.getByText('This account can import devices only into its default customer. Use the single-customer template.',{exact:true})).toBeVisible();
  await expect(page.getByRole('link',{name:'Download CSV template with Customer ID'})).toHaveCount(0);
  await expect(page.getByRole('link',{name:'Download single-customer CSV template'})).toBeVisible();
  await fits();
  await upload(csv);
  await preview.press('Enter');
  await expect(page.getByText(/Choose a file based on the single-customer template/)).toBeVisible();
  expect(writes).toEqual([]);
  await upload(singleFile);
  await preview.click();
  await expect(page.getByText('1 of 1 row ready to import.',{exact:true})).toBeVisible();
  expect(writes).toEqual(['/api/assets/import/preview']);
 });

 test('directory upload is disabled after permissions fail on reload at '+width,async({page,baseURL})=>{
  let capabilities=directory;
  const {input,writes,fits}=await fixture(page,baseURL,width,()=>capabilities);
  await page.goto('/#/assets/import');
  await expect(page.getByRole('link',{name:'Download CSV template with Customer ID'})).toBeVisible();
  await expect(input).toHaveCount(1);
  await fits();
  capabilities=null;
  await page.reload();
  await expect(page.getByText('Import permissions could not be checked. Reload the page to try again.',{exact:true})).toBeVisible();
  await expect(input).toHaveCount(0);
  expect(writes).toEqual([]);
  await fits();
 });
}

for(const width of [1512,390,320])test('CSV links and choose/preview controls stay compact at '+width,async({page,baseURL},testInfo)=>{
 let mode=directory;
 const {fits,writes}=await fixture(page,baseURL,width,()=>mode);
 const choose=page.getByRole('button',{name:'Choose file',exact:true}).and(page.locator('button'));
 const preview=page.getByRole('button',{name:'Preview CSV',exact:true});
 const templates=page.getByRole('link',{name:/^Download .*CSV template/});
 const header=page.getByRole('banner');
 for(const [name,capability] of [['directory',directory],['single',single]]){
  mode=capability;
  if(name==='directory')await page.goto('/#/assets/import/customers');else await page.reload();
  await expect(page.locator('html')).toHaveClass('cds--g100');
  if(width===1512){
   const nav=header.getByRole('navigation',{name:'Beacon navigation'});
   await expect(nav.getByRole('link',{name:'Overview',exact:true})).toBeVisible();
   expect(await nav.evaluate(node=>getComputedStyle(node,'::before').display)).toBe('none');
   await expect(header).toHaveCSS('border-bottom-width','1px');
  }
  await expect(templates).toHaveCount(name==='directory'?2:1);
  if(width<=390)for(const anchor of await templates.all())expect((await anchor.boundingBox()).height).toBeGreaterThanOrEqual(24);
  for(const anchor of await templates.all()){
   await anchor.focus();
   await expect(anchor).toBeFocused();
   const geometry=await anchor.evaluate(node=>{
    const ref=document.createRange();ref.selectNodeContents(node);
    const text=ref.getBoundingClientRect(),box=node.getBoundingClientRect();
    const outside=document.elementFromPoint(box.right+4,box.y+box.height/2);
    return {extra:box.width-text.width,largerHit:node.contains(outside)};
   });
   expect(geometry.extra).toBeLessThan(2);
   expect(geometry.largerHit).toBe(false);
  }
  await expect(preview).toBeDisabled();
  await expect(choose).toBeEnabled();
  await expect(choose).toHaveClass(/cds--btn--primary/);
  await expect(preview).toHaveClass(/cds--btn--secondary/);
  const matchesHeight=async()=>{
   const [file,run]=await Promise.all([choose.boundingBox(),preview.boundingBox()]);
   expect(file.height).toBe(run.height);
   expect(file.height).toBe(40);
  };
  await matchesHeight();
  await page.screenshot({path:testInfo.outputPath(name+'-import-dark.png'),animations:'disabled'});
  const selected=page.waitForEvent('filechooser');
  if(width===1512)await choose.press('Enter');else await choose.click();
  const chooser=await selected;
  await chooser.setFiles({name:'synthetic.csv',mimeType:'text/csv',buffer:Buffer.from(name==='directory'?csv:singleFile)});
  await expect(preview).toBeEnabled();
  await matchesHeight();
  await expect(choose).toHaveClass(/cds--btn--secondary/);
  await expect(preview).toHaveClass(/cds--btn--primary/);
  await page.screenshot({path:testInfo.outputPath(name+'-file-selected.png'),animations:'disabled'});
  if(name==='single'){
   if(width===1512)await preview.press('Enter');else await preview.click();
   await expect(page.getByText('1 of 1 row ready to import.',{exact:true})).toBeVisible();
   await expect(preview).toHaveClass(/cds--btn--secondary/);
   await expect(page.getByRole('button',{name:'Commit import',exact:true})).toHaveClass(/cds--btn--primary/);
  }
  await fits();
 }
 expect(writes).toEqual(['/api/assets/import/preview']);
 if(width===1512){
  await page.getByRole('button',{name:'Light mode',exact:true}).click();
  await expect(page.locator('html')).toHaveClass('cds--white');
  await page.screenshot({path:testInfo.outputPath('single-import-light.png'),animations:'disabled'});
 }
});

for(const width of [1512,390])test('single customer CSV requires a new preview if the destination changed at '+width,async({page,baseURL},info)=>{
 const {input,fits}=await fixture(page,baseURL,width,()=>single);
 let previews=0, commits=[];
 await page.route('**/api/assets/import/preview',r=>r.fulfill({json:{
  valid_count:1,row_count:1,problems:[],sha256:'synthetic-'+(++previews)
 }}));
 await page.route('**/api/assets/import/commit',r=>{
  commits.push(r.request().headers()['x-preview-sha256']);
  return commits.length===1?r.fulfill({status:409,json:{detail:{code:'CSV_STATE_CHANGED'}}}):
   r.fulfill({json:{imported_count:1}});
 });
 await page.goto('/#/assets/import');
 await input.setInputFiles({name:'synthetic.csv',mimeType:'text/csv',buffer:Buffer.from(singleFile)});
 const preview=page.getByRole('button',{name:'Preview CSV',exact:true});
 const commit=page.getByRole('button',{name:'Commit import',exact:true});
 await preview.click();
 await commit.press('Enter');
 await expect(page.getByText('A customer, site or device changed after the preview. Preview the file again.')).toBeVisible();
 await expect(commit).toHaveCount(0);
 await expect(preview).toBeEnabled();
 await fits();
 await page.screenshot({path:info.outputPath('destination-changed.png'),animations:'disabled'});
 await preview.press('Enter');
 await commit.click();
 await expect(page.getByText('1 device imported. Advisory evaluation is queued.',{exact:true})).toBeVisible();
 expect(commits).toEqual(['synthetic-1','synthetic-2']);
});
