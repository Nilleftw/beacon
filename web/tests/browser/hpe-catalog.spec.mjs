import {chooseDeviceProduct,chooseDeviceSite} from './device-form-helpers.mjs';
import {expect,test} from '@playwright/test';

const source='https://arubanetworking.hpe.com/techdocs/AOS-CX/Consolidated_RNs/6300-6400%20Release%20Notes/aos-cx-10-16-xx/version-history-5.html';
const catalog={vendor:'hpe',state:'success',payload:{
 models:[{name:'JL665A',product:'AOS-CX'},{name:'S4P42A',product:'AOS-CX'}],
 releases:[
  {product:'AOS-CX',version:'10.13.1005',models:['JL665A'],kind:'release-history',source},
  {product:'AOS-CX',version:'10.16.1006',models:['JL665A','S4P42A'],kind:'release-history',source},
 ]}};
const cases=[
 {family:'AOS-CX',product:'aos-cx',model:'S4P42A',version:'10.16.1006',absent:'10.13.1005'},
];

for(const [width,theme] of [[1512,'dark'],[320,'light']])test('HPE exact switch SKU device observations '+width+' '+theme,async({page},info)=>{
 await page.setViewportSize({width,height:900});await page.addInitScript(theme=>localStorage.setItem('beacon-theme',theme),theme);
 const writes=[],external=[];const origin=new URL(info.project.use.baseURL).origin;
 await page.route('**/*',route=>{
  const request=route.request(),u=new URL(request.url());
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  if(u.origin!==origin){external.push(u.origin);return route.abort();}
  if(request.method()!=='GET'){
   if(u.pathname==='/api/assets'&&request.method()==='POST'){
    writes.push(request.postDataJSON());return route.fulfill({json:{id:'synthetic-added-'+writes.length}});
   }
   return route.abort();
  }
  switch(u.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true,can_manage_accounts:true}});
   case '/api/context':return route.fulfill({json:{tenant_id:'a',name:'Synthetic customer',can_assign_team:false}});
   case '/api/msp/workspaces':return items([{id:'a',name:'Synthetic customer',can_manage:true,can_record:true}]);
   case '/api/sites':return items([{id:'site-a',name:'Synthetic site',site_code:'SITE1'}]);
   case '/api/vendor-catalogs':return items([catalog]);
   case '/api/device-models':{
    const family=u.searchParams.get('family');const search=u.searchParams.get('search')?.toLowerCase()??'';
    const matches=catalog.payload.models.filter(row=>row.product.toLowerCase()===family?.toLowerCase()&&row.name.toLowerCase().includes(search));
    return route.fulfill({json:{items:matches.map((row,i)=>({id:'model-'+i,name:row.name})),can_edit:false}});
   }
  }
  return /^\/(?:api|auth)\//.test(u.pathname)?items([]):route.continue();
 });
 await page.goto('/#/assets/new');
 const action=async button=>width===1512?button.press('Enter'):button.click();
 const shot=async label=>{await page.evaluate(()=>document.fonts.ready);expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);await page.screenshot({path:info.outputPath(label+'.png'),animations:'disabled'});};
 for(const c of cases){
  await expect(page.getByRole('heading',{name:'New device',exact:true})).toBeVisible();
  await chooseDeviceSite(page);
  await page.getByLabel('Hostname',{exact:true}).fill('synthetic-'+c.product.replaceAll(' ','-'));
  await chooseDeviceProduct(page,'HPE Aruba',c.family);
  const model=page.getByRole('combobox',{name:'Model (optional)',exact:true});
  if(c.model){
   await model.fill(c.model);const option=page.getByRole('option',{name:c.model,exact:true});
   await expect(option).toBeVisible();
   if(width===1512){await model.press('ArrowDown');await model.press('Enter');}else await option.click();
   await expect(model).toHaveValue(c.model);
  }else await expect(model).toHaveCount(0);
  const firmware=page.getByRole('combobox',{name:'Installed firmware version'});
  await firmware.fill('10.');
  if(c.model){
   const option=page.getByRole('option',{name:c.version,exact:true});await expect(option).toBeVisible();
   // Opened search must show only exact matching product/model data.
   await expect(page.getByRole('option',{name:c.absent,exact:true})).toHaveCount(0);
   await shot(c.product.replaceAll(' ','-')+'-catalog');
   if(width===1512){if(!await firmware.getAttribute('aria-activedescendant'))await firmware.press('ArrowDown');await firmware.press('Enter');}
   else await option.click();
  }else{
   await firmware.press('Enter');await shot('protect-application-observation');
  }
  await expect(firmware).toHaveValue(c.version);
  await expect(page.getByRole('button',{name:'Add device',exact:true})).toBeEnabled();
  await action(page.getByRole('button',{name:'Add device',exact:true}));
  await expect.poll(()=>writes.length).toBe(cases.indexOf(c)+1);
  expect(writes.at(-1)).toMatchObject({site_id:'site-a',vendor:'hpe',product:c.product,model:c.model,version:c.version});
  await expect(page).toHaveURL(new RegExp('/device/synthetic-added-'+writes.length+'$'));
  if(c!==cases.at(-1))await page.goto('/#/assets/new');
 }
 expect(external).toEqual([]);
});
