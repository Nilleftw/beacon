import {expect,test} from '@playwright/test';
import fs from 'node:fs/promises';
import {createRequire} from 'node:module';
const ace=process.env.ACE_MODULE?createRequire(import.meta.url)(process.env.ACE_MODULE):null;
if(ace){test.beforeAll(()=>ace.initialize());test.afterAll(()=>ace.close());}

const product=(id,name)=>({id,name,catalog:true,catalog_kind:'firmware'});
const fixture={vendor:'ubiquiti',source_kind:'cvelist',enabled:true,ready:true,deployment_available:true,
 retained:100,available:100,product_generation:1,
 products:[product('unifi os','UniFi OS'),product('unifi switches','UniFi Switches'),
  product('unifi protect cameras','UniFi Protect Cameras')],
 selected_products:['unifi os','unifi protect cameras'],excluded_products:['unifi switches'],
 product_inventory_counts:{'unifi os':2,'unifi switches':3,'unifi protect cameras':0},
 excluded_inventory:3,unrecognized_inventory:1,
 catalog_state:'success',catalog_supported:true,release_count:40,model_count:10,
};
async function setup(page,{operator=true,missing=false,incomplete=false,allZero=false}={}){
 let row=structuredClone(fixture);const writes=[];
 if(!operator){delete row.product_inventory_counts;row.excluded_inventory=0;row.unrecognized_inventory=0;}
 if(missing){row.product_inventory_counts=null;row.excluded_inventory=null;row.unrecognized_inventory=null;}
 if(incomplete){delete row.product_inventory_counts['unifi switches'];}
 if(allZero){row.product_inventory_counts=Object.fromEntries(row.products.map(p=>[p.id,0]));row.excluded_inventory=0;row.unrecognized_inventory=0;}
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),u=new URL(request.url());
  switch(u.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true,role:operator?'operator':'viewer',auth_mode:'local',can_manage_accounts:operator}});
   case '/api/context':return route.fulfill({json:{vendor_modules:true,archive_modules:true}});
   case '/api/vendor-modules':return route.fulfill({json:{items:[row],can_manage:operator}});
   case '/api/sources/history':return route.fulfill({json:{years:3,cutoff_year:2024,can_manage:operator}});
   case '/api/vendor-modules/ubiquiti/products':{
    const body=request.postDataJSON();writes.push(body);
    const selected=body.products??row.products.map(p=>p.id).filter(id=>!body.excluded_products?.includes(id));
    row={...row,selected_products:selected,excluded_products:body.excluded_products??[],
     product_generation:row.product_generation+1,excluded_inventory:row.product_inventory_counts?
      Object.entries(row.product_inventory_counts).reduce((total,[id,n])=>total+(selected.includes(id)?0:n),0):null};
    return route.fulfill({json:{selected_products:selected,excluded_products:row.excluded_products}});
   }
   default:return route.fulfill({json:{items:[],total:0,has_more:false}});
  }
 });
 await page.route('https://**/*',route=>route.abort());
 await page.goto('/#/settings/sources');
 await page.getByRole('button',{name:'Coverage for Ubiquiti'}).click();
 const panel=page.locator('#vendor-modules-row-ubiquiti');
 await expect(panel).toBeVisible();
 return {panel,writes};
}

for(const [width,theme] of [[1512,'dark'],[320,'dark'],[1512,'light']])test('draft inventory exclusion impact '+width+' '+theme,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 await page.addInitScript(theme=>localStorage.setItem('beacon-theme',theme),theme);
 const {panel,writes}=await setup(page);
 const os=panel.getByRole('checkbox',{name:'UniFi OS, Catalog supported',exact:true});
 const switches=panel.getByRole('checkbox',{name:'UniFi Switches, Catalog supported',exact:true});
 const cameras=panel.getByRole('checkbox',{name:'UniFi Protect Cameras, Catalog supported',exact:true});
 const position=()=>switches.evaluate(node=>node.getBoundingClientRect().top+window.scrollY);
 const before=await position();
 const saved=panel.getByText('3 active devices use excluded products',{exact:true});
 await expect(saved).toBeVisible();
 await expect(panel.getByText(/UniFi Switches \(3\)/)).toBeVisible();
 await expect(panel.getByText(/1 active device has an unrecognized product identity/)).toBeVisible();
 await os.press('Space');await expect(panel.getByText('After saving, 5 active devices will use excluded products',{exact:true})).toBeVisible();
 await expect(panel.getByText(/UniFi OS \(2\), UniFi Switches \(3\)/)).toBeVisible();
 await expect(saved).toHaveCount(0);
 expect(await position()).toBe(before);
 expect(writes).toEqual([]);
 await page.screenshot({path:info.outputPath('draft-exclusions.png'),animations:'disabled',fullPage:true});
 if(ace&&width===1512&&theme==='dark'){const report=await ace.scan(page,'draft-product-exclusions');await fs.writeFile(info.outputPath('draft-product-exclusions.native.json'),JSON.stringify(report));console.log('ACE draft',JSON.stringify(report.summary.counts));expect(report.summary.counts.violation).toBe(0);}
 // Undo the draft; saved warning remains.
 await os.press('Space');await expect(panel.getByText(/^After saving,/)).toHaveCount(0);await expect(saved).toBeVisible();
 // Excluding an unused product leaves the impact unchanged, so do not repeat it.
 await cameras.press('Space');await expect(panel.getByText(/^After saving,/)).toHaveCount(0);
 await panel.getByRole('button',{name:'Include products in use'}).press('Enter');
 await expect(switches).toBeChecked();await expect(cameras).not.toBeChecked();
 await expect(panel.getByText('Save to include products used by 3 active devices',{exact:true})).toBeVisible();
 await expect(saved).toHaveCount(0);expect(writes).toEqual([]);
 await panel.getByRole('button',{name:'Save products'}).press('Enter');
 await expect(panel.getByText('Product selection saved.',{exact:true})).toBeVisible();
 expect(writes).toEqual([{products:null,excluded_products:['unifi protect cameras']}]);
 await expect(saved).toHaveCount(0);
 await expect(panel.getByText(/1 active device has an unrecognized product identity/)).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
});

test('missing count map is not zero, Viewer has no product count data',async({page})=>{
 const {panel}=await setup(page,{missing:true});
 await expect(panel.getByText('Device impact is unknown',{exact:true})).toBeVisible();
 await expect(panel.getByRole('button',{name:'Include products in use'})).toHaveCount(0);
 await expect(panel.getByRole('group',{name:'In use',exact:true})).toHaveCount(0);
 await panel.getByRole('checkbox',{name:'UniFi OS, Catalog supported',exact:true}).press('Space');
 await expect(panel.getByText('After saving, device impact is unknown',{exact:true})).toBeVisible();
 await expect(panel.getByText('Save to include products used by 3 active devices',{exact:true})).toHaveCount(0);
});

test('Viewer sees no inventory count or editable selection',async({page})=>{
 const {panel}=await setup(page,{operator:false});
 await expect(panel.getByRole('checkbox')).toHaveCount(0);
 await expect(panel.getByRole('button',{name:'Save products'})).toHaveCount(0);
 await expect(panel.getByText(/active device/)).toHaveCount(0);
 await expect(panel.getByText(/UniFi Switches \(3\)/)).toHaveCount(0);
});

test('partial inventory data cannot classify or include products by guess',async({page})=>{
 const {panel,writes}=await setup(page,{incomplete:true});
 await expect(panel.getByRole('group',{name:'In use',exact:true})).toHaveCount(0);
 await expect(panel.getByRole('button',{name:'Include products in use'})).toHaveCount(0);
 await expect(panel.getByText('3 active devices use excluded products',{exact:true})).toBeVisible();
 await panel.getByRole('checkbox',{name:'UniFi OS, Catalog supported',exact:true}).press('Space');
 await expect(panel.getByText('After saving, device impact is unknown',{exact:true})).toBeVisible();
 await expect(panel.getByRole('button',{name:'Include products in use'})).toHaveCount(0);
 expect(writes).toEqual([]);
});

test('verified zero inventory does not imply a warning or grouping',async({page})=>{
 const {panel,writes}=await setup(page,{allZero:true});
 await expect(panel.getByRole('group',{name:'In use',exact:true})).toHaveCount(0);
 await expect(panel.getByRole('group',{name:'Other products',exact:true})).toHaveCount(0);
 await expect(panel.getByRole('button',{name:'Include products in use'})).toHaveCount(0);
 await expect(panel.getByText(/active device/)).toHaveCount(0);
 expect(writes).toEqual([]);
});
