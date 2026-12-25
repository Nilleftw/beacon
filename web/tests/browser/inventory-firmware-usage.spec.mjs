import {notes} from './fortios-fixture.mjs';
import {expect,test} from '@playwright/test';

const record={site_id:'test-site',tenant_id:'test-customer',vendor:'fortinet',version:'v7.4.9-build2800',product:'fortios',model:'FG-60F',responsible_team:'East'};
const assets=[
 {...record,id:'east',hostname:'east-gateway.example.test'},
 {...record,id:'west',hostname:'west-gateway.example.test',responsible_team:'West'},
 {...record,id:'manager',hostname:'same-version-manager.example.test',product:'fortimanager',version:'v7.4.9-build2776',model:null},
 {...record,id:'retired',hostname:'retired-manager.example.test',retired_at:'2026-01-01'},
 {...record,id:'other-build',hostname:'other-build.example.test',product:'fortios',version:'v7.4.12-build2902',model:'FG-90G'},
 {...record,id:'unlisted',hostname:'unlisted-build.example.test',version:'v7.4.99-build0000'},
 {...record,id:'other-switch',hostname:'inventory-only-switch.example.test',product:'fortiswitch',version:'7.4.9',model:'FS-148F'},
];

for(const width of [1512,390,320])test('firmware usage deep-links to the exact active release and team at '+width+'px',async({page,baseURL},testInfo)=>{
 const origin=new URL(baseURL).origin;
 const requests=[];
 await page.setViewportSize({width,height:982});
 await page.addInitScript(()=>localStorage.setItem('fortiwatch-workspace-team-v2',JSON.stringify('East')));
 await page.route('**/*',route=>{
  const request=route.request(),url=new URL(request.url());
  if(url.origin!==origin||request.method()!=='GET'){requests.push(request.method());return route.abort();}
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  switch(url.pathname){
   case '/api/fortios-releases':return items(notes);
   case '/auth/session':return route.fulfill({json:{authenticated:true}});
   case '/api/context':return route.fulfill({json:{tenant_id:'test-customer',name:'Synthetic customer'}});
   case '/api/msp/workspaces':return items([{id:'test-customer',name:'Synthetic customer'}]);
   case '/api/teams':return items(['East','West']);
   case '/api/sites':return items([{id:'test-site',name:'Synthetic site'}]);
   case '/api/assets':{
    const scope=url.searchParams.get('team_scope');
    return items(assets.filter(asset=>(!scope||asset.responsible_team===scope)&&
     (!asset.retired_at||url.searchParams.get('include_retired')==='true')));
   }
   default:return /^\/(?:api|auth)\//.test(url.pathname)?items([]):route.continue();
  }
 });
 const tab=name=>page.getByRole('tab',{name,exact:true});
 const table=name=>page.getByRole('table',{name,exact:true});
 const rows=name=>table(name).locator('tbody>tr');
 const button=name=>page.getByRole('button',{name,exact:true});
 const firmwareSearch=page.getByRole('searchbox',{name:'Search firmware releases',exact:true});
 const deviceSearch=page.getByRole('searchbox',{name:'Search devices',exact:true});
 const capture=async name=>{
  await page.evaluate(async()=>{await document.fonts.ready;scrollTo(0,0)});
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  await page.screenshot({path:testInfo.outputPath(name+'.png'),animations:'disabled'});
 };
 await page.goto('/#/assets/firmware');
 await expect(tab('Devices')).toHaveAttribute('aria-description','5 active devices');
 await expect(tab('Models')).toHaveCount(0);
 await firmwareSearch.fill('7.4');
 const releases=table('Firmware releases');
 const zero=rows('Firmware releases').filter({hasText:'7.4.13'});
 await expect(zero).toHaveCount(1);
 await expect(zero.getByRole('link',{name:/installed device/})).toHaveCount(0);
 await expect(rows('Firmware releases')).toHaveCount(6);
 await expect(releases.getByRole('link',{name:'1 installed device using FortiSwitchOS 7.4.9',exact:true})).toBeVisible();
 await button('Filter firmware releases').press('Enter');
 await expect(button('Reset filters')).toBeFocused();
 await page.getByRole('radio',{name:'In use',exact:true}).press('Space');
 await expect(rows('Firmware releases')).toHaveCount(5);
 await expect(zero).toHaveCount(0);
 await page.keyboard.press('Escape');
 await expect(button('Filter firmware releases')).toBeFocused();
 await capture('firmware-in-use');
 const exact=table('Firmware releases').getByRole('link',{name:'1 installed device using FortiOS 7.4.9 · build 2800',exact:true});
 if(width===1512)await exact.press('Enter');else await exact.click();
 await expect(tab('Devices')).toHaveAttribute('aria-selected','true');
 await expect(page).toHaveURL(/#\/assets\/by-firmware\//);
 await expect(page.getByText('Firmware: 7.4.9 · build 2800 · FortiOS',{exact:true})).toBeVisible();
 await expect(tab('Devices')).toHaveAttribute('aria-description','5 active devices');
 await expect(rows('Devices')).toHaveCount(1);
 await expect(table('Devices')).toContainText('east-gateway.example.test');
 await capture('devices-release');
 await deviceSearch.fill('no-such-device');
 await expect(rows('Devices')).toHaveCount(0);
 await deviceSearch.fill('');
 await expect(rows('Devices')).toHaveCount(1);
 await page.goBack();
 await expect(tab('Firmware catalog')).toHaveAttribute('aria-selected','true');
 await expect(firmwareSearch).toHaveValue('7.4');
 await expect(rows('Firmware releases')).toHaveCount(5);
 await button('Reset filters').click();
 await expect(rows('Firmware releases')).toHaveCount(6);
 const otherBuildLink=releases.getByRole('link',{name:'1 installed device using FortiOS 7.4.12 · build 2902',exact:true});
 await otherBuildLink.press('Enter');
 await expect(rows('Devices')).toHaveCount(1);
 await expect(table('Devices')).toContainText('other-build.example.test');
 await button('Remove firmware filter').click();
 await expect(page).toHaveURL(/#\/assets$/);
 await expect(rows('Devices')).toHaveCount(5);
 await tab('Firmware catalog').click();
 await firmwareSearch.fill('7.4');
 await exact.press('Enter');
 await expect(page).toHaveURL(/#\/assets\/by-firmware\//);
 const team=page.getByRole('combobox',{name:width===1512?'Team':'Team: East',exact:true});
 await team.click();
 await expect(page.getByRole('option',{name:'East',exact:true})).toHaveAttribute('aria-selected','true');
 await page.getByRole('option',{name:'West',exact:true}).click();
 await expect(rows('Devices')).toHaveCount(1);
 await expect(table('Devices')).toContainText('west-gateway.example.test');
 await expect(tab('Devices')).toHaveAttribute('aria-description','1 active device');
 await page.goto('/#/assets/by-firmware/unknown');
 await expect(page.getByText('This firmware release is not in the catalogue.',{exact:true})).toBeVisible();
 await expect(table('Devices')).not.toBeVisible();

 await page.goto('/#/assets/firmware/Fortinet/FortiOS');
 const branch=name=>releases.getByRole('row').filter({has:page.getByRole('link',{name:'Browse FortiOS '+name+' releases',exact:true})});
 const branchCount=(name,count)=>width===1512?
  expect(branch(name).locator('[data-table-column="installed"]')).toHaveText(String(count)):
  expect(branch(name).locator('dt').filter({hasText:'Installed devices'}).locator('xpath=following-sibling::dd')).toHaveText(String(count));
 await branchCount('7.4',1);
 await branchCount('7.6',0);
 await page.getByRole('combobox',{name:width===1512?'Team':'Team: West',exact:true}).click();
 await page.getByRole('option',{name:'East',exact:true}).click();
 await branchCount('7.4',3);
 await team.click();
 await page.getByRole('option',{name:'All teams',exact:true}).click();
 await branchCount('7.4',4);
 await capture('branch-installed-counts');
 expect(requests).toEqual([]);
});
