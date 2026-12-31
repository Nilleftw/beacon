import {notes} from './fortios-fixture.mjs';
import {expect,test} from '@playwright/test';

const team='Synthetic network team';
const tenant_id='smoke-customer';
const assets=[
 {id:'smoke-device-a',hostname:'team-manager.example',site_id:'smoke-site',tenant_id,vendor:'fortinet',
  product:'fortimanager',version:'v7.4.9-build2776',customer_name:'Stale inventory label',responsible_team:team},
 {id:'smoke-device-b',hostname:'outside-team.example',site_id:'smoke-site',tenant_id,vendor:'cisco',
  product:'ios_xe',version:'17.09.01',responsible_team:'Other synthetic team'},
];

test('the built Carbon pilot renders the scoped inventory and documented firmware tab',async({page,baseURL})=>{
 const origin=new URL(baseURL).origin;
 const scriptPaths=[];
 const assetScopes=[];
 const forbidden=[];
 const errors=[];
 let identityPayload;
 page.on('pageerror',error=>errors.push(String(error)));
 await page.route('**/*',route=>{
  const request=route.request(),url=new URL(request.url());
  if(url.origin===origin&&request.method()==='PATCH'&&url.pathname==='/api/assets/smoke-device-a/identity'){
   identityPayload=request.postDataJSON();
   return route.fulfill({status:204});
  }
  if(url.origin!==origin||request.method()!=='GET'){
   forbidden.push({origin:url.origin,method:request.method(),path:url.pathname});
   return route.abort();
  }
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  switch(url.pathname){
   case '/api/fortios-releases':return items(notes);
   case '/auth/session':return route.fulfill({json:{authenticated:true}});
   case '/api/context':return route.fulfill({json:{tenant_id,name:'Synthetic customer',can_assign_team:true}});
   case '/api/msp/workspaces':return items([{id:tenant_id,name:'Synthetic customer',can_manage:true,can_record:true}]);
   case '/api/teams':return items([team,'Other synthetic team']);
   case '/api/msp/overview':return items([{workspace_id:tenant_id,site_id:'smoke-site',site:'Synthetic long Stockholm site with a hyphen-name',site_code:'SYNSTOCKHOLM11'}]);
   case '/api/sites':return items([{id:'smoke-site',name:'Synthetic long Stockholm site with a hyphen-name',site_code:'SYNSTOCKHOLM11'}]);
   case '/api/assets':{
    const scope=url.searchParams.get('team_scope');
    assetScopes.push(scope);
    return items(assets.filter(asset=>scope===null||asset.responsible_team===scope));
   }
   default:
    if(/^\/(api|auth)\//.test(url.pathname))return route.fulfill({status:404,json:{error:{code:'UNMOCKED_PATH'}}});
    if(request.resourceType()==='script')scriptPaths.push(url.pathname);
    return route.continue();
  }
 });
 await page.goto('/#/assets');
 await expect(page.getByRole('heading',{name:'Inventory',level:1})).toBeVisible();
 await expect(page.locator('html')).toHaveClass('cds--g100');
 await expect(page.getByRole('tab',{name:'Devices',exact:true})).toHaveAttribute('aria-selected','true');
 const inventory=page.getByRole('table',{name:'Devices',exact:true});
 await expect(inventory.getByText('team-manager.example',{exact:true})).toBeVisible();
 await expect(inventory.getByText('outside-team.example',{exact:true})).toBeVisible();
 const locationColumn=inventory.getByRole('columnheader',{name:'Customer / Site',exact:true});
 await expect(locationColumn).toBeVisible();
 await expect(inventory.getByRole('columnheader',{name:/^Site (ID|name)$/})).toHaveCount(0);
 const locationCell=inventory.locator('[data-table-column="customer"]').first();
 await expect(locationCell).toContainText('Synthetic customer');
 const siteId=locationCell.getByRole('button',{name:'SYNSTOCKHOLM11',exact:true});
 await expect(inventory.getByRole('link',{name:'SYNSTOCKHOLM11',exact:true})).toHaveCount(0);
 await siteId.focus();
 await expect(page.locator('.cds--definition-tooltip').filter({hasText:'Synthetic long Stockholm site with a hyphen-name'}).first()).toBeVisible();
 await page.keyboard.press('Escape');
 const siteSearch=page.getByRole('searchbox',{name:'Search devices',exact:true});
 await siteSearch.fill('hyphen-name');
 await expect(inventory.locator('tbody>tr')).toHaveCount(2);
 await siteSearch.fill('SYNSTOCKHOLM11');
 await expect(inventory.locator('tbody>tr')).toHaveCount(2);
 await siteSearch.fill('');
 const columnPicker=page.getByRole('button',{name:'Columns',exact:true});
 const columnDialog=page.getByRole('dialog',{name:'Visible columns',exact:true});
 const chooseColumn=name=>columnDialog.locator('label').filter({hasText:new RegExp('^'+name+'$')});
 await columnPicker.press('Enter');
 await expect(columnDialog.getByRole('checkbox',{name:'Customer / Site',exact:true})).toBeChecked();
 await expect(columnDialog.getByRole('checkbox',{name:'Site name',exact:true})).toHaveCount(0);
 await chooseColumn('Customer / Site').click();
 await columnDialog.getByRole('button',{name:'Apply columns',exact:true}).click();
 await expect(locationColumn).toHaveCount(0);
 await columnPicker.press('Enter');
 await chooseColumn('Customer / Site').click();
 await chooseColumn('Product').click();
 await chooseColumn('Team').click();
 await columnDialog.getByRole('button',{name:'Apply columns',exact:true}).click();
 await expect(locationColumn).toBeVisible();
 await expect(inventory.getByRole('cell',{name:'7.4.9 build 2776',exact:true})).toBeVisible();
 await expect(inventory.getByRole('cell',{name:'17.9.1',exact:true})).toBeVisible();
 await expect(inventory).not.toContainText('build2776');
 const hostname=inventory.getByRole('link',{name:'Open team-manager.example',exact:true});
 await hostname.focus();await hostname.press('Enter');
 await expect(page.getByRole('heading',{name:'team-manager.example',level:1})).toBeVisible();
 await expect(page.getByRole('region',{name:'Assignment'})).toContainText('Synthetic customer');
 await expect(page.getByRole('region',{name:'Device information'})).toContainText('Installed firmware7.4.9 build 2776');
 await page.getByRole('link',{name:'Edit device',exact:true}).click();
 await expect(page.getByRole('combobox',{name:'Installed firmware version'})).toHaveValue('7.4.9 build 2776');
 await expect(page.getByRole('button',{name:'Save changes'})).toBeDisabled();
 await page.getByRole('textbox',{name:'Hostname',exact:true}).fill('renamed-device.example');
 await page.getByRole('button',{name:'Save changes'}).press('Enter');
 await expect(page).toHaveURL(/#\/assets$/);
 expect(identityPayload?.hostname).toBe('renamed-device.example');
 expect(identityPayload).not.toHaveProperty('software_version');
 for(const hostname of ['team-manager.example','outside-team.example']){
  const location=inventory.getByRole('row').filter({hasText:hostname}).locator('[data-table-column="customer"]');
  await expect(location).toContainText('Synthetic customer');
  await expect(location).toContainText('SYNSTOCKHOLM11');
 }
 await expect(inventory.getByText('Stale inventory label',{exact:true})).toHaveCount(0);
 await expect(inventory.getByRole('cell',{name:'Cisco IOS XE',exact:true})).toBeVisible();
 await expect(inventory.getByRole('cell',{name:'FortiManager',exact:true})).toBeVisible();
 const teamPicker=page.locator('#workspace-team');
 const selectedTeam=name=>teamPicker.getByText(name,{exact:true}).or(teamPicker.getByRole('combobox',{name:'Team: '+name,exact:true}));
 await expect(selectedTeam('All teams')).toBeVisible();
 const teamColumn=inventory.getByRole('columnheader',{name:/\bTeam\b/});
 await expect(teamColumn).toBeVisible();
 await teamPicker.click();
 await page.getByRole('option',{name:team,exact:true}).click();
 await expect(selectedTeam(team)).toBeVisible();
 await expect(inventory.getByText('outside-team.example',{exact:true})).toHaveCount(0);
 await expect(inventory.getByText('team-manager.example',{exact:true})).toBeVisible();
 expect(assetScopes).toContain(team);
 await expect(teamColumn).toHaveCount(0);
 await expect(inventory.locator('[data-table-column="team"]')).toHaveCount(0);
 const scopeTag=page.getByRole('group',{name:'Active filters',exact:true}).getByText('Team: '+team,{exact:true});
 await expect(scopeTag).toBeVisible();
 await columnPicker.press('Enter');
 await expect(columnDialog.getByRole('checkbox',{name:'Team',exact:true})).toHaveCount(0);
 await columnDialog.getByRole('button',{name:'Apply columns',exact:true}).click();
 await expect(columnPicker).toBeFocused();
 await page.setViewportSize({width:390,height:844});
 await expect(inventory.getByRole('link',{name:'Open team-manager.example',exact:true})).toBeVisible();
 await expect(inventory.getByText('Team',{exact:true})).toHaveCount(0);
 await expect(scopeTag).toBeVisible();
 await page.setViewportSize({width:1512,height:982});
 await teamPicker.click();
 await page.getByRole('option',{name:'All teams',exact:true}).click();
 await expect(scopeTag).toHaveCount(0);
 await expect(teamColumn).toBeVisible();
 await expect(inventory.getByText('outside-team.example',{exact:true})).toBeVisible();
 await teamPicker.click();
 await page.getByRole('option',{name:team,exact:true}).click();
 const firmware=page.getByRole('tab',{name:'Firmware',exact:true});
 await firmware.click();
 await expect(firmware).toHaveAttribute('aria-selected','true');
 await expect(page).toHaveURL(/#\/assets\/firmware$/);
 const releases=page.getByRole('table',{name:'Firmware releases',exact:true});
 const firmwareSearch=page.getByRole('searchbox',{name:'Search firmware releases',exact:true});
 await firmwareSearch.fill('7.4.9');
 const source=page.getByRole('link',{name:'Release notes for FortiOS 7.4.9 build 2800',exact:true});
 await expect(source).toBeVisible();
 await expect(source).toHaveAttribute('href',/^https:\/\/docs\.fortinet\.com\//);
 await expect(source).toHaveAttribute('target','_blank');
 await expect(source).toHaveAttribute('rel','noopener noreferrer');
 await expect(source).toHaveText('Release notes');
 await source.focus();
 await expect(source).toBeFocused();

 await expect(releases.getByRole('row').filter({has:source}).getByRole('link',{name:/installed device/})).toHaveCount(0);
 await page.reload();
 await firmwareSearch.fill('7.4.9');
 await expect(firmware).toHaveAttribute('aria-selected','true');
 await expect(selectedTeam(team)).toBeVisible();
 await expect(source).toBeVisible();
 expect(scriptPaths.every(path=>/^\/assets\/.+\.js$/.test(path))).toBe(true);
 expect(scriptPaths.length).toBeGreaterThan(0);
 expect(forbidden).toEqual([]);
 expect(errors).toEqual([]);
});

test('sign in follows the approved Stitch layout and keeps Carbon form behavior',async({page,baseURL},testInfo)=>{
 const origin=new URL(baseURL).origin;
 let attempts=0,authenticated=false,releaseLogin;
 const loginGate=new Promise(resolve=>{releaseLogin=resolve;});
 await page.route('**/*',async route=>{
  const request=route.request(),url=new URL(request.url());
  if(url.origin!==origin)return route.abort();
  if(url.pathname==='/auth/session')return route.fulfill({json:{auth_mode:'local',authenticated}});
  if(url.pathname==='/auth/local/login'&&request.method()==='POST'){
   attempts++;
   expect(request.postDataJSON().username).toBe('synthetic-operator');
   if(attempts===1)return route.fulfill({status:401,json:{}});
   await loginGate;
   authenticated=true;
   return route.fulfill({status:204});
  }
  if(request.method()!=='GET')return route.abort();
  if(url.pathname==='/api/context')return route.fulfill({json:{tenant_id,name:'Synthetic customer'}});
  if(url.pathname.startsWith('/api/'))return route.fulfill({json:{items:[],has_more:false,total:0}});
  return route.continue();
 });
 await page.goto('/#/assets');
 const heading=page.getByRole('heading',{name:'Beacon',exact:true});
 const description=page.locator('.sign-in-panel header .page-description');
 const credentials=page.locator('form').filter({has:page.locator('#login-password')});
 const user=credentials.getByLabel('Username',{exact:true});
 const password=credentials.locator('#login-password');
 const signIn=credentials.getByRole('button',{name:'Sign in',exact:true});
 const panel=page.locator('.sign-in-panel');
 await expect(heading).toHaveCount(1);
 await expect(description).toHaveCount(0);
 await expect(page.getByRole('link',{name:'Beacon',exact:true})).toHaveCount(0);
 await expect(page.getByRole('button',{name:/^(Dark|Light) mode$/})).toBeVisible();
 for(const width of [1512,390,320]){
  await page.setViewportSize({width,height:982});
  const field=await password.boundingBox(),button=await signIn.boundingBox(),box=await panel.boundingBox();
  expect(Math.round(button.y-field.y-field.height)).toBe(16);
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  expect(button.x).toBe(field.x);
  expect(button.width).toBe(field.width);
  expect(box.width).toBeLessThanOrEqual(440);
  expect(box.x).toBeGreaterThanOrEqual(16);
  expect(box.x+box.width).toBeLessThanOrEqual(width-16);
  if(width===1512){
   expect(Math.round(box.width)).toBe(440);
   expect(Math.abs(box.x+box.width/2-width/2)).toBeLessThanOrEqual(1);
   await page.screenshot({path:testInfo.outputPath('login-desktop.png'),animations:'disabled'});
  }else if(width===390){
   await page.screenshot({path:testInfo.outputPath('login-mobile.png'),animations:'disabled'});
  }
 }
 await user.fill('synthetic-operator');
 await password.fill('wrong-synthetic-password');
 await password.press('Enter');
 const error=credentials.getByText('Sign-in failed. Check your username and password.',{exact:true});
 await expect(error).toBeVisible();
 const errorBox=await error.boundingBox(),fieldBox=await password.boundingBox();
 expect(errorBox.y+errorBox.height).toBeLessThanOrEqual(fieldBox.y);
 await expect(signIn).toBeEnabled();
 await password.fill('example-password');
 await signIn.click();
 await expect(credentials.getByRole('button',{name:'Signing in…',exact:true})).toBeDisabled();
 releaseLogin();
 await expect(heading).toHaveCount(0);
 expect(attempts).toBe(2);
});

test('advisory rows explain fixed firmware and outstanding exposure checks',async({page,baseURL},testInfo)=>{
 const origin=new URL(baseURL).origin;
 const advisory_id='FG-IR-25-934';
 const common={tenant_id,vendor:'fortinet',vendor_advisory_id:advisory_id,product:'fortios',site_id:'smoke-site',workflow_state:'NEW'};
 const rows=[
  {...common,asset_id:'fixed',hostname:'fixed.example',version:'v7.6.8M-build3744',match_state:'NOT_AFFECTED',fixed_firmware_from:'7.6.2',workflow_state:'NEEDS_REVIEW'},
  {...common,asset_id:'pending',hostname:'pending.example',version:'7.6.8',match_state:'AFFECTED',evaluation_stale:true,workflow_state:'RECHECK_PENDING'},
  {...common,asset_id:'still-affected',hostname:'still-affected.example',version:'7.6.7',match_state:'AFFECTED',workflow_state:'NEEDS_REVIEW'},
  {...common,asset_id:'open',hostname:'check.example',version:'7.2.2',match_state:'AFFECTED',exposure_state:'UNKNOWN',verification_action:'CHECK_SSL_VPN_HISTORY'},
  {...common,asset_id:'web-mode',hostname:'web-mode.example',version:'v7.6.7M-build3704',match_state:'AFFECTED',
   exposure_state:'UNKNOWN',verification_action:'CHECK_SSL_VPN_WEB_MODE',matched_firmware_scopes:['7.6.0–7.6.7']},
  {...common,asset_id:'no-reason',hostname:'no-reason.example',version:'7.6.8',match_state:'UNKNOWN',reason:'unmapped reason'},
 ];
 await page.route('**/*',route=>{
  const request=route.request(),url=new URL(request.url());
  if(url.origin!==origin||request.method()!=='GET')return route.abort();
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  switch(url.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true}});
   case '/api/context':return route.fulfill({json:{tenant_id,name:'Synthetic customer'}});
   case '/api/msp/workspaces':return items([{id:tenant_id,name:'Synthetic customer',can_record:false}]);
   case '/api/advisories':return items([{advisory_id,vendor:'fortinet',title:'Synthetic advisory',affected_products:['fortios']}]);
   case '/api/findings':return items(rows);
   default:return /^\/(api|auth)\//.test(url.pathname)?items([]):route.continue();
  }
 });
 await page.goto('/#/advisories/fortinet%3A'+advisory_id);
 const table=page.getByRole('table',{name:'Devices and customers',exact:true});
 const fixed=page.getByRole('row').filter({hasText:'fixed.example'});
 const check=page.getByRole('row').filter({hasText:'check.example'});
 await expect(fixed.getByRole('cell',{name:'Fixed',exact:true})).toBeVisible();
 await expect(page.getByRole('row').filter({hasText:'pending.example'})).toContainText('Reassessment pending');
 await expect(page.getByRole('row').filter({hasText:'still-affected.example'})).toContainText('Decision needs review');
 await expect(check.getByRole('cell',{name:'Unresolved',exact:true})).toBeVisible();
 const webMode=table.getByRole('button',{name:'Details for web-mode.example',exact:true});
 await webMode.click();
 const guidance=table.locator('tr[data-child-row]').filter({hasText:'7.6.0–7.6.7'});
 await expect(guidance).toContainText('Check whether Agentless VPN');
 await webMode.press('Enter');
 await expect(webMode).toBeFocused();
 for(const width of [1512,390,320]){
  await page.setViewportSize({width,height:982});
  const compact=width<500;
  const trigger=(compact?check:fixed).getByRole('button',{name:/Details for/});
  await trigger.scrollIntoViewIfNeeded();
  const box=await trigger.boundingBox();
  expect(box.x).toBeGreaterThanOrEqual(0);
  expect(box.x+box.width).toBeLessThanOrEqual(width);
  if(compact)await trigger.click();
  else await trigger.press('Enter');
  const details=table.locator('tr[data-child-row]').filter({hasText:'Assessment evidence'});
  await expect(details).toBeVisible();
  if(compact){
   await expect(details).toContainText('Check whether SSL-VPN was ever enabled.');
   await expect(details).toContainText('Actual exposure has not been determined.');
  }else{
   await expect(details.getByRole('region',{name:'Next step'})).toContainText('The recorded firmware includes the fix.');
   await expect(details.getByRole('region',{name:'Next step'})).toContainText(/7\.6\.2\s*or later in the same branch/);
  }
  await details.screenshot({path:testInfo.outputPath('explanation-'+width+'.png')});
  await trigger.press('Enter');
  await expect(details).toHaveCount(0);
  await expect(trigger).toBeFocused();
 }
});

test('advisory counts keep fixed meanings and separate zero from no assessment',async({page,baseURL},testInfo)=>{
 const origin=new URL(baseURL).origin;
 const cases=[
  {advisory_id:'FG-IR-26-900',title:'Synthetic active',published_date:'2026-03-03',updated_date:'2026-03-04',affected_products:['fortios','fortimanager','fortianalyzer'],
   fortinet_affected_ranges:{entries:{0:{'FortiOS 7.2':['7.2 (all versions)'],'FortiOS 7.4':['7.4 (all versions)'],'FortiOS 7.6':['7.6.0 through 7.6.7'],'FortiOS 8.0':['8.0.0']}}}},
  {advisory_id:'FG-IR-26-901',title:'Synthetic done',published_date:'2026-03-02'},
  {advisory_id:'FG-IR-26-902',title:'Synthetic unassessed'},
  {advisory_id:'FG-IR-26-903',title:'Synthetic review for an international distribution network and remote-access appliance with a longer advisory title',published_date:'2026-03-04'},
 ].map(a=>({...a,vendor:'fortinet'})).concat([{advisory_id:'cisco-sa-preview-1',title:'Synthetic Cisco',published_date:'2026-02-28',
  vendor:'cisco',source_url:'https://example.test/machine-readable.json',affected_products:['Cisco IOS XE Software','IOS']}]);
 const overview=[
  {advisory_id:'FG-IR-26-900',vendor:'fortinet',open_decisions:4,workflow_review_assets:1,unresolved_assets:2,pending_recheck:1},
  {advisory_id:'FG-IR-26-901',vendor:'fortinet',open_decisions:0,unresolved_assets:0,completed_decisions:0,verified_fixed_assets:2},
  {advisory_id:'FG-IR-26-903',vendor:'fortinet',pending_recheck:1},
 ];
 await page.route('**/*',route=>{
  const request=route.request(),url=new URL(request.url());
  if(url.origin!==origin||request.method()!=='GET')return route.abort();
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  switch(url.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true}});
   case '/api/context':return route.fulfill({json:{tenant_id,name:'Synthetic customer'}});
   case '/api/msp/workspaces':return items([{id:tenant_id,name:'Synthetic customer'}]);
   case '/api/advisories':return items(cases);
   case '/api/msp/advisory-status':return items(overview);
   default:return /^\/(api|auth)\//.test(url.pathname)?items([]):route.continue();
  }
 });
 await page.goto('/#/advisories');
 const table=page.getByRole('table',{name:'Advisories',exact:true});
 await expect(table).toBeVisible();
 const panel=page.getByRole('complementary',{name:'Advisory filters'});
 const work=panel.getByRole('combobox',{name:/^Work/});
 const published=panel.getByRole('combobox',{name:'Published',exact:true});
 const workMenu=panel.getByRole('listbox',{name:/^Work/});
 const workChoice=value=>workMenu.getByRole('option',{name:value==='review'?'Needs review':'Unresolved',exact:true});
 const periodLabels={any:'Any date',7:'Last 7 days',30:'Last 30 days',custom:'Custom'};
 const choose=async(group,value)=>{
  await group.press('Enter');
  if(group===work){
   for(const option of ['unresolved','review']){
    const field=workChoice(option);
    if((await field.getAttribute('aria-selected')==='true')!==(value===option))await field.click();
   }
   await work.press('Escape');
   return;
  }
  await panel.getByRole('option',{name:periodLabels[value],exact:true}).click();
 };
 const expectWorkSelected=async value=>{
  await work.press('Enter');
  await expect(workChoice(value)).toHaveAttribute('aria-selected','true');
  await work.press('Escape');
 };
 const tableFilter=page.getByRole('button',{name:'Filter advisories',exact:true});
 await expect(work).toBeHidden();
 await tableFilter.press('Enter');
 await expect(work.getByText('All',{exact:true})).toBeVisible();
 await expect(published.getByText('Any date',{exact:true})).toBeVisible();
 await expect(table.getByText('Synthetic active',{exact:true})).toBeVisible();
 for(const mode of ['unresolved','review']){
  await choose(work,mode);
  await expect(table.getByText('Synthetic active',{exact:true})).toBeVisible();
  await expect(table.getByText(/^Synthetic review for/)).toHaveCount(mode==='review'?1:0);
  await expect(table.getByText('Synthetic done',{exact:true})).toHaveCount(0);
 }
 await choose(work,'all');
 await page.clock.setFixedTime(new Date('2026-03-09T23:30:00Z'));
 await choose(published,'7');
 await expect(table.getByText('Synthetic active',{exact:true})).toHaveCount(0);
 await expect(table.getByText('Synthetic unassessed',{exact:true})).toHaveCount(0);
 await expect(table.getByText(/^Synthetic review for/)).toBeVisible();
 await choose(work,'review');
 const vendor=panel.getByRole('combobox',{name:/^Vendor Total items selected/});
 await vendor.click();
 await panel.getByRole('option',{name:'Fortinet',exact:true}).click();
 await expect(vendor).toHaveAccessibleName(/Total items selected: 1/);
 await vendor.press('Escape');
 await expect(published.getByRole('button')).toHaveCount(0);
 await published.press('Escape');
 await expect(table.locator('tbody > tr')).toHaveCount(1);
 await table.getByRole('link',{name:'Open FG-IR-26-903',exact:true}).click();
 await page.getByRole('link',{name:'Back to Advisories',exact:true}).click();
 await tableFilter.click();
 await expectWorkSelected('review');
 await expect(published.getByText('Last 7 days',{exact:true})).toBeVisible();
 await expect(table.locator('tbody > tr')).toHaveCount(1);
 await published.press('Escape');
 await page.getByRole('button',{name:'Reset filters',exact:true}).click();
 await tableFilter.click();
 await choose(work,'all');
 await choose(published,'custom');
 await page.getByLabel('From date (Stockholm)',{exact:true}).fill('2026-03-04');
 await page.getByLabel('To date (Stockholm)',{exact:true}).fill('2026-03-04');
 await expect(table.getByText('Synthetic active',{exact:true})).toHaveCount(0);
 await expect(table.getByText(/^Synthetic review for/)).toBeVisible();
 await page.getByLabel('From date (Stockholm)',{exact:true}).fill('2026-03-03');
 await page.getByLabel('To date (Stockholm)',{exact:true}).fill('2026-03-03');
 await expect(table.getByText('Synthetic active',{exact:true})).toBeVisible();
 await expect(table.getByText('Synthetic done',{exact:true})).toHaveCount(0);
 await published.press('Escape');
 await page.getByRole('searchbox').fill('does not match');
 const emptyMessage=page.getByText('No advisories match these filters.',{exact:true});
 const widen=page.getByRole('button',{name:'Search all advisories',exact:true});
 const zero=page.getByRole('status',{name:'Advisories result count'});
 await expect(zero).toHaveCount(0);
 await expect(table).toHaveCount(0);
 await expect(widen).toBeVisible();
 const [messageBox,actionBox]=await Promise.all([emptyMessage.boundingBox(),widen.boundingBox()]);
 expect(actionBox.y).toBeGreaterThan(messageBox.y+messageBox.height);
 await widen.press('Enter');
 const all=page.getByRole('tab',{name:'All',exact:true});
 await expect(all).toBeFocused();
 await expect(all).toHaveAttribute('aria-selected','true');
 await expect(page.getByRole('searchbox')).toHaveValue('does not match');
 const reset=page.getByRole('button',{name:'Reset advisory filters',exact:true});
 await expect(reset).toBeVisible();
 await reset.press('Enter');
 await expect(tableFilter).toBeFocused();
 await expect(page.getByRole('searchbox')).toHaveValue('does not match');
 await page.getByRole('searchbox').fill('');
 await tableFilter.click();
 await expect(work.getByText('All',{exact:true})).toBeVisible();
 await expect(published.getByText('Any date',{exact:true})).toBeVisible();
 await choose(work,'all');
 await published.press('Escape');
 const row=text=>table.getByRole('row').filter({hasText:text});
 const numbers=r=>r.locator('td[data-table-column="remainingCount"]');
 await expect(numbers(row('Synthetic active'))).toHaveText(['7']);
 await expect(numbers(row('Synthetic done'))).toHaveText(['0']);
 await expect(numbers(row('Synthetic unassessed')).locator('.advisory-count-secondary')).toHaveText('Not assessed');
 const open=table.getByRole('columnheader',{name:/Work remaining/}).getByRole('button');
 await open.press('Enter');
 await expect(table.locator('tbody tr').first()).toContainText('Synthetic done');
 const advisoryContentX=()=>row('Synthetic active').locator('td[data-table-column="advisory"] .megatable-advisory-title').evaluate(el=>el.getBoundingClientRect().x);
 for(const width of [1920,1512,1065,390,320]){
  await page.setViewportSize({width,height:844});
  if(width<500){
   const sortAndFilter=page.getByRole('button',{name:'Sort',exact:true});
   await tableFilter.click();
   const panelBox=await panel.boundingBox();
   expect(panelBox.x).toBeGreaterThanOrEqual(0);
   expect(panelBox.x+panelBox.width).toBeLessThanOrEqual(width);
   await choose(work,'review');
   await expectWorkSelected('review');
   await choose(published,'30');
   await expect(published.getByText('Last 30 days',{exact:true})).toBeVisible();
   await choose(published,'any');
   await choose(work,'all');
   await published.press('Escape');
   await expect(panel).toBeHidden();
   await expect(sortAndFilter).toHaveAttribute('aria-expanded','false');
   await expect(row('Synthetic active')).toContainText('Work remaining: 7');
   const target=row('Synthetic active').getByRole('link',{name:'Open FG-IR-26-900'});
   const box=await target.boundingBox();
   expect(box.x+box.width).toBeLessThanOrEqual(width);
  }
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  if([1512,1065,390].includes(width)){
   await page.evaluate(()=>scrollTo(0,0));
   await page.screenshot({path:testInfo.outputPath('advisory-work-published-'+width+'.png'),animations:'disabled'});
  }
  const closedX=await advisoryContentX();
  const expand=row('Synthetic active').locator('button[aria-expanded]').first();
  if(width===1512){await expand.focus();await expand.press('Enter');}else await expand.click();
  const products=table.getByRole('region',{name:'Affected products',exact:true});
  await expect(products.getByRole('listitem')).toHaveText(['fortios','fortimanager','fortianalyzer']);
  await expect(table.getByRole('region',{name:'Affected versions',exact:true})).toHaveCount(0);
  const summary=table.getByRole('region',{name:'Summary',exact:true});
  await expect(summary.getByText('Published 2026-03-03',{exact:true})).toHaveCount(width<1056?1:0);
  await expect(summary.getByText('Updated 2026-03-04',{exact:true})).toBeVisible();
  await expect(summary.getByRole('link',{name:'Fortinet PSIRT',exact:true})).toHaveAttribute('href','https://fortiguard.fortinet.com/psirt/FG-IR-26-900');
  const expandedX=await advisoryContentX();
  expect(Math.abs(expandedX-closedX),'opening the summary must not move the advisory title').toBeLessThan(0.5);
  // Page capture avoids element screenshot scrolling the table sideways at laptop widths.
  await page.screenshot({path:testInfo.outputPath('advisory-preview-products-'+width+'.png'),animations:'disabled'});
  await expand.click();
  await expect(products).toHaveCount(0);
  const collapsedX=await advisoryContentX();
  expect(Math.abs(collapsedX-closedX),'closing the summary must restore the advisory title position').toBeLessThan(0.5);
  await page.getByRole('tab',{name:'All',exact:true}).click();
  const ciscoExpand=row('Synthetic Cisco').locator('button[aria-expanded]').first();
  await ciscoExpand.click();
  if(width>=1056){
   const rowProducts=row('Synthetic Cisco').locator('.megatable-product-preview');
   await expect(rowProducts).toHaveText('Cisco IOS XE / IOS');
   await expect(rowProducts.locator('..')).toHaveAttribute('title','Cisco IOS XE Software, IOS');
  }
  // Full vendor labels remain in the expansion even when the shortened labels fit.
  await expect(products.getByRole('listitem')).toHaveText(['Cisco IOS XE Software','IOS']);
  await expect(summary.getByRole('link',{name:'Cisco Security Advisory',exact:true})).toHaveAttribute('href','https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-preview-1');
  await ciscoExpand.click();
 }
});

test('advisory header opens and closes only the current filtered page',async({page,baseURL},testInfo)=>{
 const origin=new URL(baseURL).origin;
 const cases=Array.from({length:27},(_,i)=>({
  advisory_id:'FG-IR-26-'+(900+i),title:'Synthetic case '+String(i+1).padStart(2,'0')+(i%2===0?' group A':' group B'),
  vendor:'fortinet',affected_products:['FortiOS'],published_date:'2026-03-03',vendor_summary:'Synthetic advisory description.',cisa_kev:i%2===0,
 }));
 await page.route('**/*',route=>{
  const request=route.request(),url=new URL(request.url());
  if(url.origin!==origin||request.method()!=='GET')return route.abort();
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  switch(url.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true}});
   case '/api/context':return route.fulfill({json:{tenant_id,name:'Synthetic customer'}});
   case '/api/msp/workspaces':return items([{id:tenant_id,name:'Synthetic customer'}]);
   case '/api/advisories':return items(cases);
   case '/api/msp/advisory-status':return items(cases.map(a=>({vendor:a.vendor,advisory_id:a.advisory_id,open_decisions:1})));
   default:return /^\/(api|auth)\//.test(url.pathname)?items([]):route.continue();
  }
 });
 await page.goto('/#/advisories');
 const table=page.getByRole('table',{name:'Advisories',exact:true});
 const previews=table.getByRole('region',{name:'Summary',exact:true});
 const expand=table.getByRole('button',{name:'Expand all',exact:true});
 const collapse=table.getByRole('button',{name:'Collapse all',exact:true});
 const search=page.getByRole('searchbox',{name:'Search advisories',exact:true});
 await page.setViewportSize({width:1512,height:982});
 await expect(table.locator('tbody>tr').first()).toBeVisible();
 const sortHeader=table.getByRole('columnheader',{name:/^Advisory title/});
 const sortButton=sortHeader.getByRole('button',{name:'Advisory title',exact:true});
 const source=await sortHeader.evaluate(th=>{
  const table=th.closest('table');
  const cell=table.tBodies[0].rows[0].cells[th.cellIndex];
  const button=th.querySelector('button');
  return {
   inset:button.getBoundingClientRect().left-th.getBoundingClientRect().left,
   labelDelta:th.querySelector('.cds--table-header-label').getBoundingClientRect().left-
    cell.getBoundingClientRect().left-parseFloat(getComputedStyle(cell).paddingInlineStart),
  };
 });
 expect(Math.abs(source.inset)).toBeLessThan(1);
 expect(Math.abs(source.labelDelta)).toBeLessThan(1);
 const headerBox=await sortHeader.boundingBox();
 await page.mouse.move(headerBox.x+2,headerBox.y+headerBox.height/2);
 await expect.poll(()=>sortButton.evaluate(el=>el.matches(':hover'))).toBe(true);
 await expect(table.getByRole('button',{name:/Filter (Product|KEV|Severity|Vendor)/})).toHaveCount(0);
 const scrollRegion=page.getByRole('region',{name:'Advisories table',exact:true});
 await expect(scrollRegion).toHaveAttribute('data-page-sticky','true');
 const initialRowY=await table.locator('tbody tr').first().evaluate(el=>el.getBoundingClientRect().y);
 await scrollRegion.focus();
 await page.keyboard.press('PageDown');
 await expect.poll(()=>page.evaluate(()=>window.scrollY)).toBeGreaterThan(100);
 expect(await scrollRegion.evaluate(el=>el.scrollTop)).toBe(0);
 const stickyTop=await sortHeader.evaluate(el=>el.getBoundingClientRect().top);
 expect(Math.abs(stickyTop-48)).toBeLessThan(2);
 expect(await table.locator('tbody tr').first().evaluate(el=>el.getBoundingClientRect().y)).toBeLessThan(initialRowY-100);
 const aligned=await table.evaluate(el=>Array.from(el.tHead.rows[0].cells,(th,index)=>{
  const left=th.getBoundingClientRect(),right=el.tBodies[0].rows[0].cells[index].getBoundingClientRect();
  return Math.abs(left.x-right.x)<.5&&Math.abs(left.width-right.width)<.5;
 }).every(Boolean));
 expect(aligned).toBe(true);
 await page.setViewportSize({width:1280,height:720});
 await expect(scrollRegion).toHaveAttribute('data-page-sticky','true');
 await scrollRegion.evaluate(el=>window.scrollTo(0,el.getBoundingClientRect().top+window.scrollY+250));
 await expect.poll(()=>sortHeader.evaluate(el=>el.getBoundingClientRect().top)).toBeCloseTo(48,0);
 expect(await scrollRegion.evaluate(el=>[el.scrollTop,el.scrollHeight-el.clientHeight])).toEqual([0,0]);
 await page.screenshot({path:testInfo.outputPath('advisories-laptop-sticky.png'),animations:'disabled'});
 await page.setViewportSize({width:1512,height:982});
 await page.evaluate(()=>window.scrollTo(0,0));
 const actionHeader=table.getByRole('columnheader',{name:'Open',exact:true});
 const staticBackground=await actionHeader.evaluate(el=>getComputedStyle(el).backgroundColor);
 await actionHeader.hover();
 await expect(actionHeader).toHaveCSS('background-color',staticBackground);
 await page.setViewportSize({width:1065,height:982});
 const cveFits=await table.locator('tbody td[data-table-column="cve"]').first().evaluate(cell=>{
  const range=document.createRange();
  range.selectNodeContents(cell);
  return Array.from(range.getClientRects()).every(rect=>rect.right<=cell.getBoundingClientRect().right+0.5);
 });
 expect(cveFits).toBe(true);
 await page.setViewportSize({width:1512,height:982});
 await expect(expand).toHaveAttribute('aria-expanded','false');
 await expand.focus();
 await expect(page.getByRole('tooltip',{name:'Expand all',exact:true})).toBeVisible();
 await expand.press('Enter');
 await expect(previews).toHaveCount(25);
 await expect(collapse).toBeFocused();
 await expect(collapse).toHaveAttribute('aria-expanded','true');
 await page.getByRole('button',{name:/Next page/i}).click();
 await expect(previews).toHaveCount(0);
 await expect(expand).toBeVisible();
 await table.locator('tbody button[aria-expanded]').first().click();
 await expect(previews).toHaveCount(1);
 await collapse.click();
 await expect(previews).toHaveCount(0);
 await page.getByRole('button',{name:/Previous page/i}).click();
 await expect(previews).toHaveCount(25);
 await search.fill('group A');
 await expect(previews).toHaveCount(13);
 await collapse.click();
 await expect(previews).toHaveCount(0);
 await search.fill('group B');
 await expect(previews).toHaveCount(12);
 await collapse.click();
 await search.fill('does not match');
 await expect(expand).toHaveCount(0);
 await expect(collapse).toHaveCount(0);
 await search.fill('case 01');
 for(const width of [1512,390,320]){
  await page.setViewportSize({width,height:844});
  await expand.click();
  await expect(previews).toHaveCount(1);
  const target=await collapse.boundingBox();
  expect(target.x).toBeGreaterThanOrEqual(0);
  expect(target.x+target.width).toBeLessThanOrEqual(width);
  const actionOffset=await table.locator('td[data-table-column="open"]').first().evaluate(cell=>{
   const a=cell.querySelector('a').getBoundingClientRect();
   const c=cell.getBoundingClientRect();
   return (a.left+a.width/2)-(c.left+c.width/2);
  });
  expect(Math.abs(actionOffset)).toBeLessThan(1);
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  await table.locator('thead').screenshot({path:testInfo.outputPath('advisory-expand-'+width+'.png')});
  await collapse.click();
 }
});

test('both device tables customize columns independently and export in table order',async({page,baseURL},testInfo)=>{
 const origin=new URL(baseURL).origin;
 const advisory_id='FG-IR-26-900';
 const devices=assets.map(a=>({...a,model:a.id===assets[0].id?'=not-a-formula':'Synthetic model'}));
 const findings=devices.map(a=>({...a,asset_id:a.id,match_state:'AFFECTED',workflow_state:'NEW'}));
 await page.route('**/*',route=>{
  const request=route.request(),u=new URL(request.url());
  if(u.origin!==origin||request.method()!=='GET')return route.abort();
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  switch(u.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true}});
   case '/api/context':return route.fulfill({json:{tenant_id,name:'Synthetic customer'}});
   case '/api/msp/workspaces':return items([{id:tenant_id,name:'Synthetic customer',can_manage:true,can_record:true}]);
   case '/api/sites':return items([{id:'smoke-site',name:'Synthetic smoke site'}]);
   case '/api/assets':return items(devices);
   case '/api/advisories':return items([{advisory_id,vendor:'fortinet',title:'Synthetic advisory',affected_products:['fortios']}]);
   case '/api/findings':return items(findings);
   default:return /^\/(api|auth)\//.test(u.pathname)?items([]):route.continue();
  }
 });
 await page.goto('/#/assets');
 const table=page.getByRole('table',{name:'Devices',exact:true});
 const inventoryChooser=page.getByRole('button',{name:'Columns',exact:true});
 const advisoryChooser=page.getByRole('button',{name:'Columns',exact:true});
 const popup=page.getByRole('dialog',{name:'Visible columns',exact:true});
 const apply=popup.getByRole('button',{name:'Apply columns',exact:true});
 const keys=t=>t.locator('tbody tr').first().locator('[data-table-column]').evaluateAll(cells=>cells.map(c=>c.dataset.tableColumn));
 const position=async(t,left,right)=>{const hs=await keys(t);expect(hs).toEqual(expect.arrayContaining([left,right]));expect(hs.indexOf(left)).toBeLessThan(hs.indexOf(right));};
 const label=name=>popup.locator('label').filter({hasText:new RegExp('^'+name+'$')});
 const csv=async subject=>{
  if(subject==='device inventory'){
   await page.getByRole('button',{name:'Import & export',exact:true}).click();
   await page.getByRole('menuitem',{name:'Export visible columns',exact:true}).click();
  }else {
   await page.getByRole('button',{name:'Reports & export',exact:true}).click();
   await page.getByRole('menuitem',{name:'Export devices',exact:true}).click();
  }
  const dialog=page.getByRole('dialog',{name:'Export '+subject,exact:true});
  const event=page.waitForEvent('download');
  await dialog.getByRole('button',{name:'Download CSV',exact:true}).click();
  const download=await event;
  const stream=await download.createReadStream();
  let text='';for await(const chunk of stream)text+=chunk;
  return text;
 };
 await expect(table).toBeVisible();
 await position(table,'model','firmware');
 await inventoryChooser.press('Enter');
 await expect(popup).toBeVisible();
 await expect(popup.getByRole('checkbox',{name:'Open',exact:true})).toBeDisabled();
 await label('Vendor').click();
 await popup.getByRole('button',{name:'Move Installed firmware up',exact:true}).press('Enter');
 await apply.press('Enter');
 await expect(inventoryChooser).toBeFocused();
 await expect(popup).toHaveCount(0);
 await page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));
 await expect(inventoryChooser).toBeFocused();
 await expect(table.getByRole('columnheader',{name:/Vendor/})).toHaveCount(0);
 await position(table,'firmware','model');
 await page.getByRole('searchbox',{name:'Search devices',exact:true}).fill('team-manager');
 const exported=await csv('device inventory');
 expect(exported.split('\r\n')[0]).toContain('"Installed firmware","Model"');
 expect(exported.split('\r\n')[0]).not.toContain('"Vendor"');
 expect(exported).toContain("'=not-a-formula");
 expect(exported).not.toContain('outside-team.example');
 await page.reload();
 await expect(table).toBeVisible();
 await position(table,'firmware','model');
 await expect(table.getByRole('columnheader',{name:/Vendor/})).toHaveCount(0);
 for(const width of [1512,390,320]){
  await page.setViewportSize({width,height:844});
  await inventoryChooser.click();
  await expect(popup).toBeVisible();
  await expect.poll(async()=>{
   const box=await popup.boundingBox();
   return Boolean(box&&box.x>=0&&box.x+box.width<=width+1);
  }).toBe(true);
  await popup.screenshot({path:testInfo.outputPath('inventory-columns-'+width+'.png')});
  await page.keyboard.press('Escape');
  await expect(inventoryChooser).toBeFocused();
  }
 await page.setViewportSize({width:1512,height:844});
 await page.goto('/#/advisories/fortinet%3A'+advisory_id);
 const findingsTable=page.getByRole('table',{name:'Devices and customers',exact:true});
 await expect(findingsTable).toBeVisible();
 await position(findingsTable,'model','firmware');
 await advisoryChooser.click();
 await expect(popup.getByRole('checkbox',{name:'Installed firmware',exact:true})).toBeChecked();
 await expect(popup.getByRole('checkbox',{name:'Model',exact:true})).toBeChecked();
 await popup.getByRole('button',{name:'Move Installed firmware up',exact:true}).click();
 await apply.click();
 await expect(popup).toHaveCount(0);
 await expect(advisoryChooser).toBeFocused();
 await page.evaluate(()=>new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve))));
 await expect(advisoryChooser).toBeFocused();
 await position(findingsTable,'firmware','model');
 const advisoryCsv=await csv('this advisory');
 expect(advisoryCsv.split('\r\n')[0]).toContain('"Advisory"');
 expect(advisoryCsv.split('\r\n')[0]).toContain('"Installed firmware","Model"');
 await page.goto('/#/assets');
 await expect(table).toBeVisible();
 await position(table,'firmware','model');
});

test('Fixed and editable Not applicable share completed-status typography',async({page,baseURL},testInfo)=>{
 const origin=new URL(baseURL).origin, advisory_id='FG-IR-26-060';
 const common={tenant_id,vendor:'fortinet',vendor_advisory_id:advisory_id,product:'fortios',site_id:'smoke-site',version:'7.4.13',responsible_team:'Synthetic team'};
 let canRecord=true;
 const findings=[
  {...common,asset_id:'fixed',hostname:'patched.example',match_state:'NOT_AFFECTED',fixed_firmware_from:'7.4.11',workflow_state:'NEEDS_REVIEW'},
  {...common,asset_id:'excluded',hostname:'excluded.example',match_state:'AFFECTED',workflow_state:'NOT_APPLICABLE'},
  {...common,asset_id:'open',hostname:'open.example',match_state:'AFFECTED',workflow_state:'NEW'},
  {...common,asset_id:'investigating',hostname:'investigating.example',match_state:'AFFECTED',workflow_state:'INVESTIGATING'},
  {...common,asset_id:'planned',hostname:'planned.example',match_state:'AFFECTED',workflow_state:'PLANNED'},
  {...common,asset_id:'review',hostname:'review.example',match_state:'UNKNOWN',workflow_state:'NEEDS_REVIEW'},

 ];
 await page.route('**/*',route=>{
  const request=route.request(),url=new URL(request.url());
  if(url.origin!==origin||request.method()!=='GET')return route.abort();
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  switch(url.pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true}});
   case '/api/context':return route.fulfill({json:{tenant_id,name:'Synthetic customer'}});
   case '/api/msp/workspaces':return items([{id:tenant_id,name:'Synthetic customer',can_record:canRecord}]);
   case '/api/advisories':return items([{advisory_id,vendor:'fortinet',title:'Synthetic advisory',affected_products:['fortios']}]);
   case '/api/findings':return items(findings);
   default:return /^\/(api|auth)\//.test(url.pathname)?items([]):route.continue();
  }
 });
 await page.goto('/#/advisories/fortinet%3A'+advisory_id+'/home');
 const table=page.getByRole('table',{name:'Devices and customers',exact:true});
 const fixedRow=table.getByRole('row').filter({hasText:'patched.example'});
 const notRow=table.getByRole('row').filter({hasText:'excluded.example'});
 const fixed=fixedRow.getByText('Fixed',{exact:true});
 const select=notRow.getByRole('combobox',{name:'Change status for excluded.example',exact:true});
 const style=el=>el.evaluate(n=>{
  const css=getComputedStyle(n);
  return [css.fontFamily,css.fontSize,css.fontWeight,css.lineHeight,css.letterSpacing,css.color];
 });
 for(const width of [1512,1065,390,320]){
  await page.setViewportSize({width,height:982});
  await expect(fixed).toBeVisible();
  await expect(select).toBeEnabled();
  await expect(select.locator('.cds--list-box__label')).toHaveText('Not applicable');
  const editableText=select.locator('.advisory-completed-label > span');
  await expect(editableText).toHaveText('Not applicable');
  expect(await style(fixed)).toEqual(await style(editableText));
  if(width<=390){
   const relativeTextTop=locator=>locator.evaluate(el=>{
    const heading=el.closest('.advisory-device-compact-heading');
    const textRange=document.createRange();textRange.selectNodeContents(el);
    return textRange.getBoundingClientRect().top-heading.querySelector('strong').getBoundingClientRect().bottom;
   });
   expect(await relativeTextTop(fixed)).toBeCloseTo(await relativeTextTop(editableText),0);
   expect(await relativeTextTop(fixed)).toBeGreaterThanOrEqual(0);
   const relativeIconTop=locator=>locator.evaluate(el=>{
    const heading=el.closest('.advisory-device-compact-heading');
    return el.getBoundingClientRect().top-heading.querySelector('strong').getBoundingClientRect().bottom;
   });
   expect(await relativeIconTop(fixedRow.locator('.advisory-completion-icon'))).toBeCloseTo(await relativeIconTop(select.locator('.advisory-completion-icon')),0);
  }
  expect(await fixedRow.getByRole('combobox').count()).toBe(0);
  expect(await page.evaluate(()=>document.documentElement.scrollWidth-innerWidth)).toBe(0);
  await table.getByRole('button',{name:'Details for patched.example'}).press('Enter');
  await table.getByRole('button',{name:'Details for excluded.example'}).click();
  const details=table.locator('tr[data-child-row]');
  await expect(details.getByText('Assessment evidence',{exact:true})).toHaveCount(2);
  await expect(details.getByText('Not applicable',{exact:true})).toHaveCount(0);
  await expect(fixed).toBeVisible();
  await expect(select.locator('.cds--list-box__label')).toHaveText('Not applicable');
  await table.getByRole('button',{name:'Details for patched.example'}).press('Enter');
  await table.getByRole('button',{name:'Details for excluded.example'}).press('Enter');
  if(width===1512||width===390)await table.screenshot({path:testInfo.outputPath('completed-'+width+'.png')});
 }
 await select.click();
 await page.getByRole('option',{name:'Investigating',exact:true}).click();
 const dialog=page.getByRole('dialog',{name:'Change status for excluded.example'});
 await expect(dialog.getByText('Not applicable',{exact:true})).toBeVisible();
 await dialog.getByRole('button',{name:'Cancel',exact:true}).press('Enter');
 await expect(select).toBeFocused();
 await page.setViewportSize({width:390,height:982});
 const remaining=[['open','Unresolved'],['investigating','Investigating'],['planned','Planned'],['review','Decision needs review']];
 const fromTechnician=[];
 for(const [id] of remaining){
  const control=table.getByRole('combobox',{name:'Change status for '+id+'.example',exact:true});
  await expect(control).toBeEnabled();
  fromTechnician.push(await style(control.locator('.cds--list-box__label')));
 }
 canRecord=false;
 await page.reload();
 for(const [index,[id,label]] of remaining.entries()){
  const row=table.getByRole('row').filter({hasText:id+'.example'});
  const value=row.getByText(label,{exact:true});
  await expect(value).toHaveCSS('font-size','14px');
  expect(await style(value)).toEqual(fromTechnician[index]);
  await expect(row.getByRole('combobox')).toHaveCount(0);
 }
 await table.screenshot({path:testInfo.outputPath('viewer-390.png')});

});

test('recorded firmware becomes Fixed once reassessed, without a new status decision',async({page,baseURL},testInfo)=>{
 const origin=new URL(baseURL).origin, advisory_id='FG-IR-25-934';
 const row={tenant_id,vendor:'fortinet',vendor_advisory_id:advisory_id,product:'fortios',site_id:'smoke-site',asset_id:'patch-device',hostname:'patched.example',model:'FG-60F',version:'7.6.7',match_state:'AFFECTED',workflow_state:'INVESTIGATING'};
 let patched=false, verified=false;
 const writes=[];
 await page.route('**/*',route=>{
  const request=route.request(), url=new URL(request.url());
  if(url.origin!==origin)return route.abort();
  if(request.method()!=='GET'){
   writes.push([request.method(),url.pathname,request.postDataJSON()]);
   if(request.method()==='PATCH'&&url.pathname.endsWith('/assets/patch-device/version')){
    patched=true;
    return route.fulfill({json:{changed:true,version:'7.6.8'}});
   }
   return route.abort();
  }
  const items=rows=>route.fulfill({json:{items:rows,has_more:false,total:rows.length}});
  switch(url.pathname){
   case '/api/fortios-releases':return items(notes);
   case '/auth/session':return route.fulfill({json:{authenticated:true}});
   case '/api/context':return route.fulfill({json:{tenant_id,name:'Synthetic customer'}});
   case '/api/msp/workspaces':return items([{id:tenant_id,name:'Synthetic customer',can_record:true}]);
   case '/api/advisories':return items([{advisory_id,vendor:'fortinet',title:'Synthetic advisory',affected_products:['fortios']}]);
   case '/api/findings':return items([!patched?row:verified?{...row,version:'7.6.8',match_state:'NOT_AFFECTED',fixed_firmware_from:'7.6.8',workflow_state:'NEEDS_REVIEW'}:{...row,version:'7.6.8',evaluation_stale:true,recheck_reason:'ASSET',workflow_state:'RECHECK_PENDING'}]);
   default:return /^\/(api|auth)\//.test(url.pathname)?items([]):route.continue();
  }
 });
 await page.goto('/#/advisories/fortinet%3A'+advisory_id+'/home');
 const table=page.getByRole('table',{name:'Devices and customers',exact:true});
 const trigger=table.getByRole('button',{name:'Details for patched.example',exact:true});
 await trigger.press('Enter');
 const actions=table.getByRole('button',{name:'Actions for patched.example',exact:true});
 await actions.click();
 await page.getByRole('menuitem',{name:'Change firmware',exact:true}).click();
 const dialog=page.getByRole('dialog',{name:/Record installed firmware/});
 await expect(dialog.getByText('Updates Beacon’s recorded version, not the device. Queues a new assessment without closing this advisory.',{exact:true})).toBeVisible();
 await dialog.getByRole('combobox').fill('7.6.8');
 await dialog.getByRole('option',{name:'7.6.8 build 3744',exact:true}).click();
 await dialog.getByRole('button',{name:'Save firmware',exact:true}).click();
 await expect(table.getByRole('cell',{name:'Reassessment pending',exact:true})).toBeVisible();
 verified=true;
 await page.getByRole('button',{name:'Reload device status',exact:true}).press('Enter');
 await expect(table.getByRole('cell',{name:'Fixed',exact:true})).toBeVisible();
 const details=table.locator('tr[data-child-row]');
 if(!await details.count())await trigger.click();
 await expect(details.getByText('No further action for this advisory. The recorded firmware includes the fix.')).toBeVisible();
 await expect(details.getByText('Why it needs review',{exact:true})).toHaveCount(0);
 await actions.press('Enter');
 await expect(page.getByRole('menuitem',{name:'View work history',exact:true})).toBeVisible();
 await page.keyboard.press('Escape');
 await details.screenshot({path:testInfo.outputPath('fixed-details.png')});
 expect(writes).toEqual([['PATCH','/api/assets/patch-device/version',{expected_version:'7.6.7',new_version:'v7.6.8-build3744'}]]);
});
