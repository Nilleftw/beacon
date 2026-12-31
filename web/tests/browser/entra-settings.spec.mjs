import {expect,test} from '@playwright/test';
import {assertBlankToggleArea} from './toggle-hitarea.mjs';

const tenant='12345678-1000-1000-1000-123456789abc';
const client='abc12345-2000-2000-2000-123456789abc';
const secret='synthetic-entra-value';
const redirect='https://beacon.example.test/auth/callback';

async function fixture(page,{operator=true,ssoOperator=operator,managed=false,available=true,initialState={}}={}){
 let state={managed,available,active:managed,redirect_uri:redirect,draft:null,...initialState};
 const mutations=[];
 await page.context().route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),{pathname}=new URL(request.url());
  switch(pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true,can_manage_accounts:operator,can_manage_sso:ssoOperator}});
   case '/api/settings/entra':
    if(request.method()==='PUT'){
     const payload=request.postDataJSON();
     expect(payload).toEqual({tenant_id:tenant,client_id:client,client_secret:secret,expected_revision:state.draft?.revision??null});
     mutations.push('draft');state={...state,draft:{tenant_id:tenant,client_id:client,revision:'draft-1',tested:false}};
    }
    return route.fulfill({json:state});
   case '/api/settings/entra/test':
    expect(request.postDataJSON()).toEqual({revision:'draft-1'});mutations.push('test');
    return route.fulfill({json:{url:'/auth/entra-test/start'}});
   case '/auth/entra-test/start':
    state={...state,draft:{...state.draft,tested:true}};
    return route.fulfill({status:302,headers:{location:'/?entra-test=passed#/settings/sso'}});
   case '/api/settings/entra/enable':
    expect(state.draft.tested).toBe(true);
    expect(request.postDataJSON()).toEqual({revision:'draft-1'});mutations.push('enable');
    state={...state,active:true,active_config:{...state.draft},draft:null};
    return route.fulfill({json:state});
   case '/api/settings/entra/disable':
    expect(request.postDataJSON()).toEqual({revision:'draft-1'});mutations.push('disable');
    state={...state,active:false,active_config:null};
    return route.fulfill({json:state});
   default:return route.fulfill({json:{items:[],total:0,has_more:false}});
  }
 });
 return mutations;
}

for(const width of [1512,390,320])test('Entra draft, explicit test and activation in dark mode at '+width,async({page},testInfo)=>{
 await page.setViewportSize({width,height:960});
 const mutations=await fixture(page);
 await page.goto('/#/settings');
 const main=page.getByRole('main');
 const link=main.getByRole('link',{name:'Single sign-on',exact:true});
 if(width===1512)await link.press('Enter');else await link.click();
 await expect(page).toHaveURL(/#\/settings\/sso$/);
 await expect(page.locator('html')).toHaveClass('cds--g100');
 await expect(main.getByRole('navigation',{name:'Settings navigation'}).getByRole('link',{name:'Single sign-on'})).toHaveAttribute('aria-current','page');
 await expect(main.getByLabel('Redirect URI')).toHaveValue(redirect);
 await expect(main.getByLabel('Redirect URI')).toHaveAttribute('readonly','');
 await expect(main.getByLabel('Redirect URI')).toHaveAccessibleDescription('Register this exact URL as a Web redirect URI in the Entra app for this directory.');
 const panel=main.getByRole('region',{name:'Microsoft Entra ID'});
 await expect(panel).toBeVisible();
 const toggle=panel.getByRole('switch',{name:'Microsoft sign-in',exact:true});
 await expect(toggle).not.toBeChecked();
 await expect(toggle).toBeDisabled();
 await expect(panel).toContainText('Save and test a draft before enabling Microsoft sign-in.');
 const inactiveTest=panel.getByRole('button',{name:'Test Microsoft sign-in',exact:true});
 const saveDraft=panel.getByRole('button',{name:'Save draft',exact:true});
 await expect(inactiveTest).toBeVisible();
 await expect(inactiveTest).toBeDisabled();
 await expect(inactiveTest).toHaveAttribute('type','button');
 await expect(inactiveTest).toHaveClass(/cds--btn--secondary/);
 await expect(saveDraft).toHaveAttribute('type','submit');
 const alignment=await saveDraft.evaluate(save=>{
  const actions=save.parentElement;
  const [a,b]=[save,save.nextElementSibling].map(button=>button.getBoundingClientRect());
  return {sameHeight:a.height===b.height, sameRow:a.y===b.y,fits:b.right<=actions.getBoundingClientRect().right+1};
 });
 expect(alignment.sameHeight).toBe(true);
 expect(alignment.sameRow).toBe(width===1512);
 expect(alignment.fits).toBe(true);
 await saveDraft.focus();
 await page.keyboard.press('Tab');
 await expect(inactiveTest).not.toBeFocused();
 expect(mutations).toEqual([]);
 await main.screenshot({path:testInfo.outputPath('entra-draft-dark.png'),animations:'disabled'});
 await page.getByRole('button',{name:'Light mode',exact:true}).click();
 await expect(page.locator('html')).toHaveClass('cds--white');
 await expect(inactiveTest).toBeDisabled();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await main.screenshot({path:testInfo.outputPath('entra-draft-light.png'),animations:'disabled'});
 await page.getByRole('button',{name:'Dark mode',exact:true}).click();
 await panel.getByLabel('Directory (tenant) ID',{exact:true}).fill(tenant);
 await panel.getByLabel('Application (client) ID',{exact:true}).fill(client);
 await panel.getByLabel('Client secret',{exact:true}).fill(secret);
 await expect(inactiveTest).toBeDisabled();
 await expect(toggle).toBeDisabled();
 expect(mutations).toEqual([]);
 await panel.getByRole('button',{name:'Save draft'}).press('Enter');
 await expect(panel).toContainText('Draft saved.');
 await expect(panel.getByLabel('Client secret',{exact:true})).toHaveCount(0);
 await expect(toggle).toBeDisabled();
 await expect(toggle).not.toBeChecked();
 await expect(panel.getByRole('button',{name:'Enable Microsoft sign-in'})).toHaveCount(0);
 expect(mutations).toEqual(['draft']);
 await panel.getByRole('button',{name:'Edit draft'}).click();
 await panel.getByLabel('Client secret',{exact:true}).fill(secret);
 await expect(inactiveTest).toBeDisabled();
 expect(mutations).toEqual(['draft']);
 await panel.getByRole('button',{name:'Cancel',exact:true}).click();
 await expect(inactiveTest).toBeEnabled();
 const popup=page.waitForEvent('popup');
 await panel.getByRole('button',{name:'Test Microsoft sign-in'}).click();
 const tab=await popup;
 await expect(tab.getByText('Microsoft test sign-in passed.')).toBeVisible();
 expect(await tab.evaluate(()=>window.opener===null)).toBe(true);
 const closed=tab.waitForEvent('close');
 await tab.getByRole('button',{name:'Close test tab'}).click().catch(error=>{
  if(!tab.isClosed()||!String(error).includes('Target page, context or browser has been closed'))throw error;
 });
 await closed;
 if(await panel.getByRole('button',{name:'Check test result'}).isVisible()){
  await panel.getByRole('button',{name:'Check test result'}).click();
 }
 await expect(toggle).toBeEnabled();
 await expect(toggle).not.toBeChecked();
 await expect(panel.getByRole('button',{name:'Enable Microsoft sign-in'})).toHaveCount(0);
 expect(mutations).toEqual(['draft','test']);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await main.screenshot({path:testInfo.outputPath('entra-settings.png'),animations:'disabled'});
 await assertBlankToggleArea(page,toggle,{lightReviewPath:width===1512?testInfo.outputPath('entra-ready-switch-light.png'):undefined});
 if(width===1512)await toggle.press('Space');else await panel.locator('label[for="entra-sign-in-enabled"]').click();
 await expect(panel).toContainText('Microsoft sign-in is enabled.');
 await expect(panel.getByLabel('Active directory (tenant) ID')).toHaveValue(tenant);
 await expect(toggle).toBeChecked();
 await expect(panel.getByRole('button',{name:'Disable Microsoft sign-in'})).toHaveCount(0);
 await main.screenshot({path:testInfo.outputPath('entra-active-dark.png'),animations:'disabled'});
 await assertBlankToggleArea(page,toggle,{lightReviewPath:width===1512?testInfo.outputPath('entra-active-switch-light.png'):undefined});
 if(width===1512)await toggle.press('Space');else await panel.locator('label[for="entra-sign-in-enabled"]').click();
 const dialog=page.getByRole('dialog',{name:'Disable Microsoft sign-in?'});
 await expect(dialog).toBeVisible();
 await expect(page.locator('#entra-sign-in-enabled')).toBeChecked();
 await page.screenshot({path:testInfo.outputPath('entra-disable-confirm-dark.png'),animations:'disabled'});
 await dialog.getByRole('button',{name:'Cancel'}).press('Escape');
 await expect(dialog).toHaveCount(0);
 await expect(toggle).toBeFocused();
 await expect(toggle).toBeChecked();
 expect(mutations).toEqual(['draft','test','enable']);
 await toggle.press('Enter');
 await dialog.getByRole('button',{name:'Disable',exact:true}).click();
 await expect(panel).toContainText('Microsoft sign-in is disabled.');
 await expect(toggle).not.toBeChecked();
 await expect(toggle).toBeDisabled();
 expect(mutations).toEqual(['draft','test','enable','disable']);
});

test('Installation-managed setup is read-only and unauthorized users see no settings',async({page,context})=>{
 await fixture(page,{managed:true});
 await page.goto('/#/settings/sso');
 const main=page.getByRole('main');
 await expect(main).toContainText('Microsoft sign-in is managed on the Beacon server.');
 await expect(main.getByRole('button',{name:'Save draft'})).toHaveCount(0);
 await expect(main.getByRole('switch',{name:'Microsoft sign-in',exact:true})).toBeChecked();
 await expect(main.getByRole('switch',{name:'Microsoft sign-in',exact:true})).toBeDisabled();
 const viewer=await context.newPage();
 await context.unrouteAll();
 const mutations=await fixture(viewer,{operator:false});
 await viewer.goto('/#/settings/sso');
 await expect(viewer.getByRole('main')).toContainText('Your account does not have permission to manage single sign-on.');
 await expect(viewer.getByRole('link',{name:'Single sign-on'})).toHaveCount(0);
 await expect(viewer.getByRole('switch',{name:'Microsoft sign-in',exact:true})).toHaveCount(0);
 expect(mutations).toEqual([]);
});


test('Unavailable single sign-on setup cannot be toggled',async({page})=>{
 const mutations=await fixture(page,{available:false});
 await page.goto('/#/settings/sso');
 const control=page.getByRole('switch',{name:'Microsoft sign-in',exact:true});
 await expect(control).not.toBeChecked();
 await expect(control).toBeDisabled();
 await expect(page.getByText('Setup is unavailable.',{exact:true})).toBeVisible();
 expect(mutations).toEqual([]);
});

test('A newer draft preserves active sign-in until explicitly applied',async({page})=>{
 const previousClient='aaaaaaaa-2000-1000-2000-aaaaaaaaaaaa';
 const mutations=await fixture(page,{initialState:{active:true,active_config:{tenant_id:tenant,client_id:previousClient,revision:'active-0',tested:true},draft:{tenant_id:tenant,client_id:client,revision:'draft-1',tested:false}}});
 await page.goto('/#/settings/sso');
 const panel=page.getByRole('region',{name:'Microsoft Entra ID'});
 const toggle=panel.getByRole('switch',{name:'Microsoft sign-in',exact:true});
 await expect(toggle).toBeChecked();
 await expect(panel.getByLabel('Active application (client) ID')).toHaveValue(previousClient);
 await expect(panel.getByRole('button',{name:'Apply tested draft'})).toHaveCount(0);
 const popup=page.waitForEvent('popup');
 await panel.getByRole('button',{name:'Test Microsoft sign-in'}).click();
 const tab=await popup;
 await expect(tab.getByText('Microsoft test sign-in passed.')).toBeVisible();
 await expect(toggle).toBeChecked();
 await expect(toggle).toBeDisabled();
 await expect(panel.getByLabel('Active application (client) ID')).toHaveValue(previousClient);
 const closed=tab.waitForEvent('close');
 await tab.getByRole('button',{name:'Close test tab'}).click().catch(error=>{
  if(!tab.isClosed()||!String(error).includes('Target page, context or browser has been closed'))throw error;
 });
 await closed;
 if(await panel.getByRole('button',{name:'Check test result'}).isVisible())await panel.getByRole('button',{name:'Check test result'}).click();
 await expect(panel.getByRole('button',{name:'Apply tested draft'})).toBeEnabled();
 await expect(toggle).toBeChecked();
 await expect(toggle).toBeEnabled();
 await expect(panel.getByLabel('Active application (client) ID')).toHaveValue(previousClient);
 expect(mutations).toEqual(['test']);
 await panel.getByRole('button',{name:'Apply tested draft'}).press('Enter');
 await expect(panel.getByLabel('Active application (client) ID')).toHaveValue(client);
 await expect(toggle).toBeChecked();
 expect(mutations).toEqual(['test','enable']);
});

test('Legacy emergency Operator can manage SSO without access to account management',async({page})=>{
 await fixture(page,{operator:false,ssoOperator:true});
 await page.goto('/#/settings');
 const main=page.getByRole('main');
 await expect(main.getByRole('link',{name:'Users & roles'})).toHaveCount(0);
 await main.getByRole('link',{name:'Single sign-on'}).press('Enter');
 await expect(main.getByRole('button',{name:'Save draft'})).toBeVisible();
 await expect(main.getByRole('link',{name:'Users & roles'})).toHaveCount(0);
});

test('Failed Microsoft callback explains how to return without activating',async({page})=>{
 const mutations=await fixture(page);
 await page.goto('/?entra-test=failed#/settings/sso');
 const main=page.getByRole('main');
 await expect(main.getByText('Microsoft test sign-in did not pass.')).toBeVisible();
 await expect(main.getByRole('button',{name:'Close test tab'})).toBeVisible();
 await expect(main.getByRole('button',{name:'Enable Microsoft sign-in'})).toHaveCount(0);
 expect(mutations).toEqual([]);
});

test('Microsoft sign-in uses the trusted HTTPS origin supplied by the session',async({page})=>{
 await page.route('/auth/session',route=>route.fulfill({json:{authenticated:false,auth_mode:'entra',local_available:true,
  microsoft_login_url:'https://beacon.example.test:19443/auth/login'}}));
 await page.goto('/');
 await expect(page.getByRole('button',{name:'Sign in',exact:true})).toBeVisible();
 await expect(page.getByRole('link',{name:'Sign in with Microsoft'})).toHaveAttribute('href','https://beacon.example.test:19443/auth/login');
});

for(const width of [1512,390])test(`Unassigned Microsoft user gets role-specific recovery guidance at ${width}px`,async({page},testInfo)=>{
 await page.setViewportSize({width,height:900});
 const mutations=await fixture(page);
 await page.goto('/?entra-test=missing-role#/settings/sso');
 const main=page.getByRole('main');
 await expect(main.getByText('Microsoft sign-in worked, but no Beacon role is assigned.')).toBeVisible();
 await expect(main).toContainText('Assign Beacon.Viewer, Beacon.Technician or Beacon.Operator');
 await expect(main.getByRole('button',{name:'Enable Microsoft sign-in'})).toHaveCount(0);
 await expect(main.getByRole('button',{name:'Close test tab'})).toBeVisible();
 await main.getByRole('button',{name:'Close test tab'}).focus();
 await expect(main.getByRole('button',{name:'Close test tab'})).toBeFocused();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await main.screenshot({path:testInfo.outputPath('entra-missing-role.png'),animations:'disabled'});
 expect(mutations).toEqual([]);
});

for(const width of [1440,320])test('Graph authorization has a distinct draft, test and enable workflow '+width,async({page},testInfo)=>{
 const person={id:'12345678-1000-1000-1000-123456789def',name:'Synthetic technician',handle:'tech@example.test'};
 const graphClient='12345678-1000-1000-1000-123456789ade';
 const graphSecret='synthetic-graph-secret-not-displayed-12345';
 let graph={available:true,draft:null,matching:false,enabled:false,test:null,candidates:[person]};
 const actions=[];
 await page.context().route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),{pathname}=new URL(request.url());
  switch(pathname){
   case '/auth/session':return route.fulfill({json:{authenticated:true,can_manage_accounts:true,can_manage_sso:true}});
   case '/api/settings/entra':return route.fulfill({json:{managed:false,available:true,active:true,redirect_uri:redirect,
     active_config:{tenant_id:tenant,client_id:client,revision:'sso-1'},advisory_sync:'OFFLINE'}});
   case '/api/settings/entra/advisory-sync':
    if(request.method()==='PUT'){
     expect(request.postDataJSON()).toEqual({client_id:graphClient,client_secret:graphSecret,revision:null});
     graph={...graph,matching:true,draft:{client_id:graphClient,revision:'graph-1'}};
     actions.push('save');
    }
    return route.fulfill({json:graph});
   case '/api/settings/entra/advisory-sync/test':
    expect(request.postDataJSON()).toEqual({revision:'graph-1',person:person.id});
    graph={...graph,test:'ALLOWED',test_fresh:true,worker_ready:true};
    actions.push('test');return route.fulfill({json:graph});
   case '/api/settings/entra/advisory-sync/enable':
    expect(request.postDataJSON()).toEqual({revision:'graph-1'});
    graph={...graph,enabled:true};actions.push('enable');return route.fulfill({json:graph});
   case '/api/settings/entra/advisory-sync/disable':
    graph={...graph,enabled:false,test:null};actions.push('disable');return route.fulfill({json:graph});
   default:return route.fulfill({json:{items:[],total:0,has_more:false}});
  }
 });
 await page.setViewportSize({width,height:960});
 await page.goto('/#/settings/sso');
 const panel=page.getByRole('region',{name:'Microsoft advisory notification authorization'});
 await expect(panel).toBeVisible();
 await expect(panel.getByRole('button',{name:'Test Graph access'})).toBeDisabled();
 await panel.getByLabel('Graph application (client) ID').fill(graphClient);
 await panel.getByLabel('Graph client secret').fill(graphSecret);
 await panel.screenshot({path:testInfo.outputPath('graph-draft-dark.png'),animations:'disabled'});
 await panel.getByRole('button',{name:'Save draft'}).press('Enter');
 await expect(panel.getByLabel('Graph client secret')).toHaveCount(0);
 await expect(panel.getByRole('button',{name:'Enable notifications'})).toBeDisabled();
 await panel.getByRole('combobox').click();
 await page.getByText('Synthetic technician (tech@example.test)',{exact:true}).click();
 await panel.getByRole('button',{name:'Test Graph access'}).click();
 await expect(panel).toContainText('Graph access test passed.');
 expect(await panel.evaluate(el=>el.scrollWidth)).toBe(await panel.evaluate(el=>el.clientWidth));
 await panel.screenshot({path:testInfo.outputPath('graph-test-dark.png'),animations:'disabled'});
 await panel.getByRole('button',{name:'Enable notifications'}).click();
 await expect(panel).toContainText('Microsoft subscribers are checked automatically');
 await expect(page.getByText(graphSecret,{exact:true})).toHaveCount(0);
 await panel.screenshot({path:testInfo.outputPath('graph-active-dark.png'),animations:'disabled'});
 await panel.getByRole('button',{name:'Disable authorization'}).click();
 await page.getByRole('dialog').getByRole('button',{name:'Disable authorization'}).click();
 expect(actions).toEqual(['save','test','enable','disable']);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
});
