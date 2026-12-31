import {expect,test} from '@playwright/test';
const defaults={idle_minutes:30,maximum_minutes:480};
function effective(values,cap){return {...values,effective_idle_minutes:Math.min(values.idle_minutes,values.maximum_minutes,cap??Infinity),effective_maximum_minutes:Math.min(values.maximum_minutes,cap??Infinity),deployment_maximum_minutes:cap};}
async function fixture(page,{operator=true,cap=120,loadFails=false,saveError=null}={}){
 let policy=effective(defaults,cap),writes=[],gets=0;
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),path=new URL(request.url()).pathname;
  if(path==='/auth/session')return route.fulfill({json:{authenticated:true,auth_mode:'local',can_manage_accounts:operator,can_manage_security:operator}});
  if(path==='/api/settings/security')return route.fulfill({json:{failed_attempts:5,initial_seconds:60,maximum_minutes:15}});
  if(path==='/api/settings/session-policy'){
   if(!operator)throw Error('Unauthorized UI requested session duration');
   if(request.method()==='GET'){gets++;if(loadFails&&gets===1)return route.fulfill({status:503,json:{error:{code:'UNAVAILABLE'}}});return route.fulfill({json:policy});}
   const values=request.postDataJSON();expect(Object.keys(values).sort()).toEqual(['idle_minutes','maximum_minutes']);expect(Object.values(values).every(Number.isInteger)).toBe(true);writes.push(values);
   if(saveError&&writes.length===1)return route.fulfill({status:saveError,json:{error:{code:'INVALID_POLICY'}}});
   policy=effective(values,cap);return route.fulfill({json:policy});
  }
  return route.fulfill({json:{items:[],total:0,has_more:false}});
 });return {writes,gets:()=>gets};
}
for(const [width,light] of [[1512,false],[1065,false],[390,false],[320,false],[1512,true],[390,true],[320,true]])test('Session policy validation, cap and reset '+width+' '+(light?'light':'dark'),async({page},info)=>{
 await page.setViewportSize({width,height:900});const {writes}=await fixture(page);
 await page.goto('/#/settings/security');if(light)await page.getByRole('button',{name:'Light mode',exact:true}).click();
 const form=page.getByRole('form',{name:'Session duration'}),idle=form.getByLabel('Idle timeout (minutes)',{exact:true}),maximum=form.getByLabel('Maximum session duration (minutes)',{exact:true}),save=form.getByRole('button',{name:'Save session duration',exact:true}),reset=form.getByRole('button',{name:'Reset to defaults',exact:true});
 await expect(idle).toHaveValue('30');await expect(maximum).toHaveValue('480');await expect(form.getByText('Installation limits sessions to 120 minutes.',{exact:true})).toBeVisible();await expect(form.getByText(/^(Saved|Effective) (idle timeout|maximum duration)$/)).toHaveCount(0);
 await expect(save).toBeDisabled();await expect(reset).toBeDisabled();
 const [a,b]=await Promise.all([idle.boundingBox(),maximum.boundingBox()]);
 const heading=await form.getByRole('heading',{name:'Session duration',exact:true}).boundingBox();
 expect(Math.abs(a.x-heading.x)).toBeLessThan(1);
 if(width>=1065){
  expect(Math.abs(a.y-b.y)).toBeLessThan(1);expect(b.x).toBeGreaterThan(a.x+a.width);
  const [resetBox,saveBox]=await Promise.all([reset.boundingBox(),save.boundingBox()]);
  expect(Math.abs(resetBox.y-saveBox.y)).toBeLessThan(1);
  expect(resetBox.height).toBe(48);expect(saveBox.height).toBe(48);
 }
 else{expect(b.y).toBeGreaterThan(a.y+a.height+16);expect(Math.abs(a.x-b.x)).toBeLessThan(1);}

 const shot=async(name)=>{await page.evaluate(()=>document.fonts.ready);expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);expect(await form.evaluate(node=>{const tile=node.closest('.cds--tile').getBoundingClientRect();return [...node.querySelectorAll('input,button,.cds--inline-notification')].filter(e=>e.getBoundingClientRect().width>0).every(e=>{const rect=e.getBoundingClientRect();return rect.left>=tile.left&&rect.right<=tile.right;});})).toBe(true);await page.screenshot({path:info.outputPath(name+'.png'),animations:'disabled',fullPage:true});};
 await shot('policy');
 await idle.fill('4');await expect(idle).toHaveAttribute('aria-invalid','true');await expect(save).toBeDisabled();await idle.fill('60');await idle.press('Tab');await expect(maximum).toBeFocused();
 await maximum.fill('15');await expect(maximum).toHaveAttribute('aria-invalid','true');await expect(save).toBeDisabled();await maximum.fill('1441');await expect(save).toBeDisabled();
 await idle.fill('10');await maximum.fill('30');await expect(form.getByText('Saving may sign out existing sessions',{exact:true})).toBeVisible();await shot('tightening');
 if(width===1512)await save.press('Enter');else await save.click();await expect(form.getByText('Session duration saved.',{exact:true})).toBeVisible();expect(writes).toEqual([{idle_minutes:10,maximum_minutes:30}]);
 await expect(form.getByText('Installation limits sessions to 120 minutes.',{exact:true})).toHaveCount(0);await expect(idle).toHaveValue('10');await expect(maximum).toHaveValue('30');
 await reset.click();await expect(idle).toHaveValue('30');await expect(maximum).toHaveValue('480');expect(writes).toHaveLength(1);await expect(form.getByText('Installation limits sessions to 120 minutes.',{exact:true})).toBeVisible();await expect(form.getByText(/^(Saved|Effective) (idle timeout|maximum duration)$/)).toHaveCount(0);
 await save.click();await expect(form.getByText('Session duration saved.',{exact:true})).toBeVisible();expect(writes[1]).toEqual(defaults);await page.reload();await expect(maximum).toHaveValue('480');await expect(form.getByText('Installation limits sessions to 120 minutes.',{exact:true})).toBeVisible();
 await expect(page.getByLabel('Failed attempts',{exact:true})).toHaveValue('5');
});
for(const [width,saveError] of [[1512,422],[320,503]])test('Session policy load retry and rejected save '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});const {writes,gets}=await fixture(page,{cap:null,loadFails:true,saveError});await page.goto('/#/settings/security');
 const form=page.getByRole('form',{name:'Session duration'});await expect(form.getByText('Could not load session duration.',{exact:true})).toBeVisible();await expect(page.getByLabel('Failed attempts',{exact:true})).toHaveValue('5');
 await form.getByRole('button',{name:'Retry',exact:true}).press('Enter');await expect(form.getByLabel('Idle timeout (minutes)',{exact:true})).toHaveValue('30');expect(gets()).toBe(2);await expect(form.getByText(/Installation limits sessions/)).toHaveCount(0);await expect(form.getByText('Saved idle timeout',{exact:true})).toHaveCount(0);await expect(form.getByText('Effective maximum duration',{exact:true})).toHaveCount(0);
 await form.getByLabel('Idle timeout (minutes)',{exact:true}).fill('20');const save=form.getByRole('button',{name:'Save session duration',exact:true});await save.click();
 await expect(form.getByText(saveError===422?'Session policy rejected. Check both durations and try again.':'Could not save session duration. Try again.',{exact:true})).toBeVisible();await expect(form.getByLabel('Idle timeout (minutes)',{exact:true})).toHaveValue('20');await expect(form.getByText(/^(Saved|Effective) (idle timeout|maximum duration)$/)).toHaveCount(0);await expect(save).toBeEnabled();
 await page.screenshot({path:info.outputPath('error.png'),fullPage:true,animations:'disabled'});await save.click();await expect(form.getByText('Session duration saved.',{exact:true})).toBeVisible();expect(writes).toEqual([{idle_minutes:20,maximum_minutes:480},{idle_minutes:20,maximum_minutes:480}]);await expect(form.getByText('Saved idle timeout',{exact:true})).toHaveCount(0);
});
test('Viewer cannot fetch or edit session duration',async({page})=>{
 const {gets}=await fixture(page,{operator:false});await page.goto('/#/settings/security');await expect(page.getByText('Only Operators can manage security settings.')).toBeVisible();expect(gets()).toBe(0);await expect(page.getByRole('form',{name:'Session duration'})).toHaveCount(0);
});

test('Actual uncapped limit discrepancy remains visible without duplicate values',async({page})=>{
 await fixture(page,{cap:null});
 await page.route('**/api/settings/session-policy',route=>route.fulfill({json:{idle_minutes:30,maximum_minutes:480,effective_idle_minutes:20,effective_maximum_minutes:480,deployment_maximum_minutes:null}}));
 await page.goto('/#/settings/security');
 const form=page.getByRole('form',{name:'Session duration'});
 await expect(form.getByLabel('Idle timeout (minutes)',{exact:true})).toHaveValue('30');
 await expect(form.getByText('Session limits differ from the saved policy',{exact:true})).toBeVisible();
 await expect(form.getByText('Idle timeout: 20 minutes',{exact:true})).toBeVisible();
 await expect(form.getByText(/^(Saved|Effective) (idle timeout|maximum duration)$/)).toHaveCount(0);
 await expect(form.getByRole('button',{name:'Save session duration'})).toBeDisabled();
});

for(const width of [1512,320]){
 test('normal session fields do not repeat saved or effective values '+width,async({page},info)=>{
  await page.setViewportSize({width,height:900});
  const {writes}=await fixture(page,{cap:null});
  await page.goto('/#/settings/security');
  const form=page.getByRole('form',{name:'Session duration'});
  const idle=form.getByLabel('Idle timeout (minutes)',{exact:true});
  const maximum=form.getByLabel('Maximum session duration (minutes)',{exact:true});
  const duplicates=form.getByText(/^(Saved|Effective) (idle timeout|maximum duration)$/);
  await expect(idle).toHaveValue('30');
  await expect(maximum).toHaveValue('480');
  await expect(duplicates).toHaveCount(0);
  await maximum.fill('1440');
  await expect(duplicates).toHaveCount(0);
  await expect(form.getByText(/Installation limits sessions/)).toHaveCount(0);
  await expect(form.getByText('Saving may sign out existing sessions',{exact:true})).toHaveCount(0);
  await form.screenshot({path:info.outputPath('editing-dark.png'),animations:'disabled'});
  await form.getByRole('button',{name:'Save session duration',exact:true}).press('Enter');
  await expect(form.getByText('Session duration saved.',{exact:true})).toBeVisible();
  expect(writes).toEqual([{idle_minutes:30,maximum_minutes:1440}]);
  await page.reload();
  await expect(maximum).toHaveValue('1440');
  await expect(duplicates).toHaveCount(0);
  await page.getByRole('button',{name:'Light mode',exact:true}).click();
  await form.screenshot({path:info.outputPath('saved-light.png'),animations:'disabled'});
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 });
}
