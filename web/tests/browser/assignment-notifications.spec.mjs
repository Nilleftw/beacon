import {expect,test} from '@playwright/test';
import {assertBlankToggleArea} from './toggle-hitarea.mjs';

const path='/api/account/assignment-notifications';
const sample={id:'a',available:true,read:false,hostname:'synthetic-lab-edge.example',vendor:'fortinet',
 advisory:'FG-IR-99-001',asset_id:'asset-1',created_at:'2026-12-24T11:00:00Z',actor:'Synthetic Technician'};

for(const width of [1440,390,320])test('assignment notification workflow '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 let current={items:[sample,{...sample,id:'b',available:false,hostname:null,actor:null,advisory:null},{...sample,id:'c',read:true,hostname:'synthetic-server.example',vendor:'microsoft',advisory:'CVE-2099-12345',asset_id:'server-2',actor:'Other Technician'}],
  unread:2,preference:{enabled:false,available:true}};
 let writes=[];
 await page.route(/\/(?:auth|api)\//,route=>{
  const request=route.request(),u=new URL(request.url());
  const respond=()=>{const filtered=current.items.filter(item=>u.searchParams.get('unread_only')!=='true'||!item.read);
   const offset=Number(u.searchParams.get('offset')??0),limit=Number(u.searchParams.get('limit')??50);
   return route.fulfill({json:{...current,items:filtered.slice(offset,offset+limit),total:filtered.length}});};
  if(u.pathname==='/auth/session')return route.fulfill({json:{authenticated:true,auth_mode:'local',username:'demo-operator',can_manage_accounts:true}});
  if(u.pathname===path+'/read'){
   const {id}=request.postDataJSON();writes.push({id});
   current={...current,items:current.items.map(item=>({...item,read:id===null||item.id===id||item.read}))};
   current.unread=current.items.filter(item=>!item.read).length;
   return respond();
  }
  if(u.pathname===path+'/preference'){
   const preference=request.postDataJSON();writes.push(preference);
   current={...current,preference:{...current.preference,...preference}};
   return respond();
  }
  if(u.pathname===path)return respond();
  return route.fulfill({json:{items:[],total:0,has_more:false}});
 });
 await page.goto('/#/settings');
 const trigger=page.getByRole('button',{name:'Notifications (2 unread)'});
 await expect(trigger).toBeVisible();
 if(width===1440)await trigger.press('Enter');else await trigger.click();
 const panel=page.getByRole('region',{name:'Notifications'});
 await expect(panel).toBeVisible();
 await expect(panel.getByRole('link',{name:sample.hostname})).toHaveAttribute('href',/\/\#\/advisories\/fortinet%3AFG-IR-99-001\/notifications\/asset-1$/);
 await expect(panel).toContainText('Assignment no longer available');
 await page.screenshot({path:info.outputPath('inbox.png'),animations:'disabled'});
 await panel.getByRole('button',{name:'Mark all as read'}).press('Enter');
 await expect(page.getByRole('button',{name:'Notifications',exact:true})).toBeVisible();
 await expect(panel).toContainText('No unread notifications');
 await expect(panel.getByText(sample.hostname)).toHaveCount(0);
 await expect(panel.getByRole('link',{name:'View all notifications'})).toBeVisible();
 await panel.press('Escape');
 await expect(page.getByRole('button',{name:'Notifications',exact:true})).toBeFocused();
 await page.getByRole('button',{name:'Notifications',exact:true}).press('Enter');
 await panel.getByRole('link',{name:'View all notifications'}).press('Enter');
 await expect(page.getByRole('heading',{name:'Notifications',exact:true})).toBeVisible();
 await expect(page.getByText('Assignment notifications, last 90 days.')).toBeVisible();
 await expect(page.getByRole('link',{name:sample.hostname})).toBeVisible();
 await expect(page.getByRole('link',{name:'synthetic-server.example'})).toHaveAttribute('href',/\?area=servers#\/advisories\/microsoft%3ACVE-2099-12345\/notifications\/server-2$/);
 await expect(page.getByText('Synthetic Technician',{exact:width===1440})).toBeVisible();
 await page.screenshot({path:info.outputPath('history.png'),animations:'disabled'});
 await page.getByRole('tab',{name:'Unread',exact:true}).press('Enter');
 await expect(page.getByText('No unread notifications',{exact:true})).toBeVisible();
 await page.getByRole('tab',{name:'All',exact:true}).press('Enter');
 await expect(page.getByRole('link',{name:sample.hostname})).toBeVisible();

 await page.getByRole('button',{name:/^Account(?::.*)?$/}).press('Enter');
 await page.getByRole('button',{name:'Notification settings',exact:true}).press('Enter');
 const modal=page.getByRole('region',{name:'Assignment notifications'});
 await expect(modal.getByText('Email when a colleague assigns work to you.')).toBeVisible();
 await expect(modal.getByRole('switch',{name:'Assignment email'})).toHaveAttribute('aria-checked','false');
 await assertBlankToggleArea(page,modal.getByRole('switch',{name:'Assignment email'}),{lightReviewPath:width===1440?info.outputPath('assignment-switch-light.png'):undefined});
 await modal.getByRole('switch',{name:'Assignment email'}).press('Space');
 await page.screenshot({path:info.outputPath('preference.png'),animations:'disabled'});
 await modal.getByRole('button',{name:'Save changes',exact:true}).press('Enter');
 await expect(modal).toContainText("Assignment preferences saved.");
 expect(writes).toEqual([{id:null},{enabled:true}]);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
});

test('dense long history stays paginated and single notification is removed',async({page},info)=>{
 await page.setViewportSize({width:390,height:900});
 let items=Array.from({length:61},(_,i)=>({...sample,id:'notice-'+i,hostname:'synthetic-device-'+i+'-'+('long.').repeat(12)+'example.test',
  actor:'Synthetic Long Name '+i,read:false}));
 const queries=[];
 await page.route(/\/(?:auth|api)\//,route=>{
  const request=route.request(),u=new URL(request.url());
  if(u.pathname==='/auth/session')return route.fulfill({json:{authenticated:true,auth_mode:'local',username:'demo-operator',can_manage_accounts:true}});
  if(u.pathname===path||u.pathname===path+'/read'){
   if(request.method()==='POST'){const {id}=request.postDataJSON();items=items.map(item=>({...item,read:id===null||item.id===id||item.read}));}
   const filtered=items.filter(item=>u.searchParams.get('unread_only')!=='true'||!item.read);
   const offset=Number(u.searchParams.get('offset')??0),limit=Number(u.searchParams.get('limit')??50);
   queries.push({offset,limit});
   return route.fulfill({json:{items:filtered.slice(offset,offset+limit),total:filtered.length,
    unread:items.filter(i=>!i.read).length,preference:{enabled:false,available:true}}});
  }
  return route.fulfill({json:{items:[],total:0,has_more:false}});
 });
 await page.goto('/#/notifications');
 const history=page.getByRole('table',{name:'Notification history'});
 await expect(history.getByRole('row')).toHaveCount(26);
 expect(queries.some(q=>q.offset===0&&q.limit===25)).toBe(true);
 await page.getByRole('button',{name:'Notifications (61 unread)'}).click();
 const panel=page.getByRole('region',{name:'Notifications'});
 await expect(panel.getByRole('button',{name:'Mark as read',exact:true})).toHaveCount(5);
 const first=panel.getByRole('link',{name:items[0].hostname});
 await expect(first).toBeVisible();
 await panel.getByRole('button',{name:'Mark as read',exact:true}).first().click();
 await expect(first).toHaveCount(0);
 await expect(page.getByRole('button',{name:'Notifications (60 unread)'})).toBeVisible();
 await panel.press('Escape');
 await expect(history.getByRole('row')).toHaveCount(26);
 await page.screenshot({path:info.outputPath('dense-history.png'),animations:'disabled'});
 const switcher=await page.getByRole('tab',{name:'Unread',exact:true}).boundingBox();
 expect(switcher.x+switcher.width).toBeLessThanOrEqual(390);
 expect(await history.evaluate(el=>el.scrollWidth)).toBeLessThanOrEqual(390);
 await page.getByRole('button',{name:'Next page'}).click();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(390);
 await expect(history.getByRole('link',{name:items[25].hostname})).toBeVisible();
 expect(queries.some(q=>q.offset===25&&q.limit===25)).toBe(true);
});

for(const width of [1512,390,320])test('notification history failure is distinct from loading and retries '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 let failure=true,historyReads=0,writes=0;
 let release=()=>{};const delayed=new Promise(r=>release=r);
 await page.route(/\/(?:auth|api)\//,async route=>{
  const u=new URL(route.request().url());
  if(u.pathname==='/auth/session')return route.fulfill({json:{authenticated:true,auth_mode:'local',username:'demo-operator',can_manage_accounts:true}});
  if(route.request().method()!=='GET'){writes++;return route.abort();}
  if(u.pathname===path){
   if(u.searchParams.get('limit')==='25'){
    historyReads++;
    if(failure)return route.fulfill({status:503,json:{}});
    await delayed;
   }
   return route.fulfill({json:{items:[sample],unread:1,total:1,preference:{enabled:false,available:true}}});
  }
  return route.fulfill({json:{items:[],total:0,has_more:false}});
 });
 try{
  await page.goto('/#/notifications');
  if(width!==1512)await page.getByRole('button',{name:'Light mode',exact:true}).click();
  await expect(page.getByText('Notifications could not be loaded.',{exact:true})).toBeVisible();
  await expect(page.getByText('Loading notifications…',{exact:true})).toHaveCount(0);
  await expect(page.getByRole('tab',{name:'All',exact:true})).not.toHaveAttribute('aria-controls','notification-history-table-region');
  const retry=page.getByRole('button',{name:'Retry',exact:true});
  await expect(retry).toBeVisible();
  await page.screenshot({path:info.outputPath('history-error.png'),animations:'disabled'});
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  failure=false;
  await retry.press('Enter');
  await expect(page.getByText('Loading notifications…',{exact:true})).toBeVisible();
  await expect(page.getByRole('region',{name:'Notification history results'})).toBeFocused();
  await expect(page.getByRole('table',{name:'Notification history'})).toHaveCount(0);
  await expect(page.getByRole('tab',{name:'All',exact:true})).toHaveAttribute('aria-controls','notification-history-table-region');
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
  await expect(page.getByText('Notifications could not be loaded.',{exact:true})).toHaveCount(0);
  await page.screenshot({path:info.outputPath('history-retrying.png'),animations:'disabled'});
  release();
  await expect(page.getByRole('link',{name:sample.hostname})).toBeVisible();
  await expect(page.getByRole('status').filter({hasText:'1 unread, 1 notification'})).toBeVisible();
  await expect(page.getByText('Loading notifications…',{exact:true})).toHaveCount(0);
  await expect(page.getByRole('button',{name:'Retry',exact:true})).toHaveCount(0);
  await page.screenshot({path:info.outputPath('history-recovered.png'),animations:'disabled'});
  expect(historyReads).toBeGreaterThanOrEqual(2);expect(writes).toBe(0);
  expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 }finally{release();}
});
