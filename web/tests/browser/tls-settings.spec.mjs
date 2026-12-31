import {expect,test} from '@playwright/test';

const now='2026-12-29T11:00:00Z';
const fingerprint=Array.from({length:32},(_,index)=>index.toString(16).padStart(2,'0').toUpperCase()).join(':');
const active={available:true,source:'deployment-managed',subject:'CN=beacon.example.test',issuer:'CN=Synthetic private CA',
 sans:['DNS:beacon.example.test','IP:192.0.2.10'],not_before:'2026-10-01T10:00:00Z',not_after:'2027-10-01T10:00:00Z',
 sha256_fingerprint:fingerprint,chain_length:2,public_origin:'https://beacon.example.test',proxy_origin:'https://gateway.example.test',
 days_remaining:275,renewal_warning:false};
const long={...active,source:'self-signed',issuer:'CN='+('long-synthetic-authority-name-'.repeat(6)),subject:'CN='+('long-synthetic-device-name-'.repeat(6)),
 sans:['DNS:'+('long-synthetic-host-name-'.repeat(4))+'example.test',...Array.from({length:8},(_,index)=>'DNS:device-'+index+'.example.test')],
 not_after:'2027-01-03T11:00:00Z',days_remaining:5,renewal_warning:true,proxy_origin:null,chain_length:1};

async function fixture(page,operator=true,initial=active){
 let certificate=initial;const requests=[];
 await page.clock.setFixedTime(new Date(now));
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),path=new URL(request.url()).pathname;
  if(path==='/auth/session')return route.fulfill({json:{authenticated:true,auth_mode:'local',can_manage_accounts:operator,can_manage_security:!operator}});
  if(path==='/api/settings/tls'){
   requests.push(request.method());
   if(request.method()!=='GET')return route.abort();
   return certificate==='error'?route.fulfill({status:503,json:{}}):route.fulfill({json:certificate});
  }
  return route.fulfill({json:{items:[],total:0,has_more:false}});
 });
 return {set(value){certificate=value;},requests};
}
const main=page=>page.getByRole('main');
async function snapshot(page,info,name,width){
 await page.evaluate(()=>document.fonts.ready);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 expect(await main(page).locator('.cds--tile .cds--inline-notification').evaluateAll(nodes=>nodes.every(node=>{const box=node.getBoundingClientRect(),tile=node.closest('.cds--tile').getBoundingClientRect();return box.left>=tile.left&&box.right<=tile.right+1;}))).toBe(true);
 await page.screenshot({path:info.outputPath(name+'.png'),animations:'disabled',fullPage:true});
}
for(const [width,light] of [[1512,false],[1065,false],[390,false],[320,false],[1512,true],[390,true],[320,true]])test('HTTPS certificate states and navigation '+width+(light?' light':' dark'),async({page},info)=>{
 await page.setViewportSize({width,height:900});const api=await fixture(page);
 await page.goto('/#/settings');
 if(light)await page.getByRole('button',{name:'Light mode',exact:true}).click();
 await expect(page.locator('html')).toHaveClass(light?'cds--white':'cds--g100');
 const entry=main(page).getByRole('link',{name:'HTTPS certificate',exact:true});
 if(width>=1065)await entry.press('Enter');else await entry.click();
 await expect(main(page).getByRole('heading',{name:'HTTPS certificate',level:1})).toBeVisible();
 await expect(main(page).getByRole('navigation',{name:'Settings navigation: Operations'}).locator('[aria-current=page]')).toHaveText('HTTPS certificate');
 await expect(main(page)).toBeFocused();
 const docsGuide=page.getByRole('link',{name:'HTTPS certificate management guide',exact:true});
 await expect(docsGuide).toHaveAccessibleDescription('Opens in a new tab');
 await expect(docsGuide).toHaveAttribute('target','_blank');
 await expect(docsGuide).toHaveAttribute('href','https://github.com/Nilleftw/beacon/blob/main/docs/COMPOSE.md#trusted-https-certificates');
 await expect(docsGuide.locator('svg')).toHaveCount(1);
 if(width===1512&&!light){
  await page.context().route('https://github.com/Nilleftw/beacon/blob/main/docs/COMPOSE.md',route=>route.fulfill({body:'Synthetic documentation target'}));
  await docsGuide.focus();await expect(docsGuide).toBeFocused();
  const [popup]=await Promise.all([page.context().waitForEvent('page'),docsGuide.press('Enter')]);
  await popup.waitForLoadState();expect(popup.url()).toBe('https://github.com/Nilleftw/beacon/blob/main/docs/COMPOSE.md#trusted-https-certificates');await popup.close();
  await expect(page).toHaveURL(/#\/settings\//);
 }


 await expect(main(page).getByText('Deployment-managed',{exact:true})).toBeVisible();
 await expect(main(page).getByText('Within validity period',{exact:true})).toBeVisible();
 await expect(main(page).getByText(fingerprint,{exact:true})).toBeVisible();
 await expect(main(page).getByText('https://gateway.example.test',{exact:true})).toBeVisible();
 await expect(main(page).getByText('Private keys are never displayed here.',{exact:false})).toBeVisible();
 await expect(main(page).getByText('Native certificate metadata does not establish browser trust, chain trust or whether configured origins match this connection.',{exact:true})).toBeVisible();
 await expect(main(page).getByText('Review the public certificate configured for Beacon’s native HTTPS listener.',{exact:true})).toHaveCount(0);
 const guide=main(page).getByRole('link',{name:'HTTPS certificate management guide'});
 await expect(guide).toHaveAttribute('href','https://github.com/Nilleftw/beacon/blob/main/docs/COMPOSE.md#trusted-https-certificates');
 await expect(main(page).locator('input[type=file],input[type=password]')).toHaveCount(0);
 await snapshot(page,info,'managed-valid',width);
 const refresh=main(page).getByRole('button',{name:'Refresh certificate'});
 api.set(long);await refresh.press('Enter');
 await expect(main(page).getByText('Renewal due',{exact:true})).toBeVisible();
 await expect(main(page).getByText('Certificate expiry is approaching.',{exact:true})).toBeVisible();
 await expect(main(page).getByText('5 days remaining',{exact:true})).toBeVisible();
 await expect(main(page).getByText('Not configured',{exact:true})).toBeVisible();
 await expect(main(page).getByText(long.sans[0],{exact:true})).toBeVisible();
 await snapshot(page,info,'self-signed-warning-long',width);
 api.set({...active,not_after:'2026-12-26T11:00:00Z',days_remaining:-3,renewal_warning:true,sans:[]});await refresh.click();
 await expect(main(page).getByText('Certificate has expired.',{exact:true})).toBeVisible();
 await expect(main(page).getByText('None recorded',{exact:true})).toBeVisible();
 await snapshot(page,info,'expired-empty-sans',width);
 api.set({...active,not_before:'2026-12-30T11:00:00Z'});await refresh.press('Enter');
 await expect(main(page).getByText('Not yet valid',{exact:true})).toBeVisible();
 api.set({available:false});await refresh.click();
 await expect(main(page).getByText('Certificate information unavailable.',{exact:true})).toBeVisible();
 await expect(main(page).getByText(fingerprint,{exact:true})).toHaveCount(0);
 await snapshot(page,info,'unavailable',width);
 api.set('error');await refresh.press('Enter');
 await expect(main(page).getByText('Could not load certificate information.',{exact:true})).toBeVisible();
 await snapshot(page,info,'error',width);
 expect(api.requests).toEqual(Array(6).fill('GET'));
});
test('non-Operator security permission does not reveal HTTPS certificate details',async({page})=>{
 const api=await fixture(page,false);
 await page.goto('/#/settings');
 await expect(main(page).getByRole('link',{name:'HTTPS certificate',exact:true})).toHaveCount(0);
 await page.goto('/#/settings/tls');
 await expect(main(page).getByText('Only Operators can view HTTPS certificate information.',{exact:true})).toBeVisible();
 await expect(main(page).getByText(fingerprint,{exact:true})).toHaveCount(0);
 expect(api.requests).toEqual([]);
});
test('malformed certificate data fails closed',async({page})=>{
 const api=await fixture(page,true,{...active,sha256_fingerprint:'bad'});
 await page.goto('/#/settings/tls');
 await expect(main(page).getByText('Could not load certificate information.',{exact:true})).toBeVisible();
 await expect(main(page).getByText('Deployment-managed',{exact:true})).toHaveCount(0);
 expect(api.requests).toEqual(['GET']);
});
