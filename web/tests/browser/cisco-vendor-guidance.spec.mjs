import {expect,test} from '@playwright/test';

const id='cisco-sa-asaftd-vpn-rce-r4rHZ4QV';
const digest='db1e89cf44c9300360b10c3569ea4108370c829dd78c0f318d3f9031dd771e16';
const checker='https://sec.cloudapps.cisco.com/security/center/softwarechecker.x';
const affectedProducts=['Cisco Secure Firewall Adaptive Security Appliance (ASA) Software','Cisco Secure Firewall Threat Defense (FTD) Software'];
const companion='https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-authbypass-h79qD82x';

for(const width of [1512,1065,768,390,320])test('Cisco guidance is source-revision bound at '+width,async({page,baseURL},info)=>{
 await page.setViewportSize({width,height:width===1512?982:844});
 let revision=digest;
 let writes=0;
 const origin=new URL(baseURL).origin;
 await page.route('**/*',route=>{
  const request=route.request(),url=new URL(request.url());
  if(url.origin!==origin)return route.abort();
  if(request.method()!=='GET'){writes++;return route.abort();}
  const items=rows=>route.fulfill({json:{items:rows,has_more:false}});
  if(url.pathname==='/api/advisories')return items([{vendor:'cisco',advisory_id:id,content_sha256:revision,
   title:'Cisco Secure Firewall Adaptive Security Appliance and Threat Defense Software remote access VPN vulnerability',
   affected_products:affectedProducts,advisory_severity:'CRITICAL',advisory_cvss_base_score:10,cisa_kev:true,cves:['CVE-2026-131524'],published_date:'2026-12-16'}]);
  if(url.pathname==='/auth/session')return route.fulfill({json:{authenticated:true}});
  if(url.pathname==='/api/context')return route.fulfill({json:{tenant_id:'a',name:'Synthetic customer'}});
  if(url.pathname==='/api/msp/workspaces')return items([{id:'a',name:'Synthetic customer',can_manage:false}]);
  return /^\/(?:api|auth)\//.test(url.pathname)?items([]):route.continue();
 });
 await page.goto('/#/advisories/'+encodeURIComponent('cisco:'+id));
 const overview=page.getByRole('region',{name:'Advisory overview',exact:true});
 const severity=overview.getByLabel('Severity',{exact:true});
 await expect(severity).toHaveText('Critical CVSS 10.0');
 await expect(severity.locator('.advisory-cvss-score .cds--assistive-text')).toHaveText('CVSS');
 await expect(overview.getByLabel('Known exploitation',{exact:true})).toContainText('CISA KEV');
 await expect(overview.getByText('Firmware matching does not verify configuration exposure or upgrade compatibility.',{exact:true})).toBeVisible();
 const button=page.getByRole('tab',{name:'Vendor advisory',exact:true});
 const guidance=page.getByRole('tabpanel',{name:'Vendor advisory',exact:true});
 await expect(guidance).toBeHidden();
 if(width===1512)await button.press('Enter');else await button.click();
 const sidebar=page.getByRole('region',{name:'Vulnerability summary',exact:true});
 await expect(sidebar).toContainText('Remote code execution');
 await expect(sidebar).toContainText('Not required');
 const coords=await sidebar.locator('.advisory-vulnerability-facts,.advisory-source-facts').evaluateAll(groups=>groups.map(group=>Array.from(group.querySelectorAll('dt'),el=>({label:el.textContent,x:Math.round(el.getBoundingClientRect().x),y:Math.round(el.getBoundingClientRect().y)}))));
 expect(coords.map(g=>g.map(x=>x.label))).toEqual([['Product','CVSS','CISA KEV'],['Type','Authentication','Impact']]);
 expect(coords[0].map(x=>x.x)).toEqual(coords[1].map(x=>x.x));
 if(width>=1065)for(const group of coords){expect(new Set(group.map(x=>x.y)).size).toBe(1);expect(new Set(group.map(x=>x.x)).size).toBe(3);}
 if(width<672)for(const group of coords)expect(new Set(group.map(x=>x.x)).size).toBe(1);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await sidebar.screenshot({path:info.outputPath('vendor-facts.png'),animations:'disabled'});

 await expect(guidance).toContainText('IKEv2 remote access VPN with client services');
 await expect(guidance).toContainText('Cisco lists no workaround.');
 const source=overview.getByRole('link',{name:id,exact:true});
 await expect(source).toHaveAttribute('href','https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/'+id);
 await expect(source).toHaveAttribute('target','_blank');
 for(const name of ['What to check','Remediation and workarounds','Vendor summary']){
  await expect(guidance.getByRole('heading',{name,exact:true})).toBeVisible();
 }
 await expect(guidance).toContainText('Firmware matching does not verify the device configuration.');
 await expect(guidance.getByRole('link',{name:'Cisco Software Checker'})).toHaveAttribute('href',checker);
 await expect(guidance.getByRole('link',{name:'Related Cisco SSL VPN advisory'})).toHaveAttribute('href',companion);
 await guidance.getByRole('button',{name:'CVSS and identifiers'}).press('Enter');
 await expect(guidance.getByRole('link',{name:'CISA Known Exploited Vulnerabilities catalog'})).toBeVisible();
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await guidance.screenshot({path:info.outputPath('guidance.png'),animations:'disabled'});
 await page.getByRole('tab',{name:'Devices',exact:true}).press('Enter');
 await expect(guidance).toBeHidden();
 await page.screenshot({path:info.outputPath('advisory.png'),animations:'disabled'});
 revision='f'.repeat(64);
 await page.reload();
 await page.getByRole('tab',{name:'Vendor advisory',exact:true}).click();
 await expect(sidebar).not.toContainText('Not required');
 await expect(overview).toContainText('Published 2026-12-16');
 expect(writes).toBe(0);
});
