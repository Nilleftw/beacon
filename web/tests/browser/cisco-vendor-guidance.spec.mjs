import {expect,test} from '@playwright/test';

const id='cisco-sa-asaftd-vpn-rce-r4rHZ4QV';
const digest='db1e89cf44c9300360b10c3569ea4108370c829dd78c0f318d3f9031dd771e16';
const checker='https://sec.cloudapps.cisco.com/security/center/softwarechecker.x';
const companion='https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-asaftd-authbypass-h79qD82x';

for(const width of [1512,1065,390,320])test('Cisco guidance is source-revision bound at '+width,async({page,baseURL},info)=>{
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
   advisory_severity:'CRITICAL',advisory_cvss_base_score:10,cisa_kev:true,cves:['CVE-2026-131524'],published_date:'2026-12-16'}]);
  if(url.pathname==='/auth/session')return route.fulfill({json:{authenticated:true}});
  if(url.pathname==='/api/context')return route.fulfill({json:{tenant_id:'a',name:'Synthetic customer'}});
  if(url.pathname==='/api/msp/workspaces')return items([{id:'a',name:'Synthetic customer',can_manage:false}]);
  return /^\/(?:api|auth)\//.test(url.pathname)?items([]):route.continue();
 });
 await page.goto('/#/advisories/'+encodeURIComponent('cisco:'+id));
 const overview=page.getByRole('region',{name:'Advisory overview',exact:true});
 const sidebar=page.getByLabel('Vulnerability summary',{exact:true});
 await expect(sidebar).toContainText('Remote code execution');
 await expect(sidebar).toContainText('Not required');
 const severity=overview.getByLabel('Severity',{exact:true});
 await expect(severity).toHaveText('Critical CVSS 10.0');
 await expect(severity.locator('.advisory-cvss-score .cds--assistive-text')).toHaveText('CVSS');
 await expect(overview.getByLabel('Known exploitation',{exact:true})).toContainText('CISA KEV');
 const disclosure=sidebar.getByRole('button',{name:'Vendor guidance',exact:true});
 const source=sidebar.getByRole('link',{name:'Vendor advisory',exact:true});
 await expect(source).toHaveAttribute('href','https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/'+id);
 await expect(source).toHaveAttribute('target','_blank');
 const button=sidebar.getByRole('button',{name:'Details',exact:true});
 await expect(disclosure).toHaveCount(0);
 await expect(button).toBeVisible();
 const buttonBox=await button.boundingBox();
 const sourceBox=await source.boundingBox();
 const sameLine=sourceBox.x>buttonBox.x+buttonBox.width&&sourceBox.y<buttonBox.y+buttonBox.height;
 const wrapped=sourceBox.y>buttonBox.y+buttonBox.height;
 if(width>=1056)expect(sameLine).toBe(true);
 else expect(sameLine||wrapped).toBe(true);
 expect(sourceBox.x+sourceBox.width).toBeLessThanOrEqual(width);
 if(width===1512)await button.press('Enter');
 else await button.click();
 const guidance=page.getByRole('dialog',{name:'Vendor advisory details',exact:true});
 await expect(guidance).toContainText('IKEv2 remote access VPN with client services');
 await expect(guidance).toContainText('Cisco lists no workaround.');
 await expect(guidance.getByLabel('Advisory identifiers',{exact:true}).getByText(id,{exact:true})).toBeVisible();
 for(const name of ['What to check','Remediation and workarounds','Vendor summary','Known exploitation']){
  await expect(guidance.getByRole('heading',{name,exact:true})).toBeVisible();
 }
 await expect(guidance).toContainText('Firmware matching does not verify the device configuration.');
 const check=await guidance.getByRole('heading',{name:'What to check'}).boundingBox();
 const summary=await guidance.getByText('See the source advisory for the vendor summary.',{exact:true}).boundingBox();
 expect(summary.x).toBe(check.x);
 expect(summary.y).toBeGreaterThan(check.y);
 await page.evaluate(()=>document.fonts.ready);
 expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);
 await expect(guidance.getByRole('link',{name:'Cisco Software Checker'})).toHaveAttribute('href',checker);
 await expect(guidance.getByRole('link',{name:'Related Cisco SSL VPN advisory'})).toHaveAttribute('href',companion);
 await expect(guidance.getByRole('link',{name:'CISA Known Exploited Vulnerabilities catalog'})).toBeVisible();
 await guidance.screenshot({path:info.outputPath('guidance.png'),animations:'disabled'});
 await page.keyboard.press('Escape');
 await expect(guidance).toHaveCount(0);
 await expect(button).toBeFocused();
 await expect(disclosure).toHaveCount(0);
 await page.screenshot({path:info.outputPath('advisory.png'),animations:'disabled'});
 revision='f'.repeat(64);
 await page.reload();
 await expect(sidebar).not.toContainText('Not required');
 await expect(overview).toContainText('Published 2026-12-16');
 expect(writes).toBe(0);
});
