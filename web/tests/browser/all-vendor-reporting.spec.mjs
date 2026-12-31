import {expect,test} from '@playwright/test';
import {formatCustomerEmail} from '../../advisory-email.mjs';

const customer='Northwind Synthetic Lab',host='synthetic-device.example.test';
const data=[
 ['fortinet','FG-IR-99-901','FortiOS','https://fortiguard.fortinet.com/psirt/FG-IR-99-901',1512,false],
 ['cisco','cisco-sa-demo-asa-901','Cisco ASA','https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-demo-asa-901',1065,false],
 ['microsoft','CVE-2099-99001','Windows Server 2022','https://msrc.microsoft.com/update-guide/vulnerability/CVE-2099-99001',390,true],
 ['juniper','CVE-2099-99002','Junos OS','https://www.cve.org/CVERecord?id=CVE-2099-99002',1512,true],
 ['palo_alto','CVE-2099-99003','PAN-OS','https://www.cve.org/CVERecord?id=CVE-2099-99003',390,false],
 ['ubiquiti','CVE-2099-99004','UniFi Gateways','https://www.cve.org/CVERecord?id=CVE-2099-99004',320,false],
 ['mikrotik','CVE-2099-99005','RouterOS','https://www.cve.org/CVERecord?id=CVE-2099-99005',320,true],
 ['hpe','SYN-HPE-2099-901','AOS-CX','https://example.invalid/synthetic-advisory/SYN-HPE-2099-901',1512,false],
 ['netgate','SYN-NETGATE-2099-901','pfSense CE','https://example.invalid/synthetic-advisory/SYN-NETGATE-2099-901',390,false],
];
async function fixture(page,{vendor,id,product,source,canReport=true}){
 const reportRequests=[],customerRequests=[],previews=[],unexpectedWrites=[];
 const cve=id.startsWith('CVE-')?id:'CVE-2099-99099';
 const a={vendor,advisory_id:id,title:'Synthetic '+product+' advisory',affected_products:[product],
  advisory_severity:'HIGH',advisory_cvss_base_score:8.1,cves:[cve],source_url:source,
  content_sha256:'a'.repeat(64),published_date:'2026-12-01'};
 const finding={asset_id:'asset-1',tenant_id:'a',site_id:'site-1',hostname:host,vendor,vendor_advisory_id:id,
  product,model:'Synthetic model',version:'1.0',match_state:'AFFECTED',workflow_state:'NEW',exposure_state:'UNKNOWN',matched_kev:[],latest_revision_sha256:a.content_sha256};
 const report={vendor,title:'Synthetic '+product+' report',advisory_id:id,severity:'High',as_of:'2026-12-01T10:00:00Z',published:'2026-12-01',customer_count:1,asset_count:1,cves:[cve],source_url:source,
  counts:{affected_firmware:1,unresolved:1,needs_review:0,unassessed:0,completed:0,fixed:0,risk_accepted:0,not_affected:0},
  remediation_targets:[],next_steps:['Check the source advisory for a verified fix.'],summary:'Fictional report for '+product,
  rows:[{customer,site:'Synthetic site',device:host,product,model:'Synthetic model',firmware:'1.0',status:'Unresolved',fix:'Not confirmed'}]};
 const {rows:unused,...common}=report;
 const customerReport={...common,customer,summary:'Fictional customer report for '+product,
  summaries:{en:'Fictional customer report for '+product,sv:'Fiktiv kundrapport för '+product}};
 const scope=u=>[u.searchParams.get('vendor'),u.searchParams.get('advisory_id'),u.searchParams.get('area')??'network'];
 await page.route(/\/(?:api|auth)\//,route=>{
  const request=route.request(),u=new URL(request.url()),path=u.pathname;
  const ok=json=>route.fulfill({json}),items=items=>ok({items,has_more:false,total:items.length});
  if(path==='/auth/session')return ok({authenticated:true,auth_mode:'local',username:'synthetic-operator'});
  if(path==='/api/advisories')return items([a]);
  if(path==='/api/msp/workspaces')return items([{id:'a',name:customer,can_report:canReport,can_record:canReport,can_export:true}]);
  if(path==='/api/msp/overview')return items([{workspace_id:'a',workspace:customer,site_id:'site-1',site:'Synthetic site'}]);
  if(path==='/api/sites')return items([{id:'site-1',tenant_id:'a',name:'Synthetic site'}]);
  if(path==='/api/findings')return items([finding]);
  if(path.includes(a.content_sha256))return ok({...a,affected_version_groups:[],cvelist_solutions:[]});
  if(path==='/api/internal-advisory-report'){reportRequests.push(scope(u));return ok(report);}
  if(path==='/api/customers/a/advisory-response'){customerRequests.push(scope(u));return ok(customerReport);}
  if(path==='/api/report-mail/recipients')return ok({smtp_ready:true,items:[]});
  if(path==='/api/report-mail/preview'){
   const body=request.postDataJSON();previews.push({area:u.searchParams.get('area'),...body});
   const email=formatCustomerEmail(customerReport,body.locale);
   return ok({subject:'Beacon: fictional notification',html:email.html,plain:email.plain,batch_id:'synthetic-batch',items:[{id:'synthetic-preview',recipient:'test@example.invalid',status:'PREVIEW'}]});
  }
  if(request.method()!=='GET')unexpectedWrites.push([request.method(),path]);
  return items([]);
 });
 return {reportRequests,customerRequests,previews,unexpectedWrites};
}
function pathFor(vendor,id){return '/?area='+(vendor==='microsoft'?'servers':'network')+'#/advisories/'+encodeURIComponent(vendor+':'+id);}
for(const [vendor,id,product,source,width,light] of data)test('all public vendor report actions '+vendor+' '+width+(light?' light':' dark'),async({page},info)=>{
 await page.setViewportSize({width,height:900});
 const requests=await fixture(page,{vendor,id,product,source});
 await page.goto(pathFor(vendor,id));
 if(light)await page.getByRole('button',{name:'Light mode',exact:true}).click();
 const launch=page.getByRole('button',{name:'Reports & export',exact:true});
 const open=async(name)=>{if(width>670)await launch.press('Enter');else await launch.click();await page.getByRole('menuitem',{name,exact:true}).click();return page.getByRole('dialog');};
 const shot=async(name)=>{expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);await page.screenshot({path:info.outputPath(name+'.png'),animations:'disabled'});};
 const expected=[vendor,id,vendor==='microsoft'?'servers':'network'];
 const internal=await open('Create internal report');
 await expect(internal.getByText('All customers you can report on in '+(vendor==='microsoft'?'Servers':'Network & Security')+'. Team and table filters do not apply. Internal use only; verify recipients.',{exact:true})).toBeVisible();
 await expect(internal.getByRole('region',{name:'Formatted email preview'})).toContainText('Synthetic '+product+' report');
 await expect(internal.getByRole('button',{name:'Download Excel'})).toBeVisible();
 await shot('internal');
 await internal.getByRole('button',{name:'Close',exact:true}).last().click();await expect(internal).toHaveCount(0);await expect(launch).toBeFocused();
 const customerDialog=await open('Customer information');
 await expect(customerDialog.getByText('Selected customer totals only, no device names or internal notes. Verify the recipient before sharing.',{exact:true})).toBeVisible();
 await shot('customer-scope');
 await customerDialog.getByRole('radio',{name:customer,exact:true}).press('Space');
 await customerDialog.getByRole('button',{name:'Show information'}).click();
 await expect(customerDialog.getByRole('region',{name:'Formatted email preview'})).toContainText('Synthetic '+product+' report');
 await customerDialog.getByLabel('Report language').selectOption('sv');
 await customerDialog.getByRole('tab',{name:'Plain text',exact:true}).click();
 await expect(customerDialog.getByRole('textbox',{name:'Customer information'})).toHaveValue('Fiktiv kundrapport för '+product);
 await shot('customer');
 await customerDialog.getByRole('button',{name:'Close',exact:true}).last().click();await expect(customerDialog).toHaveCount(0);await expect(launch).toBeFocused();
 const notification=await open('Send notification');
 await expect(notification.getByText('Email details of current affected devices without creating a subscription.',{exact:true})).toBeVisible();
 await shot('notification-scope');
 await notification.getByLabel('Customer scope').selectOption('a');
 await notification.getByLabel('Email language').selectOption('sv');
 await notification.getByRole('button',{name:'Choose recipients'}).click();
 await expect(notification.getByText('Preview an email about current affected devices before sending. No subscription is created.',{exact:true})).toBeVisible();
 await shot('notification-recipient');
 await notification.getByLabel('Email address').fill('test@example.invalid');
 await notification.getByRole('button',{name:'Add recipient'}).click();
 await notification.getByRole('button',{name:'Preview email'}).click();
 await expect(notification.getByText('test@example.invalid',{exact:true})).toBeVisible();
 await shot('notification-preview');
 expect(requests.reportRequests).toEqual([expected]);expect(requests.customerRequests).toEqual([expected]);
 expect(requests.previews).toEqual([{area:expected[2],kind:'notification',vendor,advisory_id:id,locale:'sv',customer_id:'a',recipients:[{address:'test@example.invalid'}]}]);
 expect(requests.unexpectedWrites).toEqual([]);
});
test('read-only report permission and native lab archive do not expose reporting actions',async({page})=>{
 const vendor='fortinet',product='FortiOS',id='CVE-2099-99999',source='https://www.cve.org/CVERecord?id='+id;
 const requests=await fixture(page,{vendor,id,product,source});
 await page.goto(pathFor(vendor,id));await page.getByRole('button',{name:'Export',exact:true}).click();
 await expect(page.getByRole('menuitem',{name:'Reports unavailable'})).toBeDisabled();
 await expect(page.getByRole('menuitem',{name:'Create internal report'})).toHaveCount(0);expect(requests.reportRequests).toEqual([]);
});
test('Viewer cannot access a new vendor report menu',async({page})=>{
 const [vendor,id,product,source]=data.find(row=>row[0]==='hpe');
 const requests=await fixture(page,{vendor,id,product,source,canReport:false});
 await page.goto(pathFor(vendor,id));await page.getByRole('button',{name:'Export',exact:true}).click();
 await expect(page.getByRole('menuitem',{name:'Create internal report'})).toHaveCount(0);
 await expect(page.getByRole('menuitem',{name:'Send notification'})).toHaveCount(0);expect(requests.reportRequests).toEqual([]);
});
