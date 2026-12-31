// Exercise the actual built static Pages entry, without API interception or live traffic.
import {chromium,expect} from '@playwright/test';
import {createServer} from 'node:http';
import {readFile,mkdir} from 'node:fs/promises';
import {resolve,extname} from 'node:path';
import {demoBuildInfo} from '../demo-build-info.mjs';
const root=resolve('pages-dist'),output=process.env.DEMO_REVIEW_DIR||'/tmp/beacon-demo-counts-review';
const build=demoBuildInfo();
const mime={'.html':'text/html','.js':'text/javascript','.css':'text/css','.svg':'image/svg+xml','.txt':'text/plain','.csv':'text/csv'};
await mkdir(output,{recursive:true});
const server=createServer(async(req,res)=>{
 try{
  const path=new URL(req.url,'http://127.0.0.1').pathname;
  if(!path.startsWith('/beacon/')||req.method!=='GET')throw Error('Unexpected request');
  const file=resolve(root,path.slice('/beacon/'.length)||'index.html');
  if(!file.startsWith(root+'/'))throw Error('Outside demo');
  const body=await readFile(file);res.writeHead(200,{'Content-Type':mime[extname(file)]||'application/octet-stream'});res.end(body);
 }catch{res.writeHead(404);res.end('Not found');}
});
await new Promise(r=>server.listen(0,'127.0.0.1',r));
const base='http://127.0.0.1:'+server.address().port+'/beacon/';
const browser=await chromium.launch({headless:true,...(process.env.DEMO_CHROMIUM_PATH?{executablePath:process.env.DEMO_CHROMIUM_PATH}:{}),args:['--no-sandbox','--disable-dev-shm-usage','--disable-gpu']});

// Independent expected tracked counts, not generated from the mock aggregator.
// [vendor, advisory ID, work remaining, completed, plain unaffected, host for workflow]
const cases=[
 ['fortinet','FG-IR-99-001',2,1,0,'lab-1-edge.example'],['fortinet','FG-IR-99-002',2,1,0],
 ['fortinet','FG-IR-99-003',0,3,0],['fortinet','FG-IR-99-004',0,0,0],
 ['cisco','cisco-sa-demo-asa-01',2,1,0,'lab-1-vpn.example'],['cisco','cisco-sa-demo-iosxe-02',2,1,0],
 ['juniper','CVE-2099-91010',2,0,1,'lab-1-juniper-ex.example'],['palo_alto','CVE-2099-91011',2,0,1,'lab-1-pan-edge.example'],
 ['ubiquiti','CVE-2099-91012',1,0,1,'lab-1-unifi-gateway.example'],['ubiquiti','CVE-2099-91013',1,0,1],['ubiquiti','CVE-2099-91014',1,0,1],
 ['mikrotik','CVE-2099-91015',1,0,0,'lab-1-routeros.example'],['hpe','SYN-HPE-2099-001',1,0,0,'lab-2-aos-cx.example'],
 ['netgate','SYN-NETGATE-2099-001',1,0,0],['netgate','SYN-NETGATE-2099-002',1,0,0],
 ['microsoft','CVE-2099-91007',2,1,0,'lab-1-srv.example'],['microsoft','CVE-2099-91008',2,1,0],
 ['microsoft','CVE-2099-91009',2,1,0],
];
try{
 for(const width of [1512,390,320]){
  const page=await browser.newPage({viewport:{width,height:900},colorScheme:'dark'}),errors=[],network=[],failed=[];
  page.on('pageerror',e=>errors.push(e.message));
  page.on('request',req=>{if(!req.url().startsWith(base)||req.method()!=='GET')network.push(req.method()+' '+req.url());});
  page.on('response',response=>{if(response.status()>=400)failed.push(response.status()+' '+response.url());});
  await page.route('**/*',r=>r.request().url().startsWith(base)&&r.request().method()==='GET'?r.continue():r.abort());
  const main=page.getByRole('main');
  const shot=async(name)=>{await page.evaluate(()=>document.fonts.ready);expect(await page.evaluate(()=>document.documentElement.scrollWidth)).toBe(width);await page.screenshot({path:output+'/'+width+'-'+name+'.png',animations:'disabled'});};
  const choose=async(button)=>width===1512?button.press('Enter'):button.click();
  const summary=main.getByRole('region',{name:'Assessment overview',exact:true});
  const list=main.getByRole('table',{name:'Advisories',exact:true});
  const totals=main.getByRole('table',{name:'Devices and customers',exact:true});
  const rowFor=(table,key)=>table.getByRole('row').filter({has:page.getByRole('link',{name:'Open '+key,exact:true})});
  const assertCounts=async(row,remaining,completed)=>{
   if(remaining+completed===0){await expect(row.getByText('Not assessed',{exact:true})).toBeVisible();return;}
   await expect(row.locator('.advisory-completed-count')).toHaveText(String(completed));
   await expect(row.locator('.advisory-list-total')).toHaveText('/'+(remaining+completed));
  };
  const assertDetail=async(remaining,completed,unaffected)=>{
   const labels=['Assessed devices ('+(remaining+completed+unaffected)+')','Work remaining ('+remaining+')','Completed ('+completed+')','Not affected ('+unaffected+')'];
   if(width===1512)await expect(main.getByRole('tablist',{name:'Filter by device status'}).getByRole('tab')).toHaveText(labels);
   else await expect(main.getByRole('combobox',{name:'Filter by device status'}).locator('option')).toHaveText(labels);
   const table=main.getByRole('table',{name:'Devices and customers',exact:true});
   if(remaining+completed+unaffected===0){
    await expect(table).toHaveCount(0);
    await expect(main.getByText(/No devices have been assessed in this scope/)).toBeVisible();
   }else await expect(table.locator('tbody>tr')).toHaveCount(remaining+completed+unaffected);
  };
  const assertReport=async(vendor,key,remaining,completed,unaffected)=>{
   const menu=main.getByRole('button',{name:'Reports & export',exact:true});await choose(menu);
   await page.getByRole('menuitem',{name:'Create internal report',exact:true}).click();
   const report=page.getByRole('dialog').filter({has:page.getByRole('heading',{name:'Internal advisory report',exact:true})}),preview=report.getByRole('region',{name:'Formatted email preview'});
   const review=key==='CVE-2099-91009'?2:key==='CVE-2099-91011'||vendor==='netgate'?1:0;
   for(const [label,count] of [['Work remaining',remaining-review],['Needs review',review],['Completed',completed],['Not affected',unaffected]])
    await expect(preview.getByRole('row').filter({has:page.getByRole('rowheader',{name:label,exact:true})}).getByRole('cell')).toHaveText(String(count));
   if(key==='CVE-2099-91007'||key==='FG-IR-99-003')await shot(key+'-report');
   await choose(report.getByRole('tab',{name:'Plain text',exact:true}));
   await expect(report.getByRole('textbox',{name:'Email summary'})).toHaveValue(new RegExp('Completed: '+completed+'(?:\\n|$)'));
   await report.getByRole('button',{name:'Close',exact:true}).last().click();await expect(report).toHaveCount(0);
   // The next keyboard action must not race the report's animation-frame focus restoration.
   await expect(menu).toBeFocused();
  };
  const openList=async(area)=>{await page.goto(base+area+'#/advisories');await expect(main.getByRole('heading',{name:'Advisories',exact:true})).toBeVisible();await choose(main.getByRole('tab',{name:'All',exact:true}));};
  const detail=async(area,vendor,key)=>{await page.goto(base+area+'#/advisories/'+encodeURIComponent(vendor+':'+key)+'/home');await expect(main.getByRole('region',{name:/^Devices and customers (table|results)$/})).toBeVisible();};
  for(const [area,selected] of [['?area=network',cases.filter(c=>c[0]!=='microsoft')],['?area=servers',cases.filter(c=>c[0]==='microsoft')]]){
   await page.goto(base+area+'#/');await expect(page.locator('html')).toHaveClass('cds--g100');
   await expect(summary.locator('.overview-metric').filter({hasText:'Work remaining'}).locator('.overview-metric-value')).toHaveText(String(selected.reduce((n,c)=>n+c[2],0)));
   const priority=main.getByRole('table',{name:'Priority advisories',exact:true});
   await expect(priority).toBeVisible();
   for(const [,key,remaining,completed] of selected){
    const row=rowFor(priority,key);if(await row.count())await assertCounts(row,remaining,completed);
   }
   await shot(area.includes('servers')?'servers-overview':'overview');
   await openList(area);await expect(list.locator('tbody>tr')).toHaveCount(selected.length);
   for(const [vendor,key,remaining,completed,unaffected] of selected){
    await assertCounts(rowFor(list,key),remaining,completed);
   }
   await shot(area.includes('servers')?'servers-list':'advisories-list');
   for(const [vendor,key,remaining,completed,unaffected,host] of selected){
    await detail(area,vendor,key);
    if(remaining+completed+unaffected===0){
     await expect(main.getByText(/No devices have been assessed in this scope/)).toBeVisible();
    }else{
     await assertDetail(remaining,completed,unaffected);
     if(key==='CVE-2099-91011'||key==='FG-IR-99-003')await shot(key+'-detail');
    }
    await assertReport(vendor,key,remaining,completed,unaffected);
    if(!host)continue;
    // Explicit closure changes work counts but not underlying Match State.
    const dropdown=main.getByRole('combobox',{name:'Change status for '+host});
    for(const [state,nextRemaining,nextCompleted] of [['Resolved',remaining-1,completed+1],['Planned',remaining,completed]]){
     await choose(dropdown);
     await page.getByRole('option',{name:state,exact:true}).click();
     const dialog=page.getByRole('dialog',{name:'Change status for '+host});
     await dialog.getByRole('textbox',{name:'Reason (required)'}).fill('Synthetic QA workflow transition');
     await choose(dialog.getByRole('button',{name:'Save status'}));await expect(dialog).toHaveCount(0);
     await expect(dropdown).toContainText(state);
     await assertDetail(nextRemaining,nextCompleted,unaffected);
     if(key==='CVE-2099-91011')await shot('pan-'+state);
     await assertReport(vendor,key,nextRemaining,nextCompleted,unaffected);
     await openList(area);await assertCounts(rowFor(list,key),nextRemaining,nextCompleted);
     await page.goto(base+area+'#/');await expect(summary.locator('.overview-metric').filter({hasText:'Work remaining'}).locator('.overview-metric-value')).toHaveText(String(selected.reduce((n,c)=>n+c[2],0)-(remaining-nextRemaining)));
     const priorityRow=rowFor(priority,key);if(await priorityRow.count())await assertCounts(priorityRow,nextRemaining,nextCompleted);
     await detail(area,vendor,key);
     await assertDetail(nextRemaining,nextCompleted,unaffected);
    }
    if(key==='CVE-2099-91011'){
     const table=main.getByRole('table',{name:'Devices and customers',exact:true});
     await expect(table.getByRole('combobox',{name:'Change status for lab-2-pan-edge.example'})).toHaveCount(0);
     await expect(table.getByRole('row').filter({hasText:'lab-2-pan-edge.example'}).getByText('Not affected',{exact:true}).first()).toBeVisible();
     const unknown=table.getByRole('combobox',{name:'Change status for lab-3-pan-edge.example'});
     await choose(unknown);await expect(page.getByRole('option',{name:'Resolved',exact:true})).toHaveCount(0);await page.keyboard.press('Escape');
    }
    await page.reload();await assertDetail(remaining,completed,unaffected);
   }
  }
  expect(network).toEqual([]);expect(errors).toEqual([]);expect(failed).toEqual([]);
  await page.close();console.log(width+'px: all 18 advisory list/detail counts, overview priority counts, vendor workflow transitions and reset verified.');
 }
}finally{await browser.close();await new Promise(r=>server.close(r));}
