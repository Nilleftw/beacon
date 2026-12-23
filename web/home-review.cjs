const {chromium,devices,expect}=require('@playwright/test');
const base=(process.env.REVIEW_URL||'http://127.0.0.1:9454/')+'?dataset=sample';
async function pick(scope,name,value){
 const box=scope.getByRole('combobox',{name,exact:true});
 await box.click();
 const option=scope.getByRole('option',{name:value,exact:true});
 if(await option.count())await option.click();
 else await scope.getByText(value,{exact:true}).last().click();
}
(async()=>{
 const browser=await chromium.launch();
 try{
  const p=await browser.newPage({viewport:{width:1440,height:1000}});
  p.setDefaultTimeout(7500);
  const external=[],errors=[];
  p.on('request',req=>{if(/^https?:/.test(req.url())&&new URL(req.url()).origin!==new URL(base).origin)external.push(req.url());});
  p.on('pageerror',err=>errors.push(err.message));
  await p.goto(base);
  await expect(p.getByRole('heading',{name:'Vulnerability overview',exact:true})).toBeVisible();
  await expect(p.getByRole('img',{name:'Number of open advisories by severity'})).toBeVisible();
  const surfaces=()=>p.evaluate(()=>[document.documentElement,document.body,document.querySelector('.app')]
    .map(node=>getComputedStyle(node).backgroundColor));
  const dark=await surfaces();
  if(dark[0]!==dark[2]||dark[1]!==dark[2]||dark[2]==='rgb(255, 255, 255)'||dark[2].startsWith('rgba('))
   throw Error('Dark mode root surfaces disagree: '+dark);
  await expect(p.locator('html')).toHaveCSS('overscroll-behavior-y','auto');
  const nav=p.getByRole('navigation',{name:'Beacon navigation'});
  for(const width of [1440,1056,1055,960,672,480,390,320]){
   await p.setViewportSize({width,height:1000});
   await expect(p.getByRole('banner').getByRole('link',{name:'Advisories',exact:true})).toHaveCount(width>=1056?1:0);
   await expect(p.getByRole('button',{name:'Open navigation'})).toHaveCount(width<1056?1:0);
   const layout=await p.getByRole('banner').evaluate(header=>{
    const fixed=[...header.querySelectorAll('.fortiwatch-header-name, .cds--header__nav, .header-team, button.cds--header__action')].map(e=>e.getBoundingClientRect()).filter(r=>r.width);
    return fixed.every((r,i)=>r.left>=0&&r.right<=innerWidth+1&&(!i||r.left>=fixed[i-1].right-1));
   });
   if(!layout)throw Error('Header overlap at '+width);
  }
  await p.getByRole('button',{name:'Open navigation'}).click();
  await expect(nav.getByRole('link',{name:'Advisories',exact:true})).toBeVisible();
  await nav.getByRole('button',{name:'Assets',exact:true}).click();
  await expect(nav.getByRole('link',{name:'Customers',exact:true})).toBeVisible();
  await nav.getByRole('link',{name:'Customers',exact:true}).click();
  await expect(p.getByRole('heading',{name:'Customers',exact:true})).toBeVisible();
  await expect(p.getByRole('navigation',{name:'Breadcrumb'})).toHaveCount(0);
  await expect(p.getByRole('button',{name:'Open navigation'})).toBeVisible();
  await p.getByRole('link',{name:'Beacon: Vulnerability overview',exact:true}).click();
  await expect(p.getByRole('heading',{name:'Vulnerability overview',exact:true})).toBeVisible();
  await p.setViewportSize({width:1440,height:480});
  await expect.poll(()=>p.evaluate(()=>document.documentElement.scrollHeight-innerHeight)).toBeGreaterThan(0);
  await p.evaluate(()=>window.scrollTo(0,document.documentElement.scrollHeight));
  await expect.poll(()=>p.evaluate(()=>scrollY)).toBeGreaterThan(0);
  await p.mouse.move(900,550);
  await p.mouse.wheel(0,1200);
  await expect.poll(()=>p.evaluate(()=>document.documentElement.scrollHeight-innerHeight-scrollY)).toBe(0);
  await p.setViewportSize({width:1440,height:1000});
  const ticks=p.getByRole('group',{name:'left ticks'});
  await expect.poll(()=>ticks.locator('text').evaluateAll(nodes=>nodes
   .map(n=>[n.textContent,n.getBoundingClientRect().top]).sort((a,b)=>a[1]-b[1]).map(([label])=>label)
  )).toEqual(['Critical','High','Medium','Low']);
  await expect(p.getByRole('banner').getByRole('combobox',{name:'Team',exact:true})).toContainText('All teams');
  await pick(p,'Team','Network & Security East');
  const attention=p.getByRole('region',{name:'Priority advisories'});
  await expect(attention.getByRole('listitem').first()).toContainText('Management interface access');
  await expect(attention.getByRole('listitem').first()).toContainText('CISA KEV');
  await p.getByRole('link',{name:'High (2)',exact:true}).press('Enter');
  await expect(p.getByRole('link',{name:'Clear severity filter: High'})).toBeVisible();
  await expect(p.getByRole('table',{name:'Advisories'}).getByRole('row')).toHaveCount(3);
  await expect(p.getByText('Manager API access',{exact:true})).toHaveCount(0);
  await p.getByRole('link',{name:'Open device findings: Management interface access',exact:true}).click();
  await expect(p.getByRole('heading',{name:'Management interface access',exact:true})).toBeVisible();
  await p.getByRole('link',{name:'Back to Advisories'}).click();
  await expect(p.getByRole('link',{name:'Clear severity filter: High'})).toBeVisible();
  await p.getByRole('link',{name:'Beacon: Vulnerability overview',exact:true}).click();
  await p.getByRole('link',{name:'Critical (0)',exact:true}).click();
  await expect(p.getByText('No records match this view.')).toBeVisible();
  await p.getByRole('link',{name:'Beacon: Vulnerability overview',exact:true}).click();
  await attention.getByRole('link',{name:'Administrative API validation'}).click();
  await pick(p,'Status for edge-n06','No action');
  const dialog=p.getByRole('dialog',{name:'Change status'});
  await dialog.getByLabel('Why is no action needed?').fill('Synthetic fixture: scheduled for removal.');
  await dialog.getByRole('button',{name:'Save',exact:true}).click();
  await p.getByRole('link',{name:'Back to Vulnerability overview'}).click();
  await expect(p.getByRole('link',{name:'High (1)',exact:true})).toBeVisible();
  await expect(attention.getByRole('link',{name:'Administrative API validation'})).toHaveCount(0);
  await pick(p,'Team','Network & Security West');
  await expect(attention.getByRole('link',{name:'Management agent availability'})).toBeVisible();
  await expect(attention.getByRole('link',{name:'Manager API access'})).toHaveCount(0);
  await attention.getByRole('link',{name:'Management interface access'}).click();
  await expect(p.getByText('0 of 1')).toBeVisible();
  await expect(p.getByRole('row').filter({hasText:'edge-w01'})).toBeVisible();
  await p.getByRole('link',{name:'Back to Vulnerability overview'}).click();
  await p.getByRole('button',{name:'Light mode',exact:true}).click();
  const light=await surfaces();
  if(light[0]!==light[2]||light[1]!==light[2]||light[2]===dark[2])
   throw Error('Theme toggle did not update canvas: '+light);

  await expect(p.getByRole('img',{name:'Number of open advisories by severity'})).toBeVisible();
  if(external.length||errors.length)throw Error(JSON.stringify({external,errors}));
  const touch=await browser.newPage(devices['Pixel 7']);
  await touch.goto(base);
  await expect(touch.getByRole('heading',{name:'Priority advisories'})).toBeVisible();
  const mobileTeam=touch.getByRole('combobox',{name:'Team',exact:true});
  await mobileTeam.tap();
  await touch.getByRole('option',{name:'Network & Security East',exact:true}).tap();
  for(const width of [412,390,320]){
   await touch.setViewportSize({width,height:900});
   if(await touch.evaluate(()=>document.documentElement.scrollWidth>innerWidth))throw Error('Home overflows at '+width);
   const header=touch.getByRole('banner');
   const controls=[
    header.getByRole('button',{name:'Open navigation'}),
    header.getByRole('link',{name:'Beacon: Vulnerability overview'}),
    mobileTeam,
    header.getByRole('button',{name:'Light mode'}),
    header.getByRole('button',{name:'Account'}),
   ];
   const boxes=await Promise.all(controls.map(control=>control.boundingBox()));
   for(const [i,box] of boxes.entries()){
    if(!box||box.x<0||box.x+box.width>width+.25||i>0&&boxes[i-1].x+boxes[i-1].width>box.x+.25)
     throw Error('Header controls overflow or overlap at '+width+': '+JSON.stringify(boxes));
   }
   await mobileTeam.tap();
   const option=touch.getByRole('option',{name:'Network & Security East',exact:true});
   const menu=touch.getByRole('listbox');
   await expect(option).toBeVisible();
   const menuBox=await menu.boundingBox();
   if(!menuBox||menuBox.x<0||menuBox.x+menuBox.width>width+.25)throw Error('Team menu overflows at '+width);
   const fullName=await option.evaluate(el=>{const label=el.querySelector('.cds--list-box__menu-item__option');return label.scrollWidth<=label.clientWidth;});
   if(!fullName)throw Error('Opened team menu truncates the long team name at '+width);
   await option.tap();
  }
  await touch.getByRole('link',{name:'High (2)',exact:true}).tap();
  await expect(touch.getByRole('link',{name:'Clear severity filter: High'})).toBeVisible();
  console.log('Home passed: team counters / severity drilldown and return / KEV order / decision updates / mobile / no external requests.');
 }finally{await browser.close();}
})().catch(err=>{console.error(err);process.exit(1)});
