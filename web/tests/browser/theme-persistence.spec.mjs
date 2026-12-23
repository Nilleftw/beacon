import {expect,test} from '@playwright/test';

async function fixture(page,authenticated=true){
 await page.route('**/auth/session',route=>route.fulfill({json:{authenticated,auth_mode:'local',username:'synthetic.operator'}}));
 await page.route('**/auth/local/recovery',route=>route.fulfill({json:{available:false}}));
 await page.route('**/api/**',route=>route.fulfill({json:{items:[],total:0,has_more:false}}));
}
async function theme(page,light){
 const mode=light?'light':'dark';
 await expect(page.locator('html')).toHaveClass(light?'cds--white':'cds--g100');
 await expect(page.getByRole('button',{name:light?'Dark mode':'Light mode',exact:true})).toBeVisible();
 for(const icon of await page.locator('link[data-beacon-icon]').all())
  await expect(icon).toHaveAttribute('href','/brand/beacon-mark-on-'+mode+'.svg');
 for(const logo of await page.locator('img.beacon-logo').all())
  await expect(logo).toHaveAttribute('src',new RegExp('on-'+mode+'\\.svg$'));
 const expected=light?'rgb(255, 255, 255)':'rgb(22, 22, 22)';
 await expect(page.locator('body')).toHaveCSS('background-color',expected);
}
for(const width of [1512,390])test('theme survives reload and navigation at '+width,async({page},info)=>{
 await page.setViewportSize({width,height:900});
 await fixture(page);
 await page.goto('/#/advisories');
 await theme(page,false);
 const button=page.getByRole('button',{name:'Light mode',exact:true});
 if(width>1000)await button.press('Enter');else await button.click();
 await theme(page,true);
 await page.reload();
 await theme(page,true);
 await page.screenshot({path:info.outputPath('light-after-reload.png')});
 await page.goto('/#/assets');
 await theme(page,true);
 await page.getByRole('button',{name:'Dark mode',exact:true}).click();
 await page.reload();
 await theme(page,false);
 await page.screenshot({path:info.outputPath('dark-after-reload.png')});
});
test('theme survives a reload before login',async({page})=>{
 await fixture(page,false);
 await page.goto('/');
 await expect(page.getByRole('button',{name:'Sign in',exact:true})).toBeVisible();
 await page.getByRole('button',{name:'Light mode',exact:true}).click();
 await page.reload();
 await theme(page,true);
 await expect(page.getByRole('button',{name:'Sign in',exact:true})).toBeVisible();
});
test('blocked storage cannot prevent theme switching',async({page})=>{
 await fixture(page);
 await page.addInitScript(()=>{
  Object.defineProperty(window,'localStorage',{get(){throw new DOMException('Denied','SecurityError')}});
 });
 await page.goto('/');
 await theme(page,false);
 await page.getByRole('button',{name:'Light mode',exact:true}).click();
 await theme(page,true);
});

test('invalid stored theme safely defaults to dark',async({page})=>{
 await fixture(page);
 await page.addInitScript(()=>localStorage.setItem('fortiwatch-theme','invalid'));
 await page.goto('/');
 await theme(page,false);
});
