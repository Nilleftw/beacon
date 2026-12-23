const { chromium, expect } = require('@playwright/test');
const base = process.env.REVIEW_URL || 'http://127.0.0.1:9454/';
(async () => {
  const b = await chromium.launch();
  try {
    const desktop=await b.newPage({viewport:{width:1440,height:900}});
    for (const [hash,name] of [
      ['#/work/scenarios','Filter Product'],
      ['#/assets','Filter Firmware'],
      ['#/assets/customers','Filter Responsible team'],
      ['#/system','Filter Delivery'],
    ]) {
      await desktop.goto(base+hash);
      const button=desktop.getByRole('button',{name,exact:true});
      await button.hover();
      const tooltip=desktop.locator('[role="tooltip"][aria-hidden="false"]').filter({hasText:name});
      await expect(tooltip).toBeVisible();
      // Visible DOM is not enough: verify the text is painted above the table and search controls.
      const painted=tip=>{
        const text=tip.querySelector('.cds--tooltip-content')??tip;
        const {left,right,top,bottom}=text.getBoundingClientRect();
        return [left+(right-left)/4,(left+right)/2,right-(right-left)/4].every(x=>
          [top+(bottom-top)/4,(top+bottom)/2,bottom-(bottom-top)/4].every(y=>
            tip.contains(document.elementFromPoint(x,y))));
      };
      await expect.poll(()=>tooltip.evaluate(painted)).toBe(true);
      await desktop.mouse.move(10,65);
      await expect(tooltip).toBeHidden();
      await button.focus();
      await expect(tooltip).toBeVisible();
      await expect.poll(()=>tooltip.evaluate(painted)).toBe(true);
    }
    await desktop.close();
    for (const width of [1440,390]) {
      const p = await b.newPage({ viewport:{width,height:900},hasTouch:width===390 });
      p.setDefaultTimeout(5000);
      await p.goto(base+'#/assets');
      const table=p.getByRole('table',{name:'Devices',exact:true});
      const header=table.locator('th').filter({has:p.getByRole('button',{name:'Filter Firmware',exact:true})});
      const trigger=header.getByRole('button',{name:'Filter Firmware',exact:true});
      if(width===1440) {
        await expect(trigger).toHaveCSS('opacity','0');
        await header.hover();
        await expect(trigger).toHaveCSS('opacity','1');
      }
      await trigger.click();
      const dlg=p.getByRole('dialog',{name:'Filter Firmware'});
      await expect(dlg).toBeVisible();
      await dlg.getByRole('searchbox').fill('7.4');
      const all=dlg.getByRole('checkbox',{name:/Select all \d+ matches/});
      await dlg.getByText(/Select all \d+ matches/).click();
      await expect(all).toBeChecked();
      await dlg.getByText(/Select all \d+ matches/).click();
      await expect(all).not.toBeChecked();
      await dlg.getByText(/Select all \d+ matches/).click();
      await dlg.getByRole('button',{name:'Apply',exact:true}).click();
      await expect(dlg).toHaveCount(0);
      await expect(p.getByText(/^Firmware: .*selected$/)).toBeVisible();
      await p.mouse.move(10,60);
      await expect(trigger).toHaveCSS('opacity','1');
      for(const row of await table.locator('tbody tr').all()) {
        const value=await row.locator('td').nth(7).innerText();
        expect(value).toContain('7.4');
      }
      const product=table.getByRole('button',{name:'Filter Product',exact:true});
      await product.click();
      const productDialog=p.getByRole('dialog',{name:'Filter Product'});
      await productDialog.getByText('FortiOS',{exact:true}).click();
      await productDialog.getByRole('button',{name:'Apply',exact:true}).click();
      await expect(table.locator('tbody tr').first()).toContainText('FortiOS');
      await expect(p.getByText('Product: FortiOS')).toBeVisible();
      const activeFilters=p.getByRole('group',{name:'Active filters'});
      const search=p.locator('input[id$="-search"]').filter({visible:true}).first();
      await expect.poll(async()=>(await activeFilters.boundingBox()).y+(await activeFilters.boundingBox()).height
        <=(await search.boundingBox()).y+1).toBe(true);
      await activeFilters.getByRole('button',{name:'Remove Product: FortiOS',exact:true}).press('Enter');
      await expect(activeFilters.getByRole('button',{name:/^Remove Firmware:/})).toBeFocused();
      await activeFilters.getByRole('button',{name:'Clear filters',exact:true}).press('Enter');
      await expect(activeFilters).toHaveCount(0);
      await expect(search).toBeFocused();
      await expect(p.getByText('Product: FortiOS')).toHaveCount(0);
      await expect(p.getByText('Status: Active',{exact:true})).toHaveCount(0);
      await p.goto(base+'#/system');
      await p.getByRole('button',{name:'Filter Delivery',exact:true}).click();
      const delivery=p.getByRole('dialog',{name:'Filter Delivery'});
      await expect(delivery.getByRole('searchbox')).toHaveCount(0);
      await delivery.getByText('Pending',{exact:true}).click();
      await expect(delivery).toHaveCount(0);
      await expect(p.getByRole('table',{name:'Delivery history'}).locator('tbody tr')).toHaveCount(0);
      await p.close();
    }
    console.log('Shared filters passed: hover, search, all matches, combined filters, reset and single choice at desktop and compact widths.');
  } finally {await b.close();}
})().catch(err=>{console.error(err);process.exitCode=1;});
