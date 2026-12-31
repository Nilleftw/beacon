import {expect} from '@playwright/test';

// Exercise actual browser hit testing, not just computed CSS. Carbon's switch
// button is visually hidden; the adjacent label (or unlabeled wrapper) forwards
// pointer activation, so its enclosing layout must not stretch the hit target.
export async function assertBlankToggleArea(page,toggle,{far=false,lightReviewPath}={}){
 await expect(toggle).toBeVisible();
 const wrapper=toggle.locator('..');
 await wrapper.scrollIntoViewIfNeeded();
 const geometry=await wrapper.evaluate(el=>{
  const box=el.getBoundingClientRect(),parent=el.parentElement.getBoundingClientRect();
  const appearance=el.querySelector('.cds--toggle__appearance').getBoundingClientRect();
  const label=el.querySelector('.cds--toggle__label-text');
  const range=document.createRange();
  if(label)range.selectNodeContents(label);
  const text=label?range.getBoundingClientRect():appearance;
  const contentRight=Math.max(text.right,appearance.right);
  const stacked=el.parentElement.classList.contains('cds--stack-vertical');
  // Vertical Stack: test the actual end of the grid row. SourceControlRow
  // compact flex: test the blank space between the switch and its Details
  // button (if any), never click a sibling control.
  const next=el.nextElementSibling?.getBoundingClientRect();
  const edge=stacked?parent.right:next&&next.top<box.bottom&&next.bottom>box.top?next.left:parent.right;
  const x=stacked?edge-8:(box.right+edge)/2;
  const points=[...new Set([text.top+text.height/2,appearance.top+appearance.height/2])]
   .filter(y=>y>=0&&y<innerHeight&&x>contentRight+4&&x<innerWidth)
   .map(y=>({x,y,inside:el.contains(document.elementFromPoint(x,y)),
    hit:document.elementFromPoint(x,y)?.className??''}));
  return {stacked,width:box.width,parentWidth:parent.width,contentRight,points};
 });
 if(far){
  expect(geometry.points.length).toBeGreaterThan(0);
  expect(geometry.points[0].x-geometry.contentRight).toBeGreaterThan(500);
 }
 const before=await toggle.getAttribute('aria-checked');
 for(const {x,y,inside} of geometry.points){
  // If Carbon is accidentally stretched, the click toggles (the regression).
  await page.mouse.click(x,y);
  await expect(toggle).toHaveAttribute('aria-checked',before);
  expect(inside).toBe(false);
 }
 expect(geometry.width).toBeLessThanOrEqual(geometry.parentWidth+1);
 if(geometry.stacked&&geometry.points.length)expect(geometry.width).toBeLessThan(geometry.parentWidth);
 if(lightReviewPath){
  // Dark was exercised above, then repeat hit testing in the actual light
  // theme and restore the original theme for the rest of the workflow.
  await page.getByRole('button',{name:'Light mode',exact:true}).click();
  await assertBlankToggleArea(page,toggle,{far});
  await page.screenshot({path:lightReviewPath,fullPage:true,animations:'disabled'});
  await page.getByRole('button',{name:'Dark mode',exact:true}).click();
 }
 return geometry;
}
