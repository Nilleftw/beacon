// Check actual exposed targets, not hidden page links behind a modal. For a
// target smaller than 24 CSS px, measure WCAG spacing-circle exception.
export async function targetGeometry(locator){
 await locator.scrollIntoViewIfNeeded();
 return locator.evaluate(el=>{
  const selector='a[href],button:not(:disabled),[role="button"],input:not(:disabled),select:not(:disabled),[role="combobox"]';
  const r=el.getBoundingClientRect(),cx=r.x+r.width/2,cy=r.y+r.height/2;
  const hit=document.elementFromPoint(cx,cy),top=hit===el||el.contains(hit);
  const activeDialog=el.closest('[role="dialog"]');
  const overlaps=[...(activeDialog??document).querySelectorAll(selector)].filter(n=>n!==el&&!el.contains(n)&&!n.contains(el)&&n.getClientRects().length).flatMap(n=>{
   const b=n.getBoundingClientRect(),x=b.x+b.width/2,y=b.y+b.height/2;
   if(b.width<=0||b.height<=0||x<0||y<0||x>=innerWidth||y>=innerHeight)return [];
   const h=document.elementFromPoint(x,y);if(h!==n&&!n.contains(h))return [];
   if(b.width<24||b.height<24)return Math.hypot(x-cx,y-cy)<24?[n.textContent?.trim().slice(0,100)]:[];
   const dx=Math.max(b.left-cx,0,cx-b.right),dy=Math.max(b.top-cy,0,cy-b.bottom);
   return Math.hypot(dx,dy)<12?[n.textContent?.trim().slice(0,100)]:[];
  });
  return {width:r.width,height:r.height,top,overlaps,pass:top&&(r.width>=24&&r.height>=24||overlaps.length===0)};
 });
}
