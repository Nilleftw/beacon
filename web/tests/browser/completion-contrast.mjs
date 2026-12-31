// Resolve translucent painted ancestors as well as solid Carbon layer colors.
export async function paintedContrast(locator,property='color'){
 return locator.evaluate((node,property)=>{
  const rgba=color=>{const values=color.match(/[\d.]+/g).map(Number);return [...values.slice(0,3),values[3]??1];};
  const composite=(top,bottom)=>top.slice(0,3).map((value,i)=>value*top[3]+bottom[i]*(1-top[3]));
  const luminance=color=>color.slice(0,3).reduce((sum,value,i)=>{
   const n=value/255;return sum+[.2126,.7152,.0722][i]*(n<=.04045?n/12.92:((n+.055)/1.055)**2.4);
  },0);
  const color=getComputedStyle(node)[property],layers=[];let current=node,solid=false;
  while(current){const value=rgba(getComputedStyle(current).backgroundColor);layers.push(value);if(value[3]===1){solid=true;break;}current=current.parentElement;}
  if(!solid)throw Error('Missing opaque painted surface');
  const background=layers.reverse().reduce((under,over)=>composite(over,under),[255,255,255]);
  const fg=luminance(composite(rgba(color),background)),bg=luminance(background);
  return {color,background:'rgb('+background.map(value=>Math.round(value)).join(', ')+')',ratio:(Math.max(fg,bg)+.05)/(Math.min(fg,bg)+.05)};
 },property);
}
