// Display-only projection of one archived revision. Never supplies matcher decisions.
const branchLabel=/^(Forti[A-Za-z0-9][A-Za-z0-9 _()/-]*?) (\d{1,4}\.\d{1,4})$/;
const upgrade=/^Upgrade to (\d{1,4}\.\d{1,4}\.\d{1,4})( or above| or later)?\.?$/i;
const upcoming=/^Upgrade to upcoming\s+(\d{1,4}\.\d{1,4}\.\d{1,4})(\s+or (?:above|later))?((?:\s*,){1,2}\s*or apply (?:the )?workaround)?\.?$/i;
const noFix=/^(?:No fix(?: available)?|No fixed version(?: available)?)\.?$/i;
const notApplicable=/^Not Applicable\.?$/i;
const compare=(a,b)=>a.localeCompare(b,'en',{numeric:true});
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);

const compactRange=value=>value.replace(/^(\d+\.\d+\.\d+) through (\d+\.\d+\.\d+)$/,'$1–$2');

export function advisoryRemediation(revision){
 const data=revision?.fortinet_remediations, ranges=revision?.fortinet_affected_ranges, extra=revision?.fortinet_mitigations;
 const missing=Boolean(data?.incomplete||ranges?.incomplete||extra?.incomplete);
 const entries=ranges?.entries??{};
 const pairs=new Map(), notes=new Map(), cves=new Map();
 const note=(kind,text,cve,products,entry)=>{
  const key=JSON.stringify([kind,text,cve,products]);
  notes.set(key,{key,kind,text,cve,products,entry});
 };
 const pair=(index,product,branch)=>{
  const key=JSON.stringify([index,product,branch]);
  if(!pairs.has(key))pairs.set(key,{index,product,branch,affected:[],fixes:new Set(),upcoming:new Set(),notApplicable:false,noFix:false});
  return pairs.get(key);
 };
 for(const [index,values] of Object.entries(entries)){
  for(const [label,affected] of Object.entries(values)){
   const match=branchLabel.exec(label);
   if(match&&affected.length)pair(index,match[1],match[2]).affected=[...affected];
  }
 }
 for(const item of data?.items??[]){
  const index=String(item.vulnerability_index), products=item.product_ids??[];
  if(item.cve)cves.set(index,item.cve);
  for(const line of (item.details??'').split(/\r?\n/).map(s=>s.trim()).filter(Boolean)){
   const separator=line.indexOf(':');
   const label=separator<0?'':line.slice(0,separator);
   const match=branchLabel.exec(label);
   if(!match){note('Other vendor advice',line,item.cve,products,index);continue;}
   const advice=line.slice(separator+1).trim();
   const row=pair(index,match[1],match[2]);
   const fixed=upgrade.exec(advice), expected=upcoming.exec(advice);
   if(fixed)row.fixes.add(fixed[1]+(fixed[2]?' or later':''));
   else if(expected){
    row.upcoming.add(expected[1]+(expected[2]?' or later':''));
    if(expected[3])note('Other vendor advice',label+': Apply the vendor workaround.',item.cve,[row.product],index);
   }
   else if(/^Migrate to a fixed release\.?$/i.test(advice))row.fixes.add('Migrate to a fixed release');
   else if(notApplicable.test(advice))row.notApplicable=true;
   else if(noFix.test(advice))row.noFix=true;
   else note('Other vendor advice',line,item.cve,[row.product],index);
  }
 }
 for(const item of extra?.items??[]){
  const index=String(item.vulnerability_index);
  if(item.cve)cves.set(index,item.cve);
  note(item.category==='mitigation'?'Mitigation':'Workaround',item.details,item.cve,item.product_ids??[],index);
 }
 const perProduct=new Map();
 const byRow=new Map();
 for(const r of pairs.values()){
  const cve=cves.get(r.index)??null;
  if(r.notApplicable&&!r.affected.length&&!r.fixes.size&&!r.upcoming.size){
   note('Not applicable',r.branch,cve,[r.product],r.index);continue;
  }
  const planned=[...r.upcoming].sort(compare);
  const releases=[...r.fixes].sort(compare);
  const contradictory=r.notApplicable||planned.some(version=>
   releases.some(fix=>version.split(' ')[0]===fix.split(' ')[0]));
  if(contradictory)note('Other vendor advice',r.product+' '+r.branch+': Source statements conflict. Check the source advisory.',cve,[r.product],r.index);
  if(!r.affected.length&&!r.fixes.size&&!r.upcoming.size&&!r.noFix)continue;
  const affected=r.affected.map(compactRange).join('; ')||
   (!ranges||ranges.incomplete?'See source advisory':'Not specified by vendor');
  const expected=contradictory?null:planned.join('; ')||null;
  const fixed=contradictory?'See source advisory':
   releases.join('; ')||
   (expected?'No available fix listed':r.noFix||data&&!data.incomplete?'No fix listed':'See source advisory');
  // Merge identical source entries, never alternatives with different releases.
  const key=JSON.stringify([r.product,r.branch,affected,fixed,expected,cve]);
  byRow.set(key,{branch:r.branch,affected,fixed,upcoming:expected,cve});
 }
 for(const [key,row] of byRow){
  const [product]=JSON.parse(key);
  if(!perProduct.has(product))perProduct.set(product,[]);
  perProduct.get(product).push(row);
 }
 const groups=[];
 const sortRows=(a,b)=>compare(b.branch,a.branch)||compare(a.affected,b.affected)||compare(a.fixed,b.fixed)||compare(a.upcoming??'',b.upcoming??'')||compare(a.cve??'',b.cve??'');
 for(const [product,rows] of [...perProduct].sort(([a],[b])=>compare(a,b))){
  rows.sort(sortRows);
  const related=[...notes.values()].filter(n=>n.products.includes(product)).map(n=>[n.kind,n.text,n.cve]).sort();
  const unresolved=[...notes.values()].some(n=>n.kind!=='Not applicable'&&!n.products.some(p=>perProduct.has(p)));
  const group=!missing&&!unresolved&&groups.find(g=>same(g.rows,rows)&&same(g.related,related));
  if(group)group.products.push(product);
  else groups.push({products:[product],rows,related});
 }
 const shared=groups.length===1;
 const explicitCve=new Set(groups.flatMap(g=>g.rows.map(r=>r.cve).filter(Boolean))).size>1||((revision?.cves??[]).length>1);
 const displayNotes=new Map();
 for(const n of notes.values()){
  const key=JSON.stringify([n.kind,n.text,n.cve,n.kind==='Not applicable'?null:n.products]);
  if(!displayNotes.has(key))displayNotes.set(key,{...n,key});
  else {
   const previous=displayNotes.get(key);
   previous.products=[...new Set([...previous.products,...n.products])].sort(compare);
  }
 }
 return {
  groups,
  rows:groups.flatMap(({products,rows},g)=>rows.map((r,i)=>({id:g+'-'+i,...r,
   products:products.join(', '),cve:r.cve??'See source advisory'}))),
  commonProducts:shared?groups[0].products.join(', '):null,
  explicitCve,notes:[...displayNotes.values()],incomplete:missing,
 };
}
