// Display rules only. Full vendor titles and advisory identity are never rewritten.
const repeatedProductPrefixes={
 'ASA, FTD':/^(?:(?:Secure Firewall )?Adaptive Security Appliance(?: Software)? and (?:Secure Firewall|Firepower) Threat Defense Software) (?:for )?/,
 ASA:/^(?:Secure Firewall )?Adaptive Security Appliance Software (?:for )?/,
 FTD:/^(?:Secure Firewall|Firepower) Threat Defense Software (?:for )?/,
 'IOS XE':/^IOS XE Software (?:for )?/,
 IOS:/^IOS Software (?:for )?/,
 'IOS, IOS XE':/^IOS(?: Software)? and IOS XE Software (?:for )?/,
 'Meraki MX, Meraki Z':/^Meraki MX and Z Series (?:for )?/,
 'ASA, FTD, IOS, IOS XE':/^IOS, IOS XE, Secure Firewall Adaptive Security Appliance, and Secure Firewall Threat Defense Software (?:for )?/,
};

function capTitle(title){
 const max=96;
 if(title.length<=max)return title;
 const head=title.slice(0,44).replace(/\s\S*$/,'');
 const tail=title.slice(-(max-head.length-3)).replace(/^\S*\s/,'');
 return head+' … '+tail;
}

// Use only established product-name abbreviations, independently of parsed
// product scope. This is presentation only, never input to assessment.
const ciscoProductNames=[
 [/\b(?:Cisco )?(?:Secure Firewall )?Adaptive Security Appliance(?: Software)?(?: \(ASA\))?(?!\w)/gi,'ASA'],
 [/\b(?:Cisco )?(?:(?:Secure Firewall|Firepower) )?Threat Defense(?: Software)?(?: \(FTD\))?(?!\w)/gi,'FTD'],
 [/\b(?:Cisco )?Identity Services Engine(?: Software)?(?: \(ISE\))?(?!\w)/gi,'ISE'],
];
export function advisoryTitle(a){
 if(a.vendor?.toLowerCase()!=='cisco')return a.title;
 const withoutVendor=a.title.replace(/^Cisco /i,'');
 const abbreviated=ciscoProductNames.reduce((title,[pattern,short])=>title.replace(pattern,short),withoutVendor);
 if(abbreviated!==withoutVendor){
  const topic=abbreviated.replace(/ Vulnerabilit(?:y|ies)$/,'').trim();
  return (/^Cisco /i.test(a.title)?'Cisco ':'')+topic;
 }
 const withoutProduct=withoutVendor.replace(repeatedProductPrefixes[a.product]??/^$/,'');
 const topic=withoutProduct.replace(/ Vulnerabilit(?:y|ies)$/,'').trim();
 return capTitle(topic||withoutVendor||a.title);
}

const ciscoAdvisoryProductLabels=[
 [/^(?:Cisco )?(?:Secure Firewall )?Adaptive Security Appliance(?: Software)?(?: \(ASA\))?(?: Software)?$/i,'Cisco ASA'],
 [/^(?:Cisco )?(?:(?:Secure Firewall|Firepower) )?Threat Defense(?: Software)?(?: \(FTD\))?(?: Software)?$/i,'Cisco FTD'],
 [/^(?:Cisco )?Identity Services Engine(?: Software)?(?: \(ISE\))?(?: Software)?$/i,'Cisco ISE'],
 [/^(?:Cisco )?(?:IOS XE)(?: Software)?$/i,'Cisco IOS XE'],
 [/^(?:Cisco )?(?:IOS XR)(?: Software)?$/i,'Cisco IOS XR'],
 [/^(?:Cisco )?(?:IOS)(?: Software)?$/i,'Cisco IOS'],
 [/^(?:Cisco )?(?:NX-OS)(?: Software)?$/i,'Cisco NX-OS'],
];
export function advisoryProductLabels({vendor,product,affectedProducts}){
 const names=affectedProducts?.length?affectedProducts:product?.split(', ')??[];
 if(vendor?.toLowerCase()!=='cisco')return names;
 return names.map(name=>ciscoAdvisoryProductLabels.find(([pattern])=>pattern.test(name))?.[1]??name);
}

const shortCiscoProducts=new Set(ciscoAdvisoryProductLabels.map(([,label])=>label));
export function advisoryProductPreview(advisory,limit){
 const labels=advisoryProductLabels(advisory).slice(0,limit);
 if(advisory.vendor?.toLowerCase()==='cisco'&&labels.length>1&&labels.every(label=>shortCiscoProducts.has(label))){
  return labels.map((label,index)=>index?label.slice('Cisco '.length):label).join(' / ');
 }
 return labels.join(', ');
}

export function advisoryProductOptions(advisory,{group=false}={}){
 const raw=advisory.affectedProducts?.length?advisory.affectedProducts:advisory.product?.split(', ')??[];
 const display=advisoryProductLabels(advisory);
 const option=(value,alias)=>({value,label:value,aliases:[alias]});
 return group?[option(advisory.product??'',display.join(', '))]:raw.map((value,index)=>option(value,display[index]));
}

export const displayAdvisoryId=a=>a.archived?a.id.slice(a.id.indexOf(':')+1):a.id;

export function advisoryDisambiguators(cases){
 const groups=new Map();
 for(const a of cases){
  const key=advisoryTitle(a).toLowerCase();
  if(!groups.has(key))groups.set(key,[]);
  groups.get(key).push(a);
 }
 const labels=new Map();
 for(const group of groups.values()){
  if(group.length<2)continue;
  const counts=new Map();
  for(const a of group)for(const cve of new Set(a.cves??[]))counts.set(cve,(counts.get(cve)??0)+1);
  for(const a of group)labels.set(a.id,a.cves?.find(cve=>counts.get(cve)===1)??displayAdvisoryId(a));
 }
 return labels;
}
