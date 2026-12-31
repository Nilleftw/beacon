import React,{useId,useState} from 'react';
import {Dropdown,FilterableMultiSelect,MultiSelect,Stack} from '@carbon/react';

// Keep source scope separate from assessed inventory. Exact names are identities,
// not evidence that a device matches a vulnerability.
const collator=new Intl.Collator('en',{numeric:true,sensitivity:'base'});
const unique=items=>[...new Map(items.map(item=>[item.value,item])).values()]
 .sort((a,b)=>collator.compare(a.label,b.label)||a.value.localeCompare(b.value));
function tuple(value){try{const parts=JSON.parse(value);return Array.isArray(parts)?parts:[];}catch{return [];}}
export function productScopeOptions(advisory,labels){
 return (advisory.affectedProducts??[]).filter(Boolean).map(name=>{
  const scope=advisory.affectedProductFacets?.find(facet=>facet.name===name);
  const alias=scope?.label??labels({...advisory,product:name,affectedProducts:[name]})[0]??name;
  return {value:JSON.stringify([advisory.vendorKey,scope?.key??'source:'+name]),vendor:advisory.vendorKey,
   label:alias.toLowerCase().startsWith(advisory.vendor.toLowerCase())?alias:alias+' ('+advisory.vendor+')',
   shortLabel:alias,aliases:[name,alias,advisory.vendor]};
 });
}
export function modelScopeOptions(identities,vendorName){
 const valid=(identities??[]).filter(parts=>Array.isArray(parts)&&parts.length===3&&parts.every(x=>typeof x==='string'&&x.length));
 // Keep the normal model-first label. Only qualify repeated names before the
 // model so that Carbon's native ellipsis cannot hide the distinguishing vendor.
 const byName=new Map(),byVendorName=new Map();
 for(const parts of valid){
  const name=parts[2].toLowerCase(),vendorKey=JSON.stringify([parts[0],name]);
  if(!byName.has(name))byName.set(name,new Set());
  if(!byVendorName.has(vendorKey))byVendorName.set(vendorKey,new Set());
  byName.get(name).add(JSON.stringify(parts));byVendorName.get(vendorKey).add(JSON.stringify(parts));
 }
 return unique(valid.map(parts=>{
  const name=parts[2].toLowerCase(),vendor=vendorName(parts[0]),sameVendor=byVendorName.get(JSON.stringify([parts[0],name])).size>1;
  const label=parts[2]+' ('+vendor+', '+parts[1]+')';
  const choiceLabel=byName.get(name).size>1?(sameVendor?vendor+' / '+parts[1]+': '+parts[2]:vendor+': '+parts[2]+' ('+parts[1]+')'):label;
  return {value:JSON.stringify(parts),vendor:parts[0],label,choiceLabel,aliases:parts};
 }));
}
export function scopeChoices(options,selected,vendors,vendorName){
 const result=options.filter(option=>!vendors.length||vendors.includes(option.vendor)||selected.includes(option.value));
 for(const value of selected){
  if(!result.some(option=>option.value===value)){
   const parts=tuple(value);
   const names=parts.slice(1).map(part=>part.replace(/^(?:source|canonical):/,''));
   result.push({value,vendor:parts[0],label:parts.length?[vendorName(parts[0]),...names].join(' / '):vendorName(value),aliases:parts,unavailable:true});
  }
 }
 return unique(result).map(option=>({...option,outsideScope:vendors.length>0&&option.vendor&&!vendors.includes(option.vendor)}));
}
function ScopeFacet({label,placeholder,size,options,selected,onChange,helperText,disabled=false,max}){
 const id=useId(),[query,setQuery]=useState(''),[menuOpen,setMenuOpen]=useState(false);
 const matches=(item,q)=>[item.label,item.choiceLabel,...(item.aliases??[])].some(label=>label?.toLowerCase().includes(q));
 const needle=query.trim().toLowerCase(),noMatches=needle&&!options.some(item=>matches(item,needle));
 const selectedItems=selected.map(value=>options.find(option=>option.value===value)).filter(Boolean);
 const outside=selectedItems.filter(option=>option.outsideScope||option.unavailable).length;
 const unavailable=disabled&&!selected.length;
 const help=[helperText,noMatches&&!unavailable?'No matching values. Current selections are retained.':'',outside?`${outside} selected outside the available scope. Remove the selection to broaden results.`:'',max&&selected.length>=max?`Model selection limit: ${max}.`:''].filter(Boolean).join(' ');
 return <div><FilterableMultiSelect id={id} titleText={label} size={size} autoAlign
  placeholder={menuOpen||selected.length?'Search':placeholder} items={options} selectedItems={selectedItems} selectionFeedback="top-after-reopen"
  itemToString={option=>option?(option.choiceLabel??option.label)+(option.outsideScope||option.unavailable?' (outside scope)':''):''} useTitleInItem
  filterItems={(items,{inputValue})=>{const q=(inputValue??'').trim().toLowerCase();return items.filter(item=>!q||matches(item,q));}}
  onInputValueChange={change=>setQuery(change.inputValue??'')} onMenuChange={setMenuOpen}
  onChange={({selectedItems:next})=>{if(!max||next.length<=max)onChange(next.map(item=>item.value));}}
  helperText={help&&!unavailable?<span role="status">{help}</span>:undefined} disabled={unavailable}
  inputProps={unavailable&&help?{'aria-describedby':id+'-status'}:undefined}/>
  {unavailable&&help&&<div id={id+'-status'} className="cds--form__helper-text" role="status">{help}</div>}
 </div>
}
export function AdvisoryScope({options,filters,onChange,vendorName,modelsLoading,modelsError,modelsTruncated,size="sm"}){
 const vendors=filters.vendor??[],products=filters.product??[],models=filters.model??[];
 const vendorChoices=scopeChoices(options.vendor,vendors,[],vendorName);
 const productChoices=scopeChoices(options.product,products,vendors,vendorName);
 const modelChoices=scopeChoices(options.model,models,vendors,vendorName);
 // A vendor-scoped product need not repeat the vendor on every option. Keep
 // all identity keys and aliases unchanged, and do not shorten ambiguous or
 // retained out-of-scope labels.
 const byShort=new Map();
 for(const option of productChoices){
  const name=option.shortLabel?.toLowerCase();
  if(name)byShort.set(name,(byShort.get(name)??0)+1);
 }
 const productsToShow=productChoices.map(option=>vendors.length===1&&!option.outsideScope&&!option.unavailable&&
  option.shortLabel&&byShort.get(option.shortLabel.toLowerCase())===1?{...option,choiceLabel:option.shortLabel}:option);
 return <fieldset className="advisory-filter-checks advisory-scope-facets" aria-label="Scope"><legend>Scope</legend>
  <Stack gap={5}>
   <ScopeFacet size={size} label="Vendor" placeholder="All vendors" options={vendorChoices} selected={vendors} onChange={values=>onChange('vendor',values)} disabled={!vendorChoices.length}/>
   <ScopeFacet size={size} label="Advisory product" placeholder="All products" options={productsToShow} selected={products} onChange={values=>onChange('product',values)} disabled={!productChoices.length}/>
   <ScopeFacet size={size} label="Assessed device model" placeholder="All models" options={modelChoices} selected={models} onChange={values=>onChange('model',values)} max={50} disabled={!modelChoices.length}
    helperText={modelsError?'Model choices unavailable.':modelsLoading?'Loading assessed models.':modelsTruncated?'More than 5,000 assessed models. Choose a narrower team scope.':!modelChoices.length?'No model assessments in this scope.':undefined}/>
  </Stack>
 </fieldset>;
}

// These short, bounded choice lists don't need a second search field. Native
// MultiSelect retains the selected counter, checkbox menu and keyboard clearing.
export function AdvisoryFilterMultiSelect({label,options,selected,onChange,size="sm"}){
 const id=useId();
 return <MultiSelect id={id} titleText={label} size={size} label={selected.length?'Selected':'All'} autoAlign
  items={options} selectedItems={options.filter(item=>selected.includes(item.value))}
  itemToString={item=>item?.label??''} selectionFeedback="fixed"
  sortItems={items=>[...items]} onChange={({selectedItems:next})=>onChange((next??[]).map(item=>item.value))}/>;
}
export function AdvisoryPublicationFilter({value,options,onChange,size="sm"}){
 const id=useId(),items=options.map(([value,label])=>({value,label}));
 return <Dropdown id={id} titleText="Published" size={size} direction="top" autoAlign={false}
  label="Any date" items={items} selectedItem={items.find(item=>item.value===value)}
  itemToString={item=>item?.label??''} onChange={({selectedItem})=>onChange(selectedItem?.value??'any')}/>;
}
