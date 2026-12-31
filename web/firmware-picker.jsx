import {isPanOS,isPublicNetworkProduct,isIosXe,isClassicIos} from './firmware-releases.mjs';
import React,{useEffect,useRef,useState} from 'react';
import {ComboBox} from '@carbon/react';
import {isFortios,deviceFirmwareVersions,isMeraki,fortiosVersionsWithoutModel,firmwareLabel,recordedFirmwareOptions} from './firmware-releases.mjs';

// Keep catalogue observations intact; allow explicit custom entry only on device forms.
export function FirmwarePicker({id,items,value,onChange,disabled=false,helperText,formatVersion=item=>item,placeholder='Search firmware versions',allowCustom=false,required=false}){
 const [browseByTouch,setBrowseByTouch]=useState(false);
 const field=useRef(null);
 useEffect(()=>{
  const viewport=window.visualViewport;
  if(!viewport||disabled)return;
  let frame=0;
  const keepOpenFieldInView=()=>{
   cancelAnimationFrame(frame);
   frame=requestAnimationFrame(()=>{
    const input=field.current;
    if(document.activeElement!==input||input?.getAttribute('aria-expanded')!=='true')return;
    const rect=input.getBoundingClientRect();
    const top=viewport.offsetTop,bottom=top+viewport.height;
    if(rect.top<top||rect.bottom>bottom)input.scrollIntoView({block:'center',inline:'nearest',behavior:'instant'});
   });
  };
  viewport.addEventListener('resize',keepOpenFieldInView);
  return ()=>{viewport.removeEventListener('resize',keepOpenFieldInView);cancelAnimationFrame(frame);};
 },[disabled]);
 const selectedLabel=value==null?null:formatVersion(value);
 const match=({item,inputValue})=>!inputValue||inputValue===selectedLabel||
  [item,formatVersion(item)].some(text=>text.toLowerCase().includes(inputValue.trim().toLowerCase()));
 const picker=<ComboBox ref={field} className="firmware-picker" id={id} titleText="Installed firmware version" placeholder={placeholder}
  items={items} itemToString={item=>item==null?'':formatVersion(item)} selectedItem={value||null} disabled={disabled} helperText={helperText}
  itemToElement={item=>{
   const label=formatVersion(item);
   const match=/^(.*) (build \d+)$/.exec(label);
   return match?<span>{match[1]} <span className="firmware-build">{match[2]}</span></span>:label;
  }}
  allowCustomValue={allowCustom} autoAlign
  // Carbon moves focus to the input when the chevron opens the list. On touch,
  // let users browse without popping up the keyboard. Tapping the text still searches.
  onToggleClick={event=>setBrowseByTouch(event.nativeEvent.pointerType==='touch')}
  inputProps={{'aria-required':required||undefined,maxLength:allowCustom?80:undefined,inputMode:browseByTouch?'none':undefined,onPointerDown:()=>setBrowseByTouch(false)}}
  shouldFilterItem={allowCustom?match:({item,inputValue})=>!inputValue||inputValue===selectedLabel||formatVersion(item).toLowerCase().includes(inputValue.trim().toLowerCase())}
  onChange={({selectedItem,inputValue})=>{
   if(selectedItem!=null&&items.includes(selectedItem))onChange(selectedItem);
   else if(allowCustom)onChange((selectedItem??inputValue??'').trim()||null);
   else if(selectedItem==null)onChange(null);
  }}/>;
 if(!allowCustom)return picker;
 return <div onKeyDownCapture={event=>{
  if(event.target!==field.current||event.key!=='Enter'||event.nativeEvent.isComposing)return;
  // Selection and custom entry update the draft; an explicit form action saves it.
  event.preventDefault();
 }}>{picker}</div>;
}

export function DeviceFirmwarePicker({id,vendor,product,model,recorded,value,onChange,disabled}){
 const scoped=deviceFirmwareVersions(vendor,product,model);
 const unverified=isFortios(vendor,product)&&!model?.trim()&&!scoped.length;
 const releases=unverified?fortiosVersionsWithoutModel():scoped;
 const formatVersion=version=>{
  const label=firmwareLabel(vendor,product,version,model);
  return label==='Unrecognized'?version:label;
 };
 const releaseOnly=isMeraki(vendor,product)||['mikrotik','netgate'].includes(String(vendor).toLowerCase());
 const helperText=!product?undefined:releaseOnly?(scoped.length?
  'Documented vendor releases; model compatibility and upgrade path not verified.':'No documented releases for this selection.'):
  isPanOS(vendor,product)?(scoped.length?'Documented releases in compatible trains. Upgrade path unverified.':'Model compatibility unknown.'):
  (isIosXe(vendor,product)||isClassicIos(vendor,product)||isPublicNetworkProduct(vendor,product))?
   (scoped.length?'Documented vendor releases. Upgrade path unverified.':'No documented releases for this selection.'):
   unverified?'Model compatibility is unverified.':!releases.length?'No documented releases for this selection.':undefined;
 return <FirmwarePicker id={id} items={recordedFirmwareOptions(value||recorded,releases,formatVersion)} value={value||null}
  onChange={onChange} disabled={disabled} formatVersion={formatVersion}
  required allowCustom placeholder={product?'Search or enter a version':'Select a software family first'} helperText={helperText}/>;
}
