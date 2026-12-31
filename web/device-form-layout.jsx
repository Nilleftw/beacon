import React,{useId,useState} from 'react';
import {Column,ComboBox,Grid} from '@carbon/react';
import './device-form-layout.scss';

// Logical form groups share Carbon's wide 2x Grid and consistent reading edges.
export function DeviceFormSection({title,children}){
 const heading=useId();
 return <section className="device-form-section" aria-labelledby={heading}>
  <h2 id={heading}>{title}</h2>
  <Grid fullWidth withRowGap className="device-form-grid">{children}</Grid>
 </section>;
}
export function DeviceFormField({children}){
 return <Column sm={4} md={4} lg={6}>{children}</Column>;
}

export function DeviceFormPicker({id,label,items,selectedItem,onChange,placeholder,itemToString=item=>item??'',disabled=false,helperText}){
 const [browseByTouch,setBrowseByTouch]=useState(false);
 const selectedLabel=itemToString(selectedItem);
 return <div onKeyDownCapture={event=>{
  if(event.target.id===id&&event.key==='Enter'&&!event.nativeEvent.isComposing)event.preventDefault();
 }}>
  <ComboBox id={id} titleText={label} items={items} selectedItem={selectedItem??null}
   itemToString={itemToString} onChange={({selectedItem})=>onChange(selectedItem??null)}
   allowCustomValue={false} autoAlign placeholder={placeholder} disabled={disabled} helperText={helperText}
   shouldFilterItem={({item,inputValue})=>!inputValue||inputValue===selectedLabel||
    itemToString(item).toLowerCase().includes(inputValue.trim().toLowerCase())}
   onToggleClick={event=>setBrowseByTouch(event.nativeEvent.pointerType==='touch')}
   inputProps={{'aria-required':true,inputMode:browseByTouch?'none':undefined,onPointerDown:()=>setBrowseByTouch(false)}}/>
 </div>;
}

export function DeviceSitePicker({id,sites,value,onChange,disabled=false,placeholder='Select a site',helperText}){
 return <DeviceFormPicker id={id} label="Site" items={sites} itemToString={site=>site?.site??''}
  selectedItem={sites.find(site=>site.site_id===value)??null} onChange={site=>onChange(site?.site_id??'')}
  disabled={disabled} placeholder={placeholder} helperText={helperText}/>;
}
