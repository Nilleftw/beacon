import React,{useEffect,useMemo,useRef,useState,useSyncExternalStore} from 'react';
import {Button,Column,ComboBox,Form,Grid,InlineNotification,Select,SelectItem,Stack,Tile} from '@carbon/react';
import {formatRegionalDateTime,regionalTimeZone} from './display-datetime.mjs';
import {browserTimeZone,dateFormats,defaultRegion,getRegion,sameRegion,saveRegion,subscribeRegion,timeZones} from './region-preference.mjs';

const sample='2026-07-14T16:05:06Z';

export function RegionSettings({Page}){
 const saved=useSyncExternalStore(subscribeRegion,getRegion);
 const [draft,setDraft]=useState(saved),[notice,setNotice]=useState(null);
 useEffect(()=>setDraft(saved),[saved]);
 const local=browserTimeZone();
 const zones=useMemo(()=>[
  {value:'',label:'Browser time zone ('+local+')'},
  ...timeZones(saved.timeZone).map(value=>({value,label:value})),
 ],[local,saved.timeZone]);
 const selectedZone=zones.find(item=>item.value===draft.timeZone)??zones[0];
 const zoneActions=useRef(null);
 const update=(key,value)=>setDraft(current=>current[key]===value?current:{...current,[key]:value});
 function apply(event){
  event.preventDefault();
  setNotice(saveRegion(draft)?'saved':'temporary');
 }
 function reset(){
  setNotice(saveRegion(defaultRegion)?'reset':'temporary');
  setDraft(defaultRegion);
 }
 return <Page title="Region settings" description="Choose how dates and times appear in this browser."
  returnLink={['#/settings','Settings']}>
  <Tile aria-label="Regional display"><Grid fullWidth><Column sm={4} md={6} lg={8}>
   <Form onSubmit={apply}><Stack gap={5}>
    <p className="settings-section-description">These preferences apply to this browser, not your account. They do not change stored data. Audit dates use the selected time zone.</p>
    <ComboBox id="region-time-zone" titleText="Time zone" items={zones}
     placeholder="Search time zones" allowCustomValue={false} autoAlign
     helperText="Search by city or choose the browser time zone."
     itemToString={item=>item?.label??''} selectedItem={selectedZone}
     // Carbon puts the selected label in the input; that label is not a search query.
     shouldFilterItem={({item,inputValue})=>!inputValue||inputValue===selectedZone.label||
      item.label.toLowerCase().includes(inputValue.trim().toLowerCase())}
     downshiftActions={zoneActions}
     inputProps={{onBlur:event=>{
      const next=event.relatedTarget;
      const picker=event.currentTarget.closest('.cds--combo-box');
      if(!next||picker?.contains(next)||event.currentTarget.getAttribute('aria-expanded')!=='true')return;
      // Leaving the picker is not confirmation of the highlighted result.
      event.preventDownshiftDefault=true;
      zoneActions.current?.closeMenu();
      zoneActions.current?.setInputValue(selectedZone.label);
     }}}
     onChange={({selectedItem})=>update('timeZone',selectedItem?.value??'')}/>
    <Select id="region-date-format" labelText="Date format" value={draft.dateFormat}
     onChange={event=>update('dateFormat',event.target.value)}>
     {dateFormats.map(([value,text])=><SelectItem key={value} value={value} text={text}/>)}
    </Select>
    <Select id="region-hour-format" labelText="Time format" value={draft.hourFormat}
     onChange={event=>update('hourFormat',event.target.value)}>
     <SelectItem value="24" text="24-hour"/>
     <SelectItem value="12" text="12-hour (AM/PM)"/>
    </Select>
    <dl className="record-facts" aria-label="Preview" aria-live="polite">
     <div><dt>Example</dt><dd><time dateTime={sample}>{formatRegionalDateTime(sample,{settings:draft})}</time></dd></div>
     <div><dt>Display time zone</dt><dd>{regionalTimeZone(draft)}</dd></div>
    </dl>
    <div className="field-actions">
     <Button type="submit" size="md" disabled={sameRegion(draft,saved)}>Save preferences</Button>
     <Button type="button" kind="ghost" size="md" onClick={reset}
      disabled={sameRegion(saved,defaultRegion)&&sameRegion(draft,defaultRegion)}>Reset to defaults</Button>
    </div>
    {notice&&sameRegion(draft,saved)&&<InlineNotification lowContrast hideCloseButton kind={notice==='temporary'?'warning':'success'}
     title={notice==='temporary'?'Your browser could not save these preferences. They apply until this page is reloaded.':
      notice==='reset'?'Default preferences restored.':'Preferences saved in this browser.'}/>}
   </Stack></Form>
  </Column></Grid></Tile>
 </Page>;
}
