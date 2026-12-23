import React,{useEffect,useState} from 'react';
import {Button,ComboBox,Dropdown,Modal,TextInput} from '@carbon/react';
import {FirmwarePicker} from './firmware-picker.jsx';
import {versionsForProduct} from './lab-firmware.mjs';

// Fixture options for the review. The live catalogue and assessment capabilities are server-owned.
const families={
 Fortinet:['FortiOS','FortiManager','FortiAnalyzer','FortiSwitchOS','FortiAP','FortiClient EMS'],
 Cisco:['IOS','IOS XE','Cisco ASA','Cisco FTD','Meraki MS','Meraki MX','Meraki MR','Meraki Z'],
};
const byName=(a,b)=>a.name.localeCompare(b.name);
const normalized=text=>text.trim().toLowerCase();
export const isSameName=(a,b)=>normalized(a)===normalized(b);
export const stateNames=['Active','Decommissioned','All'];

export function LifecycleDialog({operation,blocked,launcher,onClose,onConfirm}){
 const [confirmation,setConfirmation]=useState('');
 useEffect(()=>setConfirmation(''),[operation]);
 const action=operation?.action||'Decommission';
 const name=operation?.record.name||'';
 const deleting=action==='Delete';
 return <Modal open={!!operation} launcherButtonRef={launcher} modalHeading={action+' '+(operation?.kind||'record')} primaryButtonText={action==='Delete'?'Delete permanently':action} secondaryButtonText="Cancel" danger={deleting||action==='Decommission'} primaryButtonDisabled={!!blocked||deleting&&confirmation!==name} onRequestClose={onClose} onRequestSubmit={!blocked&&(!deleting||confirmation===name)?onConfirm:undefined}>
  {operation&&<div className="evidence-form">
   <p><strong>{name}</strong></p>
   <p>{blocked||{Decommission:'This record will leave active inventory and vulnerability tracking. Its history stays available and you can restore it later.',Restore:'Return this item to active inventory.',Delete:'Permanently remove this decommissioned record. The audit entry is retained.'}[action]}</p>
   {deleting&&!blocked&&<TextInput id="confirm-delete-name" labelText="Type the exact name to confirm" value={confirmation} onChange={event=>setConfirmation(event.target.value)}/>}
  </div>}
 </Modal>;
}

export function FormActions({submitLabel,disabled,onCancel}){
 return <div className="field-actions">
  <Button type="submit" disabled={disabled}>{submitLabel}</Button>
  <Button kind="secondary" type="button" onClick={onCancel}>Cancel</Button>
 </div>;
}

export function AssetForm({asset,customers,sites,assets,onSave,onCancel,knownFamilies={}}){
 const [hostname,setHostname]=useState(asset?.hostname||'');
 const [external,setExternal]=useState(asset?.external||'');
 const [model,setModel]=useState(asset?.model||'');
 const [version,setVersion]=useState(asset?.version||'');
 const [vendor,setVendor]=useState(asset?.vendor||null);
 const [product,setProduct]=useState(asset?.customProduct?'Other or unsupported':asset?.product||null);
 const [customVendor,setCustomVendor]=useState(asset?.customVendor||'');
 const [customProduct,setCustomProduct]=useState(asset?.customProduct||'');
 const [customerId,setCustomerId]=useState(asset?.site.customerId||'');
 const [siteId,setSiteId]=useState(asset?.site.id||'');
 const customer=customers.find(record=>record.id===customerId);
 const available=sites.filter(record=>record.customerId===customerId).sort(byName);
 const selectedSite=available.find(record=>record.id===siteId);
 const duplicateId=!!external.trim()&&assets.some(record=>record.id!==asset?.id&&record.external===external.trim());
 const duplicateHost=!!hostname.trim()&&assets.some(record=>record.id!==asset?.id&&record.siteId===siteId&&isSameName(record.hostname,hostname));
 const customFamily=product==='Other or unsupported';
 const actualVendor=vendor==='Other vendor'?customVendor.trim():vendor;
 const actualProduct=customFamily?customProduct.trim():product;
 const firmwareOptions=versionsForProduct(actualVendor,actualProduct,model);
 const recorded=version&&!firmwareOptions.includes(version)?version:null;
 const versionItems=['Unknown',...(recorded?[recorded]:[]),...firmwareOptions];
 const firmwareNote=recorded?'The recorded version is kept unless you choose a different one.':
  !actualProduct?'Choose a software family first.':!firmwareOptions.length?'No releases for this product are in the catalog yet.':undefined;

 const enabled=!!hostname.trim()&&!!selectedSite&&!!vendor&&!!product&&!duplicateId&&!duplicateHost&&(vendor!=='Other vendor'||!!customVendor.trim())&&(!customFamily||!!customProduct.trim());
 return <form className="asset-form evidence-form" onSubmit={event=>{event.preventDefault();if(enabled)onSave({hostname:hostname.trim(),siteId,external:external.trim(),vendor,customVendor:customVendor.trim(),product:customFamily?customProduct.trim():product,customProduct:customFamily?customProduct.trim():'',model:model.trim(),version:version.trim()});}}>
  <div className="asset-form-pair">
   <TextInput id="asset-hostname" labelText="Hostname" value={hostname} onChange={event=>setHostname(event.target.value)} invalid={duplicateHost} invalidText="This site already has an asset with that hostname"/>
   <TextInput id="asset-id" labelText="ID (optional)" helperText="External CMDB ID" value={external} onChange={event=>setExternal(event.target.value)} invalid={duplicateId} invalidText="This ID already belongs to an asset"/>
  </div>
  <div className="asset-form-pair">
   <ComboBox id="asset-customer" titleText="Customer" placeholder="Choose a customer" items={[...customers].sort(byName)} itemToString={record=>record?.name||''} selectedItem={customer||null} onChange={({selectedItem})=>{setCustomerId(selectedItem?.id||'');setSiteId('');}}/>
   <ComboBox id="asset-site" titleText="Site" placeholder={customer?'Choose a site':'Choose a customer first'} items={available} itemToString={record=>record?.name||''} selectedItem={selectedSite||null} disabled={!customer} helperText={customer&&!available.length?'Create a site for this customer in Customers first.':undefined} onChange={({selectedItem})=>setSiteId(selectedItem?.id||'')}/>
  </div>
  <div className="asset-form-pair">
   <Dropdown id="asset-vendor" titleText="Vendor" label="Choose a vendor" items={['Fortinet','Cisco','Other vendor']} selectedItem={vendor} onChange={({selectedItem})=>{if(selectedItem!==vendor){setVendor(selectedItem);setProduct(null);setVersion('');}}}/>
   <ComboBox id="asset-family" titleText="Software family" placeholder={vendor?'Choose a software family':'Choose a vendor first'} items={[...[...new Set([...(knownFamilies[vendor]||[]),...(families[vendor]||[])])].sort(),'Other or unsupported']} selectedItem={product} disabled={!vendor} onChange={({selectedItem})=>{if(selectedItem!==product){setProduct(selectedItem||null);setVersion('');}}}/>
  </div>
  {(vendor==='Other vendor'||customFamily)&&<div className="asset-form-pair">
   {vendor==='Other vendor'&&<TextInput id="asset-custom-vendor" labelText="Vendor name" value={customVendor} onChange={event=>{setCustomVendor(event.target.value);setVersion('');}}/>}
   {customFamily&&<TextInput id="asset-custom-family" labelText="Software family name" value={customProduct} onChange={event=>{setCustomProduct(event.target.value);setVersion('');}}/>}
  </div>}
  <div className="asset-form-pair">
   <TextInput id="asset-model" labelText="Hardware model (optional)" value={model} onChange={event=>setModel(event.target.value)}/>
   <FirmwarePicker id="asset-version" items={versionItems} value={version||null} helperText={firmwareNote}
    disabled={!actualProduct||!firmwareOptions.length&&!recorded}
    onChange={selectedItem=>setVersion(!selectedItem||selectedItem==='Unknown'?'':selectedItem)}/>
  </div>
  <FormActions disabled={!enabled} submitLabel={asset?'Save changes':'Create asset'} onCancel={onCancel}/>
 </form>;
}
