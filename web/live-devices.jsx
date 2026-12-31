import {formatRegionalDateTime} from './display-datetime.mjs';
import {servers} from './work-area.mjs';
import {CustomerSiteValue,siteFilterValue} from './site-id.jsx';
import {deviceTeamLabel,effectiveTeamName} from './device-team.mjs';
import React,{useState} from 'react';
import {Button,Column,Dropdown,Grid,InlineNotification,Link,MenuButton,MenuItem,Modal,Select,SelectItem,Stack,TextInput} from '@carbon/react';
import {Add,Edit,MigrateAlt} from '@carbon/react/icons';
import {DeviceSelectionButton,OpenRecordLink,TableView,useCompactLayout,useDeviceSelection} from './data-table.jsx';
import {ColumnChooser,useTableColumns} from './column-chooser.jsx';
import {visibleFilters} from './column-layout.mjs';
import {TableExport} from './table-export.jsx';
import {inventoryImportExport} from './inventory-import-export.mjs';
import {DeviceLifecycle} from './directory-actions.jsx';
import {DeviceFirmwarePicker,FirmwarePicker} from './firmware-picker.jsx';
import {DeviceModelPicker,ModelNameDialog} from './device-model-picker.jsx';
import {DeviceFormSection,DeviceFormField,DeviceFormPicker,DeviceSitePicker} from './device-form-layout.jsx';
import {deviceCmdbIdLabel,deviceCmdbIdOptionalLabel,duplicateDeviceCmdbId} from './device-fields.mjs';
import {catalogProducts,firmwareLabel,versionsForProduct} from './firmware-releases.mjs';
import {api} from './live-api.mjs';
import {displayVendor,releaseProduct} from './parity.jsx';

const deviceStates=['Active','Decommissioned'];
export const canWriteDevice=workspace=>workspace?.can_write_devices!==undefined?workspace.can_write_devices===true:workspace?.can_record===true||workspace?.can_manage===true;
export const canRetireDevice=workspace=>workspace?.can_write_devices!==undefined?workspace.can_decommission_devices===true:canWriteDevice(workspace)||workspace?.can_decommission_devices===true;
const workspaceQuery=customer=>'?'+new URLSearchParams({workspace_id:customer.id});
const moveDestinations=(customer,assets)=>customer.locations.filter(s=>!s.retired_at&&assets.some(a=>a.site_id!==s.site_id));

function DeviceBatchDialog({operation,selected,customer,onClose,onSaved,launcher,single=false}){
 const [destination,setDestination]=useState(''),[version,setVersion]=useState(''),[model,setModel]=useState('');
 const [busy,setBusy]=useState(false),[error,setError]=useState('');
 const [modelDialog,setModelDialog]=useState(null),[returnToModel,setReturnToModel]=useState(false);
 const first=selected[0],move=operation==='move';
 const oneProduct=selected.every(a=>a.product===first.product&&a.vendor===first.vendor);
 const perDevice=asset=>versionsForProduct(displayVendor(asset.vendor),releaseProduct(asset.product),model.trim()||asset.model);
 const versions=oneProduct?perDevice(first).filter(version=>selected.every(asset=>perDevice(asset).includes(version))):[];
 const selectedVersion=versions.includes(version)?version:'';
 const eligible=move?moveDestinations(customer,selected).some(s=>s.site_id===destination):oneProduct&&Boolean(selectedVersion||model.trim());
 const close=()=>{if(!busy)onClose();};
 async function save(){
  if(!eligible||busy)return;
  setBusy(true);setError('');
  try{
   await api('/api/assets/batch'+workspaceQuery(customer),{method:'POST',json:{
    action:operation,items:selected.map(a=>({asset_id:a.id,hostname:a.hostname,site_id:a.site_id,version:a.version,model:a.model??null})),
    ...(move?{destination}:{version:selectedVersion||null,model:model.trim()||null}),
   }});
   onSaved(selected.length+(selected.length===1?' device ':' devices ')+(move?'moved.':'updated.'));
  }catch(e){setError(e.status===409?'A selected device or the destination site changed. No changes were saved. Reload the table and try again.':
   [403,404,422].includes(e.status)?'No changes were saved. Check the selection and your permissions.':'Could not confirm the changes. Reload the table before retrying.');}
  finally{setBusy(false);}
 }
 if(modelDialog)return <ModelNameDialog id="live-batch-catalog-name" {...modelDialog}
  onClose={()=>{setModelDialog(null);setReturnToModel(true);}}
  onSaved={saved=>{setModel(saved.name);setModelDialog(null);setReturnToModel(true);}}/>;
 return <Modal open size="sm" selectorPrimaryFocus={returnToModel?'#live-batch-model':undefined} modalHeading={move?(single?'Move device to a site':'Move selected devices to a site'):'Edit selected devices'}
  primaryButtonText={move?(single?'Move device':'Move devices'):'Save changes'} secondaryButtonText="Cancel"
  primaryButtonDisabled={!eligible||busy} launcherButtonRef={launcher}
  onRequestClose={close} onRequestSubmit={save} hasScrollingContent={selected.length>5}>
  <Stack gap={4}>
   <p><strong>{customer.customer}</strong></p><ul>{selected.map(a=><li key={a.id}>{a.hostname}</li>)}</ul>
   {move?
    <Select id="live-batch-site" labelText="Destination site" value={destination} onChange={e=>setDestination(e.target.value)}>
     <SelectItem value="" text="Select a site" disabled/>{moveDestinations(customer,selected).map(s=><SelectItem key={s.site_id} value={s.site_id} text={s.site}/>)}
    </Select>:oneProduct?<><p>Blank fields stay unchanged. This updates inventory, not the devices themselves.</p>
     <DeviceModelPicker id="live-batch-model" workspace={customer.id} vendor={first.vendor} family={first.product}
      value={model} onChange={setModel} disabled={busy} onManageModel={setModelDialog}/>
     <FirmwarePicker id="live-batch-firmware" formatVersion={v=>firmwareLabel(first.vendor,first.product,v,model||first.model)} items={versions} value={selectedVersion} onChange={setVersion}
      disabled={!versions.length} helperText={!versions.length?'No catalog versions for this product.':undefined}/>
    </>:<p>The selection includes different vendors or products. Select devices with the same vendor and product to edit them together.</p>}
   {error&&<InlineNotification kind="error" hideCloseButton title={error}/>}
  </Stack>
 </Modal>;
}

function CompactInventoryDevice({hostname,fields,actions,disabled=false}){
 return <div className="inventory-record">
  {hostname}
  <dl className="record-facts">{fields.map(([key,label,value])=>
   <div key={key}><dt>{label}</dt><dd>{value}</dd></div>)}</dl>
  {actions&&React.cloneElement(actions,{disabled})}
 </div>;
}

export function LiveDevices({id,toolbarHeader,assets,customer,customers,detailHref,editHref,onSaved,canManage=false,canManageDefault=canManage,canBatch=false,canRemove=false,initialStatus='Active',team,inventoryLayout=false,inventoryActions,siteList,emptyMessage,routeFilter,totalDeviceCount}){
 const compact=useCompactLayout();
 const selection=useDeviceSelection(id);
 const [batch,setBatch]=useState(null),[localFilters,setLocalFilters]=useState(()=>initialStatus?{lifecycle:[initialStatus]}:{});
 const columnFilters=siteList?.state.filters??localFilters;
 const setColumnFilters=siteList?filters=>siteList.update(()=>({filters})):setLocalFilters;
 const launcher=React.useRef(null);
 const customize=id==='inventory';
 const responsive=inventoryLayout||Boolean(siteList);
 const scopedCustomers=new Map((customers??[]).map(w=>[w.id,{...w,customer:w.name}]));
 if(customer&&!scopedCustomers.has(customer.id))scopedCustomers.set(customer.id,{...customer,can_manage:canBatch});
 function permitted(a){
  const scope=scopedCustomers.get(a.tenant_id);
  return Boolean(scope&&(canWriteDevice(scope)||scope.can_edit_devices||scope.can_decommission_devices||customer?.id===scope.id&&canManageDefault));
 }
 const canEditRow=(a,scope)=>Boolean(scope&&(canWriteDevice(scope)||scope.can_edit_devices||scope.id===customer?.id&&canManageDefault));
 const canRetireRow=(a,scope)=>Boolean(scope&&(canRetireDevice(scope)||scope.can_write_devices===undefined&&scope.id===customer?.id&&canManageDefault));
 const canRemoveRow=(a,scope)=>a.tenant_id===customer?.id?canRemove:scope?.can_manage;
 const canMoveRow=(a,scope)=>Boolean(siteList&&canBatch&&!a.retired_at&&(scope?.can_manage||scope?.can_batch_devices)&&moveDestinations(scope,[a]).length);
 const hasActions=(a,scope)=>Boolean(
  canMoveRow(a,scope)||canManage&&permitted(a)&&(a.retired_at?(canRetireRow(a,scope)||canRemoveRow(a,scope)):canEditRow(a,scope))
 );
 const showActions=assets.some(a=>hasActions(a,scopedCustomers.get(a.tenant_id)));
 const canSelectBatch=canBatch&&assets.some(a=>!a.retired_at&&(scopedCustomers.get(a.tenant_id)?.can_manage||scopedCustomers.get(a.tenant_id)?.can_batch_devices));
 const locationHeaders=siteList?[]:customize?[['customer','Customer / Site']]:[['customer','Customer'],['site','Site']];
 const headers=[['host',customize?'Device':'Hostname'],...locationHeaders,['vendor','Vendor'],
  ['model',servers?'Edition':'Model'],['firmware',servers?'Installed build':'Installed firmware'],['product','Product'],['sku',deviceCmdbIdLabel],['team','Team'],['lifecycle','Status'],...(showActions?[['action','Actions',false]]:[]),...(customize?[['open','Open',false]]:[])];
 const required=headers.map(([key])=>key).filter(key=>(customize?['host','open']:['host','lifecycle','action']).includes(key));
 const preferences=useTableColumns({storageKey:customize?(servers?'beacon-server-columns-v1':'beacon-inventory-device-columns-v1'):null,headers,required,defaults:headers.map(([key])=>key).filter(key=>!customize||!(servers?['vendor','sku','lifecycle','action']:['product','sku','team','lifecycle','action']).includes(key))});
 const suppressed=team==null?[]:['team'];
 const chosen=(customize?preferences.visible:headers).filter(([key])=>!suppressed.includes(key));
 const visible=customize?[...chosen.filter(([key])=>key!=='open'),['open','Open',false]]:chosen;
 const labels={move:'Move to site',edit:'Edit'};
 const rows=assets.map(a=>{
  const scope=scopedCustomers.get(a.tenant_id);
  const href=detailHref(a),location=scope?.locations.find(s=>s.site_id===a.site_id);
  const siteName=location?.site||'—',siteCode=location?.site_code;
  const site=customize&&siteCode?siteCode:siteName;
  const customerName=scope?.customer||'Customer unavailable';
  const siteValue=site;
  const row={id:a.id,href,selectionLabel:a.hostname,open:customize?
   <OpenRecordLink href={href} label={'Open '+a.hostname}/>:undefined,sku:a.external_id||'—',
   customer:servers&&compact?customerName:customize?<CustomerSiteValue customer={customerName} code={siteCode} name={siteName}/>:customerName,
   customerName,customerId:a.tenant_id,site:siteValue,siteCode:siteCode||'—',siteName,siteFilter:siteFilterValue(a.tenant_id,a.site_id,siteCode,customerName),searchValues:[customerName,siteName,siteCode,a.external_id,a.version,releaseProduct(a.product),effectiveTeamName(a)],vendor:displayVendor(a.vendor),product:releaseProduct(a.product),
   firmware:firmwareLabel(a.vendor,a.product,a.version,a.model),model:servers?a.edition:a.model_display||a.model||'—',team:deviceTeamLabel(a),lifecycle:a.retired_at?'Decommissioned':'Active',
   disabled:!!a.retired_at||!(scope?.can_manage||scope?.can_batch_devices),sortValues:{host:a.hostname,site,customer:customize?[customerName,siteCode??'']:customerName,team:effectiveTeamName(a)},action:hasActions(a,scope)?<DeviceLifecycle asset={a} customer={scope} editHref={editHref(a)} onSaved={onSaved}
    canRemove={canRemoveRow(a,scope)} canEdit={canManage&&canEditRow(a,scope)} canDecommission={canRetireRow(a,scope)} showRetire={false}
    extraAction={canMoveRow(a,scope)?disabled=><Button kind="ghost" size="sm" hasIconOnly autoAlign disabled={disabled} renderIcon={MigrateAlt}
     iconDescription={'Move to site: '+a.hostname} onClick={event=>review('move',[a.id],()=>{},event.currentTarget,true)}/>:undefined}/>:null};
  const hostname=customize?a.hostname:<Link href={href}>{a.hostname}</Link>;
  const compactDevice=responsive&&compact;
  row.host=compactDevice?<CompactInventoryDevice hostname={hostname} actions={!customize||visible.some(([key])=>key==='action')?row.action:null}
   fields={visible.filter(([key])=>!['host','action','open'].includes(key)).map(([key,label])=>[key,label,row[key]])}/>:hostname;
  return row;
 });
 const byId=new Map(assets.map(a=>[a.id,a]));
 function review(operation,ids,clear,button,single=false){
  const selected=ids.map(k=>byId.get(k));
  if(!canBatch||!selected.length||selected.some(a=>!a||a.retired_at||!(scopedCustomers.get(a.tenant_id)?.can_manage||scopedCustomers.get(a.tenant_id)?.can_batch_devices)))return;
  launcher.current=button;
  const scope=scopedCustomers.get(selected[0].tenant_id);
  setBatch({operation,selected,clear,single,customer:selected.every(a=>a.tenant_id===scope.id)?scope:null});
 }
 const filters=[['customer','Customer'],['site','Site'],['vendor','Vendor'],['product','Product'],['model',servers?'Edition':'Model'],['firmware',servers?'Installed build':'Firmware'],['team','Team']]
  .map(([key,label])=>({key,label}));
 if(customize){
  Object.assign(filters[0],{value:row=>({value:row.customerId,label:row.customerName})});
  Object.assign(filters[1],{value:row=>row.siteFilter,optionScope:(row,active)=>!active.customer?.length||active.customer.includes(row.customerId)});
 }
 const allowedFilters=columns=>customize?[...columns,['site'],['product'],['lifecycle'],...(team==null?[['team']]:[])]:columns;
 filters.unshift({key:'lifecycle',label:'Status',single:true,options:deviceStates,summaryDefault:customize||siteList?initialStatus:undefined});
 const optIn=customize||Boolean(siteList);
 const selecting=canSelectBatch&&(!optIn||selection.enabled)&&columnFilters.lifecycle?.[0]!=='Decommissioned';
 return <>
  <TableView id={id} toolbarHeader={siteList?(selecting?<div className="directory-selection-heading">{toolbarHeader}<DeviceSelectionButton selecting finish onClick={selection.finish}/></div>:undefined):toolbarHeader||(customize&&selecting?<DeviceSelectionButton selecting finish onClick={selection.finish}/>:undefined)}
   toolbarLeading={siteList&&!selecting?(_matched,{closeFilters})=><div className="directory-selection-heading">{toolbarHeader}
    {canSelectBatch&&columnFilters.lifecycle?.[0]!=='Decommissioned'&&<DeviceSelectionButton id={id+'-select-devices'} selecting={false} onClick={()=>selection.toggle(false,closeFilters)}/>}</div>:undefined} title="Devices" primaryColumn={responsive&&!compact?undefined:'host'} rows={rows} countLabels={['device','devices']} totalCount={totalDeviceCount} catalog={responsive} density={(customize&&!servers||siteList&&assets.some(a=>deviceTeamLabel(a).length>16))?"multiline":"standard"}
   compactColumns={customize?['host','open']:responsive?['host']:undefined} batchActionColumns={responsive&&compact?['host']:undefined}
   emptyMessage={siteList&&!assets.length?'This site has no devices.':!assets.length?emptyMessage:undefined}
   searchState={siteList?[siteList.state.query,query=>siteList.update(()=>({query}))]:undefined}
   sortState={siteList?.state.sort} onSort={siteList?sort=>siteList.update(()=>({sort})):undefined}
   listPosition={siteList?.state.position} setListPosition={siteList?change=>siteList.update(previous=>({position:change(previous.position)})):undefined}
   selectionScope={JSON.stringify([customer?.id,team])}
   batchAction={selecting?Object.entries(labels).map(([operation,label])=>({label,review:(...args)=>review(operation,...args)})):null}
   tools={customize?(matched,{closeFilters})=><div className="table-global-actions">
    {canSelectBatch&&!selecting&&columnFilters.lifecycle?.[0]!=='Decommissioned'&&<DeviceSelectionButton id={id+'-select-devices'} selecting={false} onClick={()=>selection.toggle(false,closeFilters)}/>}
    <ColumnChooser headers={headers} layout={preferences.layout} required={required} pinned={['action','open']} suppressed={suppressed}
     reset={preferences.reset} onApply={value=>{const next=preferences.apply(value);setColumnFilters(previous=>visibleFilters(previous,allowedFilters(next)));}}/>
    <TableExport rows={matched} columns={visible.filter(([key])=>!['action','open'].includes(key)).flatMap(col=>col[0]==='customer'?[['customerName','Customer'],['siteCode','Site ID']]:[col])}
     subject="device inventory" filename="Inventory" importExport={()=>inventoryImportExport(matched,byId,scopedCustomers)} renderLauncher={inventoryActions?({ref,disabled,open,openImport})=>
      <MenuButton ref={ref} kind="ghost" size="md" label="Import & export">
       <MenuItem label="Import devices" onClick={()=>{location.hash='#/assets/import';}}/>
       <MenuItem label="Export devices" disabled={disabled} onClick={openImport}/>
       <MenuItem label="Export visible columns" disabled={disabled} onClick={open}/>
      </MenuButton>:undefined}/></div>:undefined}
   filterDefinitions={filters.filter(f=>allowedFilters(visible).some(([key])=>key===f.key))}
   filterSelection={columnFilters} onFilterSelection={setColumnFilters}
   filterScopeLabel={suppressed.length?'Team: '+(team||'Unassigned'):undefined} routeFilter={routeFilter}
   headers={visible}/>
  {batch&&!batch.customer&&<Modal open passiveModal size="sm" modalHeading="Select devices from one customer" launcherButtonRef={launcher}
   onRequestClose={()=>{setBatch(null);requestAnimationFrame(()=>launcher.current?.focus());}}>
   <p>Run a separate group action for each customer. No changes were made.</p></Modal>}
  {batch?.customer&&<DeviceBatchDialog operation={batch.operation} selected={batch.selected} customer={batch.customer} launcher={launcher} single={batch.single}
   onClose={()=>{setBatch(null);requestAnimationFrame(()=>launcher.current?.focus());}}
   onSaved={message=>{batch.clear();setBatch(null);onSaved(message);}}/>}
 </>;
}

export function DeviceRecord({asset,customer,canDecommission=false,onSaved}){
 const site=customer.locations.find(s=>s.site_id===asset.site_id);
 const customerHref='#/customers/'+encodeURIComponent(customer.id);
 return <>
  <Grid fullWidth withRowGap className="inventory-device-record">
   <Column sm={4} md={4} lg={8}><section aria-label="Assignment"><h2>Assignment</h2><dl className="record-facts">
    <div><dt>Team</dt><dd>{deviceTeamLabel(asset)}</dd></div>
    <div><dt>Customer</dt><dd><Link href={customerHref}>{customer.customer}</Link></dd></div>
    <div><dt>Site</dt><dd>{site?<Link href={customerHref+'/'+encodeURIComponent(site.site_id)+'/details'}>{site.site}</Link>:'Unavailable'}</dd></div>
   </dl></section></Column>
   <Column sm={4} md={4} lg={8}><section aria-label="Device information"><h2>Device information</h2><dl className="record-facts">
    <div><dt>{deviceCmdbIdLabel}</dt><dd>{asset.external_id||'—'}</dd></div><div><dt>Vendor</dt><dd>{displayVendor(asset.vendor)}</dd></div>
    <div><dt>Product</dt><dd>{releaseProduct(asset.product)}</dd></div>{servers?<><div><dt>Edition</dt><dd>{asset.edition}</dd></div>
     <div><dt>Platform</dt><dd>{asset.platform}</dd></div>
     <div><dt>Observed</dt><dd>{formatRegionalDateTime(asset.last_verified_at)}</dd></div>
    </>:<div><dt>Model</dt><dd>{asset.model_display||asset.model||'—'}</dd></div>}
    <div><dt>{servers?'Installed build':'Installed firmware'}</dt><dd>{firmwareLabel(asset.vendor,asset.product,asset.version,asset.model)}</dd></div>
    <div><dt>Status</dt><dd>{asset.retired_at?'Decommissioned':'Active'}</dd></div>
   </dl></section></Column>
   {canDecommission&&!asset.retired_at&&<Column sm={4} md={8} lg={16}>
    <div className="inventory-device-actions">
     {canDecommission&&!asset.retired_at&&<DeviceLifecycle key={asset.id} asset={asset} customer={customer} onSaved={onSaved}
      canEdit={false} canRemove={false} retireText/>}
    </div>
   </Column>}
  </Grid>
 </>;
}

const productKeys={'PAN-OS':'pan-os','Cisco ISE':'ise','Cisco IOS':'ios','Cisco IOS XE':'ios_xe','Cisco AireOS':'aireos','FortiOS':'fortios','FortiManager':'fortimanager','FortiClient EMS':'forticlient_ems',
 'FortiAnalyzer':'fortianalyzer','FortiAuthenticator':'fortiauthenticator','FortiSwitchOS':'fortiswitch',
 'FortiAP':'fortiap','FortiAP-W2':'fortiap_w2','FortiMail':'fortimail','FortiProxy':'fortiproxy','FortiWeb':'fortiweb','FortiADC':'fortiadc','FortiPAM':'fortipam','FortiDeceptor':'fortideceptor',
 'Cisco ASA':'asa','Cisco FTD':'ftd','Meraki MX':'meraki_mx','Meraki Z':'meraki_z','Meraki MR':'meraki_mr','Meraki MS':'meraki_ms'};
export function NewLiveDevice({customer,onSaved,onCancel,siteId,customerOptions,workspace,onCustomerChange,locationStatus,locationFeedback}){
 const [site,setSite]=useState(siteId??''),[hostname,setHostname]=useState(''),[id,setId]=useState(''),[model,setModel]=useState('');
 const [vendor,setVendor]=useState(''),[product,setProduct]=useState(''),[version,setVersion]=useState(''),[busy,setBusy]=useState(false),[error,setError]=useState(''),[duplicateId,setDuplicateId]=useState(false);
 const publicProducts={...Object.fromEntries(catalogProducts.map(item=>[item.product,item])),
  'AOS-CX':{key:'hpe'},'AOS-Switch (AOS-S)':{key:'hpe',productKey:'aos-s'},'RouterOS':{key:'mikrotik'},'pfSense CE':{key:'netgate'},'pfSense Plus':{key:'netgate'},
  'Junos Space':{key:'juniper'},'EdgeRouter':{key:'ubiquiti'},'UniFi Protect Cameras':{key:'ubiquiti'},'UniFi Protect Application':{key:'ubiquiti'}};
 const vendorForProduct=name=>publicProducts[name]?.key??(name==='PAN-OS'?'palo_alto':(name.startsWith('Cisco ')||name.startsWith('Meraki '))?'cisco':'fortinet');
 const products=[...new Set([...Object.keys(productKeys),...Object.keys(publicProducts)])];
 const vendors=[...new Set(products.map(vendorForProduct))].sort((a,b)=>displayVendor(a).localeCompare(displayVendor(b)));
 const availableProducts=products.filter(name=>vendorForProduct(name)===vendor).sort((a,b)=>a.localeCompare(b));
 const productKey=publicProducts[product]?(publicProducts[product].productKey??product.toLowerCase()):productKeys[product];
 const activeSites=customer?.locations.filter(s=>!s.retired_at)??[];
 const siteDisabled=!customer||locationStatus==='loading'||locationStatus==='error'||!activeSites.length||busy;
 const valid=Boolean(customer&&!siteDisabled&&activeSites.some(s=>s.site_id===site)&&hostname.trim()&&
  productKey&&availableProducts.includes(product)&&version?.trim()&&!duplicateId);
 const softwareOnly=['UniFi Network Application','UniFi OS Server','UniFi Protect Application','Junos Space'].includes(product);
 function changeCustomer(selected){
  if(selected?.id===workspace?.id)return;
  setSite('');setError('');setDuplicateId(false);onCustomerChange(selected?.id??'');
 }
 function changeVendor(selected){
  if((selected??'')===vendor)return;
  setVendor(selected??'');setProduct('');setModel('');setVersion('');
 }
 function changeProduct(selected){
  if((selected??'')===product)return;
  setProduct(selected??'');setModel('');setVersion('');
 }
 async function submit(event){
  event.preventDefault();
  if(!valid||busy)return;
  setBusy(true);setError('');setDuplicateId(false);
  try{
   const created=await api('/api/assets'+workspaceQuery(customer),{method:'POST',json:{
    site_id:site,hostname:hostname.trim(),external_id:id.trim()||null,model:model.trim()||null,vendor,product:productKey,version:version.trim(),
   }});
   onSaved(created.id,site);
  }catch(e){
   if(e.code==='DUPLICATE_EXTERNAL_ID')setDuplicateId(true);
   else setError('The device could not be created. Check the hostname, site and permissions.');
  }
  finally{setBusy(false);}
 }
 return <form className="device-form" onSubmit={submit}>
  <DeviceFormSection title="Location">
   <DeviceFormField>{customerOptions?<DeviceFormPicker id="new-device-workspace" label="Customer" items={customerOptions} selectedItem={workspace}
    placeholder="Select a customer" itemToString={w=>w?(w.customer_code?w.name+' ('+w.customer_code+')':w.name):''}
    onChange={changeCustomer} disabled={busy}/>:<TextInput id="new-device-customer" labelText="Customer" value={customer?.customer??''} readOnly/>}</DeviceFormField>
   <DeviceFormField><DeviceSitePicker id="new-device-site" sites={activeSites} value={site} onChange={setSite}
    disabled={siteDisabled} placeholder={!customer?'Select a customer first':locationStatus==='loading'?'Loading sites…':locationStatus==='error'?'Sites unavailable':'Select a site'}
    helperText={customer&&locationStatus!=='loading'&&locationStatus!=='error'&&!activeSites.length?'Create a site under this customer before adding a device.':undefined}/></DeviceFormField>
   {locationFeedback&&<Column sm={4} md={8} lg={12}>{locationFeedback}</Column>}
  </DeviceFormSection>
  <DeviceFormSection title="Device">
   <DeviceFormField><TextInput id="new-device-host" required labelText="Hostname" value={hostname} onChange={e=>setHostname(e.target.value)} maxLength={253} disabled={busy}/></DeviceFormField>
   <DeviceFormField><TextInput id="new-device-id" labelText={deviceCmdbIdOptionalLabel}
    invalid={duplicateId} invalidText={duplicateDeviceCmdbId} value={id} onChange={e=>{setId(e.target.value);setDuplicateId(false);}} maxLength={120} disabled={busy}/></DeviceFormField>
  </DeviceFormSection>
  <DeviceFormSection title="Hardware and software">
   <DeviceFormField><Dropdown id="new-device-vendor" titleText="Vendor" aria-required label="Select a vendor" items={vendors} itemToString={item=>displayVendor(item)??''}
    selectedItem={vendor||null} onChange={({selectedItem})=>changeVendor(selectedItem)} disabled={busy}/></DeviceFormField>
   <DeviceFormField><DeviceFormPicker id="new-device-product" label="Software family" placeholder={vendor?'Select a software family':'Select a vendor first'}
    items={availableProducts} selectedItem={product||null} onChange={changeProduct} disabled={!vendor||busy}
    helperText={vendor&&!product?'Use CSV import for other software families.':undefined}/></DeviceFormField>
   {!softwareOnly&&<DeviceFormField><DeviceModelPicker key={(customer?.id??'')+'|'+product} id="new-device-model"
    workspace={customer?.id} vendor={vendor} family={productKey} value={model} onChange={setModel} disabled={!product||busy}
    label="Model (optional)" placeholder={product?'Search or enter a model':'Select a software family first'}
    allowCatalogManagement={Boolean(customer&&productKey)}/></DeviceFormField>}
   <DeviceFormField><DeviceFirmwarePicker key={product} id="new-device-firmware"
    vendor={displayVendor(vendor)} product={product} model={model} value={version} onChange={setVersion} disabled={!product||busy}/></DeviceFormField>
  </DeviceFormSection>
  <Grid fullWidth><Column sm={4} md={8} lg={12}><Stack gap={4} className="device-form-actions">
   {error&&<InlineNotification kind="error" hideCloseButton title={error}/>}
   <Stack orientation="horizontal" gap={3} className="device-form-buttons"><Button type="submit" disabled={!valid||busy} renderIcon={Add}>Add device</Button>
    <Button kind="secondary" type="button" disabled={busy} onClick={onCancel}>Cancel</Button></Stack>
  </Stack></Column></Grid>
 </form>;
}
