import React, {useEffect,useLayoutEffect,useRef,useState} from 'react';
import {Accordion,AccordionItem,Button,Checkbox,ComboBox,FormGroup,InlineNotification,Modal,Pagination,Stack,TextInput} from '@carbon/react';
import {ColumnAlignedDetails,RowDetailPanel,TableView,useCompactLayout} from './data-table.jsx';
import {firmwareLabel,isFortios,versionsForProduct} from './firmware-releases.mjs';
import {FirmwarePicker} from './firmware-picker.jsx';
import {releaseProduct} from './parity.jsx';

const destinations={CUSTOMER_REFERENCE_REQUIRED:'Add a Customer ID or customer CMDB ID in the file.',
 CUSTOMER_NAME_REQUIRED:'Add the customer name in the source file, or link this reference to an existing customer.',
 CUSTOMER_REFERENCES_CONFLICT:'The customer references disagree. Correct the source file.',
 CUSTOMER_REFERENCE_NEEDS_REVIEW:'Link this customer reference explicitly before importing.',
 INVALID_SOURCE_CUSTOMER_ID:'The source customer ID in the export is invalid.',
 INVALID_OBSERVATION_TIME:'Correct the observation timestamp in the file; include a time zone.',
 INVALID_SITE_NAME:'Check the site name in the source file.',SITE_DECOMMISSIONED:'This site is decommissioned.',
 INVALID_COLUMN_COUNT:'Match the number of columns to the CSV header.',
 INVALID_CUSTOMER_CODE:'Correct the Customer ID in the file.',INVALID_CMDB_ID:'Correct the customer CMDB ID in the file.',
 CUSTOMER_DECOMMISSIONED:'This customer is decommissioned.',
 SOFTWARE_FAMILY_IN_PLATFORM:'Move the software family from Platform to Software family in the file.',
 UNSUPPORTED_SOFTWARE_QUALIFIERS:'Remove unsupported platform or edition values in the file.',
 INVALID_SITE_CODE:'Check the Site ID. Use up to 64 uppercase letters or digits.',
 SITE_REFERENCE_CONFLICT:'The Site ID and name point to different sites. Check the source file.',
 FORMULA_LIKE_VALUE:'Remove formula-like input.',
 DEVICE_ALREADY_EXISTS:'Existing device skipped. No duplicate will be created.',
 DEVICE_UPDATE_NOT_AVAILABLE:'This row cannot safely update an existing device. Skip it or check the source file.',
 DUPLICATE_IN_FILE:'Remove repeated devices from the file.'};
const fields=['hostname','vendor','product','version'];
const labels={customer_code:'Customer ID',customer_name:'Customer name',site_name:'Site name',hostname:'Hostname',
 vendor:'Vendor',product:'Software family',version:'Installed version',platform:'Platform',edition:'Edition',
 model:'Model',external_id:'External ID',site_code:'Site ID',customer_cmdb_id:'Customer CMDB ID',observed_at:'Observed at'};
const required=['hostname','vendor','product'];
const optional=['version','platform','edition','model','external_id','site_code','observed_at'];
const serverRequired=['platform','edition','external_id','observed_at'];
const fieldLabel=(key,row)=>labels[key]+(optional.includes(key)&&!(row?.vendor?.toLowerCase()==='microsoft'&&serverRequired.includes(key))?' (optional)':'');
const deviceErrors={hostname:'Use letters, numbers, periods, hyphens or underscores. Each part must start and end with a letter or number.',vendor:'Enter a supported vendor, such as Cisco or Fortinet.',
 product:'Enter a supported software family for this vendor.',version:'Enter a valid installed version or leave it blank for Unknown.'};
const editValue=(row,key)=>key==='version'&&row[key]==='UNKNOWN'?'':row[key]??'';
function errorsFor(row,values){
 const errors={};
 if(row.issue==='INVALID_COLUMN_COUNT')return errors;
 for(const key of required)if(!values[key]?.trim())errors[key]=labels[key]+' is required.';
 const field=row.issue_field??({UNSUPPORTED_VERSION_FORMAT:'version',UNSUPPORTED_SOFTWARE_FAMILY:'product',
  SOFTWARE_FAMILY_IN_PLATFORM:'product'})[row.issue];
 if(deviceErrors[field]&&!errors[field]&&values[field]===editValue(row,field)&&
    (field!=='version'||values.version)&&
    (!['version','product'].includes(field)||values.vendor===row.vendor)&&
    (field!=='version'||values.product===row.product))errors[field]=deviceErrors[field];
 return errors;
}
function problem(row){
 if(!row.issue)return '';
 const errors=errorsFor(row,row);
 const field=fields.find(key=>errors[key]);
 if(row.issue==='INVALID_ASSET_FIELD'&&row.issue_field&&!fields.includes(row.issue_field))
  return 'Correct '+labels[row.issue_field]+' in the source file.';
 if(row.issue==='INVALID_SITE_NAME'&&!row.site?.trim())return 'Site name is required.';
 if(row.issue==='UNSUPPORTED_VERSION_FORMAT')return 'Invalid installed version.';
 if(field==='hostname'&&row.hostname?.trim())return 'Invalid hostname.';
 return destinations[row.issue]??errors[field]??'Correct this row in the source file.';
}
function valueFor(row,key){
 const value=key==='site_name'?row.site:row[key];
 if(row.issue==='INVALID_COLUMN_COUNT')return '—';
 if(key==='version'&&(!value||value==='UNKNOWN'))return 'Unknown';
 if(key==='product'&&row.vendor?.toLowerCase()==='microsoft'&&value&&releaseProduct(value)!==value)return releaseProduct(value)+' ('+value+')';
 if(key==='version'&&isFortios(row.vendor,row.product))return firmwareLabel(row.vendor,row.product,value,row.model);
 if(value?.trim())return value;
 if(required.includes(key)||key==='site_name'||(key==='customer_code'&&!row.customer_cmdb_id&&!row.source_customer_id)||
    (key==='customer_name'&&row.issue==='CUSTOMER_NAME_REQUIRED'))return 'Required';
 return '—';
}
function Facts({row,keys}){
 return <dl className="record-facts">{keys.map(key=><div key={key}>
  <dt>{fieldLabel(key,row)}</dt><dd>{valueFor(row,key)}</dd>
 </div>)}</dl>;
}
const itemLabel=item=>item?(item.code?item.code+' ('+item.name+')':item.name):'';

const quantity=(count,one,many=one+'s')=>count+' '+(count===1?one:many);
const setApproval=(set,key,checked)=>set(items=>checked?[...new Set([...items,key])]:items.filter(item=>item!==key));
function retainApprovals(keys,proposals){
 const current=new Set(proposals.map(proposal=>proposal.key));
 const retained=keys.filter(key=>current.has(key));
 return retained.length===keys.length?keys:retained;
}


function DestinationReview({result,mappings,onMap,pending,approvedCustomers,approvedSites,setCustomers,setSites}){
 const [page,setPage]=useState(1),[pageSize,setPageSize]=useState(10),[link,setLink]=useState(null),[selection,setSelection]=useState(null);
 const review=new Map(result.review_customers.map(item=>[item.key,item]));
 const customers=new Set(result.customer_proposals.map(item=>item.key));
 const sites=new Map(result.site_proposals.map(item=>[item.key,item]));
 const groups=new Map();
 for(const row of result.rows){
  const key=row.destination_group??row.new_customer??row.customer;
  if(!groups.has(key))groups.set(key,{key,label:row.customer,sites:new Set(),references:new Set(),rows:[]});
  const group=groups.get(key);
  group.rows.push(row);
  if(sites.has(row.new_site))group.sites.add(row.new_site);
  const reference=row.destination_reference??row.new_customer;
  if(review.has(reference))group.references.add(reference);
 }
 const rows=[...groups.values()].filter(group=>group.sites.size||group.references.size)
  .sort((a,b)=>a.label.localeCompare(b.label));
 const pendingCustomers=new Set(rows.flatMap(group=>[...group.references]).filter(key=>!approvedCustomers.includes(key)));
 const pendingSites=result.site_proposals.length-approvedSites.length;
 const waiting=rows.reduce((total,group)=>total+group.rows.filter(row=>
  row.issue==='CUSTOMER_NAME_REQUIRED'||row.issue==='CUSTOMER_REFERENCE_NEEDS_REVIEW'||
  (!row.issue&&((row.new_customer&&!approvedCustomers.includes(row.new_customer))||
   (row.new_site&&!approvedSites.includes(row.new_site))))).length,0);
 useEffect(()=>{if(link)document.getElementById('import-link-'+link)?.focus();},[link]);
 if(!rows.length)return null;
 const closeLink=()=>{
  document.getElementById('import-choose-link-'+link)?.focus();
  setLink(null);setSelection(null);
 };
 const bulk=(items,selected,set,id,label)=>items.length>0&&<Checkbox id={id} labelText={label}
  checked={selected.length===items.length} indeterminate={selected.length>0&&selected.length<items.length}
  disabled={pending} onChange={(_,data)=>set(data.checked?items.map(item=>item.key):[])}/>;
 return <section aria-labelledby="import-destination-heading" className="import-destinations">
  <Stack gap={4}>
   <div><h2 id="import-destination-heading">Review destinations</h2>
    <p role="status">{quantity(pendingCustomers.size,'pending customer')}, {quantity(pendingSites,'pending site')}, {quantity(waiting,'device awaiting destination review','devices awaiting destination review')}</p>
   </div>
   {(customers.size>0||sites.size>0)&&<FormGroup legendText="Approve new destinations in this file">
    {bulk(result.customer_proposals,approvedCustomers,setCustomers,'import-all-customers',
     'Approve all new customers in this file ('+customers.size+')')}
    {bulk(result.site_proposals,approvedSites,setSites,'import-all-sites',
     'Approve all new sites in this file ('+sites.size+')')}
   </FormGroup>}
   <Accordion>
    {rows.slice((page-1)*pageSize,page*pageSize).map(group=>{
     const title=group.label||'Customer reference';
     const pendingSiteCount=[...group.sites].filter(key=>!approvedSites.includes(key)).length;
     const status=[...group.references].some(key=>pendingCustomers.has(key))?'Customer review needed':'';
     return <AccordionItem key={group.key} title={<span>{[title,status,pendingSiteCount?quantity(pendingSiteCount,'pending site'):'',
      quantity(group.rows.length,'device')].filter(Boolean).join(', ')}</span>}>
      <Stack gap={4}>
       {[...group.references].map(key=>{
        const item=review.get(key);
        const label=[item.code,item.name,item.cmdb_id].filter(Boolean).join(', ')||'Customer reference';
        return <Stack gap={3} key={key}>
         {customers.has(key)?<Checkbox id={'import-customer-'+key} labelText={'Create '+label}
          checked={approvedCustomers.includes(key)} disabled={pending}
          onChange={(_,data)=>setApproval(setCustomers,key,data.checked)}/>:
          <p>Link {label} to an existing customer or correct its details in the file.</p>}
         {result.customer_options.length>0&&<div><Button id={'import-choose-link-'+key} size="sm" kind="ghost"
          disabled={pending} aria-expanded={link===key} onClick={()=>{
           if(link===key){closeLink();return;}
           setSelection(result.customer_options.find(item=>item.id===mappings[key])??null);
           setLink(key);
          }}>Link to an existing customer</Button></div>}
         {link===key&&<Stack gap={3}>
          <ComboBox id={'import-link-'+key} titleText="Existing customer" placeholder="Search by name or Customer ID"
           items={result.customer_options} selectedItem={selection} itemToString={itemLabel} disabled={pending}
           helperText="Linking refreshes the preview and clears current approvals."
           shouldFilterItem={({item,inputValue})=>itemLabel(item).toLowerCase().includes((inputValue??'').toLowerCase())}
           onChange={({selectedItem})=>setSelection(selectedItem??null)}/>
          <div className="account-create-actions">
           <Button size="sm" kind="secondary" disabled={!selection||pending}
            onClick={()=>onMap(key,selection.id)}>Link customer</Button>
           <Button size="sm" kind="ghost" disabled={pending} onClick={closeLink}>Cancel</Button>
          </div>
         </Stack>}
        </Stack>;
       })}
       {group.sites.size>0&&<FormGroup legendText={<>New sites<span className="cds--visually-hidden"> for {title}{rows.filter(item=>(item.label||'Customer reference')===title).length>1?', customer group '+(rows.indexOf(group)+1):''}</span></>}>
        {[...group.sites].map(key=>{
         const site=sites.get(key);
         return <Checkbox key={key} id={'import-site-'+key} labelText={'Create '+site.name+(site.site_code?' ('+site.site_code+')':'')}
          checked={approvedSites.includes(key)} disabled={pending} onChange={(_,data)=>setApproval(setSites,key,data.checked)}/>;
        })}
       </FormGroup>}
      </Stack>
     </AccordionItem>;
    })}
   </Accordion>
   {rows.length>10&&<Pagination id="import-destination-pages" aria-label="Customer review pagination" size="sm"
    itemsPerPageText="Customers per page:" page={page} pageSize={pageSize} pageSizes={[10,25,50]} totalItems={rows.length}
    onChange={({page,pageSize})=>{setPage(page);setPageSize(pageSize);setLink(null);setSelection(null);}}/>}
  </Stack>
 </section>;
}

export function DirectoryImportReview({result,mappings,onMap,onEdit,onImport,onChooseUpdates,pending,focusReview,onReadiness}){
 const compactQuery='(width < 82rem)';
 const compact=useCompactLayout(compactQuery);
 const template=result.template_fields??Object.keys(labels).filter(key=>key!=='customer_cmdb_id');
 const primary=template.filter(key=>!optional.includes(key)||key==='version');
 const extra=template.filter(key=>!primary.includes(key));
 const [selectedCustomers,setCustomers]=useState([]),[selectedSites,setSites]=useState([]);
 const {customer_proposals:customerProposals,site_proposals:siteProposals}=result;
 const approvedCustomers=retainApprovals(selectedCustomers,customerProposals);
 const approvedSites=retainApprovals(selectedSites,siteProposals);
 // A row edit refreshes the preview. Keep only unchanged authorizations; new
 // or changed destinations must never inherit an approval for another key.
 useEffect(()=>{setCustomers(keys=>retainApprovals(keys,customerProposals));},[customerProposals]);
 useEffect(()=>{setSites(keys=>retainApprovals(keys,siteProposals));},[siteProposals]);
 const [onlyProblems,setOnlyProblems]=useState(false),[editing,edit]=useState(null),[form,setForm]=useState({}),[repeat,setRepeat]=useState(false);
 const summary=useRef(null);
 useEffect(()=>{if(focusReview)summary.current?.focus();},[focusReview]);
 const initialErrors=editing?errorsFor(editing,editing):{};
 const errors=editing?errorsFor(editing,form):{};
 const canImport=result.rows.filter(row=>!row.issue&&(!row.new_customer||approvedCustomers.includes(row.new_customer))&&
  (!row.new_site||approvedSites.includes(row.new_site))).length;
 // Only the visual action hierarchy depends on readiness; the existing approval
 // calculation remains the sole authority for the import button and payload.
 useLayoutEffect(()=>{onReadiness?.({result,ready:canImport>0});},[result,canImport,onReadiness]);
 const existingRows=result.rows.filter(row=>row.can_update_existing);
 const selectedUpdates=existingRows.filter(row=>row.updating_existing).map(row=>row.row);
 const skipped=result.rows.filter(row=>row.issue==='DEVICE_ALREADY_EXISTS').length;
 const problems=result.rows.filter(row=>row.issue&&row.issue!=='DEVICE_ALREADY_EXISTS').length;
 function choose(row,checked){
  onChooseUpdates?.(checked?[...new Set([...selectedUpdates,row])]:selectedUpdates.filter(id=>id!==row));
 }
 const choices=versionsForProduct(form.vendor??'',form.product??'',editing?.model);
 const showRows=result.rows.filter(row=>!onlyProblems||(row.issue&&row.issue!=='DEVICE_ALREADY_EXISTS')).map(row=>({
  id:String(row.row),...row,
  state:row.issue?problem(row):
   row.new_customer&&!approvedCustomers.includes(row.new_customer)?'Customer approval required':
   row.new_site&&!approvedSites.includes(row.new_site)?'Site approval required':row.updating_existing?'Ready to update':'Ready to import',
  action:<Stack gap={2}>
    <Button size="sm" kind="ghost" disabled={pending} aria-label={'Edit fields on row '+row.row}
     onClick={()=>{setForm(Object.fromEntries(fields.map(field=>[field,editValue(row,field)])));setRepeat(false);edit(row);}}>Edit fields</Button>
    {row.can_update_existing&&<Checkbox id={'import-update-existing-'+row.row}
     labelText="Update existing device" aria-label={'Update existing device on row '+row.row}
     checked={row.updating_existing===true} disabled={pending} onChange={(_,data)=>choose(row.row,data.checked)}/>}
   </Stack>,
 }));
 const display=showRows.map(row=>{
  const cells=Object.fromEntries(primary.map(key=>[key,valueFor(row,key)]));
  if(!compact&&row.customer_cmdb_id&&!row.customer_code)cells.customer_code='CMDB ID: '+row.customer_cmdb_id;
  const sources=row.customer_cmdb_id?['customer_cmdb_id']:[];
  const compactFields=primary.filter(key=>key!=='hostname');
  return {...row,source:row,...cells,sortValues:{...cells,hostname:row.hostname},
   hostname:compact?<div className="inventory-record">
    <strong>{cells.hostname}</strong>
    <span>CSV row {row.row}, {row.state}</span>
    <Facts row={row} keys={[...sources,...compactFields]}/>
    {row.action}
   </div>:cells.hostname};
 });
 return <Stack gap={5} className="import-review">
  <p ref={summary} tabIndex={-1} role="status">{canImport} of {result.rows.length} {result.rows.length===1?'row':'rows'} ready to import.
   {problems>0&&(' '+problems+(problems===1?' row needs correction.':' rows need correction.'))}
   {problems>0&&canImport>0&&' You can import the approved rows now. Rows with errors will be skipped.'}
   {skipped>0&&(' '+quantity(skipped,'existing device')+' will be skipped.')}
   {selectedUpdates.length>0&&(' '+quantity(selectedUpdates.length,'existing device')+' selected for update.')}</p>
  <p>Identify customers by Customer ID, customer CMDB ID or a Beacon export’s source customer ID. Customer names are required only for new customers; blank versions become Unknown.</p>
  {existingRows.length>0&&<FormGroup legendText="Existing devices">
   <Stack gap={3}>
    <p>Existing devices are skipped unless selected. An update can change the installed version or model. It keeps the device identity, history and assignments.</p>
    <div><Button size="sm" kind="secondary" disabled={pending||selectedUpdates.length===existingRows.length}
     onClick={()=>onChooseUpdates?.(existingRows.map(row=>row.row))}>Select all eligible updates</Button></div>
    {selectedUpdates.length>0&&<div><Button size="sm" kind="ghost" disabled={pending}
     onClick={()=>onChooseUpdates?.([])}>Skip all existing devices</Button></div>}
   </Stack>
  </FormGroup>}
  <div><Button kind={canImport?"primary":"secondary"} disabled={!canImport||pending} onClick={()=>onImport(approvedCustomers,approvedSites)}>
   {selectedUpdates.length?'Apply '+quantity(canImport,'approved change'):
    canImport===1?'Import 1 approved device':'Import '+canImport+' approved devices'}
  </Button></div>
  <DestinationReview result={result} mappings={mappings} onMap={onMap} pending={pending}
   approvedCustomers={approvedCustomers} approvedSites={approvedSites} setCustomers={setCustomers} setSites={setSites}/>
  <Checkbox id="import-only-problems" labelText="Show only rows with problems"
   checked={onlyProblems} onChange={(_,data)=>setOnlyProblems(data.checked)}/>
  <TableView id="directory-csv-rows" title="Import preview" rows={display} compactQuery={compactQuery}
   compactColumns={['hostname']} toolbarOutside headers={[
    ['row','CSV row'],...primary.map(key=>[key,fieldLabel(key)]),['state','Result',false],['action','Actions',false],
   ]} expandedLabel={row=>'CSV fields for row '+row.row} expandHint={open=>open?'Hide CSV fields':'Show CSV fields'}
   expand={({source:row})=><RowDetailPanel><ColumnAlignedDetails firstColumn="customer_code" fallbackColumn="hostname"
    secondColumn="vendor" first={<Stack gap={3}>
     {row.customer&&<div>Import customer: {row.customer}</div>}
     <Facts row={row} keys={[...(!compact&&row.customer_cmdb_id?['customer_cmdb_id']:[]),...extra.slice(0,2)]}/>
    </Stack>} second={<Stack gap={3}>
     <Facts row={row} keys={extra.slice(2)}/>
     {row.can_update_existing&&row.existing_version&&<div>Current installed version: {row.existing_version}</div>}
     {row.can_update_existing&&row.existing_model&&<div>Current model: {row.existing_model}</div>}
    </Stack>}/></RowDetailPanel>}/>
  {editing&&<Modal open modalHeading={'Edit device fields / CSV row '+editing.row}
   primaryButtonText="Update preview" secondaryButtonText="Cancel" selectorPrimaryFocus={'#import-edit-'+(fields.find(key=>initialErrors[key])??'hostname')}
   primaryButtonDisabled={required.some(key=>!form[key].trim())}
   onRequestClose={()=>edit(null)} onRequestSubmit={()=>{
    const others=repeat?result.rows.filter(row=>row.row!==editing.row&&row.vendor===editing.vendor&&row.product===editing.product):[];
    const corrections=Object.fromEntries(others.map(row=>[row.row,{vendor:form.vendor,product:form.product}]));
    onEdit({...corrections,[editing.row]:form});edit(null);
   }}>
   <Stack gap={4}>
    {fields.map(field=><TextInput key={field} id={'import-edit-'+field} labelText={fieldLabel(field)}
     required={required.includes(field)} invalid={Boolean(errors[field])} invalidText={errors[field]}
     helperText={field==='version'?'Leave blank if unknown.':undefined}
     value={form[field]} onChange={e=>setForm({...form,[field]:e.target.value})}/>)}
    {choices.length>0&&<FirmwarePicker id="import-firmware-picker" formatVersion={v=>firmwareLabel(form.vendor,form.product,v,editing?.model)} items={choices}
     value={choices.includes(form.version)?form.version:null}
     helperText="Choose a documented release, or enter the confirmed installed version above."
     onChange={version=>{if(version)setForm({...form,version});}}/>}
    <Checkbox id="import-repeat-family" labelText="Also apply vendor and software family to rows with the same original values"
     checked={repeat} onChange={(_,data)=>setRepeat(data.checked)}/>
    {editing.issue&&!fields.some(key=>initialErrors[key])&&<InlineNotification kind="info" lowContrast hideCloseButton
     title={problem(editing)}/>}
   </Stack>
  </Modal>}
 </Stack>;
}
