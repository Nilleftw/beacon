import React,{Fragment,useEffect,useLayoutEffect,useRef,useState} from 'react';
import {Accordion,AccordionItem,Button,DataTable,DataTableSkeleton,IconButton,OverflowMenu,Select,SelectItem,Stack,TableContainer,Table,TableHead,TableRow,TableHeader,TableBody,TableCell,TableToolbar,TableToolbarContent,TableToolbarSearch,TableBatchActions,TableBatchAction,TableSelectRow,TableSelectAll,TableExpandRow,TableExpandedRow,TableExpandHeader,Pagination} from '@carbon/react';
import {ArrowRight,Checkmark,ChevronDown,ChevronUp} from '@carbon/react/icons';
import {TableFilterFields,useTableFilters} from './table-sidebar.jsx';
import {ColumnFilter,ColumnFilterSummary,collectColumnOptions,matchesColumnFilters} from './column-filters.jsx';

const tableCountFormat=new Intl.NumberFormat('en');

// IBM Carbon Data Table size pairings. XL rows have no XL pagination or toolbar.
const tableDensity=Object.freeze({
 compact:{row:'sm',controls:'sm'},
 standard:{row:'lg',controls:'lg'},
 multiline:{row:'xl',controls:'lg'},
});

function isRowShortcut(event){
 if(event.defaultPrevented||event.button!==0||event.altKey||event.ctrlKey||event.metaKey||event.shiftKey)return false;
 const {target,currentTarget}=event;
 // Row shortcuts must not react to portal events or to clicks on a Carbon modal backdrop.
 if(!(target instanceof Element)||!currentTarget.contains(target)||
  target.closest('.cds--modal,dialog,[role="dialog"],[role="alertdialog"]'))return false;
 if(target.closest('a,button,input,select,textarea,label,summary,.cds--toggle,[role="button"],[role="combobox"],[role="listbox"],[role="option"],[contenteditable]'))return false;
 const selection=window.getSelection();
 return !selection||selection.isCollapsed||!event.currentTarget.contains(selection.anchorNode);
}
function followRow(event,href){
 if(!isRowShortcut(event))return;
 // Activate the existing link, including any view-specific focus or route handling.
 const link=[...event.currentTarget.querySelectorAll('a[href]')].find(a=>a.getAttribute('href')===href);
 if(link)link.click();else location.hash=href.slice(1);
}
export const tableOrder=new Intl.Collator('en',{numeric:true,sensitivity:'base'});
const sortValue=(row,key)=>row.sortValues?.[key]??row[key];
const hasTableValue=value=>Array.isArray(value)?value.some(hasTableValue):typeof value==='number'||typeof value==='string'&&value!=='';
const compareTableValues=(left,right)=>Array.isArray(left)&&Array.isArray(right)?
 tableOrder.compare(left[0],right[0])||tableOrder.compare(left[1],right[1]):
 typeof left==='number'&&typeof right==='number'?left-right:tableOrder.compare(left,right);
export function sortTableRows(rows,{key,direction}){
 if(direction==='NONE')return rows;
 return [...rows].sort((a,b)=>{
  const left=sortValue(a,key),right=sortValue(b,key);
  if(!hasTableValue(left))return Number(hasTableValue(right));
  if(!hasTableValue(right))return -1;
  const order=compareTableValues(left,right);
  return direction==='ASC'?order:-order;
 });
}
// Consistent disclosure shell; column anchors are independent of text hierarchy.
export function RowDetailPanel({children,className=''}){
 return <div className={['row-detail-panel',className].filter(Boolean).join(' ')}>{children}</div>;
}

// Keep remediation prominent in all expanded finding and update rows.
export function FindingNextStep({children,fix,context,landmark=true}){
 return <Stack as={landmark?"section":"div"} className="finding-next-step" gap={3} aria-label={landmark?(context?'Next step for '+context:'Next step'):undefined}>
  <h4>Next step</h4>
  {fix&&<div className="finding-primary-fix">{fix}</div>}
  {Array.isArray(children)?children.map((paragraph,index)=><p key={index}>{paragraph}</p>):<p>{children}</p>}
 </Stack>;
}

export function RowDetailHeading({label,value,tone}){
 return <div className="row-detail-heading">
  <h3>{label}</h3>
  {value!=null&&<p className="row-detail-status" data-status-tone={tone}>{value}</p>}
 </div>;
}

// Use the rendered cell edges, not fixed pixel offsets, for expanded table content.
export function ColumnAlignedDetails({firstColumn,secondColumn,fallbackColumn,first,second,thirdColumn,third,fourthColumn,fourth,children}){
 const ref=useRef(null);
 useLayoutEffect(()=>{
  const details=ref.current, expanded=details?.closest('tr');
  const row=expanded?.previousElementSibling;
  const cell=key=>[...(row?.cells??[])].find(el=>el.dataset.tableColumn===key);
  const a=cell(firstColumn)??cell(fallbackColumn), b=cell(secondColumn);
  if(!a)return;
  const viewport=details.closest('.scenario-table-scroll');
  const panelCell=details.closest('td');
  function align(){
   if(viewport&&panelCell){
    const padding=getComputedStyle(panelCell);
    const width=viewport.clientWidth-parseFloat(padding.paddingInlineStart)-parseFloat(padding.paddingInlineEnd);
    details.style.setProperty('--details-viewport-width',width+'px');
   }
   const origin=details.getBoundingClientRect().left;
   const contentX=el=>el.getBoundingClientRect().left+parseFloat(getComputedStyle(el).paddingInlineStart);
   const first=Math.max(0,contentX(a)-origin);
   const second=b?Math.max(0,contentX(b)-origin):first;
   const thirdCell=thirdColumn&&cell(thirdColumn);
   const fourthCell=fourthColumn&&cell(fourthColumn);
   if(thirdCell&&b){
    const starts=[first,second,Math.max(0,contentX(thirdCell)-origin)];
    if(fourthCell)starts.push(Math.max(0,contentX(fourthCell)-origin));
    const sorted=[...starts].sort((a,b)=>a-b);
    details.dataset.columnLayout=fourthCell?'quad':'triple';
    details.style.setProperty('--first-column-start',first+'px');
    details.style.setProperty('--left-column-start',sorted[0]+'px');
    details.style.setProperty('--column-distance',(sorted[1]-sorted[0])+'px');
    details.style.setProperty('--next-column-distance',(sorted[2]-sorted[1])+'px');
    if(fourthCell)details.style.setProperty('--last-column-distance',(sorted[3]-sorted[2])+'px');
    starts.forEach((start,i)=>details.firstElementChild.children[i].style.setProperty('--detail-order',sorted.indexOf(start)+1));
    return;
   }
   details.dataset.columnLayout=second>first?'split':second<first?'reverse':'stacked';
   details.style.setProperty('--first-column-start',first+'px');
   details.style.setProperty('--left-column-start',Math.min(first,second)+'px');
   details.style.setProperty('--column-distance',Math.abs(second-first)+'px');
  }
  align();
  const observer=new ResizeObserver(align);
  [details,viewport,...row.cells].filter(Boolean).forEach(el=>observer.observe(el));
  return ()=>observer.disconnect();
 // Carbon may replace cells on a data refresh even when the column keys stay the same.
 },[firstColumn,secondColumn,fallbackColumn,first,second,thirdColumn,third,fourthColumn,fourth]);
 return <div ref={ref} className="column-aligned-details">
  <div className="column-aligned-details-grid">
   <div data-detail-column={firstColumn}>{first}</div>
   <div data-detail-column={secondColumn}>{second}</div>
   {thirdColumn&&<div data-detail-column={thirdColumn}>{third}</div>}
   {fourthColumn&&<div data-detail-column={fourthColumn}>{fourth}</div>}
  </div>
  {children&&<div className="column-aligned-details-footer">{children}</div>}
 </div>;
}

// Carbon sm grid: four columns below the md breakpoint (42rem).
export function useCompactLayout(query='(width < 42rem)'){
 const [compact,setCompact]=useState(()=>matchMedia(query).matches);
 useEffect(()=>{
  const media=matchMedia(query);
  const update=()=>setCompact(media.matches);
  media.addEventListener('change',update);
  update();
  return()=>media.removeEventListener('change',update);
 },[query]);
 return compact;
}

export const tablePageSizes=[25,50,100];

export function TableLoading({columns,label,showToolbar=true}){
 return <>
  {label&&<span className="cds--assistive-text" role="status">{label}</span>}
  <div className="beacon-table-loading" aria-busy="true">
   <DataTableSkeleton aria-hidden="true" showHeader={false} showToolbar={showToolbar} columnCount={columns}/>
  </div>
 </>;
}

// Inventory and advisory tables share the same opt-in selection controls.
export function useDeviceSelection(id){
 const [enabled,setEnabled]=useState(false);
 const finish=()=>{
  setEnabled(false);
  requestAnimationFrame(()=>(document.getElementById(id+'-select-devices')??document.getElementById(id+'-filter'))?.focus());
 };
 const toggle=(selecting,closeFilters)=>{
  closeFilters();
  if(selecting){finish();return;}
  setEnabled(true);
  requestAnimationFrame(()=>{
   const first=document.getElementById(id+'-table-region')?.querySelector('tbody input[type="checkbox"]:not(:disabled)');
   (first??document.getElementById(id+'-select-devices')??document.getElementById(id+'-filter'))?.focus();
  });
 };
 return {enabled,finish,toggle};
}
// Keep row tooltips inside the scrollable table, regardless of record-name length.
export const RowOverflowMenu=React.forwardRef(function RowOverflowMenu(props,ref){
 return <OverflowMenu {...props} ref={ref} align="top-end" autoAlign flipped/>;
});

export function OpenRecordLink({href,label,onClick}){
 return <Button kind="ghost" size="md" hasIconOnly renderIcon={ArrowRight} href={href}
  iconDescription={label} tooltipAlignment="end" onClick={onClick}/>;
}

export function DeviceSelectionButton({id,selecting,onClick,finish=false}){
 return <Button id={id} kind="ghost" size="md" aria-pressed={finish?undefined:selecting} onClick={onClick}>
  {selecting?'Done selecting devices':'Select devices'}
 </Button>;
}

// Reset Carbon selection without remounting the focused toolbar or filter panel.
function SelectionReset({scope,selectable,active,cancel}){
 const previous=useRef({scope,selectable});
 useLayoutEffect(()=>{
  const changed=previous.current.scope!==scope||previous.current.selectable!==selectable;
  previous.current={scope,selectable};
  if(changed&&active)cancel();
 },[scope,selectable,active,cancel]);
 return null;
}

export function TableView({id,headers,rows,search,onSearch,searchState,searchLabel:customSearchLabel,searchPlaceholder,tools,catalog=false,compactSearch=catalog,stickyColumns=true,scrollResetKey,toolbarHeader,toolbarLeading,toolbarDetails,expand,expandedLabel,expandHint,bulkExpand=true,title,children,pager=true,pageSizes=tablePageSizes,controlledSelection,batchAction,batchActionColumns=['action'],selectionScope='',selectionGroup,toolbarOutside=false,sortState,onSort,listPosition,setListPosition,density='standard',showToolbar=true,rowHeader,filterDefinitions=[],filterPanel=false,filterExtras,externalFilters=false,filterSelection,onFilterSelection,filterOptionRows,filterScopeLabel,routeFilter,primaryColumn,headerDecorators={},compactColumns,compactQuery,compactControls=true,countLabels,totalCount=rows.length,countContext,countNote,countAssistiveOnly=false,emptyAction,emptyMessage="No records match this view."}){
 const compact=useCompactLayout(compactQuery);
 const compactView=compact&&Boolean(compactColumns);
 const displayedHeaders=compactView?headers.filter(([key])=>compactColumns.includes(key)):
  compact&&headers.some(([key])=>key==='action')?[...headers.filter(([key])=>key==='action'),...headers.filter(([key])=>key!=='action')]:headers;
 const {row:tableSize,controls}=tableDensity[density];
 const batchActions=Array.isArray(batchAction)?batchAction:batchAction?[batchAction]:[];
 const selectable=batchActions.length>0;
 const [localPage,setLocalPage]=useState(1),[localSize,setLocalSize]=useState(pageSizes[0]);
 const [localExpansion,setLocalExpansion]=useState({id,expanded:[]});
 const expandedRows=setListPosition?listPosition?.expanded??[]:localExpansion.id===id?localExpansion.expanded:[];
 const setExpansion=change=>setListPosition?setListPosition(old=>({...old,expanded:change(old.expanded??[])})):
  setLocalExpansion(old=>({id,expanded:change(old.id===id?old.expanded:[])}));
 const page=listPosition?.page??localPage,size=listPosition?.size??localSize;
 const setPage=next=>setListPosition?setListPosition(old=>({...old,page:next})):setLocalPage(next);
 const sidebar=useTableFilters(title+' filters','Filter '+(title||id).toLowerCase(),id+'-filter');
 const toolbarFilters=catalog||externalFilters;
 const localSearch=useState('');
 const [query,setQuery]=searchState??localSearch;
 const [localSort,setLocalSort]=useState({key:null,direction:'NONE'});
 const requestedSort=sortState??localSort;
 const sort=headers.some(([key])=>key===requestedSort.key)?requestedSort:{key:null,direction:'NONE'};
 const searchText=search??query;
 const searchLabel=customSearchLabel??'Search '+(title||id).toLowerCase();
 const [localFilters,setLocalFilters]=useState({});
 const filters=filterSelection??localFilters;
 const optionRows=filterOptionRows??rows;
 const filterOptions=Object.fromEntries(filterDefinitions.map(filter=>[filter.key,collectColumnOptions(filter.optionScope?optionRows.filter(row=>filter.optionScope(row,filters)):optionRows,filter)]));
 const categories=catalog?filterDefinitions.filter(filter=>filterOptions[filter.key].length||filters[filter.key]?.length):[];
 const multiple=categories.length>1||(filterPanel&&categories.length===1);
 const single=!multiple&&categories.length===1?categories[0]:null;
 const filteredByColumns=rows.filter(row=>matchesColumnFilters(row,filterDefinitions,filters));
 const needle=searchText.trim().toLowerCase();
 const filtered=onSearch?filteredByColumns:filteredByColumns.filter(row=>
  row.searchValues?.some(value=>String(value??'').toLowerCase().includes(needle))||headers.some(([key])=>{
  const value=sortValue(row,key);
  return hasTableValue(value)&&String(value).toLowerCase().includes(needle);
 }));
 useEffect(()=>{if(!setListPosition)setLocalPage(1);},[searchText,filtered.length,selectionScope,setListPosition]);
 const hasPagination=pager&&filtered.length>pageSizes[0];
 const hasFilteredCount=countLabels&&filtered.length!==totalCount;
 const resultLabel=countLabels?.[filtered.length===1?0:1]??'items';
 const countText=countLabels&&[
  hasFilteredCount
   ?tableCountFormat.format(filtered.length)+' matching '+resultLabel+' ('+tableCountFormat.format(totalCount)+' total)'
   :tableCountFormat.format(totalCount)+' '+resultLabel,
  countContext,
 ].filter(Boolean).join(' ');
 const paginationRange=(first,last,total)=>
  tableCountFormat.format(first)+'–'+tableCountFormat.format(last)+' of '+tableCountFormat.format(total)+
  (hasFilteredCount?' ('+tableCountFormat.format(totalCount)+' total)':'');
 const sorted=sortTableRows(filtered,sort);
 const safePage=pager?Math.max(1,Math.min(page,Math.ceil(sorted.length/size))):1;
 const visible=pager?sorted.slice((safePage-1)*size,safePage*size):sorted;
 const hasRows=visible.length>0;
 // An empty data set needs no search or sorting controls; a scoped or
 // filtered result still needs its recovery controls. Keep create/import
 // and other independent actions regardless of the number of rows.
 const columnRecovery=!toolbarFilters&&!hasRows?filterDefinitions.filter(definition=>filterOptions[definition.key]?.length||filters[definition.key]?.length):[];
 const canSearch=Boolean(rows.length||totalCount||needle||onSearch||externalFilters||categories.length||columnRecovery.length);
 const toolbarVisible=Boolean(showToolbar&&(canSearch||toolbarLeading||tools));
 const tableScroll=useRef(null);
 // Let the document handle vertical scrolling. A horizontally overflowing table
 // still gets its own horizontal viewport, but never a second vertical scroller.
 useLayoutEffect(()=>{
  const region=tableScroll.current,table=region?.querySelector('table');
  if(!stickyColumns||!region||!table)return;
  region.dataset.scrollContext=region.closest('.cds--modal')?'modal':'page';
  const measure=()=>region.dataset.pageSticky=String(table.getBoundingClientRect().width<=region.clientWidth+1);
  measure();
  const observer=new ResizeObserver(measure);
  observer.observe(region);observer.observe(table);
  return()=>observer.disconnect();
 },[stickyColumns,id,compactView,displayedHeaders.length,hasRows]);
 function returnToTable(){
  if(!stickyColumns)return;
  requestAnimationFrame(()=>{
   const region=tableScroll.current;
   if(!region)return;
   const top=parseFloat(getComputedStyle(region).scrollMarginBlockStart)||0;
   if(region.getBoundingClientRect().top<top)region.scrollIntoView({block:'start',behavior:'instant'});
  });
 }
 const visibleById=new Map(visible.map(row=>[row.id,row]));
 const canBulkExpand=expand&&bulkExpand&&visible.length>0;
 const visibleIds=canBulkExpand?new Set(visible.map(row=>row.id)):null;
 const expandedOnPage=visibleIds?expandedRows.filter(rowId=>visibleIds.has(rowId)):[];
 const collapsePage=expandedOnPage.length>0;
 const expandLabel=collapsePage?'Collapse all':'Expand all';
 const BulkIcon=collapsePage?ChevronUp:ChevronDown;
 function toggleVisibleExpansion(){
  setExpansion(expanded=>{
   const retained=expanded.filter(rowId=>!visibleIds.has(rowId));
   return retained.length!==expanded.length?retained:[...retained,...visibleIds];
  });
 }
 return <DataTable key={id} rows={visible} headers={displayedHeaders.map(([key,header,isSortable=key!=='action'])=>({key,header,isSortable}))} size={tableSize}>
 {({rows:rs,headers:hs,getTableProps,getHeaderProps,getRowProps,getTableContainerProps,getSelectionProps,getBatchActionProps,selectedRows,selectRow})=>{
 const batchProps=getBatchActionProps();
 const batchActive=selectable&&batchProps.shouldShowBatchActions;
 const firstSelected=visibleById.get(selectedRows[0]?.id);
 const selectedGroup=firstSelected&&selectionGroup?.(firstSelected);
 const canSelect=row=>!row.disabled&&(selectedGroup===undefined||selectionGroup(row)===selectedGroup);
 const eligible=visible.filter(canSelect);
 const mixedSelection=!!selectionGroup&&new Set(eligible.map(selectionGroup)).size>1;
 const eligibleCount=eligible.length;
 const applyFilters=next=>{
  if(selectable)batchProps.onCancel();
  setPage(1);
  (onFilterSelection??setLocalFilters)(next);
 };
 const changeSort=next=>{
  (onSort||setLocalSort)(next);
  setPage(1);
  if(selectable)batchProps.onCancel();
 };
 const allEligibleSelected=eligibleCount>0&&selectedRows.length===eligibleCount;
 const selectAllProps=getSelectionProps();
 if(selectionGroup)selectAllProps.onSelect=()=>{
  if(mixedSelection)return;
  if(allEligibleSelected)batchProps.onCancel();
  else{
   const selectedIds=new Set(selectedRows.map(row=>row.id));
   eligible.filter(row=>!selectedIds.has(row.id)).forEach(row=>selectRow(row.id));
  }
 };
 const searchTools=canSearch&&<>
 <TableToolbarSearch persistent={!compactSearch} id={id+'-search'} labelText={searchLabel} placeholder={searchPlaceholder??searchLabel} defaultValue={searchText} value={searchText} onChange={(event,value)=>{
  if(!event)return;
  if(selectable)batchProps.onCancel();
  setPage(1);
  (onSearch||setQuery)(value??event.target.value);
 }}/>
 {multiple&&sidebar.trigger}
 {single&&<ColumnFilter toolbar filter={single} options={filterOptions[single.key]} selected={filters[single.key]??[]}
  onChange={values=>applyFilters({...filters,[single.key]:values})}/>}
 {!compactView&&columnRecovery.map(filter=><ColumnFilter key={filter.key} toolbar filter={filter} options={filterOptions[filter.key]}
  selected={filters[filter.key]??[]} onChange={values=>applyFilters({...filters,[filter.key]:values})}/>)}
 </>;
 const content=<>
 <SelectionReset scope={selectionScope} selectable={selectable}
  active={batchProps.shouldShowBatchActions||selectedRows.length>0} cancel={batchProps.onCancel}/>
 <TableContainer {...getTableContainerProps()}>
 {toolbarHeader}
 {!externalFilters&&<ColumnFilterSummary catalog={catalog} definitions={multiple&&sidebar.filterOpen?[]:filterDefinitions} options={filterOptions} selected={filters} scopeLabel={filterScopeLabel} routeFilter={routeFilter}
  onChange={applyFilters} focusFallbackId={multiple?id+'-filter':id+(showToolbar&&canSearch?'-search':'-table-region')}/>}
 {toolbarVisible&&<TableToolbar size={controls} aria-label={(title||id)+' controls'}>
 {selectable&&<TableBatchActions {...batchProps} className="beacon-batch-actions">{batchActions.map(action=><TableBatchAction key={action.label} renderIcon={Checkmark}
  disabled={action.disabled||selectedRows.length<(action.minimum??1)||selectedRows.length>25}
  onClick={event=>action.review(selectedRows.map(row=>row.id),batchProps.onCancel,event.currentTarget)}>{action.label}</TableBatchAction>)}</TableBatchActions>}
 <TableToolbarContent className={catalog?"compact-table-tools catalog-table-tools":compactSearch?"compact-table-tools":undefined} inert={batchActive||undefined}>
 {typeof toolbarLeading==='function'?toolbarLeading(sorted,{closeFilters:sidebar.closeFilters}):toolbarLeading}
 {catalog&&tools?<div className="table-search-actions">{searchTools}</div>:searchTools}
 {typeof tools==='function'?tools(sorted,{closeFilters:sidebar.closeFilters}):tools}
 </TableToolbarContent></TableToolbar>}
 {toolbarDetails}
 {compactView&&compactControls&&(hasRows||columnRecovery.length>0)&&<Accordion><AccordionItem title={!hasRows?"Filter":toolbarFilters||!filterDefinitions.length?"Sort":"Sort and filter"}>
  <Stack gap={4}>
   {hasRows&&<Select id={id+'-compact-sort'} labelText="Sort by" value={sort.direction==='NONE'?'':sort.key+':'+sort.direction}
    onChange={event=>{
     const [key,direction]=event.target.value.split(':');
     changeSort(key?{key,direction}:{key:null,direction:'NONE'});
    }}>
    <SelectItem value="" text="Default order"/>
    {headers.filter(([key,,sortable])=>sortable!==false&&key!=='action').flatMap(([key,label])=>
     [['ASC','ascending'],['DESC','descending']].map(([value,name])=><SelectItem key={key+value} value={key+':'+value}
      text={label+' ('+name+')'}/>))}
   </Select>}
   {!toolbarFilters&&filterDefinitions.map(filter=><ColumnFilter key={filter.key} inline filter={filter} options={filterOptions[filter.key]}
    selected={filters[filter.key]??[]} onChange={values=>applyFilters({...filters,[filter.key]:values})}/>)}
  </Stack>
 </AccordionItem></Accordion>}
 <div ref={tableScroll} className={hasRows?(stickyColumns?"scenario-table-scroll scenario-table-sticky-columns":"scenario-table-scroll"):undefined} id={id+'-table-region'} tabIndex={hasRows?0:-1} role="region" aria-label={(title||id)+(hasRows?' table':' results')}>{hasRows?<Table {...getTableProps()} {...(catalog&&tableSize==='xl'?{isSortable:true}:{})} aria-label={title||id} data-beacon-table={id}><TableHead><TableRow>{expand&&<TableExpandHeader id={id+'-expand'} aria-label="Row expansion">
 {canBulkExpand&&<IconButton kind="ghost" size="sm" label={expandLabel} align="bottom-start" autoAlign
  aria-expanded={collapsePage} aria-controls={collapsePage?expandedOnPage.map(rowId=>id+'-row-'+rowId).join(' '):undefined}
  onClick={toggleVisibleExpansion}><BulkIcon size={16} aria-hidden="true"/></IconButton>}
 </TableExpandHeader>}{selectable&&<TableSelectAll {...selectAllProps} disabled={!eligibleCount||mixedSelection||undefined} checked={allEligibleSelected} indeterminate={selectedRows.length>0&&!allEligibleSelected} aria-label="Select eligible rows on this page"/>}{controlledSelection&&<TableSelectAll id={id+'-select-all'} name={id+'-select-all'} aria-label={controlledSelection.label} checked={controlledSelection.checked} indeterminate={controlledSelection.indeterminate} disabled={controlledSelection.disabled} onSelect={controlledSelection.toggleAll}/>}
 {hs.map(h=>{
  const {key,id:headerId,isSortable}=getHeaderProps({header:h});
  const isSortHeader=sort.key===h.key;
  const filter=!toolbarFilters&&filterDefinitions.find(definition=>definition.key===h.key);
  const control=filter?<ColumnFilter filter={filter} options={filterOptions[h.key]} selected={filters[h.key]??[]}
   onChange={values=>applyFilters({...filters,[h.key]:values})}/>:headerDecorators[h.key];
  return <TableHeader key={key} id={headerId} className={['beacon-column-'+h.key,h.header==='Open'&&'beacon-open-column',control&&'filterable-column',h.key===primaryColumn&&'primary-text-column'].filter(Boolean).join(' ')} decorator={control||undefined} isSortable={isSortable} sortDirection={sort.direction} isSortHeader={isSortHeader} onClick={()=>{
   const direction=!isSortHeader||sort.direction==='NONE'?'ASC':sort.direction==='ASC'?'DESC':'NONE';
   changeSort({key:h.key,direction});
  }}>{h.header}</TableHeader>;
 })}</TableRow></TableHead>
 <TableBody>{rs.map(row=>{
 const data=visibleById.get(row.id);
 if(!data)return null;
 const {key,...props}=getRowProps({row});
 const cells=<>{selectable&&<TableSelectRow {...getSelectionProps({row})} disabled={!canSelect(data)||undefined} aria-label={'Select '+data.selectionLabel}/>}
 {controlledSelection&&<TableSelectRow id={id+'-select-'+data.id} name={id+'-select-'+data.id} aria-label={data.selectionLabel??data.name} checked={controlledSelection.isSelected(data)} disabled={controlledSelection.isDisabled(data)} onSelect={()=>controlledSelection.toggleRow(data)}/>}
 {row.cells.map(cell=>{
  const value=batchActive&&batchActionColumns.includes(cell.info.header)&&React.isValidElement(cell.value)
   ?React.cloneElement(cell.value,{disabled:true}):cell.value;
  // Carbon TableCell always renders td, so render semantic row headers natively.
  const rowHeaderCell=cell.info.header===rowHeader;
  const Cell=rowHeaderCell?'th':TableCell;
  return <Cell key={cell.id} data-table-column={cell.info.header} className={headers.some(([key,label])=>key===cell.info.header&&label==='Open')?'beacon-open-column':undefined} scope={rowHeaderCell?'row':undefined}>{value}</Cell>;
 })}</>;
 const isExpanded=expandedRows.includes(row.id);
 const onExpand=()=>setExpansion(ids=>ids.includes(row.id)?ids.filter(value=>value!==row.id):[...ids,row.id]);
 const navigationHref=compactView?(data.compactHref??data.href):data.href;
 return expand?<Fragment key={key}><TableExpandRow {...props} expandHeader={id+'-expand'} isExpanded={isExpanded} onExpand={onExpand} className="navigable-row" onClick={event=>{if(navigationHref)followRow(event,navigationHref);else if(isRowShortcut(event))onExpand(event);}} aria-label={expandedLabel(data)} expandIconDescription={expandHint?.(isExpanded)} aria-controls={isExpanded?id+'-row-'+row.id:undefined}>{cells}</TableExpandRow>{isExpanded&&<TableExpandedRow id={id+'-row-'+row.id} colSpan={hs.length+1+Number(selectable)}>{expand(data,{batchActive})}</TableExpandedRow>}</Fragment>:<TableRow key={key} {...props} {...(controlledSelection?{isSelected:controlledSelection.isSelected(data)}:{})} className={navigationHref?'navigable-row':undefined} onClick={navigationHref?event=>followRow(event,navigationHref):undefined}>{cells}</TableRow>;
 })}</TableBody></Table>:<Stack className={'table-empty-state'+(!toolbarVisible&&!toolbarHeader&&!toolbarDetails?' table-empty-state--standalone':'')} gap={3}>
  {typeof emptyMessage==='string'?<p role="status">{emptyMessage}</p>:emptyMessage}
  {emptyAction}
 </Stack>}</div></TableContainer>
 {hasRows&&!hasPagination&&countText&&(countNote?<div className="table-count-with-note"><small className={countAssistiveOnly?"cds--assistive-text":"table-results-count"} role="status" aria-label={(title||id)+' result count'}>{countText}</small>{countNote}</div>:<small className={countAssistiveOnly?"cds--assistive-text":"table-results-count"} role="status" aria-label={(title||id)+' result count'}>{countText}</small>)}
 {hasPagination&&controlledSelection&&<div><Select id={id+'-page-size'} size={controls} inline labelText="Items per page" value={String(size)}
 onChange={event=>{const nextSize=Number(event.target.value);if(setListPosition)setListPosition(old=>({...old,page:1,size:nextSize}));else{setLocalSize(nextSize);setLocalPage(1);}}}>
 {pageSizes.map(value=><SelectItem key={value} value={String(value)} text={String(value)}/>)}</Select></div>}
 {hasPagination&&<Pagination size={controls} id={id+'-pagination'} aria-label={(title||id)+' pagination'} itemRangeText={paginationRange} pageRangeText={(_,total)=>'of '+total} page={safePage} pageSize={size} pageSizes={controlledSelection?undefined:pageSizes} totalItems={filtered.length} onChange={({page:nextPage,pageSize})=>{
  if(selectable)batchProps.onCancel();
  if(setListPosition)setListPosition(old=>({...old,page:nextPage,size:pageSize}));
  else{setLocalSize(pageSize);setLocalPage(nextPage);}
  returnToTable();
 }}/>}
 {hasPagination&&countNote&&<div className="table-count-with-note">{countNote}</div>}
 {children}</>;
 return multiple?sidebar.workspace(()=>applyFilters({}),<>{filterExtras?.({closeFilters:sidebar.closeFilters})}<TableFilterFields definitions={categories}
  options={filterOptions} selected={filters} onChange={applyFilters} onRequestClose={sidebar.closeFilters}/></>,content):content;
 }}
 </DataTable>;
}
