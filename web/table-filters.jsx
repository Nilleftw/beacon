import React from 'react';
import {Button,Column,DismissibleTag,FilterableMultiSelect,Grid,MultiSelect} from '@carbon/react';

export function FilterBar({children,active,onClear}){
 return <section aria-label="Table filters" className="table-filters">
  <Grid fullWidth className="table-filter-fields">{children}</Grid>
  {!!active.length&&<div className="active-filters" aria-label="Active filters">
   {active.map(({id,label,remove})=><DismissibleTag key={id||label} text={label} title={'Remove '+label} dismissTooltipLabel={'Remove '+label} onClose={remove}/>)}
   <Button kind="ghost" size="sm" onClick={onClear}>Clear filters</Button>
  </div>}
 </section>;
}

export function FilterField({children,lg=4}){
 return <Column sm={4} md={4} lg={lg}>{children}</Column>;
}

export function MultiValueFilter({id,label,items,selected,onChange,searchable=true}){
 const Control=searchable?FilterableMultiSelect:MultiSelect;
 return <FilterField lg={3}><Control
  id={id} titleText={label} {...(searchable?{placeholder:selected.length?'Search':'All'}:{label:selected.length?'Selected':'All'})}
  items={items} selectedItems={selected} selectionFeedback="fixed"
  onChange={({selectedItems})=>onChange(selectedItems)}
 /></FilterField>;
}
