import React,{useEffect,useRef} from 'react';
import {InlineNotification,Stack,StructuredListWrapper,StructuredListHead,StructuredListBody,StructuredListRow,StructuredListCell} from '@carbon/react';
import {batchOutcome} from './advisory-batch.mjs';
import {useCompactLayout} from './data-table.jsx';

// A customer request is atomic, but the batch across customers is not.
// Keep confirmed, rejected, unknown and unattempted results separate.
export function BatchOutcome({results,action,kind="error"}){
 const {title,details}=batchOutcome(results,action);
 const ref=useRef(null),compact=useCompactLayout();
 useEffect(()=>{ref.current?.focus();},[]);
 return <section ref={ref} tabIndex={-1} data-batch-results aria-label="Batch results">
  <Stack gap={4}>
   <InlineNotification kind={kind} lowContrast hideCloseButton title={title}
    subtitle="Close and reload the device list before retrying."/>
   <StructuredListWrapper aria-label="Customer results" isCondensed isFlush>
    <StructuredListHead><StructuredListRow head>
     <StructuredListCell head>{compact?"Customer / result":"Customer"}</StructuredListCell>
     {!compact&&<StructuredListCell head>Result</StructuredListCell>}
    </StructuredListRow></StructuredListHead>
    <StructuredListBody>{details.map(group=><StructuredListRow key={group.workspace}>
     <StructuredListCell>{compact?<Stack gap={2}><strong>{group.customer}</strong><span>{group.count} {group.count===1?'device':'devices'}, {group.status}</span></Stack>:group.customer}</StructuredListCell>
     {!compact&&<StructuredListCell>{group.count} {group.count===1?'device':'devices'}, {group.status}</StructuredListCell>}
    </StructuredListRow>)}</StructuredListBody>
   </StructuredListWrapper>
  </Stack>
 </section>;
}
