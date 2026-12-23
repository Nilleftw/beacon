import {test} from 'node:test';
import assert from 'node:assert/strict';
import {moveColumn,normalizeColumns,shownColumns,visibleFilters} from './column-layout.mjs';

const keys=['host','vendor','model','firmware','action'];
const required=['host','action'];
test('legacy choices preserve the old display order and do not hide required columns',()=>{
 const layout=normalizeColumns(['firmware','model','obsolete'],keys,keys,required);
 assert.deepEqual(layout,{order:keys,visible:['host','model','firmware','action']});
});
test('reordering skips hidden and pinned columns without losing their places',()=>{
 const layout=normalizeColumns({
  order:['host','vendor','model','firmware','action'],visible:['host','model','firmware','action'],
 },keys,keys,required);
 const changed=moveColumn(layout,'firmware',-1,['action']);
 assert.deepEqual(shownColumns(keys.map(key=>[key,key]),changed).map(x=>x[0]),['host','firmware','model','action']);
 assert.equal(moveColumn(changed,'action',-1,['action']),changed);
 assert.deepEqual(visibleFilters({vendor:['Fortinet'],model:['40F']},shownColumns(keys.map(key=>[key,key]),changed)),{model:['40F']});
});
