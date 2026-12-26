import assert from 'node:assert/strict';
import {test} from 'node:test';
import {inventoryImportExport,inventoryImportFields} from './inventory-import-export.mjs';
const customer='6eeac910-4655-4877-9e09-489c74ed82be';
const asset={id:'1',tenant_id:customer,site_id:'site',hostname:'lab.example.test',vendor:'fortinet',product:'fortios',version:'v7.4.13-build2933',model:'FG-60F',model_display:'FortiGate 60F',external_id:'LAB1'};
const scope={id:customer,customer:'Synthetic lab',locations:[{site_id:'site',site:'Site',site_code:'LAB'}]};
const maps=(a=asset,c=scope)=>[new Map([[a.id,a]]),new Map([[c.id,c]])];
test('export preserves raw metadata and represents missing references explicitly',()=>{
 const plan=inventoryImportExport([{id:'1'}],...maps());
 assert.equal(plan.problem,null);assert.deepEqual(Object.keys(plan.rows[0]),inventoryImportFields);
 assert.equal(plan.rows[0].source_customer_id,customer);assert.equal(plan.rows[0].customer_code,'');
 assert.equal(plan.rows[0].model,'FG-60F');assert.equal(plan.rows[0].version,'v7.4.13-build2933');
 const coded=inventoryImportExport([{id:'1'}],...maps(asset,{...scope,cmdb_id:'actual-cmdb-id'}));
 assert.equal(coded.rows[0].customer_cmdb_id,'actual-cmdb-id');assert.equal(coded.rows[0].source_customer_id,'');
});
test('export never silently reactivates retired rows, fabricates destinations or changes formula-like values',()=>{
 for(const a of [{...asset,retired_at:'2026-01-01'},{...asset,site_id:'missing'},{...asset,model:'=unsafe'}]){
  const plan=inventoryImportExport([{id:'1'}],...maps(a));assert.ok(plan.problem);assert.deepEqual(plan.rows,[]);
 }
 assert.ok(inventoryImportExport(Array.from({length:501},()=>({id:'1'})),...maps()).problem);
});
