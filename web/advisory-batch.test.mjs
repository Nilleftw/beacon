import {test} from 'node:test';
import assert from 'node:assert/strict';
import {batchOutcome} from './advisory-batch.mjs';

test('batch result counts devices, not customer requests, with each exact outcome',()=>{
 const groups=[['saved',3],['changed',2],['rejected',1],['unknown',2],['not attempted',4]].map(([outcome,count],i)=>({
  workspace:String(i),customer:`Synthetic customer ${i}`,outcome,entries:Array(count).fill(null),
 }));
 const result=batchOutcome(groups,'Status update');
 assert.equal(result.title,'Status update confirmed for 3 of 12 devices.');
 assert.deepEqual(result.details.map(({workspace,count,status})=>[workspace,count,status]),[
  ['0',3,'Saved'],['1',2,'Changed since review; nothing saved'],['2',1,'Not permitted or invalid; nothing saved'],['3',2,'Update could not be confirmed'],['4',4,'Not attempted'],
 ]);
});
