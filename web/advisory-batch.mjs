import {api,workspacePath} from './live-api.mjs';

// Each customer request retains its existing server authorization and atomic
// transaction. Never resend a request whose outcome is unknown.
export function customerGroups(rows){
 const groups=new Map();
 rows.forEach((row,index)=>{
  const workspace=row.f.tenant_id;
  if(!groups.has(workspace))groups.set(workspace,{workspace,customer:row.customer,entries:[]});
  groups.get(workspace).entries.push({row,index});
 });
 return [...groups.values()];
}

export async function saveCustomerBatches(path,rows,body,item){
 const groups=customerGroups(rows),results=[];
 for(const group of groups){
  try{
   const items=group.entries.map(({row,index})=>item(row,index));
   const response=await api(workspacePath(path,group.workspace),{method:'POST',json:{...body,items}});
   const expected=new Set(items.map(item=>item.asset_id));
   if(response.items?.length!==expected.size||response.items.some(item=>!expected.delete(item.asset_id))||expected.size)
    throw Error('Unexpected batch response');
   results.push({...group,outcome:'saved'});
  }catch(error){
   const outcome=error.status===409?'changed':[403,404,422].includes(error.status)?'rejected':'unknown';
   results.push({...group,outcome});
   return [...results,...groups.slice(results.length).map(next=>({...next,outcome:'not attempted'}))];
  }
 }
 return results;
}

export function batchOutcomeMessage(results,action){
 const saved=results.filter(group=>group.outcome==='saved').reduce((count,group)=>count+group.entries.length,0);
 const total=results.reduce((count,group)=>count+group.entries.length,0);
 const details=results.map(group=>{
  const count=group.entries.length,devices=count===1?'device':'devices';
  const state={saved:'saved',changed:'changed since review; nothing saved',rejected:'not permitted or invalid; nothing saved',
   unknown:'update could not be confirmed', 'not attempted':'not attempted'}[group.outcome];
  return group.customer+': '+count+' '+devices+' — '+state+'.';
 });
 return action+' confirmed for '+saved+' of '+total+' devices. '+details.join(' ')+' Close and reload the device list before retrying.';
}
