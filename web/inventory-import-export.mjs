// A portable inventory export uses recorded values, not table display labels.
export const inventoryImportFields = [
 'customer_code','customer_cmdb_id','source_customer_id','customer_name','site_name',
 'hostname','vendor','product','version','platform','edition','model','external_id','site_code','observed_at',
];
export const inventoryImportColumns=inventoryImportFields.map(key=>[key,key]);
const formulaLike=value=>/^[\t\r\n\ufeff]/.test(value)||/^[\ufeff \t\r\n]*[=+@-]/.test(value);
const uuid=value=>/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value);

export function inventoryImportExport(matched,assets,customers){
 if(matched.length>500)return {rows:[],problem:'Filter the inventory to 500 devices or fewer for each import CSV.'};
 const rows=[];
 for(const row of matched){
  const asset=assets.get(row.id),customer=asset&&customers.get(asset.tenant_id);
  const site=customer?.locations.find(s=>s.site_id===asset.site_id);
  if(!asset||!customer||!site||!customer.customer||!site.site)return {
   rows:[],problem:'Customer or site details are unavailable. Reload the inventory before exporting.',
  };
  if(asset.retired_at||site.retired_at)return {rows:[],problem:'Filter to active devices before exporting for import. Decommissioned devices cannot be recreated as active.'};
  const code=customer.customer_code??'',cmdb=customer.cmdb_id??'';
  const source=code||cmdb?'':customer.id;
  if(source&&!uuid(source))return {rows:[],problem:'A customer reference is unavailable. Reload the inventory before exporting.'};
  const values={customer_code:code,customer_cmdb_id:cmdb,source_customer_id:source,
   customer_name:customer.customer,site_name:site.site,hostname:asset.hostname,
   vendor:asset.vendor,product:asset.product,version:asset.version,platform:asset.platform,
   edition:asset.edition,model:asset.model,external_id:asset.external_id,site_code:site.site_code,
   observed_at:asset.last_verified_at};
  const data=Object.fromEntries(inventoryImportFields.map(key=>[key,String(values[key]??'')]));
  if(Object.values(data).some(formulaLike))return {rows:[],problem:'A recorded value cannot be safely written to an import CSV. Use the visible-column export to review values.'};
  rows.push(data);
 }
 return {rows,problem:null};
}
