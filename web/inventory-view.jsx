export const softwareFields=[['vendor','Vendor'],['product','Product'],['model','Model'],['version','Firmware']];
export const deviceColumns=[['host','Device'],['customer','Customer'],['site','Site'],...softwareFields,['external','ID']];
export const softwareValues=row=>({vendor:row.customVendor||row.vendor||'Unknown',product:row.product||'Unknown',model:row.model&&row.model!=='—'?row.model:'Unknown',version:row.version||'Unknown'});
const filterDimensions=softwareFields.filter(([id])=>id!=='model').map(([id,label])=>[id,label,true]);
export const inventoryFilterFields=[...filterDimensions,['device','Device'],['customer','Customer'],['site','Site']];
