// Canonical public advisory vendor IDs, grouped by the same workspaces as Beacon.
// A saved selection is always a concrete set: adding a vendor must not subscribe
// an existing user or recipient to it automatically.
export const advisoryVendorGroups=[
 {id:'network',label:'Network & Security',vendors:[
  ['fortinet','Fortinet'],['cisco','Cisco'],['juniper','Juniper'],['palo_alto','Palo Alto Networks'],
  ['ubiquiti','Ubiquiti'],['mikrotik','MikroTik'],['hpe','HPE Aruba'],['netgate','Netgate'],
 ]},
 {id:'servers',label:'Servers',vendors:[['microsoft','Windows Server']]},
];
export const advisoryVendorIds=advisoryVendorGroups.flatMap(group=>group.vendors.map(([id])=>id));
// Retain the original initial selection for a new external recipient. The six
// newly supported vendors must be explicitly selected, like future additions.
export const defaultRecipientVendorIds=['fortinet','cisco','microsoft'];
export const knownAdvisoryVendors=value=>advisoryVendorIds.filter(id=>Array.isArray(value)&&value.includes(id));
export function advisoryVendorLabel(values){
 const vendors=knownAdvisoryVendors(values);
 if(vendors.length===advisoryVendorIds.length)return 'All';
 return advisoryVendorGroups.flatMap(group=>group.vendors.filter(([id])=>vendors.includes(id)).map(([,label])=>label)).join(', ')||'—';
}
