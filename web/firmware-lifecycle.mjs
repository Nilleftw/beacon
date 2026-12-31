

const fortinetSource='https://support.fortinet.com/rss/Software.xml';
const ciscoSource='https://www.cisco.com/c/en/us/products/collateral/ios-nx-os-software/ios-xe-17/ios-xe-';
const cisco={
 '16.6':['2024-07-31','2021-07-31','https://www.cisco.com/c/en/us/products/collateral/routers/asr-1000-series-aggregation-services-routers/eos-eol-notice-c51-741918.html'],
 '17.3':['2027-03-31','2023-09-30',ciscoSource+'17-3-x-eol.html'],
 '17.9':['2027-03-31','2026-09-30',ciscoSource+'17-9-x-eol.html'],
 '17.12':['2028-03-31','2027-09-30',ciscoSource+'17-12-x-eol.html'],
 '17.15':['2029-03-31','2028-09-30',ciscoSource+'17-15-x-eol.html'],
 '17.18':['2030-03-30','2029-09-30',ciscoSource+'17-18-x-eol.html'],
};
// Cisco EOL14837, Table 1: Last Date of Support (App SW).
const ciscoAsa={
 '9.12':['2026-02-28','https://www.cisco.com/c/en/us/products/collateral/security/asa-firepower-services/adaptive-security-appliance-9-12x-eol.html'],
};
const iseSource='https://www.cisco.com/c/en/us/products/collateral/security/identity-services-engine/identity-service-engine-software-';
const iseBranches={
 '3.1':['2027-11-30','2026-11-03',iseSource+'3-1-3-2.html'],
 '3.2':['2027-11-30','2026-11-03',iseSource+'3-1-3-2.html'],
 '3.3':['2028-08-31','2027-08-12',iseSource+'3-3.pdf'],
};
const fortios72={
 extended_support:'2028-03-31',
 extended_support_source:'https://community.fortinet.com/fortigate-3/technical-tip-explanation-of-branches-to-fix-version-in-fortinet-psirt-policy-197733',
};
export function firmwareLifecycle(release, today=new Date().toISOString().slice(0,10),fortinet={}){
 const {vendor,product,branch}=release;
 const mark=(end,source,extra={})=>({state:end<today?'end_of_support':'announced',
  end_of_support:end,support_source:source,...extra});
 if(vendor==='Fortinet'){
  const end=Object.hasOwn(fortinet,product)&&Object.hasOwn(fortinet[product],branch)?fortinet[product][branch]:null;
  if(end)return mark(end,fortinetSource,product==='FortiOS'&&branch==='7.2'?fortios72:{});
 }
 // Do not infer access-point image lifecycle from the controller / IOS XE train.
 if(vendor==='Cisco'&&product==='Cisco IOS XE'&&Object.hasOwn(cisco,branch)){
  const [end,security,source]=cisco[branch];
  return mark(end,source,{security_support:security,security_support_ended:security<today});
 }
 if(vendor==='Cisco'&&product==='Cisco ISE'&&Object.hasOwn(iseBranches,branch)){
  const [end,security,source]=iseBranches[branch];
  return mark(end,source,{security_support:security,security_support_ended:security<today});
 }
 if(vendor==='Cisco'&&product==='Cisco ASA'&&Object.hasOwn(ciscoAsa,branch)){
  const [end,source]=ciscoAsa[branch];
  return mark(end,source);
 }
 return {state:'unverified'};
}

// A standard-support date alone is not final when a verified support extension
// is still possible. No per-device entitlement is known in this view.
export function confirmedSupportEnded(details,today=new Date().toISOString().slice(0,10)){
 const dated=value=>typeof value==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(value);
 return details?.state==='end_of_support'&&Boolean(details.support_source)&&dated(details.end_of_support)
  &&details.end_of_support<today&&(!details.extended_support
   ||(Boolean(details.extended_support_source)&&dated(details.extended_support)&&details.extended_support<today));
}

// Advisory details only surface confirmed support limitations, not ordinary
// future dates or absent evidence. Security-fix retirement and standard support
// expiry (including a possible extended support entitlement) remain distinct.
export function advisorySupportNotice(details,today=new Date().toISOString().slice(0,10)){
 const dated=value=>typeof value==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(value);
 const ended=value=>dated(value)&&value<today;
 if(typeof details?.support_source!=='string'||!details.support_source.startsWith('https://'))return false;
 return Boolean((details.state==='end_of_support'&&ended(details.end_of_support))||
  (details.security_support_ended===true&&ended(details.security_support))||
  details.state==='vendor_eol'||details.vendor_lifecycle==='legacy');
}

// Cisco publishes this evidence for the ASA software train, not a particular
// patch in the firmware catalogue. Never interpret another product's version.
export function asaInstalledFirmwareLifecycle({vendor,product,version},today){
 if(vendor!=='Cisco'||product!=='Cisco ASA')return null;
 const shape=/^(\d+)\.(\d+)(?:\.\d+(?:\.\d+)?|\(\d+\)\d*)?$/.exec(String(version??'').trim());
 if(!shape)return null;
 const branch=shape[1]+'.'+shape[2];
 if(!Object.hasOwn(ciscoAsa,branch))return null;
 return firmwareLifecycle({vendor,product,branch},today);
}
