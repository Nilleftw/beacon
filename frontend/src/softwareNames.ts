const vendorNames = new Map([
  ["fortinet", "Fortinet"], ["cisco", "Cisco"],
]);
const softwareNames = new Map([
  ["fortinet:fortios", "FortiOS"],
  ["fortinet:fortimanager", "FortiManager"],
  ["fortinet:fortimanager_cloud", "FortiManager Cloud"],
  ["fortinet:fortianalyzer", "FortiAnalyzer"],
  ["fortinet:fortianalyzer_cloud", "FortiAnalyzer Cloud"],
  ["fortinet:fortianalyzer_bigdata", "FortiAnalyzer BigData"],
  ["fortinet:fortiauthenticator", "FortiAuthenticator"],
  ["fortinet:fortimail", "FortiMail"],
  ["fortinet:fortipam", "FortiPAM"],
  ["fortinet:fortirecorder", "FortiRecorder"],
  ["fortinet:fortivoice", "FortiVoice"],
  ["fortinet:fortiproxy", "FortiProxy"],
  ["fortinet:forticlient", "FortiClient"],
  ["fortinet:forticlient_ems", "FortiClient EMS"],
  ["fortinet:fortiswitchos", "FortiSwitchOS"],
  ["fortinet:fortiap", "FortiAP"],
  ["fortinet:fortiap_c", "FortiAP-C"],
  ["fortinet:fortiap_s", "FortiAP-S"],
  ["fortinet:fortiap_u", "FortiAP-U"],
  ["fortinet:fortiap_w2", "FortiAP-W2"],
  ["fortinet:fortiadc", "FortiADC"],
  ["fortinet:fortiguest", "FortiGuest"],
  ["fortinet:fortiportal", "FortiPortal"],
  ["fortinet:fortideceptor", "FortiDeceptor"],
  ["fortinet:fortiextender", "FortiExtender"],
  ["fortinet:fortisandbox", "FortiSandbox"],
  ["fortinet:fortiswitch", "FortiSwitch"],
  ["fortinet:fortiswitchmanager", "FortiSwitchManager"],
  ["fortinet:fortiweb", "FortiWeb"],
  ["cisco:ios", "IOS"],
  ["cisco:ios_xe", "IOS XE"],
  ["cisco:asa", "Cisco ASA"],
  ["cisco:ftd", "Cisco FTD"],
  ["cisco:meraki_mx", "Meraki MX"],
  ["cisco:meraki_z", "Meraki Z"],
  ["cisco:meraki_mr", "Meraki MR"],
  ["cisco:meraki_ms", "Meraki MS"],
]);

export function vendorName(vendor: string): string {
  return vendorNames.get(vendor) ?? vendor;
}

export function softwareName(vendor: string, product: string): string {
  return softwareNames.get(`${vendor}:${product}`) ?? product;
}

export function hasSoftwareName(vendor: string, product: string): boolean {
  return softwareNames.has(`${vendor}:${product}`);
}
