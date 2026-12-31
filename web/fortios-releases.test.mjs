import test from 'node:test';
import {firmwareReleases as examples} from './lab-firmware.mjs';
import assert from 'node:assert/strict';
import {firmwareReleases,installedFirmware,versionsForProduct,catalogRelease,deviceFirmwareVersions,firmwareLabel,advisoryFirmwareLabel,loadFortios,recordedFirmwareBranch,recordedFirmwareIdentity,recordedFirmwareOptions,loadVendorCatalogs,panCompatibility} from './firmware-releases.mjs';

test('model, product, build and raw observations remain distinct across refreshes',()=>{
 assert.deepEqual(firmwareReleases,[]);
 const row={version:'7.4.13',build:'2933',models:['FG-60F'],kind:'standard'};
 const snapshot=[row,{...row,build:'0071',kind:'special',models:['FG-60F','FG-60F-POE']}];
 const options=model=>deviceFirmwareVersions('Fortinet','FortiOS',model);
 const label=value=>firmwareLabel('Fortinet','FortiOS',value,'FG-60F');
 for(let i=0;i<2;i++){
  loadFortios(snapshot);
  assert.equal(firmwareReleases.length,2);
  assert.deepEqual(options('FortiGate 60F'),['v7.4.13-build2933','v7.4.13-build0071']);
  assert.deepEqual(options('60F-POE'),['v7.4.13-build0071']);
  for(const unknown of [null,'FG-60','FG-60F-DSL','FGR-60F'])assert.deepEqual(options(unknown),[]);
  assert.deepEqual(deviceFirmwareVersions('Cisco','FortiOS','FG-60F'),[]);
  assert.deepEqual(deviceFirmwareVersions('Fortinet','FortiManager','FG-60F'),[]);
  assert.equal(catalogRelease('Fortinet','FortiOS','7.4.13','FG-60F'),null);
  assert.equal(catalogRelease('Fortinet','FortiOS','v7.4.13-build2933','FG-60F-POE'),null);
  assert.equal(label('v7.4.13-build0000'),'7.4.13 build 0000');
  assert.equal(label('7.4.13'),'7.4.13');
  assert.deepEqual(recordedFirmwareOptions('v7.4.13.M-build2933',options('60F'),label),
   ['v7.4.13.M-build2933','v7.4.13-build0071']);
 }
});

test('lab examples preserve installed labels and lifecycle scope without seeding live choices',()=>{
 const models={ap231f:'FAP-231F',switch248e:'FS-248E-FPOE',catalyst9200l:'C9200L-24T-4G',
  catalyst9120:'C9120AXI-E',asr1001x:'ASR1001-X'};
 assert.equal(examples.length,32);
 assert.equal(examples.filter(row=>row.inventoryOnly).length,6);
 for(const {vendor,product,version,scope,branch} of examples){
  const model=models[scope];
  assert.deepEqual(installedFirmware(vendor,product,version,model),{vendor,product,version,branch});
  assert.equal(catalogRelease(vendor,product,version,model),null);
  assert.deepEqual(versionsForProduct(vendor,product,model),[]);
  if(scope)assert.equal(installedFirmware(vendor,product,version,'other'),null);
 }
 const image='asr1001x-universalk9.16.06.04.SPA.bin';
 assert.equal(firmwareLabel('Cisco','ios_xe',image,'ASR1001-X'),'16.6.4');
 assert.equal(firmwareLabel('Cisco','ios_xe',image,'other'),'Unrecognized');
 assert.equal(firmwareLabel('Cisco','ios_xe','17.03.04','C9200L-24T-4G'),'17.3.4');
 assert.equal(installedFirmware('Fortinet','FortiClient EMS','7.4.2'),null);
 assert.equal(installedFirmware('Fortinet','FortiManager','7.4.9.2776').version,'7.4.9');
 assert.equal(installedFirmware('Fortinet','FortiManager','7.4.9.2776.123'),null);
 loadFortios([]);
 assert.deepEqual(firmwareReleases,[]);
});

test('additional catalogs scope picker choices without making family-only evidence a model match',async()=>{
 const {loadProductReleases}=await import('./firmware-releases.mjs');
 loadProductReleases([
  {product:'FortiAnalyzer',version:'7.2.4',build:'1460',models:['FAZ-300F'],kind:'standard'},
  {product:'FortiAnalyzer',version:'7.2.4',build:'6042',models:['FAZ-810G'],kind:'special'},
  {product:'FortiClient EMS',version:'7.4.8',build:'2245',models:[],kind:'family'},
 ]);
 assert.equal(firmwareReleases.length,3);
 assert.deepEqual(versionsForProduct('Fortinet','FortiAnalyzer','FortiAnalyzer 300F'),['v7.2.4-build1460']);
 assert.deepEqual(versionsForProduct('Fortinet','FortiAnalyzer','FAZ-810G'),['v7.2.4-build6042']);
 assert.deepEqual(versionsForProduct('Fortinet','FortiAnalyzer','FAZ-999G'),[]);
 assert.deepEqual(versionsForProduct('Fortinet','FortiClient EMS','VM'),[]);
 assert.equal(firmwareLabel('Fortinet','FortiClient EMS','v7.4.8-build2245'),'7.4.8 build 2245');
 loadProductReleases([]);
});

test('Cisco ASA choices respect exact chassis and do not mix software families',async()=>{
 const {loadProductReleases}=await import('./firmware-releases.mjs');
 loadProductReleases([
  {vendor:'Cisco',product:'Cisco ASA',version:'9.16.4.103',build:'',models:['ASA5506-X'],kind:'standard'},
 ]);
 assert.deepEqual(versionsForProduct('Cisco','Cisco ASA','5506-X'),['9.16.4.103']);
 assert.deepEqual(versionsForProduct('Cisco','Cisco FTD','5506-X'),[]);
 assert.deepEqual(versionsForProduct('Cisco','Cisco ASA','ASA5505'),[]);
 assert.equal(catalogRelease('Cisco','Cisco ASA','9.16(4)103','ASA 5506-X').version,'9.16.4.103');
 assert.equal(firmwareLabel('Cisco','Cisco ASA','9.16(4)103','ASA 5506-X'),'9.16.4.103');
 assert.equal(firmwareLabel('Cisco','Cisco ASA','9.12(4)67','unlisted model'),'9.12.4.67');
 assert.equal(firmwareLabel('Cisco','Cisco ASA','9.12(4)67',null),'9.12.4.67');
 loadProductReleases([]);
});

test('FTD catalog builds remain reference data and never change recorded assessment input',async()=>{
 const {loadProductReleases}=await import('./firmware-releases.mjs');
 loadProductReleases([
  {vendor:'Cisco',product:'Cisco FTD',version:'7.6.10',build:'30',models:['FPR1010'],kind:'standard',
   published_at:'2026-03-01'},
 ]);
 assert.equal(firmwareReleases[0].build,'30');
 assert.equal(firmwareReleases[0].published_at,'2026-03-01');
 assert.deepEqual(versionsForProduct('Cisco','Cisco FTD','FPR-1010'),[]);
 assert.equal(catalogRelease('Cisco','Cisco FTD','7.6.10','FPR-1010'),null);
 loadProductReleases([]);
});

test('recorded branch evidence does not require the exact build to exist in the catalog',()=>{
 assert.equal(recordedFirmwareBranch('cisco','asa','9.16(4)103'),'9.16');
 assert.equal(recordedFirmwareBranch('Cisco','Cisco ASA','9.20.4.11'),'9.20');
 assert.equal(recordedFirmwareBranch('Cisco','Cisco FTD','7.6.10.30'),'7.6');
 assert.equal(recordedFirmwareBranch('Cisco','Cisco FTD','9.16(4)103'),null);
 assert.equal(recordedFirmwareBranch('Cisco','Cisco ASA','9.16 unknown'),null);
 assert.equal(recordedFirmwareBranch('Fortinet','FortiOS','v7.4.99-build0000'),'7.4');
 assert.equal(recordedFirmwareBranch('Fortinet','FortiManager','7.6.8'),'7.6');
 assert.equal(recordedFirmwareBranch('Fortinet','Cisco ASA','9.16.4.103'),null);
 assert.equal(recordedFirmwareBranch('Fortinet','FortiOS','unknown'),null);
});


test('inventory identity preserves significant build digits and special tags',()=>{
 assert.deepEqual(recordedFirmwareIdentity('Cisco','Cisco ASA','9.16(4)103'),
  recordedFirmwareIdentity('Cisco','Cisco ASA','9.16.4.103'));
 assert.notDeepEqual(recordedFirmwareIdentity('Cisco','Cisco ASA','9.16(4)103'),
  recordedFirmwareIdentity('Cisco','Cisco ASA','9.16.4'));
 assert.deepEqual(recordedFirmwareIdentity('Fortinet','FortiOS','v7.4.13-build0071'),
  {version:'7.4.13',build:'0071',branch:'7.4'});
 assert.notDeepEqual(recordedFirmwareIdentity('Fortinet','FortiOS','v7.4.13.M-build0071'),
  recordedFirmwareIdentity('Fortinet','FortiOS','v7.4.13-build0071'));
 assert.deepEqual(recordedFirmwareIdentity('Cisco','Cisco ASA','unknown'),{version:'Unknown',branch:'Unknown'});
});

test('FortiSwitch and AP catalog aliases, exact builds and special SKU boundaries',async()=>{
 const {loadProductReleases}=await import('./firmware-releases.mjs');
 const source='https://example.invalid/synthetic';
 loadProductReleases([
  {product:'FortiSwitchOS',version:'7.4.99',build:'0007',models:['FS-199F-POE'],kind:'standard',source},
  {product:'FortiAP',version:'7.4.99',build:'0007',models:['FAP-999F'],kind:'standard',source},
  {product:'FortiAP',version:'7.4.99',build:'0079',models:['FAP-998F'],kind:'special',source},
  {product:'FortiAP-W2',version:'7.4.99',build:'0007',models:['FAP-997E'],kind:'standard',source},
  {product:'Cisco ISE',version:'3.4 patch 7',build:'',models:[],kind:'family',source},
 ]);
 assert.deepEqual(versionsForProduct('Fortinet','FortiSwitch','FortiSwitch 199F-POE'),['v7.4.99-build0007']);
 assert.equal(catalogRelease('Fortinet','FortiSwitchOS','7.4.99.0007','FS-199F-POE').build,'0007');
 assert.equal(catalogRelease('Fortinet','FortiSwitchOS','7.4.99','FS-199F-POE'),null);
 assert.deepEqual(versionsForProduct('Fortinet','FortiAP','FAP-998F'),['v7.4.99-build0079']);
 assert.equal(catalogRelease('Fortinet','FortiAP','7.4.99.0007','FAP-998F'),null);
 assert.equal(catalogRelease('Fortinet','FortiAP','7.4.99.0007','FAP-997E'),null);
 assert.deepEqual(versionsForProduct('Fortinet','FortiAP-W2','FAP-997E'),['v7.4.99-build0007']);
 assert.deepEqual(versionsForProduct('Cisco','Cisco ISE','SNS-9999'),[]);
 assert.equal(recordedFirmwareBranch('Cisco','Cisco ISE','3.4 patch 7'),'3.4');
 loadProductReleases([]);
});

test('ISE patch observations preserve their recorded spelling',()=>{
 for(const raw of ['3.3 P2','3.3 Patch 3','3.3P4','3.3'])
  assert.equal(firmwareLabel('Cisco','ise',raw,null),raw);
 assert.equal(firmwareLabel('Cisco','ios_xe','3.3 P2',null),'Unrecognized');
 assert.equal(firmwareLabel('Cisco','Cisco Identity Services Engine Software','3.3 P2 hotfix',null),'3.3 P2 hotfix');
 for(const raw of ['3.3 P3','3.3 Patch 3','3.3P3','3.3.0 p3','3.3.0 Patch 3']){
  assert.deepEqual(recordedFirmwareIdentity('Cisco','Cisco ISE',raw),{version:'3.3 patch 3',branch:'3.3'});
 }
 assert.deepEqual(recordedFirmwareIdentity('Cisco','Cisco ISE','3.3.0.430'),{version:'3.3.0.430',branch:'3.3'});
 assert.equal(firmwareLabel('Cisco','ise','3.3.0 p3',null),'3.3.0 p3');
 assert.equal(recordedFirmwareBranch('Cisco','Cisco ISE','3.3 P03'),null);
 assert.equal(recordedFirmwareBranch('Cisco','Cisco ISE','3.3.1 p3'),null);
 assert.equal(recordedFirmwareBranch('Cisco','Cisco ISE','3.3.0.430 p3'),null);
 assert.equal(recordedFirmwareBranch('Cisco','Cisco ISE','3.3 P3 hotfix'),null);
});


test('advisory labels omit only catalog-verified ordinary Fortinet builds',()=>{
 const row={version:'7.4.13',build:'2933',models:['FG-60F'],kind:'standard'};
 loadFortios([row,{...row,build:'0071',kind:'special'}]);
 const label=(value,model='FG-60F')=>advisoryFirmwareLabel('Fortinet','FortiOS',value,model);
 assert.equal(label('v7.4.13-build2933'),'7.4.13');
 assert.equal(label('v7.4.13-build0071'),'7.4.13 build 0071');
 assert.equal(label('v7.4.13-build0000'),'7.4.13 build 0000');
 assert.equal(label('v7.4.13-build2933','FG-90G'),'7.4.13 build 2933');
 assert.equal(label('v7.4.13.M-build2933'),'7.4.13');
 assert.equal(label('v7.4.13.F-build2933'),'7.4.13');
 assert.equal(label('v7.4.13M-build2933'),'7.4.13');
 assert.equal(label('v7.4.13.M-build0071'),'v7.4.13.M-build0071');
 assert.equal(label('v7.4.13.F-build0000'),'v7.4.13.F-build0000');
 assert.equal(label('v7.4.13.M-build2933','FG-90G'),'v7.4.13.M-build2933');
 assert.equal(label('v7.4.13.M-build2933-261225'),'v7.4.13.M-build2933-261225');
 assert.equal(label('v7.4.13.X-build2933'),'v7.4.13.X-build2933');
 assert.equal(label('v7.4.13-build2933-261225'),'v7.4.13-build2933-261225');
 assert.equal(label('7.4.13-rc1'),'7.4.13-rc1');
 assert.equal(advisoryFirmwareLabel('Cisco','Cisco ASA','9.16(4)103','ASA 5506-X'),'9.16.4.103');
 assert.equal(advisoryFirmwareLabel('Microsoft','Windows Server 2022','20348.6016'),'20348.6016');
});
test('PAN-OS preserves recorded hotfix',()=>assert.equal(firmwareLabel('palo_alto','pan-os','10.2.7-h40',null),'10.2.7-h40'));
test('PAN-OS picker requires a known model and documented release',()=>{
 const choices=model=>versionsForProduct('Palo Alto Networks','PAN-OS',model);
 assert.deepEqual(choices('PA-220'),[]);
 loadVendorCatalogs([{vendor:'palo_alto',payload:{models:[
  {name:'PA-220',trains:{'10.1':null,'10.2':null}},
  {name:'PA-501',trains:{'12.1':'12.1.4-h2'}}
 ],releases:[{version:'10.2.7',models:['PA-220']},{version:'10.2.7-h42',models:['PA-220']},
 {version:'12.1.4-h1',models:[]},{version:'12.1.4-h2',models:['PA-501']}]}}]);
 assert.deepEqual(choices('PA-220'),['10.2.7-h42','10.2.7']);
 assert.deepEqual(choices('PA-501'),['12.1.4-h2']);
 assert.equal(panCompatibility('PA-220','11.1.4'),false);
 assert.equal(panCompatibility('PA-501','12.1.4-h1'),false);
 assert.equal(panCompatibility('PA-501','12.1.4-h2'),true);
 assert.equal(catalogRelease('Palo Alto Networks','PAN-OS','10.2.7-h42','PA-220')?.version,'10.2.7-h42');
 for(const model of [null,'','PA-220Z','unknown'])assert.deepEqual(choices(model),[]);
 loadVendorCatalogs([]);
});

test('public network release choices have exact vendor, product and model scope',()=>{
 loadVendorCatalogs([
  {vendor:'ubiquiti',payload:{product_aliases:{'udm-pro':'unifi os'},model_aliases:{'udm-pro':'UDM-Pro'},models:[{name:'UDM-Pro',product:'UniFi OS'},{name:'U6-Pro',product:'UniFi Access Points'}],releases:[
   {product:'UniFi OS',version:'6.0.19',kind:'vendor-download-list',models:['UDM-Pro']},
   {product:'UniFi Access Points',version:'8.8.16',kind:'vendor-download-list',models:['U6-Pro']},
   {product:'UniFi Network Application',version:'10.6.111',kind:'vendor-download-list',models:[],software_only:true}
  ]}},
  {vendor:'juniper',payload:{models:[{name:'SRX300',product:'Junos OS'},{name:'SRX220',product:'Junos OS'}],releases:[
   {product:'Junos OS',version:'26.2R1',kind:'feature-explorer',models:['SRX300']},
   {product:'Junos OS',version:'12.3R1',kind:'feature-explorer',models:['SRX220']},
   {product:'Junos OS Evolved',version:'26.2R1-EVO',kind:'feature-explorer',models:['ACX7020']}
  ]}}
 ]);
 assert.deepEqual(versionsForProduct('Ubiquiti','unifi os','udm-pro'),['6.0.19']);
 assert.deepEqual(versionsForProduct('Ubiquiti','UDM-Pro',null),['6.0.19']);
 assert.deepEqual(versionsForProduct('Ubiquiti','UDM-Pro','UDM-SE'),[]);
 assert.deepEqual(versionsForProduct('Ubiquiti','unifi os','U6-Pro'),[]);
 assert.deepEqual(versionsForProduct('Ubiquiti','unifi network application',null),['10.6.111']);
 assert.deepEqual(versionsForProduct('Juniper','junos os','SRX220'),['12.3R1']);
 assert.deepEqual(versionsForProduct('Juniper','junos os','ACX7020'),[]);
 assert.deepEqual(versionsForProduct('Juniper','junos os evolved','ACX7020'),['26.2R1-EVO']);
 assert.equal(firmwareLabel('juniper','junos os','23.4R2-S8.13','SRX300'),'23.4R2-S8.13');
 assert.equal(catalogRelease('Juniper','junos os','26.2R1','SRX220'),null);
 assert.equal(catalogRelease('Juniper','junos os','26.2R1','SRX300').version,'26.2R1');
 assert.equal(recordedFirmwareBranch('Juniper','junos os','23.4R2-S8.13'),'23.4');
 loadVendorCatalogs([]);
});

test('IOS XE choices preserve exact model, platform, release and source identity',async()=>{
 const {loadProductReleases,catalogModelsForProduct}=await import('./firmware-releases.mjs');
 const source='https://example.invalid/synthetic-platform';
 const row={vendor:'Cisco',product:'Cisco IOS XE',version:'17.15.7',build:'',kind:'standard',source};
 loadProductReleases([
  {...row,platform:'Catalyst 9200',models:['C9200L-24P-4G']},
  {...row,platform:'Catalyst 9300',models:['C9300-24P-A']},
  {...row,platform:'Catalyst 9800',models:['C9800-40-K9']},
  {...row,platform:'Catalyst 9200',version:'17.18.6',models:['C9200L-24P-4G']},
  {...row,platform:'Catalyst 9800',version:'17.18.2',models:['CW9800L','C9800-40-K9']},
  {...row,platform:'Catalyst 9500',models:['C9500-24Q','C9500-24Q-A']},
  {...row,platform:'Catalyst 9500',version:'17.15.6',models:['C9500-24Q','C9500-24Q-A']},
  {...row,platform:'Catalyst 9500',version:'17.18.6',models:['C9500-24Q']},
  {...row,platform:'Catalyst 9500',version:'17.12.6',models:['C9500-24Q']},
  {...row,platform:'Unreviewed platform',models:['UNKNOWN']},
 ]);
 assert.equal(firmwareReleases.filter(r=>r.product==='Cisco IOS XE').length,8);
 assert.equal(new Set(firmwareReleases.filter(r=>r.version==='17.15.7').map(r=>r.scope)).size,4);
 assert.deepEqual(versionsForProduct('Cisco','ios_xe','C9200L-24P-4G'),['17.18.6','17.15.7']);
 assert.deepEqual(versionsForProduct('Cisco','Cisco IOS XE','CW9800L'),['17.18.2']);
 assert.deepEqual(versionsForProduct('Cisco','Cisco IOS XE','C9500-24Q'),['17.18.6','17.15.7','17.15.6']);
 assert.equal(catalogRelease('Cisco','ios_xe','17.18.6','C9500-24Q').platform,'Catalyst 9500');
 assert.equal(catalogRelease('Cisco','ios_xe','17.12.6','C9500-24Q'),null);
 assert.equal(catalogRelease('Cisco','ios_xe','17.18.6','C9500-24Q-A'),null);
 assert.equal(catalogRelease('Cisco','ios_xe','17.15.6','C9500-24Q-A').platform,'Catalyst 9500');
 assert.deepEqual(versionsForProduct('Cisco','Cisco IOS XE','C9500-24Q-2Q-A'),[]);
 for(const model of [null,'C9200L','C9200L-24P-4X','C9120AXI-E','ASR1001-X'])
  assert.deepEqual(versionsForProduct('Cisco','Cisco IOS XE',model),[]);
 assert.deepEqual(versionsForProduct('Fortinet','Cisco IOS XE','C9200L-24P-4G'),[]);
 assert.deepEqual(versionsForProduct('Cisco','Cisco IOS','C9200L-24P-4G'),[]);
 assert.equal(catalogRelease('Cisco','ios_xe','17.15.07','c9200l-24p-4g').platform,'Catalyst 9200');
 assert.equal(catalogRelease('Cisco','ios_xe','17.15.7','C9300-24P-A').source,source);
 assert.equal(catalogRelease('Cisco','ios_xe','17.15.7','CW9800L'),null);
 assert.equal(catalogRelease('Cisco','ios_xe','cat9k_lite_iosxe.17.15.07.SPA.bin','C9200L-24P-4G'),null);
 assert.deepEqual(recordedFirmwareIdentity('Cisco','ios_xe','17.15.04D'),{version:'17.15.4d',branch:'17.15'});
 assert.deepEqual(catalogModelsForProduct('Cisco','Cisco IOS XE'),['C9200L-24P-4G','C9300-24P-A','C9500-24Q','C9500-24Q-A','C9800-40-K9','CW9800L']);
 assert.deepEqual(catalogModelsForProduct('Cisco','Cisco IOS'),[]);
 loadProductReleases([]);
 assert.deepEqual(versionsForProduct('Cisco','ios_xe','C9200L-24P-4G'),[]);
});

test('RouterOS and pfSense release-only metadata supplies observations, never model compatibility',async()=>{
 const {deviceFirmwareVersions,recordedFirmwareIdentity,catalogSoftwareLifecycle,catalogModelsForProduct}=await import('./firmware-releases.mjs');
 loadVendorCatalogs([
  {vendor:'mikrotik',payload:{models:[{name:'RB750Gr3',product:'RouterOS'}],releases:[{product:'RouterOS',version:'7.24.2',models:[],kind:'release-notes'}]}},
  {vendor:'netgate',payload:{models:[{name:'Netgate 1100',product:'pfSense Plus'},{name:'Netgate 8300',product:'pfSense Plus'}],releases:[{product:'pfSense CE',version:'2.8.1',models:[],kind:'release-notes'},{product:'pfSense Plus',version:'26.03',models:[],kind:'release-notes'}]}},
 ]);
 assert.deepEqual(deviceFirmwareVersions('MikroTik','RouterOS','RB750Gr3'),['7.24.2']);
 assert.deepEqual(deviceFirmwareVersions('Netgate','pfSense CE',null),['2.8.1']);
 assert.deepEqual(deviceFirmwareVersions('Netgate','pfSense Plus','synthetic'),['26.03']);
 assert.deepEqual(catalogModelsForProduct('Netgate','pfSense Plus'),['Netgate 1100','Netgate 8300']);
 assert.deepEqual(catalogModelsForProduct('Netgate','pfSense CE'),[]);
 assert.equal(catalogRelease('Netgate','pfSense Plus','26.03','Netgate 1100'),null);
 assert.deepEqual(versionsForProduct('Netgate','pfSense Plus','Netgate 1100'),[]);
 const timeline={scope:'general',product:'Junos OS',branch:'22.4',source:'https://example.test/vendor-lifecycle',general_end_of_support:'2027-01-01'};
 loadVendorCatalogs([{vendor:'juniper',payload:{software_lifecycle:[timeline]}}]);
 assert.deepEqual(catalogSoftwareLifecycle('Juniper','Junos OS','22.4'),{...timeline,vendor:'Juniper'});
 assert.equal(catalogSoftwareLifecycle('Juniper','Junos OS Evolved','22.4'),null);
 assert.equal(catalogSoftwareLifecycle('Juniper','Junos OS','22.3'),null);
 loadVendorCatalogs([{vendor:'juniper',payload:{software_lifecycle:[timeline,{...timeline,general_end_of_support:'2028-01-01'}]}}]);
 assert.equal(catalogSoftwareLifecycle('Juniper','Junos OS','22.4'),null);
 assert.deepEqual(versionsForProduct('MikroTik','RouterOS','RB750Gr3'),[]);
 assert.equal(catalogRelease('Netgate','pfSense CE','2.8.1','synthetic'),null);
 assert.deepEqual(recordedFirmwareIdentity('HPE Aruba','AOS-CX','FL.10.13.1000'),{version:'FL.10.13.1000',branch:'10.13'});
 assert.deepEqual(recordedFirmwareIdentity('HPE Aruba','AOS-Switch (AOS-S)','WC.16.11.0031'),{version:'WC.16.11.0031',branch:'16.11'});
 assert.deepEqual(recordedFirmwareIdentity('HPE Aruba','aos-s','16.11.0032'),{version:'16.11.0032',branch:'16.11'});
 assert.deepEqual(recordedFirmwareIdentity('HPE Aruba','AOS-CX','WC.16.11.0031'),{version:'Unknown',branch:'Unknown'});
 assert.deepEqual(recordedFirmwareIdentity('HPE Aruba','aos-s','WC.16.10.0031'),{version:'Unknown',branch:'Unknown'});
 assert.deepEqual(recordedFirmwareIdentity('HPE Aruba','aos-s','10.13.1000'),{version:'Unknown',branch:'Unknown'});
 assert.deepEqual(recordedFirmwareIdentity('MikroTik','RouterOS','7.24rc1'),{version:'Unknown',branch:'Unknown'});
 });


test('FortiMail, FortiWeb and FortiProxy catalog choices use only exact product/model/build evidence',async()=>{
 const {loadProductReleases,catalogModelsForProduct}=await import('./firmware-releases.mjs');
 const source='https://example.invalid/synthetic-fortinet-release-notes';
 loadProductReleases([
  {product:'FortiMail',version:'7.6.3',build:'792',models:['FML-900F'],kind:'standard',source},
  {product:'FortiMail',version:'7.6.4',build:'818',models:['FML-900F','FML-900G'],kind:'standard',source},
  {product:'FortiProxy',version:'7.6.7',build:'1663',models:['FPX-400G'],kind:'standard',source},
  {product:'FortiWeb',version:'8.0.8',build:'0140',models:['FWB-400F'],kind:'standard',source},
 ]);
 assert.deepEqual(catalogModelsForProduct('Fortinet','FortiMail'),['FML-900F','FML-900G']);
 assert.deepEqual(catalogModelsForProduct('Fortinet','FortiProxy'),['FPX-400G']);
 assert.deepEqual(catalogModelsForProduct('Fortinet','FortiWeb'),['FWB-400F']);
 assert.deepEqual(catalogModelsForProduct('Fortinet','FortiMail Cloud'),[]);
 assert.deepEqual(catalogModelsForProduct('Cisco','FortiMail'),[]);
 assert.deepEqual(versionsForProduct('Fortinet','FortiMail','FortiMail 900G'),['v7.6.4-build818']);
 assert.deepEqual(versionsForProduct('Fortinet','FortiMail','FML-900F'),['v7.6.4-build818','v7.6.3-build792']);
 assert.equal(catalogRelease('Fortinet','FortiMail','7.6.3-build792','900G'),null);
 assert.deepEqual(versionsForProduct('Fortinet','FortiProxy','FWB-400F'),[]);
 assert.deepEqual(versionsForProduct('Fortinet','FortiWeb','FortiWeb 400F'),['v8.0.8-build0140']);
 assert.deepEqual(versionsForProduct('Fortinet','FortiMail Cloud','FML-900G'),[]);
 assert.equal(firmwareLabel('Fortinet','FortiMail','v7.6.4-build818'),'7.6.4 build 818');
 loadProductReleases([]);
 assert.deepEqual(catalogModelsForProduct('Fortinet','FortiMail'),[]);
});

test('reviewed Ubiquiti product catalogs preserve hotfix and model boundaries',()=>{
 loadVendorCatalogs([{vendor:'ubiquiti',payload:{product_aliases:{'edgemax edgerouter':'edgerouter'},models:[
  {name:'ER-X',product:'EdgeRouter'},{name:'ER-10X',product:'EdgeRouter'},{name:'UVC-G4-PRO',product:'UniFi Protect Cameras'}
 ],releases:[
  {product:'EdgeRouter',version:'2.0.9-hotfix.7',kind:'vendor-download-list',models:['ER-X','ER-10X']},
  {product:'EdgeRouter',version:'1.10.11',kind:'vendor-download-list',models:['ER-X']},
  {product:'UniFi Protect Cameras',version:'4.30.0',kind:'vendor-download-list',models:['UVC-G4-PRO']}
 ]}}]);
 assert.deepEqual(versionsForProduct('Ubiquiti','EdgeRouter','ER-10X'),['2.0.9-hotfix.7']);
 assert.deepEqual(versionsForProduct('Ubiquiti','EdgeRouter','ER-X'),['2.0.9-hotfix.7','1.10.11']);
 assert.deepEqual(versionsForProduct('Ubiquiti','EdgeRouter','ER-4'),[]);
 assert.deepEqual(versionsForProduct('Ubiquiti','UniFi Protect Cameras','ER-X'),[]);
 assert.deepEqual(versionsForProduct('Ubiquiti','UniFi Protect Application',null),[]);
 assert.equal(catalogRelease('Ubiquiti','EdgeRouter','v2.0.9-hotfix.7','ER-X')?.version,'2.0.9-hotfix.7');
 assert.equal(catalogRelease('Ubiquiti','EdgeRouter','1.10.11','ER-10X'),null);
 assert.equal(catalogRelease('Ubiquiti','UniFi Protect Cameras','v4.30.0','UVC-G4-PRO')?.version,'4.30.0');
 assert.deepEqual(recordedFirmwareIdentity('Ubiquiti','EdgeRouter','v2.0.9-hotfix.7'),{version:'2.0.9-hotfix.7',branch:'2.0'});
 assert.deepEqual(recordedFirmwareIdentity('Ubiquiti','EdgeRouter','2.0.9-beta'),{version:'Unknown',branch:'Unknown'});
 assert.equal(firmwareLabel('Ubiquiti','EdgeRouter','v2.0.9-hotfix.7','ER-X'),'2.0.9-hotfix.7');
 loadVendorCatalogs([]);
});


test('FortiADC, FortiPAM and FortiDeceptor choices preserve exact SKU and build boundaries',async()=>{
 const {loadProductReleases,catalogModelsForProduct}=await import('./firmware-releases.mjs');
 const source='https://example.invalid/synthetic-fortinet-release-notes';
 loadProductReleases([
  {product:'FortiADC',version:'8.0.4',build:'0136',models:['FAD-100F'],kind:'standard',source},
  {product:'FortiPAM',version:'7.0.1',build:'0034',models:['FPA-400G','FPA-1000G','FPA-1100G','FPA-3000G'],kind:'standard',source},
  {product:'FortiDeceptor',version:'6.3.1',build:'0516',models:['FDC-100G','FDC-1000G','FDR-100G'],kind:'standard',source},
 ]);
 assert.deepEqual(catalogModelsForProduct('Fortinet','FortiADC'),['FAD-100F']);
 assert.deepEqual(versionsForProduct('Fortinet','FortiADC','FAD-100F'),['v8.0.4-build0136']);
 assert.deepEqual(catalogModelsForProduct('Fortinet','FortiPAM'),['FPA-400G','FPA-1000G','FPA-1100G','FPA-3000G']);
 assert.deepEqual(versionsForProduct('Fortinet','FortiPAM','FPA-100G'),[]);
 assert.deepEqual(versionsForProduct('Fortinet','FortiPAM','FPA-400G'),['v7.0.1-build0034']);
 assert.deepEqual(catalogModelsForProduct('Fortinet','FortiDeceptor'),['FDC-100G','FDC-1000G','FDR-100G']);
 assert.deepEqual(versionsForProduct('Fortinet','FortiDeceptor','FDR-100G'),['v6.3.1-build0516']);
 assert.deepEqual(versionsForProduct('Fortinet','FortiDeceptor','FDR-1000G'),[]);
 for(const name of ['100G','FortiDeceptor 100G','FDR_100G'])assert.deepEqual(versionsForProduct('Fortinet','FortiDeceptor',name),[]);
 assert.equal(catalogRelease('Fortinet','FortiDeceptor','V6.3.1-build0516','FDR-100G'),null);
 assert.equal(catalogRelease('Fortinet','FortiDeceptor','v6.3.1.F-build0516','FDR-100G'),null);
 assert.equal(catalogRelease('Fortinet','FortiPAM','7.0.1-build34','FPA-400G'),null);
 assert.deepEqual(versionsForProduct('Fortinet','FortiADC','FPA-400G'),[]);
 loadProductReleases([]);
});


test('classic Cisco IOS exact releases and PIDs stay distinct from IOS XE',async()=>{
 const {loadProductReleases,catalogModelsForProduct}=await import('./firmware-releases.mjs');
 const row={vendor:'Cisco',product:'Cisco IOS',version:'15.2(7)E14',build:'',kind:'standard',
  platform:'Catalyst 2960-X',source:'https://example.invalid/synthetic-source',models:['WS-C2960X-24TS-L']};
 loadProductReleases([row,{...row,version:'15.2(7)E0a'},
  {...row,platform:'Catalyst 2960-XR',models:['WS-C2960XR-24TD-I']},
  {...row,version:'15.2(5)E6'},{...row,models:['WS-C2960XR-24TD-I']},
  {...row,product:'Cisco IOS XE',version:'17.18.6',platform:'Catalyst 9500',models:['C9500-24Q']}]);
 assert.deepEqual(catalogModelsForProduct('Cisco','ios'),['WS-C2960X-24TS-L','WS-C2960XR-24TD-I']);
 assert.deepEqual(versionsForProduct('Cisco','ios','WS-C2960X-24TS-L'),['15.2(7)E14','15.2(7)E0a']);
 assert.deepEqual(versionsForProduct('Cisco','ios','WS-C2960XR-24TD-I'),['15.2(7)E14']);
 assert.deepEqual(versionsForProduct('Cisco','ios','WS-C2960X-24TS'),[]);
 assert.deepEqual(versionsForProduct('Cisco','ios_xe','WS-C2960X-24TS-L'),[]);
 assert.deepEqual(versionsForProduct('Cisco','ios','C9500-24Q'),[]);
 assert.equal(catalogRelease('Cisco','ios','15.2(7)E14','WS-C2960X-24TS-L').platform,'Catalyst 2960-X');
 assert.equal(catalogRelease('Cisco','ios','15.2(7)E','WS-C2960X-24TS-L'),null);
 assert.equal(catalogRelease('Cisco','ios','15.2(7)e14','WS-C2960X-24TS-L'),null);
 assert.deepEqual(recordedFirmwareIdentity('Cisco','ios','15.2(7)E0a'),{version:'15.2(7)E0a',branch:'15.2(7)E'});
 assert.equal(recordedFirmwareIdentity('Cisco','ios','17.18.6').version,'Unknown');
 loadProductReleases([]);
});
