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
