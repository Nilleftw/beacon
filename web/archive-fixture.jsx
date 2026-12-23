import snapshot from './archive-fixture.json';

const vendors={fortinet:'Fortinet',cisco:'Cisco'};
const products={fortios:'FortiOS',fortimanager:'FortiManager',fortianalyzer:'FortiAnalyzer',fortimail:'FortiMail',fortiswitch:'FortiSwitch',fortiproxy:'FortiProxy',fortiswitchmanager:'FortiSwitchManager',fortiweb:'FortiWeb',fortianalyzer_cloud:'FortiAnalyzer Cloud',fortimanager_cloud:'FortiManager Cloud',fortiauthenticator:'FortiAuthenticator',ios_xe:'IOS XE',ios:'IOS',asa:'ASA',ftd:'FTD',meraki_mx:'Meraki MX',meraki_z:'Meraki Z'};
const assessment=['Affected','Needs verification','Not affected'];
const productLabel=key=>products[key]??key;
export const archivedAssets=snapshot.assets.map(([id,host,customerId,customer,site,team,vendor,product,version,model])=>({
 id,host,customerId,customer,site,team:team==='SMB'?team:'Network & Security '+team,vendor:vendors[vendor]??vendor,
 product:productLabel(product),version,model:model||'—',
}));
export const archivedAdvisories=snapshot.advisories.map(([id,title,vendor,source,rev,kev,products,findings,cves,severity,published,updated])=>({
 id,title,vendor:vendors[vendor]??vendor,product:products.length?products.map(productLabel).join(', '):'Not listed in snapshot',source,rev,
 cves,published,updated,kev:kev.length>0,kevDate:snapshot.kevDate,severity:severity??'Unscored',archived:true,
 archivedRows:findings.map(([index,state,matchedKev])=>({...archivedAssets[index],assessment:assessment[state],matchedKev})),
}));
