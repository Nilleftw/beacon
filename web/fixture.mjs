const east = "Network & Security East", west = "Network & Security West", stamp = "2026-12-06T09:10:00Z";
const sites = [
 {id:'northline-dc',name:'DC',customer:'Northline Health',team:east},
 {id:'sundby-dc',name:'DC',customer:'Sundby Logistics',team:east},
 {id:'msp-stockholm',name:'Stockholm',customer:'Example MSP (internal)',team:west},
 {id:'northline-azure',name:'Azure',customer:'Northline Health',team:east},
 {id:'sundby-stockholm',name:'Stockholm',customer:'Sundby Logistics',team:east},
];
const raw = [
 ["n1","edge-n01","Northline Health",0,"7.4.101","FW-2184"],
 ["n2","edge-n02","Northline Health",0,"7.4.101","FW-2185"],
 ["s1","edge-s01","Sundby Logistics",1,"7.4.101","FW-2240"],
 ["s2","edge-s02","Sundby Logistics",1,"7.4.101","FW-2241"],
 ["n3","edge-n03","Northline Health",0,"7.2.101","FW-2186"],
 ["n4","edge-n04","Northline Health",0,"7.4.101","FW-2187"],
 ["s3","edge-s03","Sundby Logistics",4,"7.4.101","FW-2242"],
 ["n6","edge-n06","Northline Health",0,"7.4.101","FW-2191"],
 ["s4","edge-s04","Sundby Logistics",1,"7.4.101","FW-2243"],
 ["n7","edge-n07","Northline Health",3,"7.4.103","FW-2192"],
 ["i1","edge-int01","Example MSP (internal)",2,"7.4.105","FW-2301"],
 ["n5","mgr-n01","Northline Health",0,"7.4.105","FW-2190"],
];
const devices = raw.map(([id,hostname,customer,s,version,external])=>({id,hostname,customer,site:sites[s],version,external,team:sites[s].team,advisory:id==="i1"?null:id==="n4"||id==="s3"?"DEMO-104":id==="n5"?"DEMO-089":"DEMO-101",product:id==="n5"?"FortiManager":"FortiOS"}));
const title = {"DEMO-101":"Management interface access","DEMO-104":"VPN configuration exposure","DEMO-089":"Manager API access"};
export default {east,west,stamp,sites,devices,title};
