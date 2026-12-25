import {brandImage} from './report-email-brand.mjs';

const countKeys=['affected_firmware','unresolved','needs_review','completed','fixed','risk_accepted','unassessed','not_affected'];
const escapes={'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'};
const escapeHtml=value=>String(value??'').replace(/[&<>"']/g,char=>escapes[char]);
const inlineText=value=>String(value??'').replace(/\s+/g,' ').trim();
const cell='padding:8px;border-bottom:1px solid #c6c6c6;text-align:left;overflow-wrap:anywhere;vertical-align:top;';
const titleStyle='font-size:20px;line-height:1.35;font-weight:600;margin:0 0 8px;color:#161616;';
const headingStyle='font-size:16px;line-height:1.4;margin:16px 0 8px;color:#161616;';
const paragraphStyle='line-height:1.5;margin:8px 0;overflow-wrap:anywhere;';
const metaStyle='color:#525252;font-size:13px;line-height:1.5;margin:4px 0 12px;overflow-wrap:anywhere;';
const validCounts=counts=>countKeys.every(key=>Number.isSafeInteger(counts?.[key])&&counts[key]>=0);

function safeUrl(value){
 if(typeof value!=='string'||/[\s\x00-\x1f]/.test(value))return null;
 try{const u=new URL(value);return u.protocol==='https:'&&!u.username&&!u.password?u.href:null;}
 catch{return null;}
}
function paragraph(value){return '<p style="'+paragraphStyle+'">'+escapeHtml(value)+'</p>';}
function metadata(value){return '<p style="'+metaStyle+'">'+escapeHtml(value)+'</p>';}
function heading(value){return '<h3 style="'+headingStyle+'">'+escapeHtml(value)+'</h3>';}
function sourceLink(url,label){
 const safe=safeUrl(url);
 return safe?'<p style="'+paragraphStyle+'"><a href="'+escapeHtml(safe)+'" style="color:#0f62fe;text-decoration:underline;overflow-wrap:anywhere;" target="_blank" rel="noopener noreferrer">'+escapeHtml(label)+'</a></p>':'';
}
function table(columns,rows){
 return ['<table style="width:100%;border-collapse:collapse;table-layout:auto;font-size:14px;line-height:1.4;">','<thead><tr>',
  ...columns.map(label=>'<th scope="col" style="'+cell+'background:#f4f4f4;font-weight:600;'+
   (['Devices','Enheter'].includes(label)?'white-space:nowrap;':'')+'">'+escapeHtml(label)+'</th>'),
  '</tr></thead><tbody>',...rows.map(row=>'<tr>'+row.map((value,i)=>i===0
   ?'<th scope="row" style="'+cell+'font-weight:400;">'+escapeHtml(value)+'</th>'
   :'<td style="'+cell+'">'+escapeHtml(value)+'</td>').join('')+'</tr>'),'</tbody></table>'].join('');
}

// Self-contained, email-safe typography and tables. The wordmark comes from
// the checked-in Beacon asset. Its alt text and text title survive image stripping.
function frame({label,title,subtitle,body,lang='en'}){
 return '<div lang="'+lang+'" style="max-width:640px;margin:0 auto;padding:16px;background:#ffffff;color:#161616;font-family:Arial,sans-serif;font-size:14px;line-height:1.5;overflow-wrap:anywhere;">'
  +'<div style="border-top:4px solid #161616;padding-top:12px;margin-bottom:16px;">'
  +'<img src="'+brandImage+'" alt="Beacon" width="145" height="32" style="display:block;max-width:100%;height:auto;">'
  +metadata(label)+'</div><h2 style="'+titleStyle+'">'+escapeHtml(title)+'</h2>'
  +metadata(subtitle)+body+'<p style="color:#525252;font-size:12px;line-height:1.5;margin:16px 0 0;border-top:1px solid #c6c6c6;padding-top:8px;">Beacon</p></div>';
}
function fallback(report){
 const plain=String(report.summary??'');
 return {plain,html:frame({label:'Advisory report',title:'Beacon snapshot',subtitle:'',body:plain.split(/\r?\n/).map(paragraph).join('')})};
}
function dateDetails(report,sv=false){
 const published=inlineText(report.published)||(sv?'Uppgift saknas':'Unavailable');
 const updated=inlineText(report.updated)||(sv?'Uppgift saknas':'Unavailable');
 return sv?'Publicerad: '+published+' · Uppdaterad: '+updated:'Published: '+published+' · Updated: '+updated;
}
function kevDetails(report,sv=false){
 const listed=Array.isArray(report.kev_matches)&&report.kev_matches.length>0;
 const known=Array.isArray(report.cves)&&report.cves.length>0&&report.kev_released_at;
 const date=inlineText(report.kev_released_at);
 const status=sv?(listed?'Listad i CISA KEV':known?'Ingen listad CVE i sparad CISA KEV-katalog':'CISA KEV-uppgifter saknas')
  :('CISA KEV: '+(inlineText(report.kev_label)||'Unavailable'));
 return status+(date?' · '+(sv?'Katalog: ':'Catalog: ')+date:'');
}
function targets(report,sv){
 const rows=Array.isArray(report.remediation_targets)?report.remediation_targets.slice(0,12):[];
 if(!rows.length)return '';
 const work=rows.map(({product,count,fix})=>[product,count,!sv?fix:fix==='Not confirmed'
  ?'Verifiera åtgärd med leverantören':fix==='No compatible fix confirmed'
   ?'Ingen kompatibel fix bekräftad – utred alternativ':'Planera uppdatering till '+fix]);
 const more=Number.isSafeInteger(report.remediation_target_groups_omitted)&&report.remediation_target_groups_omitted>0
  ?paragraph(sv?report.remediation_target_groups_omitted+' ytterligare åtgärdsgrupper behöver granskas separat.'
   :report.remediation_target_groups_omitted+' additional groups in Excel.'):'';
 return heading(sv?'Rekommenderad åtgärd':'Remediation for unresolved devices')
  +table(sv?['Produkt','Enheter','Åtgärd']:['Product','Devices','Vendor-confirmed fix / next step'],work)+more;
}
function statuses(report,sv){
 const c=report.counts,affected=report.vendor==='microsoft'?'OS build':'firmware';
 const rows=sv?[
  ['Berörda '+(report.vendor==='microsoft'?'OS-versioner':'firmwareversioner'),c.affected_firmware],
  ['Arbete kvar',c.unresolved],['Behöver kontrolleras',c.needs_review],['Ännu inte bedömda',c.unassessed],
  ['Åtgärdat eller utrett',c.completed],['Ej berörda enligt bedömningen',c.not_affected]
 ]:[
  ['Affected '+affected,c.affected_firmware],['Unresolved',c.unresolved],['Needs review',c.needs_review],
  ['Not assessed',c.unassessed],['Completed',c.completed],['Not affected',c.not_affected]
 ];
 return table(sv?['Status','Enheter']:['Status','Devices'],rows);
}
export function formatAdvisoryEmail(report){
 if(!validCounts(report.counts))return fallback(report);
 const title=inlineText(report.title)||report.advisory_id;
 const subtitle=inlineText(report.severity)+' · '+inlineText(report.advisory_id);
 const devices=report.asset_count??report.rows.length;
 const scope='Snapshot: '+inlineText(report.as_of)+' · '+report.customer_count+' customer'+(report.customer_count===1?'':'s')
  +' · '+devices+' device'+(devices===1?'':'s');
 const steps=Array.isArray(report.next_steps)?report.next_steps.map(inlineText):[];
 const c=report.counts;
 const notes=[
  'Affected software does not always confirm exposure.',
  'Completed includes '+c.fixed+' verified fix'+(c.fixed===1?'':'es')+' and '+c.risk_accepted+' accepted risk'+(c.risk_accepted===1?'':'s')+'; accepted risk is not a fix.',
  'Not assessed and stale findings do not establish that devices are unaffected.'
 ];
 const cves=Array.isArray(report.cves)?report.cves:[];
 const cveLabel=cves.length?'CVE IDs: '+cves.slice(0,20).join(', ')+(cves.length>20?' (+'+(cves.length-20)+' more in source)':''):'CVE IDs: Unavailable';
 const body=metadata(scope)+(cves.length===1&&cves[0]===report.advisory_id?'':metadata(cveLabel))+metadata(dateDetails(report))+paragraph(kevDetails(report))
  +heading('Assessment and work status')+statuses(report,false)+notes.map(paragraph).join('')
  +targets(report,false)+(steps.length?heading('Next steps')+'<ul style="padding-left:20px;line-height:1.5;">'
   +steps.map(step=>'<li>'+escapeHtml(step)+'</li>').join('')+'</ul>':'')
  +sourceLink(report.source_url,'Vendor source');
 return {plain:String(report.summary??[subtitle,scope,...notes,...steps].join('\n')),
  html:frame({label:'Internal advisory report',title,subtitle,body})};
}
export function formatCustomerEmail(report){
 if(!validCounts(report.counts))return fallback(report);
 const title=inlineText(report.title)||inlineText(report.advisory_id);
 const grades={critical:'Kritisk',high:'Hög',medium:'Medel',low:'Låg',informational:'Information'};
 const grade=grades[String(report.severity).toLowerCase()]??'Ej angiven';
 const ids=(Array.isArray(report.cves)&&report.cves.length?report.cves.slice(0,20):[report.advisory_id]).join(', ');
 const subtitle=grade+' · '+ids;
 const c=report.counts;
 const n=Number.isSafeInteger(report.asset_count)?report.asset_count:
  c.unresolved+c.needs_review+c.unassessed+c.completed+c.not_affected;
 const statement=n===0?'Vi hittade inga matchande enheter i vårt register. Det räcker inte för att bekräfta att ni är opåverkade.'
  :'Underlaget avser registrerade enheter vid angiven tidpunkt; det bekräftar inte fullständig täckning eller frånvaro av exponering.';
 const body=metadata(inlineText(report.customer)+' · Status '+inlineText(report.as_of)+' · '+n+(n===1?' enhet':' enheter'))
  +metadata(dateDetails(report,true))+paragraph(kevDetails(report,true))
  +heading('Status i registrerat underlag')+statuses(report,true)
  +paragraph('Träff på installerad programvara bekräftar inte exponering. Åtgärd verifierad: '+c.fixed+' · Accepterad risk: '+c.risk_accepted+'.')
  +targets(report,true)
  +((c.needs_review||c.unassessed)?paragraph('Obekräftade eller inaktuella bedömningar behöver kontrolleras på nytt.'):'')
  +(c.risk_accepted?paragraph('Accepterad risk innebär inte att sårbarheten är åtgärdad.'):'')
  +paragraph(statement)+sourceLink(report.source_url,'Leverantörens information');
 return {plain:String(report.summary??''),html:frame({label:'Sårbarhetsinformation',title,subtitle,body,lang:'sv'})};
}
export async function copyAdvisoryEmail(email){
 const clipboard=navigator.clipboard;
 if(typeof clipboard?.write==='function'&&typeof ClipboardItem==='function'){
  try{
   await clipboard.write([new ClipboardItem({
    'text/html':new Blob([email.html],{type:'text/html'}),
    'text/plain':new Blob([email.plain],{type:'text/plain'}),
   })]);
   return 'html';
  }catch{
   // Some browsers allow plain-text writes but refuse HTML.
  }
 }
 await clipboard.writeText(email.plain);
 return 'plain';
}
