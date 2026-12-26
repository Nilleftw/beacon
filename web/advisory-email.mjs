import {brandImage} from './report-email-brand.mjs';

// Match the existing dark transactional mail palette and typography. This is a
// clipboard fragment, not a MIME message; all formatting and logo bytes are inline.
const colors={background:'#161616',panel:'#262626',layer:'#393939',border:'#525252',text:'#f4f4f4',muted:'#c6c6c6',link:'#78a9ff'};
const countKeys=['affected_firmware','unresolved','needs_review','completed','fixed','risk_accepted','unassessed','not_affected'];
const escapes={'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'};
const escapeHtml=value=>String(value??'').replace(/[&<>"']/g,char=>escapes[char]);
const inlineText=value=>String(value??'').replace(/\s+/g,' ').trim();
const validCounts=counts=>countKeys.every(key=>Number.isSafeInteger(counts?.[key])&&counts[key]>=0);
const wrap='overflow-wrap:anywhere;word-break:break-word;';
const base='font-family:Arial,Helvetica,sans-serif;color:'+colors.text+';font-size:16px;line-height:24px;'+wrap;
const cell='padding:8px;border-bottom:1px solid '+colors.border+';vertical-align:top;'+wrap;
const titleStyle='font-size:20px;line-height:28px;font-weight:400;margin:4px 0 8px;color:'+colors.text+';'+wrap;
const headingStyle='font-size:16px;line-height:24px;font-weight:600;margin:16px 0 8px;color:'+colors.text+';';
const paragraphStyle='font-size:16px;line-height:24px;margin:8px 0 12px;'+wrap;
const metaStyle='color:'+colors.muted+';font-size:14px;line-height:20px;margin:8px 0 12px;'+wrap;
const disclaimerStyle='color:'+colors.muted+';font-size:12px;line-height:16px;margin:8px 0 0;'+wrap;
// Dark Carbon g100 tag colors from AdvisoryTags and advisory-tags.scss (High uses orange-70/20).
const tones={critical:['#a2191f','#ffd7d9'],high:['#8a3800','#ffd9be'],gray:['#525252','#f4f4f4'],kev:['#4d5358','#f2f4f8']};
const pill=(label,tone)=>'<span style="display:inline-block;background:'+tone[0]+';color:'+tone[1]+';font-size:14px;line-height:20px;padding:2px 8px;border-radius:16px;white-space:nowrap;margin:0 4px 4px 0;">'+escapeHtml(label)+'</span>';
const grades={critical:'Kritisk',high:'Hög',medium:'Medel',low:'Låg',informational:'Information',none:'Ingen'};
function safeUrl(value){
 if(typeof value!=='string'||/[\s\x00-\x1f]/.test(value))return null;
 try{const u=new URL(value);return u.protocol==='https:'&&u.hostname&&!u.username&&!u.password?u.href:null;}
 catch{return null;}
}
function paragraph(value){return '<p style="'+paragraphStyle+'">'+escapeHtml(value)+'</p>';}
function metadata(value){return '<p style="'+metaStyle+'">'+escapeHtml(value)+'</p>';}
function heading(value){return '<h3 style="'+headingStyle+'">'+escapeHtml(value)+'</h3>';}
function titleLink(url,title){
 const safe=safeUrl(url);
 return safe?'<a href="'+escapeHtml(safe)+'" style="color:'+colors.link+';text-decoration:underline;'+wrap+'" target="_blank" rel="noopener noreferrer">'+escapeHtml(title)+'</a>':escapeHtml(title);
}
function footerDisclaimer(value){return '<p style="'+disclaimerStyle+'">'+escapeHtml(value)+'</p>';}
function utcSnapshot(value,sv){
 const stamp=inlineText(value);
 const iso=/^(\d{4}-\d{2}-\d{2})T(\d{2}:\d{2})(?::\d{2}(?:\.\d+)?)?(?:Z|\+00:00)$/.exec(stamp);
 return iso?iso[1]+' '+iso[2]+' UTC':stamp||(sv?'Tidpunkt saknas':'Time unavailable');
}
function identity(report,sv){
 const cves=Array.isArray(report.cves)?report.cves:[];
 const id=inlineText(report.advisory_id);
 const more=cves.length>20?(sv?' (+'+(cves.length-20)+' fler hos leverantören)':' (+'+(cves.length-20)+' more in source)'):'';
 const list=cves.slice(0,20).map(inlineText).join(', ')+more;
 const rawSeverity=inlineText(report.severity);
 const severity=sv?(grades[rawSeverity.toLowerCase()]??'Ej angiven'):(rawSeverity?rawSeverity[0].toUpperCase()+rawSeverity.slice(1).toLowerCase():'Unscored');
 const score=report.cvss_base_score;
 const severityLabel=severity+(typeof score==='number'&&Number.isFinite(score)&&score>=0&&score<=10?' '+score.toFixed(1):'');
 const tone=tones[rawSeverity.toLowerCase()]??tones.gray;
 return {id:list||id|| (sv?'ID saknas':'ID unavailable'),cves:cves.slice(0,20).map(inlineText),more,vendorId:id,linkId:id&&!cves.length||cves.length===1&&cves[0]===id,
  separateVendorId:id&&cves.length&&!cves.includes(id)?id:'',severity:severityLabel,tone,
  kev:Array.isArray(report.kev_matches)&&report.kev_matches.length>0,sv};
}
function cveLinks(ids,sourceUrl){
 if(ids.linkId)return titleLink(sourceUrl,ids.id);
 if(!ids.cves.length)return escapeHtml(ids.id);
 return ids.cves.map(cve=>/^CVE-\d{4}-\d{4,}$/i.test(cve)
  ?titleLink('https://www.cve.org/CVERecord?id='+encodeURIComponent(cve.toUpperCase()),cve):escapeHtml(cve)).join(', ')+escapeHtml(ids.more);
}
const wrapVersion=value=>escapeHtml(value).replace(/(\d)\.(?=\d)/g,'$1.<wbr>');
function table(columns,rows){
 const style='width:100%;border-collapse:collapse;table-layout:fixed;font-size:14px;line-height:20px;color:'+colors.text+';';
 const width=100/columns.length+'%';
 return ['<table width="100%" cellspacing="0" cellpadding="0" style="'+style+'"><thead><tr>',
  ...columns.map(label=>'<th scope="col" width="'+width+'" style="'+cell+'background:'+colors.layer+';font-weight:600;text-align:left;width:'+width+';">'+escapeHtml(label)+'</th>'),
  '</tr></thead><tbody>',...rows.map(row=>'<tr>'+row.map((value,i)=>i===0
   ?'<th scope="row" style="'+cell+'font-weight:400;text-align:left;">'+escapeHtml(value)+'</th>'
   :'<td style="'+cell+'text-align:left;">'+(columns.length===4&&(i===1||i===3)?wrapVersion(value):escapeHtml(value))+'</td>').join('')+'</tr>'),'</tbody></table>'].join('');
}
// Outlook-safe presentation tables keep the content readable without layout CSS.
function frame({label,title,sourceUrl,ids,sourceContext=[],published,scope,body,disclaimer='',lang='en'}){
 const headline=ids?'<p style="font-size:20px;line-height:28px;margin:8px 0 4px;'+wrap+'"><strong>'+cveLinks(ids,sourceUrl)+'</strong></p>':'';
 return '<div lang="'+lang+'" style="'+base+'">'
  +'<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="background:'+colors.background+';border-collapse:collapse;table-layout:fixed;"><tr><td align="center">'
  +'<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:600px;background:'+colors.panel+';border-collapse:collapse;table-layout:fixed;'+base+'"><tr><td style="padding:24px 16px;'+base+'">'
  +'<img src="'+brandImage+'" alt="Beacon" width="156" style="display:block;max-width:100%;height:auto;color:'+colors.text+';">'
  +metadata(label)+headline+'<h2 style="'+titleStyle+'">'+escapeHtml(title)+'</h2>'
  +sourceContext.slice(0,2).map(entry=>paragraph((ids?.cves.length>1?inlineText(entry.cve)+': ':'')+inlineText(entry.description))).join('')
  +(ids?'<p style="margin:8px 0 4px;">'+pill(ids.severity,ids.tone)+(ids.kev?pill('KEV',tones.kev):'')+'</p>':'')
  +(ids&&!ids.linkId?'<p style="'+metaStyle+'">'+titleLink(sourceUrl,ids.separateVendorId||(ids.sv?'Leverantörens säkerhetsmeddelande':'Vendor advisory'))+'</p>':'')+(published?metadata(published):'')+(scope?metadata(scope):'')+body
  +(disclaimer?footerDisclaimer(disclaimer):'')
  +'</td></tr></table></td></tr></table></div>';
}
function fallback(report){
 const plain=String(report.summary??'');
 return {plain,html:frame({label:'Advisory report',title:'Beacon snapshot',body:plain.split(/\r?\n/).map(paragraph).join('')})};
}
function dateDetails(report,sv=false){
 const published=inlineText(report.published)||(sv?'Uppgift saknas':'Unavailable');
 return sv?'Publicerad: '+published:'Published: '+published;
}
function kevDetails(report,sv=false,prominent=false){
 const listed=Array.isArray(report.kev_matches)&&report.kev_matches.length>0;
 if(listed!==prominent)return '';
 const raw=inlineText(report.kev_label);
 const known=/^(No listed CVEs in saved catalog|Not listed)$/.test(raw);
 const allListed=listed&&Array.isArray(report.cves)&&report.cves.length===report.kev_matches.length&&report.cves.every(cve=>report.kev_matches.includes(cve));
 const matches=listed&&!allListed?': '+report.kev_matches.slice(0,20).join(', ')+(report.kev_matches.length>20?' (+'+(report.kev_matches.length-20)+(sv?' fler)':' more)'):''):'';
 const status=sv?(listed?'Har utnyttjats i attacker (CISA KEV)'+matches:known?'CISA KEV: ingen CVE listad':'CISA KEV: uppgift saknas')
  :(listed?'Has been used in attacks (CISA KEV)'+matches:'CISA KEV: '+(known?'Not listed':raw||'Unavailable'));
 return metadata(status);
}
function targets(report,sv){
 const rows=Array.isArray(report.remediation_targets)?report.remediation_targets.slice(0,12):[];
 const omitted=Number.isSafeInteger(report.remediation_target_groups_omitted)?report.remediation_target_groups_omitted:Math.max(0,(report.remediation_targets?.length??0)-12);
 const shown=rows.reduce((sum,row)=>sum+row.count,0);
 const total=report.counts.unresolved;
 const hidden=Number.isSafeInteger(report.remediation_target_devices_omitted)?report.remediation_target_devices_omitted:Math.max(0,total-shown);
 const more=omitted>0?paragraph(sv?'Visar '+shown+' av '+total+' enheter. '+hidden+' enheter i '+omitted+' ytterligare versionsgrupper visas inte.':
  'Showing '+shown+' of '+total+' devices. '+hidden+' devices in '+omitted+' more version groups are in Excel.'):'';
 if(!rows.length&&!more)return '';
 const work=rows.map(({product,installed_version,count,fix})=>[product,installed_version||(sv?'Okänd':'Unknown'),count,fix==='Not confirmed'
  ?(sv?'Kontrollera med leverantör':'Check with vendor'):fix==='No compatible fix confirmed'
   ?(sv?'Ingen kompatibel fix bekräftad':'No compatible fix confirmed'):fix]);
 const guidance=sv?'Första bekräftade fixen visas. Välj en kompatibel version som stöds.':'First verified fix shown. Choose a compatible, supported version.';
 return heading(sv?'Rekommenderad åtgärd':'Recommended action')
  +table(sv?['Produkt','Sårbar version','Enheter','Fix / nästa steg']:['Product','Affected version','Devices','Fix / next step'],work)
  +(rows.some(row=>!['Not confirmed','No compatible fix confirmed'].includes(row.fix))?metadata(guidance):'')+more;
}
function affectedAndTriage(report,sv){
 const c=report.counts;
 const label=sv?'Enheter med sårbar version':'Devices running affected software';
 return '<p style="'+paragraphStyle+'"><strong>'+escapeHtml(label)+': '+c.affected_firmware+'</strong></p>'
  +paragraph((sv?'Kvar att åtgärda: ':'Work remaining: ')+c.unresolved)
  +metadata(sv?'Sårbara versioner kan även finnas i avslutade ärenden.':'Affected versions may include closed findings.');
}
function statuses(report,sv){
 const c=report.counts;
 const rows=sv?[
  ['Kvar att åtgärda',c.unresolved],['Behöver kontrolleras',c.needs_review],['Inte bedömda',c.unassessed],
  ['Klart',c.completed],['Inte berörda',c.not_affected]
 ]:[['Work remaining',c.unresolved],['Needs review',c.needs_review],['Not assessed',c.unassessed],['Completed',c.completed],['Not affected',c.not_affected]];
 const other=Math.max(0,c.completed-c.fixed-c.risk_accepted);
 const detail=sv?'Varav '+c.fixed+(c.fixed===1?' åtgärdad och kontrollerad':' åtgärdade och kontrollerade')+' · '+c.risk_accepted+' med accepterad risk'+(other?' · '+other+' avslutade på annat sätt':'')
  :'Of the completed work: '+c.fixed+' verified fix'+(c.fixed===1?'':'es')+' and '+c.risk_accepted+' accepted risk'+(c.risk_accepted===1?'':'s')+(other?' · '+other+' closed another way':'');
 return table(sv?['Status','Enheter']:['Status','Devices'],rows)+((c.completed||c.fixed||c.risk_accepted)?metadata(detail):'');
}
export function formatAdvisoryEmail(report){
 if(!validCounts(report.counts))return fallback(report);
 const title=inlineText(report.title)||report.advisory_id;
 const devices=report.asset_count??report.rows?.length??0;
 const scope='Report includes '+report.customer_count+' customer'+(report.customer_count===1?'':'s')+' · '+devices+' device'+(devices===1?'':'s')+' · Report as of: '+utcSnapshot(report.as_of,false);
 const steps=Array.isArray(report.next_steps)?report.next_steps.map(inlineText).filter(step=>!/^Plan updates for |^Check with the vendor where |^No work remains in this report/.test(step)):[];
 const c=report.counts;
 const body=kevDetails(report,false,true)+affectedAndTriage(report,false)+targets(report,false)
  +heading('Status for all '+devices+' devices')+statuses(report,false)
  +(steps.length?heading('Next steps')+'<ul style="padding-left:20px;'+paragraphStyle+'">'+steps.map(step=>'<li>'+escapeHtml(step)+'</li>').join('')+'</ul>':'')
  +kevDetails(report);
 const disclaimer='Only registered devices are included. A software match does not prove the vulnerability can be exploited. Unchecked devices may still be affected.';
 return {plain:String(report.summary??''),html:frame({label:'Internal advisory report',title,sourceUrl:report.source_url,ids:identity(report,false),sourceContext:report.source_context??[],published:dateDetails(report),scope,body,disclaimer})};
}
function customerTargets(report,sv){
 const rows=Array.isArray(report.remediation_targets)?report.remediation_targets.slice(0,12):[];
 const omitted=report.remediation_target_groups_omitted??0;
 if(!rows.length&&!omitted)return '';
 const work=rows.map(({product,installed_version,count,fix})=>[product,installed_version||(sv?'Okänd':'Unknown'),count,
  fix==='Not confirmed'?(sv?'Kontakta leverantören för råd':'Check with the vendor'):fix==='No compatible fix confirmed'?
  (sv?'Ingen kompatibel fix bekräftad':'No compatible fix confirmed'):(sv?String(fix).replace('; verify separately','; kontrollera separat'):fix)]);
 const shown=rows.reduce((sum,row)=>sum+row.count,0),total=report.counts.affected_firmware;
 const hidden=report.remediation_target_devices_omitted??total-shown;
 const more=omitted>0?paragraph(sv?'Visar '+shown+' av '+total+' berörda enheter. '+hidden+' enheter i '+omitted+' ytterligare versionsgrupper visas inte.':
  'Showing '+shown+' of '+total+' affected devices. '+hidden+' devices in '+omitted+' more version groups are not shown.'):'';
 return heading(sv?'Rekommenderad åtgärd':'Recommended action')+paragraph(sv?'Uppdatera berörda enheter där en lämplig fix finns.':'Update affected devices where a suitable fix is available.')
  +table(sv?['Produkt','Sårbar version','Enheter','Fix / nästa steg']:['Product','Affected version','Devices','Fix / next step'],work)
  +(rows.some(row=>!['Not confirmed','No compatible fix confirmed'].includes(row.fix))?metadata(sv?'Välj en kompatibel version som stöds.':'Choose a compatible, supported version.'):'')
  +((report.customer_has_unconfirmed_fix||rows.some(row=>['Not confirmed','No compatible fix confirmed'].includes(row.fix)))?paragraph(sv?'Om en fix saknas, följ leverantörens råd.':"If no fix is confirmed, follow the vendor's guidance."):'')+more;
}
export function formatCustomerEmail(report,language='en'){
 const sv=language==='sv',lang=sv?'sv':'en',plain=String(report.summaries?.[lang]??report.summary??'');
 if(!validCounts(report.counts))return {plain,html:frame({label:sv?'Sårbarhetsinformation':'Vulnerability information',title:sv?'Lägesbild från Beacon':'Beacon snapshot',body:plain.split(/\r?\n/).map(paragraph).join(''),lang})};
 const title=inlineText(report.title)||inlineText(report.advisory_id);
 const c=report.counts;
 const n=Number.isSafeInteger(report.asset_count)?report.asset_count:c.unresolved+c.needs_review+c.unassessed+c.completed+c.not_affected;
 const scope=n+(sv?(n===1?' registrerad enhet':' registrerade enheter')+' · Lägesbild från: ':(n===1?' registered device':' registered devices')+' · Report as of: ')+utcSnapshot(report.as_of,sv);
 const uncertain=Number.isSafeInteger(report.customer_uncertain_count)?report.customer_uncertain_count:c.needs_review+c.unassessed;
 const affected=c.affected_firmware;
 const impact=affected?(sv?affected+' av '+n+(n===1?' registrerad enhet':' registrerade enheter')+' kör en sårbar version.':
  affected+' of '+n+(n===1?' registered device':' registered devices')+(affected===1?' is':' are')+' running affected software.'):
  (sv?'Inga registrerade enheter har bekräftats köra en sårbar version.':'No registered devices are confirmed to be running affected software.');
 const statement=n===0?(sv?'Inga registrerade enheter ingår. Det går därför inte att avgöra om ni är berörda.':'No registered devices are included. Your exposure cannot be determined.'):
  (sv?'Bara registrerade enheter ingår. En sårbar version innebär inte att enheten har utsatts för en attack.':'Only registered devices are included. An affected version does not prove an attack occurred.');
 const body='<p style="'+paragraphStyle+'"><strong>'+escapeHtml(impact)+'</strong></p>'
  +(uncertain?paragraph(sv?'För '+uncertain+(uncertain===1?' enhet':' enheter')+' saknas en säker bedömning.':
   uncertain+(uncertain===1?' device':' devices')+' could not be assessed with certainty.'):'')
  +kevDetails(report,sv,true)+customerTargets(report,sv)
  +(!affected&&uncertain?heading(sv?'Rekommenderad åtgärd':'Recommended action'):'')
  +(uncertain?paragraph(sv?'Kontrollera även enheter där bedömningen är osäker.':'Check devices where the assessment is uncertain.'):'')
  +kevDetails(report,sv);
 return {plain,html:frame({label:(sv?'Sårbarhetsinformation':'Vulnerability information')+' · '+inlineText(report.customer),title,sourceUrl:report.source_url,ids:identity(report,sv),sourceContext:report.source_context??[],published:dateDetails(report,sv),scope,body,disclaimer:statement,lang})};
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
