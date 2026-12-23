const countKeys=['affected_firmware','unresolved','needs_review','completed','fixed','risk_accepted','unassessed'];
const escapes={'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'};
const escapeHtml=value=>String(value).replace(/[&<>"']/g,char=>escapes[char]);
const inlineText=value=>String(value??'').replace(/\s+/g,' ').trim();
const cell='padding:4px 8px;border:1px solid #c6c6c6;text-align:left;';

export function formatAdvisoryEmail(report){
 const counts=report.counts;
 if(!countKeys.every(key=>Number.isSafeInteger(counts?.[key])&&counts[key]>=0)){
  return {plain:report.summary,html:`<div>${escapeHtml(report.summary).replace(/\r?\n/g,'<br>')}</div>`};
 }
 const title=inlineText(report.title);
 const advisory=inlineText(report.advisory_id);
 const severity=inlineText(report.severity)||'Unscored';
 const date=new Date(report.as_of);
 const time=Number.isFinite(date.getTime())?date.toISOString().slice(0,16).replace('T',' ')+' UTC':'Unknown time';
 const scope=`Snapshot: ${time} · ${report.customer_count} customers · ${report.rows.length} devices`;
 const rows=[
  ['Affected firmware',counts.affected_firmware],
  ['Unresolved',counts.unresolved],
  ['Needs review',counts.needs_review],
  ['Completed',counts.completed],
 ];
 const notes=[
  'Affected firmware does not always confirm exposure.',
  `Completed includes ${counts.fixed} fixed and ${counts.risk_accepted} risk accepted.`,
 ];
 if(counts.unassessed)notes.push(`Not assessed: ${counts.unassessed}.`);
 const actions=[];
 if(counts.unresolved)actions.push('Work through unresolved devices in Beacon.');
 if(counts.needs_review||counts.unassessed)actions.push('Check uncertain or pending assessments.');
 if(!actions.length)actions.push('No open work in this snapshot.');
 const next=actions.join(' ');
 const plain=[
  `${severity} | ${advisory}: ${title}`,scope,'',
  ...rows.map(([label,value])=>`${label}: ${value}`),'',
  ...notes,'',`Next step: ${next}`,
 ].join('\n');
 const html=[
  '<div>',
  `<p><strong>${escapeHtml(title)}</strong><br>${escapeHtml(severity)} · ${escapeHtml(advisory)}</p>`,
  `<p>${escapeHtml(scope)}</p>`,
  '<table style="border-collapse:collapse"><thead>',
  `<tr><th scope="col" style="${cell}">Status</th><th scope="col" style="${cell}">Devices</th></tr>`,
  '</thead><tbody>',
  ...rows.map(([label,value])=>`<tr><th scope="row" style="${cell}">${label}</th><td style="${cell}">${value}</td></tr>`),
  '</tbody></table>',
  `<p>${notes.map(escapeHtml).join('<br>')}</p>`,
  `<p><strong>Next step:</strong> ${escapeHtml(next)}</p>`,
  '</div>',
 ].join('');
 return {plain,html};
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
