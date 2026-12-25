export const WORKBOOK_MIME = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet';

const encoder = new TextEncoder();
const xmlDecl = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>';
const sheetNs = 'http://schemas.openxmlformats.org/spreadsheetml/2006/main';
const officeRel = 'http://schemas.openxmlformats.org/officeDocument/2006/relationships';
const packageRel = 'http://schemas.openxmlformats.org/package/2006/relationships';

function xml(value) {
  return String(value ?? '')
    .slice(0, 32767)
    .replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\uD800-\uDFFF\uFFFE\uFFFF]/gu, '\uFFFD')
    .replace(/_x[\da-fA-F]{4}_/g, match => '_x005F_' + match.slice(1))
    .replace(/[&<>\r]/g, character => ({'&':'&amp;','<':'&lt;','>':'&gt;','\r':'&#13;'})[character]);
}

function sheet(rows, widths, filter = false) {
  const end = String.fromCharCode(64 + widths.length) + rows.length;
  const cells = rows.map((row, i) => {
    const rowIndex = i + 1;
    return '<row r="' + rowIndex + '">' + row.map((value, j) => {
      const identifier = String.fromCharCode(65 + j) + rowIndex;
      return typeof value === 'number' && Number.isFinite(value)
        ? '<c r="' + identifier + '"><v>' + value + '</v></c>'
        : '<c r="' + identifier + '" t="inlineStr"' + (i === 0 ? ' s="1"' : '') + '><is><t xml:space="preserve">' + xml(value) + '</t></is></c>';
    }).join('') + '</row>';
  }).join('');
  const cols = widths.map((width, i) =>
    '<col min="' + (i+1) + '" max="' + (i+1) + '" width="' + width + '" customWidth="1"/>'
  ).join('');
  const views = filter
    ? '<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/><selection pane="bottomLeft" activeCell="A2" sqref="A2"/></sheetView></sheetViews>'
    : '';
  return xmlDecl + '<worksheet xmlns="' + sheetNs + '"><dimension ref="A1:' + end + '"/>' +
    views + '<cols>' + cols + '</cols><sheetData>' + cells + '</sheetData>' +
    (filter ? '<autoFilter ref="A1:' + end + '"/>' : '') + '</worksheet>';
}

const CRC_TABLE = Uint32Array.from({length:256}, (_, n) => {
  for (let k=0; k<8; k++) n = n & 1 ? 0xedb88320 ^ (n >>> 1) : n >>> 1;
  return n;
});
function checksum(bytes) {
  let n = 0xffffffff;
  for (const byte of bytes) n = CRC_TABLE[(n ^ byte) & 255] ^ (n >>> 8);
  return (n ^ 0xffffffff) >>> 0;
}

// A deterministic stored ZIP: only the fixed OOXML package members, no compression or Zip64.
function zip(files) {
  const entries = Object.entries(files).map(([name, value]) => [encoder.encode(name), encoder.encode(value)]);
  const size = 22 + entries.reduce((sum, [name, data]) => sum + 76 + 2 * name.length + data.length, 0);
  const bytes = new Uint8Array(size);
  const view = new DataView(bytes.buffer);
  const offsets = [];
  let at = 0;
  const u16 = n => { view.setUint16(at, n, true); at += 2; };
  const u32 = n => { view.setUint32(at, n, true); at += 4; };
  const write = data => { bytes.set(data, at); at += data.length; };
  for (const [name, data] of entries) {
    const crc = checksum(data);
    offsets.push([at, crc]);
    u32(0x04034b50); u16(20); u16(0); u16(0); u16(0); u16(33);
    u32(crc); u32(data.length); u32(data.length); u16(name.length); u16(0);
    write(name); write(data);
  }
  const start = at;
  entries.forEach(([name, data], i) => {
    const [offset, crc] = offsets[i];
    u32(0x02014b50); u16(20); u16(20); u16(0); u16(0); u16(0); u16(33);
    u32(crc); u32(data.length); u32(data.length); u16(name.length); u16(0);
    u16(0); u16(0); u16(0); u32(0); u32(offset); write(name);
  });
  const directorySize = at - start;
  u32(0x06054b50); u16(0); u16(0); u16(entries.length); u16(entries.length);
  u32(directorySize); u32(start); u16(0);
  return bytes;
}

const styles = xmlDecl + '<styleSheet xmlns="' + sheetNs + '">' +
  '<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts>' +
  '<fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills>' +
  '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>' +
  '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>' +
  '<cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/></cellXfs>' +
  '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>';

const columns = [
  ['customer','Customer',27],['site','Site',21],['device','Device',31],['device_id','Device ID',22],
  ['product','Product',22],['model','Model',25],['firmware','Installed firmware',23],
  ['assessment','Assessment',22],['status','Status',22],['bucket','Reporting category',22],
  ['fix','Compatible fix',23],['decision','Decided action',30],['owner','Responsible',26],['team','Team',27],
];

const countLabels = {
  affected_firmware:'Affected software',affected:'Confirmed affected',unresolved:'Unresolved',review:'Needs review',
  needs_review:'Needs review',completed:'Completed',fixed:'Fixed',
  accepted_risk:'Risk accepted',unassessed:'Not assessed',work_remaining:'Work remaining',
  not_affected:'Not affected',total:'Total',
};

/** Build both sheets from the exact already-authorized preview response; export never refetches. */
export function buildAdvisoryWorkbook(report) {
  const reportColumns=columns.map(([key,label,width])=>[key,
    report.vendor==='microsoft'&&key==='firmware'?'Installed OS build':
    report.vendor==='microsoft'&&key==='fix'?'Documented KB / fixed build':label,width]);
  const summary = [
    ['Internal advisory report','Value'],
    ['Title', report.title],
    ['Advisory', report.advisory_id],
    ...(report.revision ? [['Advisory revision', report.revision]] : []),
    ['Severity', report.severity],
    ['Published', report.published],
    ['Updated', report.updated],
    ['CISA KEV', report.kev_label],
    ['KEV catalog', report.kev_released_at],
    ['Vendor source', report.source_url],
    ['Snapshot', report.as_of],
    ['Customers in scope', report.customer_count],
    ...Object.entries(report.counts ?? {}).map(([key,value]) => [countLabels[key] ?? key, value]),
    [],
    ...String(report.summary ?? '').split(/\r?\n/).filter(Boolean).map(line => [line]),
  ];
  const rows = [
    reportColumns.map(([,label]) => label),
    ...report.rows.map(row => reportColumns.map(([key]) => String(row[key] ?? ''))),
  ];
  const mime = 'application/vnd.openxmlformats-officedocument.spreadsheetml.';
  return zip({
    '[Content_Types].xml': xmlDecl + '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
      '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
      '<Override PartName="/xl/workbook.xml" ContentType="' + mime + 'sheet.main+xml"/>' +
      '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="' + mime + 'worksheet+xml"/>' +
      '<Override PartName="/xl/worksheets/sheet2.xml" ContentType="' + mime + 'worksheet+xml"/>' +
      '<Override PartName="/xl/styles.xml" ContentType="' + mime + 'styles+xml"/></Types>',
    '_rels/.rels': xmlDecl + '<Relationships xmlns="' + packageRel + '"><Relationship Id="rId1" Type="' +
      officeRel + '/officeDocument" Target="xl/workbook.xml"/></Relationships>',
    'xl/workbook.xml': xmlDecl + '<workbook xmlns="' + sheetNs + '" xmlns:r="' + officeRel + '">' +
      '<bookViews><workbookView/></bookViews><sheets><sheet name="Summary" sheetId="1" r:id="rId1"/>' +
      '<sheet name="Device findings" sheetId="2" r:id="rId2"/></sheets></workbook>',
    'xl/_rels/workbook.xml.rels': xmlDecl + '<Relationships xmlns="' + packageRel + '">' +
      '<Relationship Id="rId1" Type="' + officeRel + '/worksheet" Target="worksheets/sheet1.xml"/>' +
      '<Relationship Id="rId2" Type="' + officeRel + '/worksheet" Target="worksheets/sheet2.xml"/>' +
      '<Relationship Id="rId3" Type="' + officeRel + '/styles" Target="styles.xml"/></Relationships>',
    'xl/styles.xml': styles,
    'xl/worksheets/sheet1.xml': sheet(summary, [52,65]),
    'xl/worksheets/sheet2.xml': sheet(rows, reportColumns.map(([, ,width]) => width), true),
  });
}
