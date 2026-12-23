import {strict as assert} from 'node:assert';
import {writeFileSync} from 'node:fs';
import { buildAdvisoryWorkbook, WORKBOOK_MIME } from './advisory-workbook.mjs';

const rows = Array.from({length:320}, (_, n) => ({
  customer:'Synthetic Å & Ö', site:'Lab <west>', device:String(n).padStart(6,'0'),
  device_id:'S'+n, product:'Synthetic product', team:'Lab team', bucket:'unresolved', model:'Edge 🚀', firmware:'9.16(4)57', assessment:n < 319 ? 'Affected' : 'Needs review',
  status:'Unresolved', fix:'9.16.4.103', decision:'=HYPERLINK("https://example.test/")',
  owner:'@team',
}));
const report = {title:'Synthetic advisory',advisory_id:'SYN-123',revision:'a'.repeat(64),severity:'Critical',as_of:'2026-12-18T21:40:00Z',
  customer_count:1,counts:{affected:319,review:1},summary:'Report summary\nNo data sent.',rows};
const bytes = buildAdvisoryWorkbook(report);
assert(bytes instanceof Uint8Array);
assert(WORKBOOK_MIME.endsWith('.sheet'));
assert.deepEqual(bytes, buildAdvisoryWorkbook(report));
const lines = new TextDecoder().decode(bytes);
assert(lines.includes('autoFilter ref="A1:N321"'));
assert(lines.includes('<c r="C321" t="inlineStr"><is><t xml:space="preserve">000319</t>'));
assert(lines.includes('<c r="L2" t="inlineStr"><is><t xml:space="preserve">=HYPERLINK'));
assert(lines.includes('Synthetic Å &amp; Ö'));
assert(lines.includes('Lab &lt;west&gt;'));
assert(lines.includes('Edge 🚀'));
assert(lines.includes('>Reporting category<'));
assert(lines.includes('>Advisory revision<'));
assert(lines.includes('>Lab team<'));
assert(!lines.includes('<f>'));
if (process.argv[2]) writeFileSync(process.argv[2],bytes);
console.log('320 synthetic rows, inline text, filter, Unicode, formula safety and repeatable output passed.');
