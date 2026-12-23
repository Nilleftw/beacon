import {expect,test} from '@playwright/test';
import {formatDateTime} from '../../display-datetime.mjs';

test('timestamps keep seconds, use a 24-hour clock, and respect the display zone',()=>{
 const stamp='2026-12-21T00:08:08.519Z';
 expect(formatDateTime(stamp,{timeZone:'UTC'})).toBe('2026-12-21 00:08:08');
 expect(formatDateTime(stamp,{timeZone:'America/New_York'})).toBe('2026-12-20 19:08:08');
 expect(formatDateTime(stamp,{timeZone:'Europe/Stockholm'})).toBe('2026-12-21 01:08:08');
 expect(formatDateTime(new Date('2026-07-14T21:59:01Z'),{timeZone:'Europe/Stockholm'})).toBe('2026-07-14 23:59:01');
});

test('date-only values do not move across days and missing timestamps keep their fallback',()=>{
 expect(formatDateTime('2026-12-21',{timeZone:'America/New_York'})).toBe('2026-12-21');
 expect(formatDateTime('2026-02-31',{timeZone:'UTC'})).toBe('—');
 expect(formatDateTime(null,{fallback:'Not recorded'})).toBe('Not recorded');
 expect(formatDateTime('unavailable')).toBe('—');
});
