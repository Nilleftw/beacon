import {test} from 'node:test';
import assert from 'node:assert/strict';
import {formatDateTime,regionalDayRange} from './display-datetime.mjs';
import {normalizeRegion} from './region-preference.mjs';

test('Stockholm daylight transitions use the instant and selected display zone',()=>{
 const timeZone='Europe/Stockholm';
 assert.equal(formatDateTime('2026-03-29T00:59:59Z',{timeZone}),'2026-03-29 01:59:59');
 assert.equal(formatDateTime('2026-03-29T01:00:00Z',{timeZone}),'2026-03-29 03:00:00');
 assert.equal(formatDateTime('2026-10-25T01:00:00Z',{timeZone}),'2026-10-25 02:00:00');
 assert.equal(formatDateTime('2026-07-14T22:00:00Z',{timeZone}),'2026-07-15 00:00:00');
 assert.equal(formatDateTime('2026-07-14T22:00:00Z',{timeZone:'UTC'}),'2026-07-14 22:00:00');
});
test('date order, 12-hour clock, date-only invariance and invalid fallbacks',()=>{
 assert.equal(formatDateTime('2026-07-14T16:05:06Z',{timeZone:'UTC',dateFormat:'dmy',hourFormat:'12'}),'14/07/2026 04:05:06 PM');
 assert.equal(formatDateTime('2026-07-14T00:00:00Z',{timeZone:'UTC',dateFormat:'mdy',hourFormat:'12'}),'07/14/2026 12:00:00 AM');
 assert.equal(formatDateTime('2026-07-14',{timeZone:'America/Adak',dateFormat:'dmy',hourFormat:'12'}),'14/07/2026');
 assert.equal(formatDateTime('2026-07-14',{timeZone:'Pacific/Kiritimati',dateFormat:'dmy',hourFormat:'12'}),'14/07/2026');
 assert.equal(formatDateTime('2026-02-31'),'—');
 assert.equal(formatDateTime(null,{fallback:'Not recorded'}),'Not recorded');
 assert.deepEqual(normalizeRegion({timeZone:'Arbitrary/Unsupported',dateFormat:'anything',hourFormat:'24 hours'}),
  {timeZone:'',dateFormat:'iso',hourFormat:'24'});
});

test('audit custom bounds match local 23-hour and 25-hour calendar days',()=>{
 assert.deepEqual(regionalDayRange('2026-03-29','2026-03-29','Europe/Stockholm'),{
  from:'2026-03-28T23:00:00.000Z',to:'2026-03-29T21:59:59.999999Z',
 });
 assert.deepEqual(regionalDayRange('2026-10-25','2026-10-25','Europe/Stockholm'),{
  from:'2026-10-24T22:00:00.000Z',to:'2026-10-25T22:59:59.999999Z',
 });
 assert.deepEqual(regionalDayRange('','2026-07-14','UTC'),{from:null,to:'2026-07-14T23:59:59.999999Z'});
 assert.equal(regionalDayRange('2011-12-30','2011-12-30','Pacific/Apia'),null);
});
