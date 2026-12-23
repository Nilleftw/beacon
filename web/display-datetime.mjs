import {browserTimeZone,getRegion} from './region-preference.mjs';

const formatters=new Map();
const dateOnly=/^\d{4}-\d{2}-\d{2}$/;

function displayDate(year,month,day,dateFormat){
 if(dateFormat==='dmy')return `${day}/${month}/${year}`;
 if(dateFormat==='mdy')return `${month}/${day}/${year}`;
 return `${year}-${month}-${day}`;
}

export function formatDateTime(value,{timeZone,fallback='—',dateFormat='iso',hourFormat='24'}={}){
 const instant=value instanceof Date?value.getTime():typeof value==='string'?Date.parse(value):NaN;
 if(!Number.isFinite(instant))return fallback;
 // A calendar date never changes day when the display time zone changes.
 if(typeof value==='string'&&dateOnly.test(value)){
  if(new Date(instant).toISOString().slice(0,10)!==value)return fallback;
  return displayDate(...value.split('-'),dateFormat);
 }
 const hourCycle=hourFormat==='12'?'h12':'h23';
 const key=JSON.stringify([timeZone,hourCycle]);
 if(!formatters.has(key)){
  formatters.set(key,new Intl.DateTimeFormat('en-US',{
   timeZone,calendar:'gregory',numberingSystem:'latn',year:'numeric',month:'2-digit',day:'2-digit',
   hour:'2-digit',minute:'2-digit',second:'2-digit',hourCycle,
  }));
 }
 const parts=Object.fromEntries(formatters.get(key).formatToParts(instant).map(part=>[part.type,part.value]));
 const date=displayDate(parts.year.padStart(4,'0'),parts.month,parts.day,dateFormat);
 return `${date} ${parts.hour}:${parts.minute}:${parts.second}${parts.dayPeriod?' '+parts.dayPeriod:''}`;
}

export const regionalTimeZone=(settings=getRegion())=>settings.timeZone||browserTimeZone();

export function formatRegionalDateTime(value,{settings=getRegion(),fallback='—'}={}){
 return formatDateTime(value,{...settings,timeZone:regionalTimeZone(settings),fallback});
}

const dayMs=86_400_000;
// Find the first instant at the local calendar boundary. Search by calendar
// date rather than subtracting an assumed UTC offset or adding 24 local hours.
function dayBoundary(day,timeZone){
 let lo=Date.parse(day+'T00:00:00Z')-2*dayMs,hi=lo+4*dayMs;
 while(lo<hi){
  const midpoint=Math.floor((lo+hi)/2);
  if(formatDateTime(new Date(midpoint),{timeZone}).slice(0,10)<day)lo=midpoint+1;
  else hi=midpoint;
 }
 return lo;
}

export function regionalDayRange(from,to,timeZone=regionalTimeZone()){
 const valid=day=>dateOnly.test(day)&&formatDateTime(day,{fallback:null})===day;
 if((from&&!valid(from))||(to&&!valid(to))||(from&&to&&from>to))return null;
 const start=from?dayBoundary(from,timeZone):null;
 const nextDate=to?new Date(Date.parse(to+'T00:00:00Z')+dayMs).toISOString().slice(0,10):null;
 const end=nextDate?dayBoundary(nextDate,timeZone):null;
 if(start!==null&&end!==null&&start>=end)return null; // A zone can skip a whole date.
 return {
  from:start!==null?new Date(start).toISOString():null,
  // The audit endpoint applies an inclusive timestamp bound at DB precision.
  to:end!==null?new Date(end-1).toISOString().replace(/Z$/,'999Z'):null,
 };
}
