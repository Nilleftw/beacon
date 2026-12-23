// The same browser-local key is used by the legacy frontend.
const storageKey='fortiwatch-theme';

export function readLightPreference(){
 try{return window.localStorage.getItem(storageKey)==='light';}
 catch{return false;}
}

export function applyCarbonTheme(light){
 document.documentElement.classList.toggle('cds--g100',!light);
 document.documentElement.classList.toggle('cds--white',light);
 try{window.localStorage.setItem(storageKey,light?'light':'dark');}
 catch{/* Storage may be disabled; the current page can still switch themes. */}
}
