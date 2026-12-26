import {copyFileSync,writeFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import shared from './vite.config.mjs';
const legal={name:'beacon-pages-legal',closeBundle(){
 const out=new URL('./pages-dist/',import.meta.url);
 for(const name of ['LICENSE','NOTICE'])copyFileSync(new URL('../'+name,import.meta.url),new URL(name,out));
 writeFileSync(new URL('.nojekyll',out),'');
}};
const plugin={name:'beacon-pages-demo-only',enforce:'pre',transform(code,id){
 if(!id.endsWith('/web/live.jsx'))return null;
 const asset="'/brand/beacon-'";
 const start='<main ref={main} id="main-content" className="workspace" tabIndex={-1}>';
 const importAction='<Button ref={customerImportLink} kind="ghost" size="md" href="#/assets/import/customers">Import CSV</Button>';
 const importDenied='This account does not have permission to import devices from a file.';
 if(![asset,start,importAction,importDenied].every(value=>code.includes(value)))throw Error('Demo entry requires review after application changes');
 return code.replace(importAction,'').replace(importDenied,'CSV import is disabled in this demo. Use fictional data only.').replace(asset,"import.meta.env.BASE_URL+'brand/beacon-'").replace(start,start+'<Grid fullWidth><Column sm={4} md={8} lg={16}><InlineNotification kind="info" lowContrast hideCloseButton title="Interactive demo" subtitle="Fictional inventory and advisories. Model evidence is a static sample, not a live check. Finding work and selected settings reset on reload. Other writes, external links and real integrations are disabled."/></Column></Grid>');
}};
export default {...shared,root:fileURLToPath(new URL('./pages-demo/',import.meta.url)),base:'./',
 publicDir:fileURLToPath(new URL('../frontend/public/',import.meta.url)),plugins:[plugin,legal,...(shared.plugins??[])],
 build:{...shared.build,outDir:'../pages-dist',emptyOutDir:true,target:'esnext'}};
