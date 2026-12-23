import {fileURLToPath} from 'node:url';
import shared from './vite.config.mjs';

export default {
 ...shared,
 root:fileURLToPath(new URL('./app/',import.meta.url)),
 publicDir:fileURLToPath(new URL('../frontend/public/',import.meta.url)),
 build:{...shared.build,outDir:'../dist',emptyOutDir:true},
};
