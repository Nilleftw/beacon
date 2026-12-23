import {defineConfig,devices} from '@playwright/test';

const origin='http://127.0.0.1:4187';

export default defineConfig({
 testDir:'./tests/browser',
 use:{...devices['Desktop Chrome'],baseURL:origin,colorScheme:'dark'},
 webServer:{
  command:'./node_modules/.bin/vite preview --config vite.app.config.mjs --host 127.0.0.1 --port 4187 --strictPort',
  url:origin,reuseExistingServer:false,timeout:30_000,
 },
});
