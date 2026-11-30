import {defineConfig} from '@playwright/test';
// A separate port keeps automated tests away from the user's live Inspector.
export default defineConfig({testDir:'tests/browser',use:{baseURL:'http://localhost:5274'},webServer:{command:'npm run dev:inspector -- --port 5274',url:'http://localhost:5274',reuseExistingServer:false},reporter:'list'});
