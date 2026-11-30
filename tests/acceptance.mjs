// Real server + real native stdio protocol. Synthetic data; isolated workspace state.
import {spawn} from 'node:child_process';
import {randomBytes,randomUUID} from 'node:crypto';
import {mkdir,writeFile} from 'node:fs/promises';
import {resolve} from 'node:path';
import assert from 'node:assert/strict';
import {chromium,expect} from '@playwright/test';
const root=resolve('.local','acceptance-'+randomUUID());await mkdir(root,{recursive:true});
const password=randomBytes(30).toString('base64');
const env={...process.env,ASPNETCORE_ENVIRONMENT:'Development',ASPNETCORE_URLS:'http://localhost:5089',CONTEXTSHIELD_DATA:resolve(root,'server'),CONTEXTSHIELD_CLIENT_DATA:resolve(root,'client'),CONTEXTSHIELD_ADMIN:'acceptance',CONTEXTSHIELD_PASSWORD:password};
const serverDll=resolve('artifacts/server/ContextShield.Server.dll');
const agentDll=resolve('artifacts/agent/ContextShield.Agent.dll');
function run(args){return new Promise((ok,bad)=>{const p=spawn('dotnet',args,{env,stdio:'ignore'});p.on('error',bad);p.on('exit',code=>code===0?ok():bad(new Error('Child failed '+code)));});}
let server,adminServer,browser;
async function start(){server=spawn('dotnet',[serverDll],{env,stdio:'ignore'});for(let i=0;i<100;i++){try{if((await fetch('http://localhost:5089/health')).ok)return;}catch{}await new Promise(r=>setTimeout(r,100));}throw new Error('Server startup timeout');}
async function stop(){if(!server || server.exitCode!==null)return;await new Promise(resolve=>{server.once('exit',resolve);server.kill();});}
let cookie='';
async function api(path,method='GET',body){const r=await fetch('http://localhost:5089'+path,{method,headers:{'content-type':'application/json','X-ContextShield':'1',cookie},body:body===undefined?undefined:JSON.stringify(body)});if(r.headers.get('set-cookie'))cookie=r.headers.get('set-cookie').split(';')[0];assert.ok(r.ok,`${path}: ${r.status}`);return r.status===204?undefined:r.json();}
function native(text){return new Promise((ok,bad)=>{const id=randomUUID();const child=spawn('dotnet',[agentDll,'--native'],{env,stdio:['pipe','pipe','pipe']});const body=Buffer.from(JSON.stringify({id,type:'inspect',text,destination:'http://localhost:5174',cloud:false}));const header=Buffer.alloc(4);header.writeUInt32LE(body.length);let output=Buffer.alloc(0);const timer=setTimeout(()=>{child.kill();bad(new Error('Native timeout'));},20000);child.stdout.on('data',chunk=>{output=Buffer.concat([output,chunk]);if(output.length>=4 && output.length>=4+output.readUInt32LE(0)){clearTimeout(timer);child.stdin.end();try{const result=JSON.parse(output.subarray(4,4+output.readUInt32LE(0)));assert.equal(result.id,id);ok(result.result);}catch(e){bad(e);}}});child.on('error',bad);child.on('exit',()=>{if(output.length<4){clearTimeout(timer);bad(new Error('Native host exited without response'));}});child.stdin.write(Buffer.concat([header,body]));});}
try{
 await run([serverDll,'--bootstrap']);await start();
 await api('/api/login','POST',{username:'acceptance',password});
 const policy=await api('/api/template');policy.unknownSource='ALLOW';
 const row=await api('/api/policies','POST',policy);await api(`/api/policies/${row.id}/publish`,'POST',{});
 // Actual administrator UI against the real temporary server, no API mocks.
 adminServer=spawn(process.execPath,['node_modules/vite/bin/vite.js','--config','apps/admin-web/vite.config.ts','--port','5273'],{env:{...env,CONTEXTSHIELD_PROXY_TARGET:'http://localhost:5089'},stdio:'ignore'});
 for(let i=0;i<100;i++){try{if((await fetch('http://localhost:5273')).ok)break;}catch{}await new Promise(r=>setTimeout(r,100));}
 browser=await chromium.launch();const page=await browser.newPage({viewport:{width:1440,height:1000}});await page.goto('http://localhost:5273');await page.getByLabel('Administrator',{exact:true}).fill('acceptance');await page.getByLabel('Password',{exact:true}).fill(password);await page.getByRole('button',{name:'Sign in',exact:true}).click();await page.getByRole('heading',{name:'Overview',exact:true}).waitFor();
 await expect(page.locator('.metrics article').nth(1).locator('strong')).toHaveText('1');await mkdir('docs/screenshots',{recursive:true});await page.screenshot({path:'docs/screenshots/overview.png',fullPage:true});
 await page.getByRole('button',{name:'Policy Simulator',exact:true}).click();await page.getByLabel('Source verification').selectOption('VERIFIED');await page.getByLabel('Synthetic content').fill('password=synthetic-secret');await page.getByRole('button',{name:'Evaluate policy',exact:true}).click();await page.getByText('REDACTED_AND_REINSPECTED',{exact:true}).waitFor();await page.screenshot({path:'docs/screenshots/simulator.png',fullPage:true});await browser.close();browser=undefined;adminServer.kill();adminServer=undefined;console.log('PASS real administrator UI login and simulator');
 const enrollment=await api('/api/devices','POST',{name:'Synthetic acceptance device',group:'test'});enrollment.server='http://localhost:5089';const file=resolve(root,'enrollment.json');await writeFile(file,JSON.stringify(enrollment));await run([agentDll,'--enroll',file]);
 let result=await native('Explain a loop');assert.equal(result.decision,'ALLOW');assert.equal(result.source.confidence,'UNKNOWN');assert.equal(result.policyVersion,1);console.log('PASS real native ALLOW / unknown provenance / signed policy v1');
 result=await native('password=synthetic-secret');assert.equal(result.decision,'SANITIZE');assert.equal(result.outgoingText,'[REDACTED_SECRET]');console.log('PASS real native sanitization and final scan');
 result=await native('DEMO-PROHIBITED-PROJECT');assert.equal(result.decision,'BLOCK');assert.equal(result.outgoingText,null);console.log('PASS mandatory BLOCK');
 await stop();result=await native('Explain a loop offline');assert.equal(result.decision,'ALLOW');assert.equal(result.policyVersion,1);console.log('PASS offline cached signed policy');
 await start();policy.unknownSource='REQUIRE_REVIEW';await api(`/api/policies/${row.id}`,'PUT',policy);await api(`/api/policies/${row.id}/publish`,'POST',{});
 result=await native('Explain a loop');assert.equal(result.decision,'REQUIRE_REVIEW');assert.equal(result.policyVersion,2);console.log('PASS policy update v2 and REQUIRE_REVIEW');
 await api(`/api/devices/${enrollment.id}/revoke`,'POST',{});result=await native('Explain a loop');assert.equal(result.decision,'BLOCK');console.log('PASS online revocation blocks cached policy');
 console.log('Acceptance: 6 scenarios passed. Clipboard tray and actual browser installation were not exercised.');
}finally{if(browser)await browser.close();if(adminServer)adminServer.kill();await stop();}
