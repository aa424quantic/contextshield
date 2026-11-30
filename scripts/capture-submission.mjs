// Real UI and native-engine captures using isolated synthetic test data.
import {readFile,writeFile,unlink} from 'node:fs/promises';
const source=await readFile('tests/acceptance.mjs','utf8');
const setup=source.slice(0,source.indexOf('\ntry{'));
const body=String.raw`
const out=resolve('artifacts/video');await mkdir(out,{recursive:true});
let inspectorServer;
const scenes=[];
async function shot(page,name,narration){await page.waitForTimeout(600);await page.screenshot({path:resolve(out,name+'.png')});scenes.push({name,narration});}
try{
 await run([serverDll,'--bootstrap']);await start();await api('/api/login','POST',{username:'acceptance',password});
 const policy=await api('/api/template');policy.unknownSource='ALLOW';
 const row=await api('/api/policies','POST',policy);await api('/api/policies/'+row.id+'/publish','POST',{});
 const enrollment=await api('/api/devices','POST',{name:'Video demonstration device',group:'synthetic'});enrollment.server='http://localhost:5089';const file=resolve(root,'enrollment.json');await writeFile(file,JSON.stringify(enrollment));await run([agentDll,'--enroll',file]);
 adminServer=spawn(process.execPath,['node_modules/vite/bin/vite.js','--config','apps/admin-web/vite.config.ts','--port','5273'],{env:{...env,CONTEXTSHIELD_PROXY_TARGET:'http://localhost:5089'},stdio:'ignore'});
 inspectorServer=spawn(process.execPath,['node_modules/vite/bin/vite.js','--config','apps/inspector-web/vite.config.ts','--port','5274'],{env,stdio:'ignore'});
 for(const port of [5273,5274])for(let i=0;i<100;i++){try{if((await fetch('http://localhost:'+port)).ok)break;}catch{}await new Promise(r=>setTimeout(r,100));}
 browser=await chromium.launch();const context=await browser.newContext({bypassCSP:true,viewport:{width:1440,height:1000},recordVideo:{dir:resolve(out,'raw'),size:{width:1440,height:1000}}});const page=await context.newPage();
 await page.exposeFunction('videoNativeInspect',text=>native(text));
 await page.addInitScript(()=>window.addEventListener('message',async e=>{if(e.source!==window||e.data?.channel!=='contextshield-request')return;try{const result=await window.videoNativeInspect(e.data.text);window.postMessage({channel:'contextshield-response',id:e.data.id,result},location.origin);}catch{window.postMessage({channel:'contextshield-response',id:e.data.id,error:'NATIVE_CAPTURE_FAILED'},location.origin);}}));
 page.on('pageerror',error=>console.log('Capture page error: '+error.message));
 await page.goto('http://localhost:5274');await page.getByTestId('prompt').waitFor();
 await shot(page,'01-introduction','Employees need AI, but their prompts can contain confidential information. ContextShield puts company policy before sharing. This recording shows the real prototype with synthetic data. The recording harness connects the Inspector to the actual Windows agent; policy decisions are not mocked.');
 const admin=await browser.newPage({viewport:{width:1440,height:1000}});await admin.goto('http://localhost:5273');await admin.getByLabel('Administrator',{exact:true}).fill('acceptance');await admin.getByLabel('Password',{exact:true}).fill(password);await admin.getByRole('button',{name:'Sign in',exact:true}).click();await admin.getByRole('heading',{name:'Overview',exact:true}).waitFor();
 await shot(admin,'02-administration','Administrators manage policy centrally. A published policy is signed, and the enrolled Windows agent verifies it before applying the rules. A valid cached policy supports offline checks. This demonstration uses a separate temporary organization.');
 await page.getByTestId('prompt').fill('password=synthetic-secret');await page.getByRole('button',{name:'Inspect locally',exact:true}).click();await page.getByText('SANITIZE',{exact:true}).waitFor();
 await shot(page,'03-sanitization','Here a synthetic password triggers sanitization. The sensitive value is replaced with a placeholder. The decision trace shows the policy version and the permitted outgoing text. Unknown source information remains explicitly unknown.');
 await page.getByRole('button',{name:'Send to controlled demo',exact:true}).click();await page.getByTestId('response').waitFor();await page.getByTestId('response').scrollIntoViewIfNeeded();
 await shot(page,'04-approved-payload','Before submission, the final payload is checked again. This controlled demo receives only the approved text. Its response is a local echo, not an AI answer. The interface labels that distinction explicitly.');
 await page.getByTestId('prompt').fill('DEMO-PROHIBITED-PROJECT');await page.getByRole('button',{name:'Inspect locally',exact:true}).click();await page.getByText('BLOCK',{exact:true}).waitFor();await page.evaluate(()=>scrollTo(0,0));
 await shot(page,'05-block','A mandatory prohibited keyword blocks the request. No outgoing payload is authorized, and there is no employee override in this workflow. Inspection intensity cannot bypass a mandatory restriction.');
 policy.unknownSource='REQUIRE_REVIEW';await api('/api/policies/'+row.id,'PUT',policy);await api('/api/policies/'+row.id+'/publish','POST',{});
 await page.getByTestId('prompt').fill('Explain a loop');await page.getByRole('button',{name:'Inspect locally',exact:true}).click();await page.getByText('REQUIRE_REVIEW',{exact:true}).waitFor();
 await shot(page,'06-policy-update','Now the administrator publishes a stricter rule for unknown sources. On the next inspection, the agent applies signed policy version two. Even this harmless prompt requires review because its source cannot be verified.');
 await page.getByRole('heading',{name:'Firebase AI Logic',exact:true}).scrollIntoViewIfNeeded();
 await shot(page,'07-hybrid-controls','Firebase AI Logic provides the hybrid AI controls. Local generation requires a compatible browser and model. Cloud generation requires explicit consent and policy clearance. No inference is executed in this isolated recording. A separate live AI demonstration is still needed before submission.');
 await page.evaluate(()=>scrollTo(0,0));
 await shot(page,'08-coverage','Today, protection covers the ContextShield Inspector. It does not intercept every website or provide verified document provenance. Managed browser enforcement is future work. ContextShield: enable AI, protect what matters.');
 await writeFile(resolve(out,'scenes.json'),JSON.stringify(scenes,null,2));await context.close();await admin.close();console.log('Captured '+scenes.length+' real UI scenes.');
}finally{if(browser)await browser.close();if(adminServer)adminServer.kill();if(inspectorServer)inspectorServer.kill();await stop();}
`;
await writeFile('tests/.capture-submission.generated.mjs',setup+body);
try { await import('../tests/.capture-submission.generated.mjs'); }
finally { await unlink('tests/.capture-submission.generated.mjs'); }
