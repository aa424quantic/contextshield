// Page messages carry only untrusted content. Source and policy claims are never accepted.
export {};
export {};
let pending = false;
window.addEventListener('message', (event: MessageEvent) => {
 if(event.source !== window || event.origin !== 'http://localhost:5174') return;
 const m = event.data;
 if(!m || m.channel !== 'contextshield-request' || typeof m.id !== 'string' || !/^[0-9a-f-]{36}$/.test(m.id) || typeof m.text !== 'string' || m.text.length > 64000 || typeof m.cloud !== 'boolean') return;
 if(pending) { window.postMessage({channel:'contextshield-response',id:m.id,error:'INSPECTION_BUSY'},event.origin); return; }
 pending=true;
 let completed=false;
 const finish=(reply:unknown)=>{
  if(completed)return;
  completed=true;pending=false;clearTimeout(timer);
  window.postMessage({...(typeof reply==='object' && reply!==null?reply:{error:'ENDPOINT_UNAVAILABLE'}),channel:'contextshield-response',id:m.id},event.origin);
 };
 const timer=setTimeout(()=>finish({error:'INSPECTION_TIMEOUT'}),12000);
 try {
  chrome.runtime.sendMessage({id:m.id,type:'inspect',text:m.text,cloud:m.cloud}, reply=>{
   const error=chrome.runtime.lastError;
   finish(error?{error:'ENDPOINT_UNAVAILABLE'}:reply);
  });
 } catch {finish({error:'ENDPOINT_UNAVAILABLE'});}
});
