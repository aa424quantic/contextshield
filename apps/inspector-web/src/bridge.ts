import type { Evaluation } from '../../../packages/shared-types';
import {isEvaluation} from '../../../packages/shared-types/validation';
export function inspect(text:string,cloud=false):Promise<Evaluation> {
 return new Promise((resolve,reject)=>{
  const id=crypto.randomUUID();
  const timer=setTimeout(()=>{window.removeEventListener('message',receive);reject(new Error('Endpoint unavailable. Install the extension and enroll the Windows agent. No submission was made.'));},15000);
  function receive(event:MessageEvent) {
   if(event.source!==window || event.origin!==location.origin || event.data?.channel!=='contextshield-response' || event.data.id!==id)return;
   clearTimeout(timer);window.removeEventListener('message',receive);
   if(event.data.error)reject(new Error('Inspection failed: '+event.data.error));
   else if(!isEvaluation(event.data.result))reject(new Error('Invalid inspection response. Submission blocked.'));
   else resolve(event.data.result);
  }
  window.addEventListener('message',receive);window.postMessage({channel:'contextshield-request',id,text,cloud},location.origin);
 });
}
