import type { Evaluation } from '../../../packages/shared-types';
import {isEvaluation} from '../../../packages/shared-types/validation';
chrome.runtime.onMessage.addListener((message: unknown, sender, respond) => {
 try { if (!sender.url || new URL(sender.url).origin !== 'http://localhost:5174' || sender.frameId !== 0) return false; } catch { return false; }
 if(typeof message!=='object' || message===null){respond({error:'INVALID_REQUEST'});return false;}
 const m = message as { id?: unknown; text?: unknown; cloud?: unknown; type?: unknown };
 if (m.type !== 'inspect' || typeof m.id !== 'string' || !/^[0-9a-f-]{36}$/.test(m.id) || typeof m.text !== 'string' || m.text.length > 64000 || typeof m.cloud !== 'boolean') { respond({error:'INVALID_REQUEST'}); return false; }
 chrome.runtime.sendNativeMessage('ai.contextshield.agent', { id:m.id,type:'inspect',text:m.text,destination:'http://localhost:5174',cloud:m.cloud }, (reply: {id?: string;result?: Evaluation;error?: string}) => {
  if(chrome.runtime.lastError || reply?.id !== m.id || !reply?.result) respond({id:m.id,error:'ENDPOINT_UNAVAILABLE'});
  else if(!isEvaluation(reply.result))respond({id:m.id,error:'INVALID_INSPECTION_RESPONSE'});
  else respond({id:m.id,result:reply.result});
 });
 return true;
});
