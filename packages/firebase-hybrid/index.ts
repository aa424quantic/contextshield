import { initializeApp, getApps } from 'firebase/app';
import { initializeAppCheck, ReCaptchaEnterpriseProvider } from 'firebase/app-check';
import { getAI, getGenerativeModel, GoogleAIBackend, InferenceMode } from 'firebase/ai';
const config={apiKey:import.meta.env.VITE_FIREBASE_API_KEY,projectId:import.meta.env.VITE_FIREBASE_PROJECT_ID,appId:import.meta.env.VITE_FIREBASE_APP_ID};
let initialized=false;
let localModel:ReturnType<typeof getGenerativeModel>|undefined;
let cloudModel:ReturnType<typeof getGenerativeModel>|undefined;
export function configured(){return !!(config.apiKey && config.projectId && config.appId && import.meta.env.VITE_RECAPTCHA_SITE_KEY);}
function model(cloud:boolean){
 if(!cloud){
  const browser=globalThis as typeof globalThis & {window?:{LanguageModel?:{create?:unknown;availability?:unknown}}};
  const api=browser.window?.LanguageModel;
  if(typeof api?.create!=='function' || typeof api?.availability!=='function')throw new Error('Local AI is unavailable: Chrome LanguageModel API is not enabled. Open this app in supported desktop Chrome, enable the Prompt API, restart Chrome, and initialize again. No inference request was sent.');
 }
 if(cloud && cloudModel)return cloudModel;
 if(!cloud && localModel)return localModel;
 if(!configured())throw new Error('Firebase configuration missing. Deterministic native inspection remains available.');
 const app=getApps()[0]??initializeApp(config);
 if(!initialized){initializeAppCheck(app,{provider:new ReCaptchaEnterpriseProvider(import.meta.env.VITE_RECAPTCHA_SITE_KEY),isTokenAutoRefreshEnabled:true});initialized=true;}
 const instance=getGenerativeModel(getAI(app,{backend:new GoogleAIBackend()}),{mode:cloud?InferenceMode.ONLY_IN_CLOUD:InferenceMode.ONLY_ON_DEVICE});
 // Defense against the installed SDK's cloud dispatch when its browser adapter is absent.
 // Fail closed if a future SDK changes this internal capability instead of guessing.
 const adapter=(instance as unknown as {chromeAdapter?:{mode?:string}}).chromeAdapter;
 if(!cloud && adapter?.mode!==InferenceMode.ONLY_ON_DEVICE)throw new Error('Firebase local-only adapter is unavailable. No inference request was sent.');
 if(cloud)cloudModel=instance;else localModel=instance;
 return instance;
}
export async function prepareLocal(progress:(value:number)=>void){const m=model(false);await m.initializeDeviceModel(progress);return m;}
export async function infer(text:string,cloud:boolean){
 let timer:ReturnType<typeof setTimeout>|undefined;
 try {
  const response=await Promise.race([
   model(cloud).generateContent(text),
   new Promise<never>((_,reject)=>{timer=setTimeout(()=>reject(new Error(`${cloud?'Cloud':'On-device'} inference did not finish within 90 seconds. Reload this page and initialize the model again before retrying. The browser may still be processing the previous request.`)),90_000);})
  ]);
  const output=response.response.text();
  if(!output.trim())throw new Error(`${cloud?'Cloud':'On-device'} model returned no answer. Try a short English prompt such as "Explain a loop".`);
  const source=response.response.inferenceSource ?? 'NOT_REPORTED';
  if(!cloud && source.toLowerCase()!=='on_device')throw new Error(`Local inference could not be confirmed (reported source: ${source}). No answer is displayed.`);
  return {text:output,source};
 } finally {if(timer!==undefined)clearTimeout(timer);}
}
