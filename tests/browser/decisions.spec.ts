import {test,expect} from '@playwright/test';

// These tests run the real UI/gate with a synthetic page transport, not an installed native host.
for(const scenario of ['ALLOW','REQUIRE_REVIEW','BLOCK','MALFORMED','POLICY_CHANGED'] as const){
 test(`submission gate: ${scenario}`,async({page})=>{
  await page.addInitScript(mode=>{
   let count=0;
   window.addEventListener('message',event=>{
    if(event.data?.channel!=='contextshield-request')return;
    count++;
    const decision=mode==='REQUIRE_REVIEW'||mode==='BLOCK'?mode:'ALLOW';
    const result={decision,codes:[mode],level:'LOW',findings:[],outgoingText:decision==='ALLOW'?event.data.text:null,policyVersion:mode==='POLICY_CHANGED'?count:1,source:{application:'unknown',confidence:'UNKNOWN'}};
    window.postMessage({channel:'contextshield-response',id:event.data.id,result:mode==='MALFORMED'?{decision:'ALLOW'}:result},location.origin);
   });
  },scenario);
  await page.goto('/');await page.getByTestId('prompt').fill('Explain a loop');await page.getByRole('button',{name:'Send to controlled demo'}).click();
  if(scenario==='ALLOW'){
   await expect(page.getByTestId('response')).toContainText('Explain a loop');
   await expect(page.getByTestId('response')).toContainText('Controlled demo');
  }else{
   const error=scenario==='MALFORMED'?'Invalid inspection response':scenario==='POLICY_CHANGED'?'Final payload or policy changed':scenario;
   await expect(page.getByRole('alert')).toContainText(error);
   await expect(page.getByTestId('response')).toHaveCount(0);
  }
 });
}
