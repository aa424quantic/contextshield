import {afterEach,beforeEach,expect,it,vi} from 'vitest';

const id='12345678-1234-1234-1234-123456789abc';
const request={id,type:'inspect',text:'synthetic',cloud:false};
const valid={decision:'ALLOW',codes:['CHECKS_COMPLETED'],level:'LOW',findings:[],outgoingText:'synthetic',policyVersion:1,source:{application:'unknown',confidence:'UNKNOWN'}};
beforeEach(()=>vi.resetModules());
afterEach(()=>{vi.unstubAllGlobals();vi.useRealTimers();});

async function background(){
 const addListener=vi.fn(),sendNativeMessage=vi.fn();
 vi.stubGlobal('chrome',{runtime:{onMessage:{addListener},sendNativeMessage}});
 await import('../../apps/browser-extension/src/background');
 return {listener:addListener.mock.calls[0][0],sendNativeMessage};
}
it('rejects unsupported origins, frames and malformed requests without native access',async()=>{
 const {listener,sendNativeMessage}=await background();const respond=vi.fn();
 for(const sender of [{url:'https://example.test',frameId:0},{url:'http://localhost:5174',frameId:1},{url:'invalid',frameId:0}])expect(listener(request,sender,respond)).toBe(false);
 expect(listener(null,{url:'http://localhost:5174',frameId:0},respond)).toBe(false);
 expect(sendNativeMessage).not.toHaveBeenCalled();
});
it('ignores page-provided source and destination claims and validates native responses',async()=>{
 const {listener,sendNativeMessage}=await background();const respond=vi.fn();
 listener({...request,source:{confidence:'VERIFIED'},destination:'https://example.test'},{url:'http://localhost:5174/',frameId:0},respond);
 expect(sendNativeMessage.mock.calls[0][1]).toEqual({...request,destination:'http://localhost:5174'});
 const callback=sendNativeMessage.mock.calls[0][2];
 callback({id,result:{...valid,policyVersion:0}});
 expect(respond).toHaveBeenLastCalledWith({id,error:'INVALID_INSPECTION_RESPONSE'});
 callback({id,result:valid});expect(respond).toHaveBeenLastCalledWith({id,result:valid});
});
it('recovers from a stalled content bridge and ignores late replies',async()=>{
 vi.useFakeTimers();const addEventListener=vi.fn(),postMessage=vi.fn(),sendMessage=vi.fn();
 const window={addEventListener,postMessage};vi.stubGlobal('window',window);vi.stubGlobal('chrome',{runtime:{sendMessage}});
 await import('../../apps/browser-extension/src/content');
 const listener=addEventListener.mock.calls[0][1];
 const event={source:window,origin:'http://localhost:5174',data:{...request,channel:'contextshield-request'}};
 listener(event);const late=sendMessage.mock.calls[0][1];listener(event);
 expect(postMessage).toHaveBeenLastCalledWith(expect.objectContaining({error:'INSPECTION_BUSY'}),event.origin);
 await vi.advanceTimersByTimeAsync(12000);
 expect(postMessage).toHaveBeenLastCalledWith(expect.objectContaining({error:'INSPECTION_TIMEOUT'}),event.origin);
 const count=postMessage.mock.calls.length;late({id,result:valid});expect(postMessage).toHaveBeenCalledTimes(count);
 listener(event);expect(sendMessage).toHaveBeenCalledTimes(2);
});
