import {describe,it,expect,vi} from 'vitest';
import {protectedInference} from '../../packages/firebase-hybrid/gate';
import type {Evaluation} from '../../packages/shared-types';
const allow=(text='clean'):Evaluation=>({decision:'ALLOW',codes:['CHECKS_COMPLETED'],level:'HIGH',findings:[],outgoingText:text,policyVersion:1,source:{application:'unknown',confidence:'UNKNOWN'}});
describe('outgoing privacy gate',()=>{
 it('requires explicit cloud consent before inspection or inference',async()=>{const scan=vi.fn(),infer=vi.fn();await expect(protectedInference('raw',true,false,scan,infer)).rejects.toThrow('consent');expect(scan).not.toHaveBeenCalled();expect(infer).not.toHaveBeenCalled();});
 it.each(['BLOCK','REQUIRE_REVIEW'] as const)('never sends a %s payload',async decision=>{const infer=vi.fn();await expect(protectedInference('raw',true,true,async()=>({...allow(),decision,outgoingText:null}),infer)).rejects.toThrow();expect(infer).not.toHaveBeenCalled();});
 it('sends only reinspected sanitized text',async()=>{const scan=vi.fn().mockResolvedValueOnce({...allow('[REDACTED_SECRET]'),decision:'SANITIZE'}).mockResolvedValueOnce(allow('[REDACTED_SECRET]'));const infer=vi.fn().mockResolvedValue({text:'answer',source:'IN_CLOUD'});await protectedInference('password=synthetic',true,true,scan,infer);expect(infer).toHaveBeenCalledWith('[REDACTED_SECRET]');expect(scan).toHaveBeenNthCalledWith(2,'[REDACTED_SECRET]',true);});
 it('blocks when policy changes between checks',async()=>{const scan=vi.fn().mockResolvedValueOnce(allow()).mockResolvedValueOnce({...allow(),policyVersion:2});const infer=vi.fn();await expect(protectedInference('clean',false,false,scan,infer)).rejects.toThrow('changed');expect(infer).not.toHaveBeenCalled();});
 it('does not invoke cloud fallback on local errors',async()=>{const infer=vi.fn().mockRejectedValue(new Error('local unavailable'));await expect(protectedInference('clean',false,false,async()=>allow(),infer)).rejects.toThrow('local unavailable');expect(infer).toHaveBeenCalledTimes(1);});
 it('blocks native failures',async()=>{const infer=vi.fn();await expect(protectedInference('raw',true,true,async()=>{throw new Error('missing agent');},infer)).rejects.toThrow('missing agent');expect(infer).not.toHaveBeenCalled();});
});
