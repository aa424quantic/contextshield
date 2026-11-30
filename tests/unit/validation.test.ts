import {expect,it,vi} from 'vitest';
import {isEvaluation} from '../../packages/shared-types/validation';
import {protectedInference} from '../../packages/firebase-hybrid/gate';
const valid={decision:'ALLOW',codes:['CHECKS_COMPLETED'],level:'LOW',findings:[],outgoingText:'synthetic',policyVersion:1,source:{application:'unknown',confidence:'UNKNOWN'}};
it.each([null,{}, {...valid,policyVersion:0},{...valid,decision:'BYPASS'},{...valid,outgoingText:undefined},{...valid,source:{confidence:'PUBLIC'}},{...valid,decision:'BLOCK'},{...valid,findings:[{id:'1',category:'SECRET',start:4,end:2,method:'D',rule:'x',handling:'REDACT'}]}])('rejects a malformed decision %#',value=>expect(isEvaluation(value)).toBe(false));
it('accepts a restrictive missing-policy response',()=>expect(isEvaluation({...valid,policyVersion:0,decision:'BLOCK',outgoingText:null})).toBe(true));
it('does not call the sink after malformed final inspection',async()=>{
 const scan=vi.fn().mockResolvedValueOnce(valid).mockResolvedValueOnce({...valid,outgoingText:undefined});const sink=vi.fn();
 await expect(protectedInference('synthetic',false,false,scan,sink)).rejects.toThrow('Invalid inspection');expect(sink).not.toHaveBeenCalled();
});
