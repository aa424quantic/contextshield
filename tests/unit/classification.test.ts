import {beforeEach,expect,it,vi} from 'vitest';
const inference=vi.hoisted(()=>vi.fn());
vi.mock('../../packages/firebase-hybrid/index',()=>({infer:inference}));
import {classifyLocally} from '../../packages/firebase-hybrid/classification';
beforeEach(()=>inference.mockReset());
it.each(['SENSITIVE','NOT_DETECTED','UNCERTAIN'])('reports %s only as advisory local output',async classification=>{
 inference.mockResolvedValue({text:JSON.stringify({classification}),source:'on_device'});
 const result=await classifyLocally('synthetic text');
 expect(inference).toHaveBeenCalledWith(expect.stringContaining(JSON.stringify('synthetic text')),false);
 expect(result.source).toBe('on_device');expect(result.text).toContain('not a disclosure permission');
});
it.each(['not JSON','{}','{"classification":"ALLOW"}'])('rejects invalid model output %#',async text=>{
 inference.mockResolvedValue({text,source:'on_device'});await expect(classifyLocally('synthetic')).rejects.toThrow();
});
