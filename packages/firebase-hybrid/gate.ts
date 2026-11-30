import type { Evaluation } from '../shared-types';
import {isEvaluation} from '../shared-types/validation';
export type Inspect = (text:string, cloud:boolean)=>Promise<Evaluation>;
export type Infer = (text:string)=>Promise<{text:string;source:string}>;
// Every outgoing payload receives fresh native inspection. A result from an earlier preview is insufficient.
export async function protectedInference(text:string, cloud:boolean, consent:boolean, inspect:Inspect, infer:Infer) {
 if(cloud && !consent)throw new Error('Explicit cloud consent required');
 const first=await inspect(text,cloud);
 if(!isEvaluation(first))throw new Error('Invalid inspection response. Submission blocked.');
 if(!['ALLOW','SANITIZE'].includes(first.decision) || first.outgoingText===null)throw new Error(first.codes.join(', '));
 const final=await inspect(first.outgoingText,cloud);
 if(!isEvaluation(final))throw new Error('Invalid inspection response. Submission blocked.');
 if(final.decision!=='ALLOW' || final.outgoingText!==first.outgoingText || final.policyVersion!==first.policyVersion)throw new Error('Final payload or policy changed; inspect again');
 return infer(final.outgoingText);
}
