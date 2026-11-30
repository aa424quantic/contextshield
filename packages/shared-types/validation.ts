import type {Evaluation} from './index';
const record=(value:unknown):value is Record<string,unknown>=>typeof value==='object' && value!==null && !Array.isArray(value);
const text=(value:unknown,max=500):value is string=>typeof value==='string' && value.length<=max;
const integer=(value:unknown):value is number=>typeof value==='number' && Number.isSafeInteger(value) && value>=0;

// Shape validation is not authentication: this cooperative page remains bypassable.
export function isEvaluation(value:unknown):value is Evaluation {
 if(!record(value) || !['ALLOW','SANITIZE','REQUIRE_REVIEW','BLOCK'].includes(String(value.decision)) || !['LOW','HIGH','STRICT'].includes(String(value.level)))return false;
 if(!integer(value.policyVersion) || !Array.isArray(value.codes) || value.codes.length===0 || value.codes.length>100 || !value.codes.every(c=>text(c,200)))return false;
 if(!record(value.source) || !text(value.source.application,100) || !['VERIFIED','INFERRED','UNKNOWN'].includes(String(value.source.confidence)))return false;
 if(value.source.label!=null && !text(value.source.label))return false;
 if(value.source.path!=null && !text(value.source.path,32768))return false;
 if(!Array.isArray(value.findings) || value.findings.length>5000 || !value.findings.every(f=>record(f) && text(f.id,100) && text(f.category,100) && text(f.method,100) && text(f.rule,600) && ['BLOCK','REDACT'].includes(String(f.handling)) && integer(f.start) && integer(f.end) && f.start<f.end && f.end<=64000))return false;
 if(value.decision==='BLOCK' || value.decision==='REQUIRE_REVIEW')return value.outgoingText===null;
 return value.policyVersion>0 && text(value.outgoingText,64000);
}
