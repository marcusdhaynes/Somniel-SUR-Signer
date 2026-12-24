// PHEME-only authority. Deliberately not imported by existing production CLI/workflow.
import crypto from 'node:crypto';
import {assert} from './archive.mjs';
import {canonical,payload,sha256,verify,validate,isDer} from './protocol.mjs';
import {registry,rejectOtherAppPin} from './pheme-pin-registry.mjs';
export const APP='pheme',REPO='marcusdhaynes/Pheme',KEY='pheme-sur-2026-1',REPO_ID='1439118369',OWNER_ID='16930129';
export const WEB='https://marcusdhaynes.github.io/Pheme/',BLOB=WEB+'sur-v2/objects/',LEGACY_SHA='107a851043e8bfc5c3958ea0cb957476f57eabc67a29d00827fffcb3a9422532';
export const FILES=['app.js','data/countries.json','data/outlets.json','data/political-groups.json','data/sections.json','icon.svg','index.html','manifest.webmanifest','news-engine.js','styles.css','updates/updates.css','updates/updates.js'];
export const NORMAL=[...FILES,'news/stories.json','sw.js'].sort();
export const SHA=/^[a-f0-9]{40}$/,HEX=/^[a-f0-9]{64}$/,ID=/^[1-9][0-9]{0,19}$/,DIGEST=/^sha256:[a-f0-9]{64}$/;
const UUID=/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/,DATE=/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
const FIELDS=['request_id','repository','app_id','source_sha','run_id','run_attempt','artifact_id','artifact_digest','created_at','descriptor_sha256'].sort();
export function request(q){
 assert(q&&Object.keys(q).sort().join('\n')===FIELDS.join('\n')&&Object.values(q).every(v=>typeof v==='string'),'request shape');
 assert(q.repository===REPO&&q.app_id===APP&&SHA.test(q.source_sha)&&UUID.test(q.request_id)&&[q.run_id,q.run_attempt,q.artifact_id].every(v=>ID.test(v))&&DIGEST.test(q.artifact_digest)&&HEX.test(q.descriptor_sha256)&&DATE.test(q.created_at),'wrong request identity');
 return q;
}
export function appPin(pin,reviewedRegistry){return rejectOtherAppPin(pin,reviewedRegistry).key;}
export function reviewedPolicy(workflowDigest,publicPin,{genesisApproved=false,additionalRegisteredPins=[]}={}){
 assert(DIGEST.test(workflowDigest),'independent approved workflow digest required');
 const reviewedRegistry=registry(additionalRegisteredPins);
 const pinProof=rejectOtherAppPin(publicPin,reviewedRegistry);
 return Object.freeze({repository:REPO,appId:APP,repositoryId:REPO_ID,ownerId:OWNER_ID,workflowPath:'.github/workflows/deploy-pages.yml',workflowDigest,publicPin,reviewedRegistry,publicPinSha256:pinProof.sha256,registryDigest:pinProof.registryDigest,genesisApproved:genesisApproved===true,legacySha:LEGACY_SHA});
}
export function normalProjection(tree,sourceSha){
 assert(SHA.test(sourceSha),'source SHA');
 const out=new Map(NORMAL.map(p=>{const b=tree.get(p);assert(Buffer.isBuffer(b),'missing source '+p);return [p,b]}));
 const sw=out.get('sw.js').toString('utf8');assert(sw.split('SOMNIEL_SHELL_BUILD').length===2,'worker stamp missing/ambiguous');
 out.set('sw.js',Buffer.from(sw.replace('SOMNIEL_SHELL_BUILD',sourceSha)));return out;
}
export function candidate(q,e,now){
 request(q);const created=Date.parse(q.created_at),started=Date.parse(e.startedAt);
 assert(Number.isFinite(created)&&Number.isFinite(started)&&created>=started&&created<=now+30000&&now-created<=30*60000,'request stale/outside run');
 const files=FILES.map(path=>{const b=e.tree.get(path);assert(Buffer.isBuffer(b),'missing signed source '+path);return {path,kind:path.startsWith('data/')?'content':'interface',sha256:sha256(b),sizeBytes:b.length}});
 const tree=sha256(Buffer.from(files.map(f=>f.path+':'+f.sha256).join('\n'))).slice(0,16),buildNumber=1_000_000+e.runNumber;
 assert(Number.isSafeInteger(buildNumber)&&buildNumber<=2147483647&&buildNumber>e.floor,'build floor');
 assert(!e.prior||canonical(e.prior.files)!==canonical(files),'unchanged content');
 const m={schemaVersion:2,appId:APP,channel:'stable',releaseId:'pheme-'+tree+'-'+buildNumber,version:'1.0.0',buildNumber,createdAt:q.created_at,expiresAt:null,minNativeVersion:'1.0.0',minSurVersion:'0.1.0',bridge:{min:1,max:1},entrypoint:'index.html',blobBaseUrl:BLOB,files,totalSizeBytes:files.reduce((a,b)=>a+b.sizeBytes,0),rollout:{percent:100},health:{timeoutMs:8000,requiredChecks:['booted','pheme-news-object']}};
 assert(validate(m,{rawBytes:payload(m).length}).ok&&sha256(payload(m))===q.descriptor_sha256,'independent descriptor mismatch');
 return m;
}
export function tuple(q,m,p){return {appId:APP,keyId:KEY,sourceSha:q.source_sha,runId:q.run_id,runAttempt:q.run_attempt,descriptorSha256:q.descriptor_sha256,buildNumber:m.buildNumber,artifactDigest:q.artifact_digest,workflowDigest:p.workflowDigest,registryDigest:p.registryDigest,publicPinSha256:p.publicPinSha256}}
export async function qualify({dispatch,requestArtifactId,requestArtifactDigest,policy,adapter,now=Date.now}){
 request(dispatch);assert(policy?.reviewedRegistry,'reviewed public registry required');const pinProof=rejectOtherAppPin(policy.publicPin,policy.reviewedRegistry);assert(pinProof.sha256===policy.publicPinSha256&&pinProof.registryDigest===policy.registryDigest,'reviewed policy pin/registry mismatch');assert(ID.test(requestArtifactId)&&DIGEST.test(requestArtifactDigest),'request artifact provenance');
 const e=await adapter.inspect({dispatch,requestArtifactId,requestArtifactDigest,policy});
 const manifest=candidate(dispatch,e,now());
 return {dispatch,requestArtifactId,requestArtifactDigest,manifest,proof:e.proof,tuple:tuple(dispatch,manifest,policy),qualifiedAt:now()};
}
export function preparedDigest(prepared){return sha256(Buffer.from(canonical(prepared)))}
export function validatePrepared({prepared,digest,policy,now=Date.now}){
 const q=request(prepared.dispatch),pinProof=rejectOtherAppPin(policy.publicPin,policy.reviewedRegistry);
 assert(HEX.test(digest)&&preparedDigest(prepared)===digest&&Number.isSafeInteger(prepared.qualifiedAt)&&now()-prepared.qualifiedAt>=0&&now()-prepared.qualifiedAt<=10*60000,'prepared proof stale or tampered');
 assert(ID.test(prepared.requestArtifactId)&&DIGEST.test(prepared.requestArtifactDigest),'prepared request artifact provenance');
 assert(pinProof.sha256===policy.publicPinSha256&&pinProof.registryDigest===policy.registryDigest,'reviewed policy pin/registry mismatch');
 const m=prepared.manifest;
 assert(!Object.hasOwn(m,'signature')&&m.appId===APP&&m.channel==='stable'&&m.blobBaseUrl===BLOB&&m.createdAt===q.created_at&&sha256(payload(m))===q.descriptor_sha256&&validate(m,{rawBytes:payload(m).length}).ok&&canonical(m.files.map(f=>f.path))===canonical(FILES),'prepared unsigned manifest invalid');
 assert(canonical(tuple(q,m,policy))===canonical(prepared.tuple),'prepared PHEME release tuple mismatch');return q;
}
export async function revalidatePrepared({prepared,digest,policy,adapter,now=Date.now}){
 validatePrepared({prepared,digest,policy,now});
 const fresh=await qualify({dispatch:prepared.dispatch,requestArtifactId:prepared.requestArtifactId,requestArtifactDigest:prepared.requestArtifactDigest,policy,adapter,now});
 assert(canonical(fresh.manifest)===canonical(prepared.manifest)&&canonical(fresh.tuple)===canonical(prepared.tuple)&&canonical(fresh.proof)===canonical(prepared.proof),'proof changed before sign');
 return {prepared,digest,checkedAt:now()};
}
export function signPhemeReceipt({receipt,policy,ledger,signCanonical,now=Date.now}){
 assert(Number.isSafeInteger(receipt.checkedAt)&&now()-receipt.checkedAt>=0&&now()-receipt.checkedAt<=15000,'revalidation receipt expired');
 const {prepared,digest}=receipt;validatePrepared({prepared,digest,policy,now});
 const t=prepared.tuple,m=prepared.manifest,key=appPin(policy.publicPin,policy.reviewedRegistry);
 if(typeof ledger.snapshot==='function'){
  const prior=ledger.snapshot().state.apps[APP];
  if(prior?.status==='reserved'&&prior.tuple.sourceSha!==t.sourceSha&&prior.tuple.buildNumber<t.buildNumber)ledger.abandonAfterVerifiedMainMove(prior.tuple,t.sourceSha);
 }
 const reserved=ledger.reserve(t);
 if(reserved.state==='signed'){assert(payload(reserved.manifest).equals(payload(m))&&reserved.manifest.signature?.keyId===KEY&&verify(reserved.manifest,{[KEY]:key}),'stored response mismatch');return reserved.manifest}
 const bytes=payload(m),sig=Buffer.from(signCanonical(bytes));
 assert(isDer(sig)&&crypto.verify('sha256',bytes,{key,dsaEncoding:'der'},sig),'wrong app signing key');
 const signed={...m,signature:{algorithm:'ecdsa-p256-sha256',keyId:KEY,value:sig.toString('base64')}};
 assert(validate(signed,{rawBytes:Buffer.byteLength(canonical(signed))}).ok,'signed manifest invalid');
 return ledger.complete(t,signed);
}
export async function revalidateAndSign({prepared,policy,adapter,ledger,signCanonical,now=Date.now}){
 return signPhemeReceipt({receipt:await revalidatePrepared({prepared,digest:preparedDigest(prepared),policy,adapter,now}),policy,ledger,signCanonical,now});
}
