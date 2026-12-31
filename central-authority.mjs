import crypto from 'node:crypto';
import {canonical,payload,sha256,validate,verify,isDer} from './protocol.mjs';
import {assert} from './archive.mjs';
import fs from 'node:fs/promises';import os from 'node:os';import path from 'node:path';
import {digestExactFile,extractMetabolicTar,readTarInventory,entryContains} from './metabolic-archive-stream.mjs';
import {strictJson} from './strict-json.mjs';
export const REPO='marcusdhaynes/MeTABolic',APP='metabolic',KEY='metabolic-sur-2026-1';
export const BLOB='https://marcusdhaynes.github.io/MeTABolic/sur-v2/objects/';
export const JOBS=Object.freeze(['browser','package','live-catalog','deploy','Public delivery / apex','Public delivery / www']);
export const FIELDS=['request_id','repository','app_id','source_sha','run_id','run_attempt','artifact_id','artifact_digest','created_at','descriptor_sha256'];
const SHA=/^[0-9a-f]{40}$/,DIGEST=/^sha256:[0-9a-f]{64}$/,HEX=/^[0-9a-f]{64}$/,ID=/^[1-9][0-9]{0,19}$/,UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,DATE=/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
export function validateDispatch(q){
 assert(q&&Object.keys(q).sort().join('\n')===[...FIELDS].sort().join('\n')&&Object.values(q).every(v=>typeof v==='string'),'unknown/missing dispatch fields');
 assert(q.repository===REPO&&q.app_id===APP&&UUID.test(q.request_id)&&SHA.test(q.source_sha)&&[q.run_id,q.run_attempt,q.artifact_id].every(v=>ID.test(v))&&DIGEST.test(q.artifact_digest)&&HEX.test(q.descriptor_sha256)&&DATE.test(q.created_at),'dispatch identity invalid');
 return {repository:REPO,appId:APP,sourceSha:q.source_sha,runId:q.run_id,runAttempt:q.run_attempt,artifactId:q.artifact_id,artifactDigest:q.artifact_digest,createdAt:q.created_at,descriptorSha256:q.descriptor_sha256,requestId:q.request_id};
}
export function approvedPolicy(workflowDigest){
 assert(DIGEST.test(workflowDigest),'independent approved workflow digest required');
 return Object.freeze({repository:REPO,appId:APP,repositoryId:'1485984160',ownerId:'16930129',workflowPath:'.github/workflows/release.yml',workflowDigest,environment:'github-pages',artifactName:'metabolic-qualified-web',requiredJobs:JOBS,blobBaseUrl:BLOB});
}
export async function recompute(q,e,p,now){
 assert(e.mainSha===q.sourceSha&&e.workflowBytes&&'sha256:'+sha256(e.workflowBytes)===p.workflowDigest,'unapproved source/workflow');
 assert(e.run?.runId===q.runId&&e.run?.runAttempt===q.runAttempt&&e.run.headSha===q.sourceSha&&['push','workflow_dispatch'].includes(e.run.event)&&JOBS.every(name=>e.jobs?.[name]==='success'),'run/gate evidence mismatch');
 assert(e.artifact?.id===q.artifactId&&e.artifact?.apiDigest===q.artifactDigest&&typeof e.artifact.archiveFile==='string'&&'sha256:'+digestExactFile(e.artifact.archiveFile).sha256===q.artifactDigest,'artifact evidence mismatch');
 assert(e.deployment?.liveVerified===true&&e.deployment.liveSourceSha===q.sourceSha&&e.deployment.artifactDigest===q.artifactDigest,'live evidence mismatch');
 const created=Date.parse(q.createdAt),started=Date.parse(e.run.startedAt);
 assert(Number.isFinite(created)&&Number.isFinite(started)&&new Date(created).toISOString().replace('.000Z','Z')===q.createdAt&&created>=started&&created<=now+30_000&&now-created<=30*60_000,'creation stale/outside run');
 const work=await fs.mkdtemp(path.join(os.tmpdir(),'metabolic-authority-'));
 let files;
 try{
  // Independently recompute from exact verified ZIP, not caller-supplied
  // inventory or adapter's prior decompressed TAR file.
  const inventory=readTarInventory(await extractMetabolicTar(e.artifact.archiveFile,path.join(work,'recheck.tar'),'metabolic-web.tar'));
  assert(entryContains(inventory.get('index.html'),Buffer.from('name="metabolic-build" content="'+q.sourceSha+'"')),'source marker mismatch');
  files=[...inventory].filter(([p])=>!['sw.js','service-worker.js','server.cjs'].includes(p)&&!p.endsWith('.map')).map(([path,d])=>({path,kind:'interface',sha256:d.sha256,sizeBytes:d.sizeBytes})).sort((a,b)=>a.path<b.path?-1:1);
  assert(files.length>0&&files.length<=4096,'manifest file count');
 }finally{await fs.rm(work,{recursive:true,force:true})}
 const tree=sha256(Buffer.from(files.map(f=>f.path+':'+f.sha256).join('\n'))).slice(0,16),buildNumber=1_000_000+e.run.runNumber;
 assert(Number.isSafeInteger(buildNumber)&&buildNumber<=0x7fffffff&&Number.isSafeInteger(e.publishedFloor)&&buildNumber>e.publishedFloor,'stale build');
 const manifest={schemaVersion:2,appId:APP,channel:'stable',releaseId:'metabolic-'+tree+'-'+buildNumber,version:'1.0.0',buildNumber,createdAt:q.createdAt,expiresAt:null,minNativeVersion:'1.0.0',minSurVersion:'0.1.0',bridge:{min:1,max:1},entrypoint:'index.html',blobBaseUrl:BLOB,files,totalSizeBytes:files.reduce((a,f)=>a+f.sizeBytes,0),rollout:{percent:100},health:{timeoutMs:8000,requiredChecks:['booted','first-render']}};
 const bytes=payload(manifest);
 assert(validate(manifest,{rawBytes:bytes.length}).ok&&bytes.length<=256*1024,'computed manifest invalid');
 assert(sha256(bytes)===q.descriptorSha256,'dispatch descriptor differs from independently computed bytes');
 return manifest;
}
function tuple(q,m,p){return {appId:APP,keyId:KEY,sourceSha:q.sourceSha,runId:q.runId,runAttempt:q.runAttempt,descriptorSha256:q.descriptorSha256,buildNumber:m.buildNumber,artifactDigest:q.artifactDigest,workflowDigest:p.workflowDigest}}
export async function qualifyDispatch({dispatch,requestArtifactId,requestArtifactDigest,policy,evidenceAdapter,now=()=>Date.now()}){
 assert(ID.test(requestArtifactId)&&DIGEST.test(requestArtifactDigest),'immutable request artifact provenance missing');
 const q=validateDispatch(dispatch),e=await evidenceAdapter.inspect({policy,request:q,claims:{}});
 try{
  const manifest=await recompute(q,e,policy,now()),proof=await evidenceAdapter.proof(e);
  const prepared={schemaVersion:1,dispatch,requestArtifactId,requestArtifactDigest,manifest,proof,tuple:tuple(q,manifest,policy),qualifiedAt:now()};
  return {prepared,preparedSha256:sha256(Buffer.from(canonical(prepared)))};
 }finally{await evidenceAdapter.dispose?.(e)}
}
export function validatePrepared({prepared,preparedSha256,dispatch,policy,now=()=>Date.now()}){
 const q=validateDispatch(dispatch);
 assert(HEX.test(preparedSha256)&&sha256(Buffer.from(canonical(prepared)))===preparedSha256,'prepared digest mismatch');
 assert(prepared.schemaVersion===1&&ID.test(prepared.requestArtifactId)&&DIGEST.test(prepared.requestArtifactDigest)&&canonical(prepared.dispatch)===canonical(dispatch)&&Number.isSafeInteger(prepared.qualifiedAt)&&now()-prepared.qualifiedAt>=0&&now()-prepared.qualifiedAt<=10*60_000,'prepared proof stale/mismatch');
 const m=prepared.manifest;
 assert(!Object.hasOwn(m,'signature')&&m.appId===APP&&m.blobBaseUrl===BLOB&&m.createdAt===q.createdAt&&sha256(payload(m))===q.descriptorSha256&&validate(m,{rawBytes:payload(m).length}).ok,'prepared unsigned manifest invalid');
 assert(canonical(tuple(q,m,policy))===canonical(prepared.tuple),'prepared release tuple mismatch');
 return q;
}
export async function revalidatePrepared({prepared,preparedSha256,dispatch,policy,evidenceAdapter,now=()=>Date.now()}){
 const q=validatePrepared({prepared,preparedSha256,dispatch,policy,now});
 assert(await evidenceAdapter.revalidateProof({request:q,proof:prepared.proof})===true,'final evidence changed');
 return {prepared,preparedSha256,checkedAt:now()};
}
export function signReceipt({receipt,dispatch,policy,ledger,signCanonical,publicPin,now=()=>Date.now()}){
 assert(Number.isSafeInteger(receipt.checkedAt)&&now()-receipt.checkedAt>=0&&now()-receipt.checkedAt<=15_000,'revalidation receipt expired');
 const {prepared,preparedSha256}=receipt;
 validatePrepared({prepared,preparedSha256,dispatch,policy,now});
 const m=prepared.manifest,bytes=payload(m),t=prepared.tuple;
 const key=crypto.createPublicKey({key:Buffer.from(publicPin,'base64'),format:'der',type:'spki'});
 assert(key.asymmetricKeyType==='ec'&&key.asymmetricKeyDetails?.namedCurve==='prime256v1','app P256 pin missing');
 // Autonomous abandonment is safe only after this freshly revalidated
 // newer protected main proof, with no immutable result in prior state.
 if(typeof ledger.snapshot==='function'){const prior=ledger.snapshot().state.apps[APP];if(prior?.status==='reserved'&&prior.tuple.sourceSha!==t.sourceSha&&prior.tuple.buildNumber<t.buildNumber)ledger.abandonAfterVerifiedMainMove(prior.tuple,t.sourceSha);}
 const reserved=ledger.reserve(t);
 if(reserved.state==='signed'){
   assert(payload(reserved.manifest).equals(bytes)&&reserved.manifest.signature.keyId===KEY&&verify(reserved.manifest,{[KEY]:key}),'durable response mismatch');
   return reserved.manifest;
 }
 const signature=Buffer.from(signCanonical(bytes));
 assert(isDer(signature)&&crypto.verify('sha256',bytes,{key,dsaEncoding:'der'},signature),'app key mismatch');
 const signed={...m,signature:{algorithm:'ecdsa-p256-sha256',keyId:KEY,value:signature.toString('base64')}};
 assert(validate(signed,{rawBytes:Buffer.byteLength(canonical(signed))}).ok&&verify(signed,{[KEY]:key}),'signed manifest invalid');
 // Store exact verified response before any output/publisher can observe it.
 return ledger.complete(t,signed);
}
export function parsePrepared(encoded,digest){
 assert(typeof encoded==='string'&&encoded.length<=750_000&&/^[A-Za-z0-9+/=]+$/.test(encoded),'prepared encoding');
 const raw=Buffer.from(encoded,'base64');assert(raw.toString('base64')===encoded&&sha256(raw)===digest,'prepared transport digest mismatch');
 const prepared=strictJson(raw);assert(canonical(prepared)===raw.toString('utf8'),'prepared not canonical');return prepared;
}

// Fixed output allowlist: names include numeric suffixes used by the workflow.
export function outputLine(key,value){
 assert(typeof value==='string'&&!/[\r\n]/.test(value),'invalid output value');
 const okay=key==='found'?['true','false'].includes(value):key==='prepared_b64'?value.length>0&&value.length<=409600&&/^[A-Za-z0-9+/]+={0,2}$/.test(value)&&value.length%4===0:key==='prepared_sha256'||key==='manifest_sha256'?HEX.test(value):key==='request_id'?UUID.test(value):false;
 assert(okay,'invalid output');return key+'='+value+'\n';
}
