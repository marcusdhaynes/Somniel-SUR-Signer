// Review-only adapter for independently gathered evidence. Never called by current central CLI.
// Current Axiom Pages workflow lacks qualified artifact/source marker/delivery gate: not production-ready.
import {assert,readTar,singleZipMember} from '../archive.mjs';
import {canonical,payload,sha256,validate,verify} from '../protocol.mjs';
import {strictJson} from '../strict-json.mjs';
import {KNOWN,assertNewAxiomPin} from './axiom-pin-registry-fixture.mjs';
export const REPO='marcusdhaynes/Axiom',APP='axiom',KEY='axiom-sur-2026-1';
export const WEB='https://marcusdhaynes.github.io/Axiom/',BLOB=WEB+'sur-v2/objects/';
export const REQUIRED=['build','deploy','Public delivery / exact Axiom bytes'];
export const FILES=['LICENSE-purejsimage.txt','app.js','codec.mjs','icon.svg','index.html','jpeg-engine.mjs','manifest.webmanifest'];
const FIELDS=['request_id','repository','app_id','source_sha','run_id','run_attempt','artifact_id','artifact_digest','created_at','descriptor_sha256'];
const SHA=/^[0-9a-f]{40}$/,D=/^sha256:[0-9a-f]{64}$/,H=/^[0-9a-f]{64}$/,ID=/^[1-9][0-9]{0,19}$/,UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const time=s=>{const n=Date.parse(s);assert(Number.isFinite(n),'invalid timestamp');return n};
export function axiomFixturePolicy({approvedWorkflowDigest,fixturePin,reviewedOtherApps=[],fixtureGenesisApproved=false}){
 assert(D.test(approvedWorkflowDigest),'independently reviewed workflow digest required');
 const pin=assertNewAxiomPin(fixturePin,reviewedOtherApps);
 return Object.freeze({fixtureOnly:true,productionEnabled:false,repository:REPO,repositoryId:'1476790050',ownerId:'16930129',appId:APP,keyId:KEY,workflowPath:'.github/workflows/pages.yml',workflowDigest:approvedWorkflowDigest,environment:'github-pages',artifactName:'axiom-qualified-web',artifactMember:'axiom-web.tar',requiredJobs:Object.freeze([...REQUIRED]),blobBaseUrl:BLOB,publicPin:pin.spki,pinFingerprint:pin.fingerprint,fixtureGenesisApproved:fixtureGenesisApproved===true});
}
export function validateAxiomDispatch(q){
 assert(q&&Object.keys(q).sort().join('|')===[...FIELDS].sort().join('|')&&Object.values(q).every(v=>typeof v==='string'),'dispatch fields');
 assert(q.repository===REPO&&q.app_id===APP&&UUID.test(q.request_id)&&SHA.test(q.source_sha)&&[q.run_id,q.run_attempt,q.artifact_id].every(x=>ID.test(x))&&D.test(q.artifact_digest)&&H.test(q.descriptor_sha256),'dispatch identity');
 assert(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(q.created_at)&&new Date(time(q.created_at)).toISOString().replace('.000Z','Z')===q.created_at,'dispatch timestamp');
 return q;
}
function artifactFiles(bytes,source){
 const raw=readTar(singleZipMember(bytes,'axiom-web.tar'));
 assert([...raw.keys()].sort().join('|')===[...FILES,'source-commit.txt'].sort().join('|'),'unreviewed Axiom archive member');
 assert(raw.get('source-commit.txt').equals(Buffer.from(source+'\n')),'artifact source marker mismatch');
 return new Map(FILES.map(p=>[p,raw.get(p)]));
}
function verifyLegacy(e){
 assert(e.legacy?.readOnlyChecked===true,'legacy feed read-only proof missing');
 if(e.legacy.status===404)return;
 assert(e.legacy.status===200&&Buffer.isBuffer(e.legacy.manifestBytes)&&Buffer.isBuffer(e.legacy.historyManifestBytes)&&e.legacy.manifestBytes.equals(e.legacy.historyManifestBytes),'legacy feed/history mismatch');
 const m=strictJson(e.legacy.manifestBytes);
 assert(m.appId===APP&&m.blobBaseUrl===WEB+'sur/objects/'&&validate(m).ok&&verify(m,{[KNOWN[0].keyId]:KNOWN[0].spki}),'legacy signature invalid');
 for(const f of m.files){const b=e.legacy.objects?.get(f.sha256);assert(Buffer.isBuffer(b)&&b.length===f.sizeBytes&&sha256(b)===f.sha256,'legacy object mismatch')}
}
export function recomputeAxiomFixture(q,e,p,now){
 validateAxiomDispatch(q);
 assert(p?.fixtureOnly===true&&p.productionEnabled===false&&p.repository===REPO&&p.appId===APP&&p.keyId===KEY,'fixture-only Axiom policy required');
 assert(e.repo?.fullName===REPO&&e.repo.id===p.repositoryId&&e.repo.ownerId===p.ownerId&&e.main?.protected===true&&e.main.sha===q.source_sha,'protected Axiom source mismatch');
 assert(Buffer.isBuffer(e.workflowBytes)&&'sha256:'+sha256(e.workflowBytes)===p.workflowDigest,'workflow digest mismatch');
 // An independently approved digest remains mandatory; marker checks only fail
 // closed on the known current incomplete workflow and are not semantic review.
 const workflowText=e.workflowBytes.toString('utf8');
 for(const needed of [p.artifactName,p.artifactMember,'source-commit.txt',...p.requiredJobs.slice(2)])assert(workflowText.includes(needed),'qualified workflow capability missing: '+needed);
 const r=e.run;
 assert(r?.id===q.run_id&&r.attempt===q.run_attempt&&r.sourceSha===q.source_sha&&r.repositoryId===p.repositoryId&&r.headRepositoryId===p.repositoryId&&r.branch==='main'&&r.path===p.workflowPath&&['push','workflow_dispatch'].includes(r.event),'workflow run/attempt mismatch');
 assert(Number.isSafeInteger(r.runNumber)&&r.runNumber>0&&r.runNumber<2_000_000_000,'run number');
 assert(Array.isArray(e.jobs)&&e.jobs.length>=p.requiredJobs.length,'required job evidence missing');
 const jobs=new Map();for(const j of e.jobs){assert(!jobs.has(j.name),'ambiguous job evidence');jobs.set(j.name,j)}
 for(const name of p.requiredJobs){const j=jobs.get(name);assert(j?.runId===q.run_id&&j.attempt===q.run_attempt&&j.sourceSha===q.source_sha&&j.status==='completed'&&j.conclusion==='success','required job gate '+name)}
 const a=e.artifact,b=jobs.get('build'),created=time(a?.createdAt);
 assert(a?.id===q.artifact_id&&a.name===p.artifactName&&a.repositoryId===p.repositoryId&&a.runId===q.run_id&&a.runAttempt===q.run_attempt&&a.sourceSha===q.source_sha&&a.expired===false&&a.apiDigest===q.artifact_digest&&Buffer.isBuffer(a.bytes)&&'sha256:'+sha256(a.bytes)===q.artifact_digest,'qualified artifact identity/digest mismatch');
 assert(created>=time(r.startedAt)&&created>=time(b.startedAt)&&created<=time(b.completedAt),'artifact outside exact build window');
 const requestTime=time(q.created_at);assert(requestTime>=created&&requestTime<=now+30_000&&now-requestTime<=30*60_000,'request stale');
 const filesRaw=artifactFiles(a.bytes,q.source_sha);
 const d=e.deployment;assert(d?.status==='success'&&d.environment===p.environment&&d.sourceSha===q.source_sha&&d.runId===q.run_id&&d.runAttempt===q.run_attempt&&d.artifactDigest===q.artifact_digest&&D.test(d.pagesArtifactDigest),'deployment evidence mismatch');
 assert(e.live instanceof Map&&e.live.size===FILES.length+1&&Buffer.isBuffer(e.live.get(WEB+'source-commit.txt'))&&e.live.get(WEB+'source-commit.txt').equals(Buffer.from(q.source_sha+'\n')),'live source marker mismatch');
 const files=[];for(const [path,bytes] of filesRaw){const live=e.live.get(WEB+path);assert(Buffer.isBuffer(live)&&bytes.equals(live),'live Axiom object mismatch: '+path);
  assert(bytes.length>0&&bytes.length<=25*1024*1024,'object size');files.push({path,kind:'interface',sha256:sha256(bytes),sizeBytes:bytes.length});}
 verifyLegacy(e);
 assert(e.v2History?.protected===true&&e.v2History.readOnlyVerified===true&&Number.isSafeInteger(e.v2History.floor)&&e.v2History.floor>=0,'v2 ledger/history evidence missing');
 if(e.v2History.floor===0)assert(p.fixtureGenesisApproved&&e.v2History.liveStatus===404,'genesis not approved');
 else assert(e.v2History.liveStatus===200&&e.v2History.pinFingerprint===p.pinFingerprint,'existing v2 history pin mismatch');
 const buildNumber=1_000_000+r.runNumber;assert(buildNumber>e.v2History.floor,'nonmonotonic Axiom build');
 const total=files.reduce((sum,f)=>sum+f.sizeBytes,0);assert(total<=128*1024*1024,'bundle cap');
 const m={schemaVersion:2,appId:APP,channel:'stable',releaseId:APP+'-'+sha256(Buffer.from(files.map(f=>f.path+':'+f.sha256).join('\n'))).slice(0,16),version:'1.0.0',buildNumber,createdAt:q.created_at,expiresAt:null,minNativeVersion:'1.0.0',minSurVersion:'0.1.0',bridge:{min:1,max:1},entrypoint:'index.html',blobBaseUrl:BLOB,files,totalSizeBytes:total,rollout:{percent:100},health:{timeoutMs:8000,requiredChecks:['booted','codec-roundtrip','export-ready']}};
 assert(validate(m,{rawBytes:payload(m).length}).ok&&sha256(payload(m))===q.descriptor_sha256,'publisher descriptor differs from independently reconstructed Axiom bytes');
 return m;
}
