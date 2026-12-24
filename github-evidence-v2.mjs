import {assert,readTar,singleZipMember,readMetabolicPagesArchive,METABOLIC_PAGES_ARCHIVE_MAX} from './archive.mjs';
import {strictJson} from './strict-json.mjs';
import {boundedBytes,readJson} from './github-oidc.mjs';
import {sha256,verify,validate,KEY_ID,PINNED_B64} from './protocol.mjs';
const API='https://api.github.com/repos/marcusdhaynes/MeTABolic';
const WEB='https://marcusdhaynes.github.io/MeTABolic/';
const APP='metabolic', REPO='marcusdhaynes/MeTABolic';
const REPO_ID='1485984160', OWNER_ID='16930129';
const MAX_ARCHIVE=136*1024*1024, MAX_FILE=25*1024*1024, MAX_JSON=2*1024*1024;
const D=/^sha256:[0-9a-f]{64}$/, SHA=/^[0-9a-f]{40}$/, ID=/^[1-9]\d{0,19}$/;
const objId=v=>String(v);
const parseJson=b=>strictJson(b);
const protectedPath=p=>typeof p==='string'&&p.length<=512&&!p.startsWith('/')&&!p.includes('\\')&&!/[\x00-\x1f\x7f]/.test(p)&&p.split('/').every(s=>s&&!s.startsWith('.'));
function timestamp(s){const t=Date.parse(s);assert(typeof s==='string'&&Number.isFinite(t),'invalid timestamp');return t}
function safeId(id){assert(typeof id==='string'&&ID.test(id),'invalid numeric ID');return id}
function safeSha(s){assert(typeof s==='string'&&SHA.test(s),'invalid SHA');return s}
function contentBytes(doc){
 assert(doc?.type==='file'&&doc.encoding==='base64'&&typeof doc.content==='string'&&doc.size<=MAX_JSON,'content metadata');
 const b=Buffer.from(doc.content,'base64');assert(b.length===doc.size,'content size');return b;
}
function withinArtifactAttempt(a,run,packageJob){
 const t=timestamp(a.created_at);
 // Artifact metadata has no independent attempt field. Require current run
 // attempt API + exact attempt job window + immutable artifact identity.
 assert(t>=timestamp(run.run_started_at)&&t>=timestamp(packageJob.started_at)&&t<=timestamp(packageJob.completed_at),'artifact outside exact package attempt');
}
function sameFiles(normal,qualified){
 const isFeed=p=>p==='sur'||p.startsWith('sur/')||p==='sur-v2'||p.startsWith('sur-v2/');
 assert(![...qualified.keys()].some(isFeed),'qualified artifact unexpectedly includes SUR overlay');
 const web=new Map([...normal].filter(([p])=>!isFeed(p)));
 assert(web.size===qualified.size,'normal Pages/qualified file inventory mismatch');
 for(const [p,b] of qualified)assert(web.get(p)?.equals(b),'normal Pages/qualified file bytes mismatch: '+p);
}
function inspectHistory(normal,historyStable,genesisApproved,prefix,pin,keyId){
 const feed=new Map([...normal].filter(([p])=>p.startsWith(prefix+'/')).map(([p,b])=>[p.slice(prefix.length+1),b]));
 if(!historyStable){
   assert(genesisApproved===true&&feed.size===0,'missing prior signed history or unauthorized genesis');
   return {floor:0,stable:null};
 }
 assert(feed.get('stable.json')?.equals(historyStable),'Pages prior stable differs from history');
 const manifests=new Map();
 for(const [p,b] of feed){
   if(p==='stable.json')continue;
   if(/^objects\/[a-f0-9]{64}$/.test(p)){assert(sha256(b)===p.slice(8),'historical blob digest');continue}
   assert(/^releases\/[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.json$/.test(p),'unexpected prior overlay path');
   const m=parseJson(b);
   assert(validate(m,{rawBytes:b.length}).ok&&verify(m,{[keyId]:pin})&&m.signature?.keyId===keyId&&m.appId===APP&&m.channel==='stable'&&m.blobBaseUrl===WEB+prefix+'/objects/','historical manifest invalid');
   assert(p==='releases/'+m.releaseId+'.json','historical release name');
   for(const file of m.files){const object=feed.get('objects/'+file.sha256);assert(object&&object.length===file.sizeBytes&&sha256(object)===file.sha256,'historical object invalid')}
   manifests.set(m.releaseId,{manifest:m,raw:b});
 }
 const stable=parseJson(historyStable);
 const prior=manifests.get(stable.releaseId);
 assert(prior?.raw.equals(historyStable),'prior stable not identical to signed archive');
 assert([...manifests.values()].every(v=>v.manifest.buildNumber<=stable.buildNumber),'prior stable below historical floor');
 return {floor:stable.buildNumber,stable:historyStable};
}
export function createGithubEvidenceAdapter({fetchImpl=fetch,readToken=null,publicPin=PINNED_B64,genesisApproved=false,legacyPin=PINNED_B64,newKeyId='metabolic-sur-2026-1'}={}){
 // No caller-provided URL, user token, HTTP method, redirect, or app name is used.
 // Service-owned token is optional and only used after public API denial; never
 // forwarded to artifact redirect/storage hosts, OIDC issuer or Pages.
 const baseHeaders={Accept:'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28','User-Agent':'somniel-sur-signer'};
 async function api(resource,{accept404=false}={}){
   assert(typeof resource==='string'&&resource.startsWith('/')&&!resource.startsWith('//'),'API resource');
   const url=API+resource;
   const run=async token=>fetchImpl(url,{method:'GET',redirect:'manual',headers:{...baseHeaders,...(token?{Authorization:'Bearer '+token}:{})},signal:AbortSignal.timeout(20000)});
   let response=await run(null);
   if([401,403,404].includes(response.status)&&!(accept404&&response.status===404)&&readToken){
     await response.body?.cancel().catch(()=>{});
     const token=await readToken();assert(typeof token==='string'&&token.length>=20&&!/[\r\n]/.test(token),'service read token unavailable');
     response=await run(token);
   }
   if(accept404&&response.status===404){await response.body?.cancel().catch(()=>{});return null}
   return response;
 }
 async function apiJson(resource,options){const r=await api(resource,options);return r===null?null:readJson(r,MAX_JSON)}
 async function main(){const b=await apiJson('/branches/main');assert(b.protected===true&&SHA.test(b.commit?.sha),'main not protected');return b.commit.sha}
 // Calls use exact per-attempt paths and one bounded page; pagination or
 // ambiguity is a hard failure instead of dropping required jobs/artifacts.
 async function runCheck(r,c){
   const id=safeId(r.runId),attempt=safeId(r.runAttempt);
   const current=await apiJson('/actions/runs/'+id);
   const run=await apiJson('/actions/runs/'+id+'/attempts/'+attempt);
   for(const value of [current,run]){
     assert(objId(value.id)===id&&objId(value.run_attempt)===attempt&&objId(value.repository?.id)===REPO_ID&&objId(value.head_repository?.id)===REPO_ID&&value.head_sha===r.sourceSha&&value.head_branch==='main'&&(c.event_name?value.event===c.event_name:['push','workflow_dispatch'].includes(value.event))&&value.path==='.github/workflows/release.yml','run metadata mismatch');
   }
   assert(current.event===run.event,'run event changed');
   assert(current.status==='in_progress'&&run.status==='in_progress','publisher run no longer in progress');
   const result=await apiJson('/actions/runs/'+id+'/attempts/'+attempt+'/jobs?per_page=100');
   assert(Array.isArray(result.jobs)&&result.total_count===result.jobs.length&&result.jobs.length<=100,'job pagination/ambiguity');
   const publisher=result.jobs.filter(j=>j.name==='Publish qualified MeTABolic app-scoped v2 content');
   assert(publisher.length===1&&publisher[0].status==='in_progress'&&objId(publisher[0].run_id)===r.runId&&publisher[0].head_sha===r.sourceSha,'publisher no longer waiting');
   return {run,jobs:result.jobs};
 }
 function requiredJob(jobs,name,r){
   const matches=jobs.filter(j=>j.name===name);
   assert(matches.length===1,'missing/duplicate mandatory job: '+name);
   const j=matches[0];assert(j.status==='completed'&&j.conclusion==='success'&&objId(j.run_id)===r.runId&&j.head_sha===r.sourceSha,'ordinary job unsuccessful/wrong source: '+name);
   timestamp(j.started_at);timestamp(j.completed_at);return j;
 }
 async function artifacts(r,run,pkg){
   const result=await apiJson('/actions/runs/'+safeId(r.runId)+'/artifacts?per_page=100');
   assert(Array.isArray(result.artifacts)&&result.total_count===result.artifacts.length&&result.artifacts.length<=100,'artifact pagination/ambiguity');
   async function select(name,expectedId,expectedDigest){
     // Only the fixed, independently selected ordinary Pages artifact gets a separate bound.
     const maxArchive=name==='github-pages'?METABOLIC_PAGES_ARCHIVE_MAX:MAX_ARCHIVE;
     const matches=result.artifacts.filter(a=>a.name===name&&a.expired===false);
     assert(matches.length===1,'missing/duplicate immutable artifact: '+name);
     const id=objId(matches[0].id);safeId(id);
     const a=await apiJson('/actions/artifacts/'+id);
     assert(objId(a.id)===id&&a.name===name&&a.expired===false&&D.test(a.digest)&&a.digest===matches[0].digest&&Number.isSafeInteger(a.size_in_bytes)&&a.size_in_bytes>0&&a.size_in_bytes<=maxArchive,'artifact metadata invalid');
     assert(objId(a.workflow_run?.id)===r.runId&&a.workflow_run.head_sha===r.sourceSha&&objId(a.workflow_run.repository_id)===REPO_ID&&objId(a.workflow_run.head_repository_id)===REPO_ID,'artifact source/run metadata mismatch');
     if(expectedId)assert(id===expectedId&&a.digest===expectedDigest,'caller artifact mismatch');
     withinArtifactAttempt(a,run,pkg);
     return a;
   }
   const qualified=await select('metabolic-qualified-web',r.artifactId,r.artifactDigest);
   const pages=await select('github-pages');
   assert(qualified.id!==pages.id,'artifact independence');
   return {qualified,pages};
 }
 async function archiveBytes(a){
   let response=await api('/actions/artifacts/'+safeId(objId(a.id))+'/zip');
   if([301,302,303,307,308].includes(response.status)){
     const loc=response.headers.get('location');assert(typeof loc==='string'&&loc.length<=8192,'artifact redirect missing');
     const u=new URL(loc);
     assert(u.protocol==='https:'&&!u.username&&!u.password&&!u.port&&(/^[a-z0-9-]+\.blob\.core\.windows\.net$/.test(u.hostname)||/^[a-z0-9-]+\.actions\.githubusercontent\.com$/.test(u.hostname)||/^[a-z0-9-]+\.actions\.github\.com$/.test(u.hostname)),'artifact redirect forbidden');
     await response.body?.cancel().catch(()=>{});
     response=await fetchImpl(u.href,{method:'GET',redirect:'error',headers:{'User-Agent':'somniel-sur-signer'},signal:AbortSignal.timeout(60000)});
   }
   assert(response.status===200,'artifact download unavailable');
   const bytes=await boundedBytes(response,a.name==='github-pages'?METABOLIC_PAGES_ARCHIVE_MAX:MAX_ARCHIVE);
   assert('sha256:'+sha256(bytes)===a.digest,'downloaded archive digest mismatch');return bytes;
 }
 async function history(branchName,required){
   assert(['sur-content-history','sur-content-history-v2'].includes(branchName),'unknown history branch');
   const ref=await apiJson('/git/ref/heads/'+branchName,{accept404:true});
   if(!ref&&!required)return {sha:null,stable:null};
   assert(ref?.object?.type==='commit'&&SHA.test(ref.object.sha),'protected history branch not established');
   const sha=ref.object.sha;
   // Require protection and immutable history read. No pending journal.
   const branch=await apiJson('/branches/'+branchName);
   assert(branch.protected===true&&branch.commit?.sha===sha,'history branch unprotected or moved');
   const pending=await apiJson('/contents/pending.json?ref='+sha,{accept404:true});
   assert(pending===null,'history pending journal exists');
   const stable=await apiJson('/contents/feed/stable.json?ref='+sha,{accept404:true});
   return {sha,stable:stable===null?null:contentBytes(stable)};
 }
 async function pagesSucceeded(sha){
   const value=await apiJson('/pages/deployments/'+safeSha(sha));
   assert(value.status==='succeed','Pages deployment not successful');
 }
 async function liveFile(path,source,expect=null){
   assert(protectedPath(path),'live path forbidden');
   const encoded=path.split('/').map(encodeURIComponent).join('/');
   const u=new URL(encoded,WEB);assert(u.origin===new URL(WEB).origin&&u.pathname.startsWith('/MeTABolic/'),'live origin escape');
   u.searchParams.set('sur-verify',safeSha(source));
   const response=await fetchImpl(u.href,{method:'GET',redirect:'error',headers:{'Cache-Control':'no-cache','User-Agent':'somniel-sur-signer'},signal:AbortSignal.timeout(30000)});
   if(expect===null){assert(response.status===404,'unexpected existing live pointer');await response.body?.cancel().catch(()=>{});return}
   assert(response.status===200,'live object not reachable: '+path);
   const bytes=await boundedBytes(response,Math.min(MAX_FILE,expect.length+1));
   assert(bytes.equals(expect),'live bytes differ: '+path);
 }
 async function verifyLive(normal,source,stable,legacyStable){
   // Verify every file served by the exact ordinary archive, including prior
   // immutable overlay. Bounded aggregate from TAR parser; no remote links.
   const files=[...normal];let cursor=0;
   await Promise.all(Array.from({length:Math.min(files.length,4)},async()=>{for(;;){const i=cursor++;if(i>=files.length)return;const [p,b]=files[i];await liveFile(p,source,b)}}));
   if(!stable)await liveFile('sur-v2/stable.json',source,null);
   if(!legacyStable)await liveFile('sur/stable.json',source,null);
 }
 const snapshots=new WeakMap();
 return {
   async inspect({policy:p,request:r,claims:c}){
     assert(p.appId===APP&&p.repository===REPO&&p.repositoryId===REPO_ID&&p.ownerId===OWNER_ID&&r.repository===REPO&&r.appId===APP&&SHA.test(r.sourceSha)&&D.test(r.artifactDigest),'only reviewed MeTABolic adapter');
     const identity=await readJson(await fetchImpl(API,{method:'GET',redirect:'error',headers:baseHeaders,signal:AbortSignal.timeout(10000)}));
     assert(objId(identity.id)===REPO_ID&&objId(identity.owner?.id)===OWNER_ID&&identity.full_name===REPO&&identity.private===false,'repo identity');
     assert(await main()===r.sourceSha,'main changed');
     const wf=contentBytes(await apiJson('/contents/.github/workflows/release.yml?ref='+safeSha(r.sourceSha)));
     assert('sha256:'+sha256(wf)===p.workflowDigest,'workflow digest unapproved');
     const {run,jobs}=await runCheck(r,c);const mandatory={};
     for(const name of p.requiredJobs){requiredJob(jobs,name,r);mandatory[name]='success'}
     const pkg=requiredJob(jobs,'package',r),dep=requiredJob(jobs,'deploy',r);
     assert(timestamp(dep.started_at)>=timestamp(pkg.completed_at),'deploy/package order');
     await pagesSucceeded(r.sourceSha);
     const {qualified,pages}=await artifacts(r,run,pkg);
     const qualifiedZip=await archiveBytes(qualified),pagesZip=await archiveBytes(pages);
     const qualifiedFiles=readTar(singleZipMember(qualifiedZip,'metabolic-web.tar'));
     const normal=readMetabolicPagesArchive(pagesZip);
     sameFiles(normal,qualifiedFiles);
     const marker=Buffer.from('name="metabolic-build" content="'+r.sourceSha+'"');
     assert(qualifiedFiles.get('index.html')?.includes(marker),'normal artifact source marker');
     const h=await history('sur-content-history-v2',true),legacy=await history('sur-content-history',false);
     const prior=inspectHistory(normal,h.stable,genesisApproved,'sur-v2',publicPin,newKeyId);
     const old=inspectHistory(normal,legacy.stable,true,'sur',legacyPin,KEY_ID);
     await verifyLive(normal,r.sourceSha,prior.stable,old.stable);
     const e={mainSha:r.sourceSha,workflowBytes:wf,run:{repositoryId:REPO_ID,runId:r.runId,runAttempt:r.runAttempt,headSha:r.sourceSha,headBranch:'main',event:run.event,workflowPath:run.path,runNumber:run.run_number,startedAt:run.run_started_at},jobs:mandatory,
       artifact:{id:r.artifactId,repositoryId:REPO_ID,runId:r.runId,runAttempt:r.runAttempt,name:qualified.name,expired:false,apiDigest:qualified.digest,bytes:qualifiedZip},
       deployment:{sourceSha:r.sourceSha,environment:'github-pages',state:'success',runId:r.runId,runAttempt:r.runAttempt,artifactDigest:qualified.digest,liveVerified:true,liveSourceSha:r.sourceSha},publishedFloor:prior.floor};
     snapshots.set(e,{historySha:h.sha,stable:prior.stable,legacyHistorySha:legacy.sha,legacyStable:old.stable,index:qualifiedFiles.get('index.html'),pagesId:objId(pages.id),pagesDigest:pages.digest,event:run.event});
     return e;
   },
   async proof(e){const s=snapshots.get(e);assert(s,'unrecognized verified snapshot');return {historySha:s.historySha,stableHash:s.stable?sha256(s.stable):null,legacyHistorySha:s.legacyHistorySha,legacyStableHash:s.legacyStable?sha256(s.legacyStable):null,indexHash:sha256(s.index),pagesId:s.pagesId,pagesDigest:s.pagesDigest,event:s.event};},
   async revalidateProof({request:r,proof:s}){
     assert(await main()===r.sourceSha,'main moved before sign');
     const {run,jobs}=await runCheck(r,{event_name:s.event});
     const pkg=requiredJob(jobs,'package',r);for(const name of ['browser','live-catalog','deploy','Public delivery / apex','Public delivery / www'])requiredJob(jobs,name,r);
     const {qualified,pages}=await artifacts(r,run,pkg);
     assert(qualified.digest===r.artifactDigest&&objId(pages.id)===s.pagesId&&pages.digest===s.pagesDigest,'artifact changed');
     await pagesSucceeded(r.sourceSha);
     const h=await history('sur-content-history-v2',true),legacy=await history('sur-content-history',false);
     assert(h.sha===s.historySha&&(h.stable?sha256(h.stable):null)===s.stableHash,'v2 history changed');
     assert(legacy.sha===s.legacyHistorySha&&(legacy.stable?sha256(legacy.stable):null)===s.legacyStableHash,'legacy history changed');
     async function hashLiveIndex(){const u=new URL('index.html',WEB);u.searchParams.set('sur-verify',safeSha(r.sourceSha));const response=await fetchImpl(u.href,{method:'GET',redirect:'error',headers:{'Cache-Control':'no-cache','User-Agent':'somniel-sur-signer'},signal:AbortSignal.timeout(30000)});assert(response.status===200&&sha256(await boundedBytes(response,MAX_FILE))===s.indexHash,'live index changed');}
     await hashLiveIndex();await liveFile('sur-v2/stable.json',r.sourceSha,h.stable);await liveFile('sur/stable.json',r.sourceSha,legacy.stable);return true;
   },
   async revalidate({request:r,evidence:e}){
     const s=snapshots.get(e);assert(s,'unrecognized verified snapshot');
     assert(await main()===r.sourceSha,'main moved before sign');
     const {run,jobs}=await runCheck(r,{event_name:s.event});
     const pkg=requiredJob(jobs,'package',r);requiredJob(jobs,'deploy',r);
     const {qualified,pages}=await artifacts(r,run,pkg);
     assert(qualified.digest===r.artifactDigest&&objId(pages.id)===s.pagesId&&pages.digest===s.pagesDigest,'artifact changed');
     await pagesSucceeded(r.sourceSha);
     const h=await history('sur-content-history-v2',true),legacy=await history('sur-content-history',false);
     assert(h.sha===s.historySha&&((!h.stable&&!s.stable)||h.stable?.equals(s.stable)),'history changed');
     assert(legacy.sha===s.legacyHistorySha&&((!legacy.stable&&!s.legacyStable)||legacy.stable?.equals(s.legacyStable)),'legacy history changed');
     await liveFile('index.html',r.sourceSha,s.index);
     await liveFile('sur-v2/stable.json',r.sourceSha,s.stable);
     await liveFile('sur/stable.json',r.sourceSha,s.legacyStable);
     return true;
   }
 };
}
