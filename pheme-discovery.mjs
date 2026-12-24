import {boundedBytes,readJson} from './github-oidc.mjs';
import {assert,singleZipMember} from './archive.mjs';
import {strictJson} from './strict-json.mjs';
import {sha256} from './protocol.mjs';
import {request,REPO,APP,REPO_ID,OWNER_ID} from './pheme-authority.mjs';
const API='https://api.github.com/repos/'+REPO;
const SHA=/^[0-9a-f]{40}$/, ID=/^[1-9][0-9]{0,19}$/, D=/^sha256:[0-9a-f]{64}$/;
const rid=REPO_ID, oid=OWNER_ID;
const requestEntry='request.json';
const readMax=2*1024*1024;
const seconds=s=>{const t=Date.parse(s);assert(Number.isFinite(t),'invalid timestamp');return t};
const id=v=>String(v);
export function createPhemePullDiscovery({fetchImpl=fetch,readToken=null,now=()=>Date.now()}={}){
 const requestJob='Test and deploy PHEME',requestStep='Publish immutable SUR signing request';
 const headers={Accept:'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28','User-Agent':'somniel-sur-signer'};
 async function api(suffix){
   assert(typeof suffix==='string'&&suffix.startsWith('/')&&!suffix.startsWith('//'),'fixed API path');
   const get=token=>fetchImpl(API+suffix,{method:'GET',redirect:'manual',headers:{...headers,...(token?{Authorization:'Bearer '+token}:{})},signal:AbortSignal.timeout(15000)});
   let response=await get(null);
   if([401,403,404].includes(response.status)&&readToken){
     await response.body?.cancel().catch(()=>{});const token=await readToken();
     assert(typeof token==='string'&&token.length>=20&&!/[\r\n]/.test(token),'service read token invalid');
     response=await get(token);
   }
   return response;
 }
 async function json(suffix){return readJson(await api(suffix),readMax)}
 async function archive(a){
   let response=await api('/actions/artifacts/'+id(a.id)+'/zip');
   if([301,302,303,307,308].includes(response.status)){
     const u=new URL(response.headers.get('location'));
     assert(u.protocol==='https:'&&!u.username&&!u.password&&!u.port&&(/^[a-z0-9-]+\.blob\.core\.windows\.net$/.test(u.hostname)||/^[a-z0-9-]+\.actions\.githubusercontent\.com$/.test(u.hostname)||/^[a-z0-9-]+\.actions\.github\.com$/.test(u.hostname)),'request artifact redirect forbidden');
     await response.body?.cancel().catch(()=>{});
     response=await fetchImpl(u.href,{method:'GET',redirect:'error',headers:{'User-Agent':'somniel-sur-signer'},signal:AbortSignal.timeout(15000)});
   }
   assert(response.status===200,'request artifact download failed');
   const body=await boundedBytes(response,32*1024);
   assert('sha256:'+sha256(body)===a.digest,'request artifact digest mismatch');
   return strictJson(singleZipMember(body,requestEntry));
 }
 return async function discover(policy,{metadataOnly=false,expected=null}={}){
   assert(policy?.repository===REPO&&policy.appId===APP&&policy.repositoryId===rid&&policy.ownerId===oid&&policy.workflowPath==='.github/workflows/deploy-pages.yml','wrong reviewed PHEME policy');
   const branch=await json('/branches/main');assert(branch.protected===true&&SHA.test(branch.commit?.sha),'main not protected');
   const main=branch.commit.sha;
   const runs=await json('/actions/workflows/deploy-pages.yml/runs?branch=main&per_page=10');
   assert(Array.isArray(runs.workflow_runs)&&runs.workflow_runs.length<=10,'run list malformed');
   const matches=runs.workflow_runs.filter(r=>r.head_sha===main&&r.head_branch==='main'&&['push','workflow_dispatch'].includes(r.event)).sort((a,b)=>b.run_number-a.run_number);
   if(matches.length===0)return null;
   const run=matches[0],runId=id(run.id),attempt=id(run.run_attempt);
   assert(ID.test(runId)&&ID.test(attempt)&&id(run.repository?.id)===rid&&id(run.head_repository?.id)===rid&&run.path===policy.workflowPath,'candidate run identity mismatch');
   // Current attempt's identity and job records, not stale prior attempt.
   const exact=await json('/actions/runs/'+runId+'/attempts/'+attempt);
   assert(id(exact.id)===runId&&id(exact.run_attempt)===attempt&&exact.head_sha===main&&exact.event===run.event&&id(exact.repository?.id)===rid&&id(exact.head_repository?.id)===rid&&exact.path===policy.workflowPath,'exact run attempt mismatch');
   if(exact.status!=='in_progress'||run.status!=='in_progress')return null;
   const jobs=await json('/actions/runs/'+runId+'/attempts/'+attempt+'/jobs?per_page=100');
   assert(Array.isArray(jobs.jobs)&&jobs.total_count===jobs.jobs.length&&jobs.jobs.length<=100,'job pagination/ambiguity');
   const candidates=jobs.jobs.filter(j=>j.name===requestJob);
   if(candidates.length!==1)return null;
   const job=candidates[0];
   if(id(job.run_id)!==runId||job.head_sha!==main||job.status!=='in_progress')return null;
   const ordered=['Check out PHEME','Confirm exact event checkout','Validate JavaScript','Stage static app','Upload PHEME site','Check that this edition is still current','Publish live edition','Confirm exact normal public bytes','Upload qualified PHEME static source',requestStep,'Read immutable signed result from protected central pull authority'];
   let last=-1;for(const [i,name] of ordered.entries()){const entries=(job.steps||[]).filter(s=>s.name===name);if(entries.length!==1)return null;const s=entries[0],pos=job.steps.indexOf(s);if(pos<=last||s.status!==(i===ordered.length-1?'in_progress':'completed')||(i!==ordered.length-1&&s.conclusion!=='success'))return null;last=pos;}
   const steps=(job.steps||[]).filter(s=>s.name===requestStep);
   if(steps.length!==1||steps[0].status!=='completed'||steps[0].conclusion!=='success')return null;
   const requestName='pheme-sur-request-'+runId+'-'+attempt;
   const list=await json('/actions/runs/'+runId+'/artifacts?per_page=100');
   assert(Array.isArray(list.artifacts)&&list.total_count===list.artifacts.length&&list.artifacts.length<=100,'artifact pagination/ambiguity');
   const entries=list.artifacts.filter(a=>a.name===requestName&&a.expired===false);
   if(entries.length===0)return null;
   assert(entries.length===1&&ID.test(id(entries[0].id)),'duplicate/invalid request artifact');
   const item=await json('/actions/artifacts/'+id(entries[0].id));
   assert(id(item.id)===id(entries[0].id)&&item.name===requestName&&item.expired===false&&D.test(item.digest)&&item.digest===entries[0].digest&&Number.isSafeInteger(item.size_in_bytes)&&item.size_in_bytes>0&&item.size_in_bytes<=32*1024&&id(item.workflow_run?.id)===runId&&item.workflow_run?.head_sha===main&&id(item.workflow_run?.repository_id)===rid&&id(item.workflow_run?.head_repository_id)===rid,'request artifact metadata mismatch');
   const made=seconds(item.created_at);
   assert(made>=seconds(exact.run_started_at)&&made>=seconds(steps[0].started_at)&&made<=seconds(steps[0].completed_at)&&made<=now(),'request artifact outside exact step window');
   if(metadataOnly){assert(expected&&expected.requestArtifactId===id(item.id)&&expected.requestArtifactDigest===item.digest&&expected.dispatch.source_sha===main&&expected.dispatch.run_id===runId&&expected.dispatch.run_attempt===attempt,'request metadata changed before sign');return true;}
   const descriptor=await archive(item),q=request(descriptor);
   assert(q.source_sha===main&&q.run_id===runId&&q.run_attempt===attempt,'request descriptor provenance mismatch');
   return {dispatch:descriptor,requestArtifactId:id(item.id),requestArtifactDigest:item.digest};
 };
}
