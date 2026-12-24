// Exact PHEME GitHub/Pages evidence adapter, held independently of production.
import crypto from 'node:crypto';
import {assert,readTar,singleZipMember} from './archive.mjs';
import {boundedBytes,readJson} from './github-oidc.mjs';
import {strictJson} from './strict-json.mjs';
import {canonical,payload,sha256,verify,validate,KEY_ID,PINNED_B64} from './protocol.mjs';
import {APP,REPO,REPO_ID,OWNER_ID,WEB,BLOB,KEY,FILES,NORMAL,SHA,HEX,ID,DIGEST,LEGACY_SHA,request,appPin,normalProjection} from './pheme-authority.mjs';
const API='https://api.github.com/repos/'+REPO, MAX=136*1024*1024, MAX_JSON=2*1024*1024, MAX_FILE=25*1024*1024;
const exact=(a,b)=>a.size===b.size&&[...a].every(([p,v])=>Buffer.isBuffer(v)&&b.get(p)?.equals(v));
const time=t=>{const n=Date.parse(t);assert(Number.isFinite(n),'invalid evidence timestamp');return n};
const content=d=>{assert(d?.type==='file'&&d.encoding==='base64'&&Number.isSafeInteger(d.size)&&d.size>=0&&d.size<=MAX_JSON,'GitHub regular file metadata');const b=Buffer.from(d.content,'base64');assert(b.length===d.size,'source size mismatch');return b};
const safePath=p=>typeof p==='string'&&p.length<=512&&!p.startsWith('/')&&!p.includes('\\')&&!/[\x00-\x1f]/.test(p)&&p.split('/').every(s=>s&&!s.startsWith('.'));
function inspectV2(m,raw,pin){
 assert(validate(m,{rawBytes:raw.length}).ok&&m.appId===APP&&m.channel==='stable'&&m.blobBaseUrl===BLOB&&m.signature?.keyId===KEY&&verify(m,{[KEY]:pin})&&canonical(m.files.map(f=>f.path))===canonical(FILES),'v2 signed history invalid');
}
export function createPhemeEvidenceAdapter({fetchImpl=fetch,readToken=null}={}){
 const headers={Accept:'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28','User-Agent':'somniel-pheme-signer'};
 async function api(resource,{accept404=false,raw=false}={}){
  assert(resource===''||typeof resource==='string'&&resource.startsWith('/')&&!resource.startsWith('//'),'bad fixed API resource');
  const get=token=>fetchImpl(API+resource,{method:'GET',redirect:'manual',headers:{...headers,...(raw?{Accept:'application/vnd.github.raw+json'}:{}),...(token?{Authorization:'Bearer '+token}:{})},signal:AbortSignal.timeout(20000)});
  let r=await get(null);
  if([401,403,404].includes(r.status)&&readToken){await r.body?.cancel().catch(()=>{});const tok=await readToken();assert(typeof tok==='string'&&tok.length>=20&&!/[\r\n]/.test(tok),'invalid app reader token');r=await get(tok)}
  if(accept404&&r.status===404){await r.body?.cancel().catch(()=>{});return null}return r;
 }
 async function json(resource,opts){const r=await api(resource,opts);return r===null?null:readJson(r,MAX_JSON)}
 async function file(path,sha,{optional=false}={}){
  assert((safePath(path)||path==='.github/workflows/deploy-pages.yml')&&SHA.test(sha),'invalid content request');
  const route='/contents/'+path+'?ref='+sha,x=await json(route,{accept404:optional});
  if(x===null)return null;
  assert(x.type==='file'&&SHA.test(x.sha)&&Number.isSafeInteger(x.size)&&x.size>=0&&x.size<=MAX_FILE,'exact regular source metadata');
  let bytes;
  if(x.encoding==='base64')bytes=content(x);
  else{
   assert(x.encoding==='none'&&x.size>1024*1024,'unsupported source encoding');
   const r=await api(route,{raw:true});assert(r.status===200,'immutable raw GitHub file unavailable');
   bytes=await boundedBytes(r,Math.min(MAX_FILE,x.size+1));assert(bytes.length===x.size,'raw source size mismatch');
  }
  const oid=crypto.createHash('sha1').update(Buffer.from('blob '+bytes.length)).update(Buffer.from([0])).update(bytes).digest('hex');
  assert(oid===x.sha,'immutable Git blob identity mismatch');return bytes;
 }
 async function dir(path,sha,{optional=false}={}){
  assert(safePath(path)&&SHA.test(sha),'invalid directory request');
  const a=await json('/contents/'+path+'?ref='+sha,{accept404:optional});if(a===null)return null;
  assert(Array.isArray(a)&&a.length<1000&&a.every(v=>v.type==='file'&&typeof v.name==='string'&&safePath(v.name)&&!v.name.includes('/'))&&new Set(a.map(v=>v.name)).size===a.length,'unexpected directory inventory');
  return a.map(v=>v.name).sort();
 }
 async function branch(name){assert(['main','sur-content-history-v2'].includes(name),'branch scope');const x=await json('/branches/'+name);assert(x.protected===true&&SHA.test(x.commit?.sha),'source/history unprotected');return x.commit.sha}
 function step(job,name,state='completed'){
  const a=job.steps.filter(s=>s.name===name);assert(a.length===1&&a[0].status===state&&(state!=='completed'||a[0].conclusion==='success'),'required step unavailable: '+name);return a[0];
 }
 async function runCheck(q){
  const a=await json('/actions/runs/'+q.run_id),b=await json('/actions/runs/'+q.run_id+'/attempts/'+q.run_attempt);
  for(const x of [a,b])assert(String(x.id)===q.run_id&&String(x.run_attempt)===q.run_attempt&&String(x.repository?.id)===REPO_ID&&String(x.head_repository?.id)===REPO_ID&&x.head_sha===q.source_sha&&x.head_branch==='main'&&['push','workflow_dispatch'].includes(x.event)&&x.path==='.github/workflows/deploy-pages.yml'&&x.status==='in_progress','run identity/current attempt mismatch');
  assert(a.event===b.event&&a.run_number===b.run_number,'run changed');
  const j=await json('/actions/runs/'+q.run_id+'/attempts/'+q.run_attempt+'/jobs?per_page=100');
  assert(Array.isArray(j.jobs)&&j.total_count===j.jobs.length&&j.jobs.length<=100,'jobs ambiguous');
  const jobs=j.jobs.filter(v=>v.name==='Test and deploy PHEME');assert(jobs.length===1,'publisher job missing/ambiguous');const p=jobs[0];
  assert(p.status==='in_progress'&&String(p.run_id)===q.run_id&&p.head_sha===q.source_sha&&Array.isArray(p.steps),'publisher not waiting');
  const ordered=['Check out PHEME','Confirm exact event checkout','Validate JavaScript','Stage static app','Upload PHEME site','Check that this edition is still current','Publish live edition','Confirm exact normal public bytes','Upload qualified PHEME static source','Publish immutable SUR signing request','Read immutable signed result from protected central pull authority'];
  let last=-1;
  for(const [i,name] of ordered.entries()){const s=step(p,name,i===ordered.length-1?'in_progress':'completed');const pos=p.steps.indexOf(s);assert(pos>last,'workflow step order mismatch');last=pos}
  return {run:b,job:p};
 }
 async function archive(meta){
  let r=await api('/actions/artifacts/'+String(meta.id)+'/zip');
  if([301,302,303,307,308].includes(r.status)){
   const loc=r.headers.get('location');assert(typeof loc==='string'&&loc.length<=8192,'artifact redirect missing');const u=new URL(loc);
   assert(u.protocol==='https:'&&!u.username&&!u.password&&!u.port&&(/^[a-z0-9-]+\.blob\.core\.windows\.net$/.test(u.hostname)||/^[a-z0-9-]+\.actions\.githubusercontent\.com$/.test(u.hostname)||/^[a-z0-9-]+\.actions\.github\.com$/.test(u.hostname)),'artifact redirect scope');
   await r.body?.cancel().catch(()=>{});r=await fetchImpl(u.href,{method:'GET',redirect:'error',headers:{'User-Agent':'somniel-pheme-signer'},signal:AbortSignal.timeout(60000)});
  }
  assert(r.status===200,'artifact unavailable');const bytes=await boundedBytes(r,MAX);assert('sha256:'+sha256(bytes)===meta.digest,'archive bytes/digest mismatch');return bytes;
 }
 async function artifacts(q,run,job,requestId,requestDigest){
  const result=await json('/actions/runs/'+q.run_id+'/artifacts?per_page=100');
  assert(Array.isArray(result.artifacts)&&result.total_count===result.artifacts.length&&result.artifacts.length<=100,'artifact ambiguous');
  async function select(name,stepName,expectedId,expectedDigest){
   const rows=result.artifacts.filter(x=>x.name===name&&x.expired===false);assert(rows.length===1,'missing exact artifact '+name);
   const id=String(rows[0].id);assert(ID.test(id),'artifact id');
   const x=await json('/actions/artifacts/'+id),s=step(job,stepName);
   assert(String(x.id)===id&&x.name===name&&x.expired===false&&DIGEST.test(x.digest)&&x.digest===rows[0].digest&&Number.isSafeInteger(x.size_in_bytes)&&x.size_in_bytes>0&&x.size_in_bytes<=MAX&&String(x.workflow_run?.id)===q.run_id&&String(x.workflow_run?.repository_id)===REPO_ID&&String(x.workflow_run?.head_repository_id)===REPO_ID&&x.workflow_run.head_sha===q.source_sha,'artifact metadata mismatch');
   assert(time(x.created_at)>=time(run.run_started_at)&&time(x.created_at)>=time(s.started_at)&&time(x.created_at)<=time(s.completed_at),'artifact outside exact attempt step');
   if(expectedId)assert(id===expectedId&&x.digest===expectedDigest,'request artifact mismatch');
   return {...x,bytes:await archive(x)};
  }
  const suffix=q.run_id+'-'+q.run_attempt;
  const normal=await select('github-pages-'+suffix,'Upload PHEME site');
  const qualified=await select('pheme-sur-qualified-'+suffix,'Upload qualified PHEME static source',q.artifact_id,q.artifact_digest);
  const req=await select('pheme-sur-request-'+suffix,'Publish immutable SUR signing request',requestId,requestDigest);
  assert(new Set([normal.id,qualified.id,req.id]).size===3,'artifact independence');
  assert(canonical(strictJson(singleZipMember(req.bytes,'request.json')))===canonical(q),'immutable request bytes mismatch');
  return {normal,qualified,req};
 }
 async function legacy(source,normal,policy){
  const raw=await file('sur/stable.json',source);
  assert(sha256(raw)===LEGACY_SHA&&policy.legacySha===LEGACY_SHA&&normal.get('sur/stable.json')?.equals(raw),'legacy pointer changed');
  const m=strictJson(raw);
  assert(validate(m,{rawBytes:raw.length}).ok&&m.appId===APP&&m.channel==='stable'&&m.blobBaseUrl===WEB+'sur/objects/'&&verify(m,{[KEY_ID]:PINNED_B64})&&m.signature?.keyId===KEY_ID,'legacy signature invalid');
  const names=await dir('sur/objects',source),expected=new Map([['sur/stable.json',raw]]);
  for(const n of names){assert(HEX.test(n),'bad legacy object name');const b=await file('sur/objects/'+n,source);assert(sha256(b)===n,'legacy source object invalid');expected.set('sur/objects/'+n,b)}
  for(const item of m.files)assert(expected.get('sur/objects/'+item.sha256)?.length===item.sizeBytes,'legacy manifest object missing');
  const observed=new Map([...normal].filter(([p])=>p.startsWith('sur/')));assert(exact(expected,observed),'legacy archive inventory mismatch');
  return m;
 }
 async function history(normal,policy){
  const sha=await branch('sur-content-history-v2');assert(await file('pending.json',sha,{optional:true})===null,'pending history journal');
  const stable=await file('feed/stable.json',sha,{optional:true}),observed=new Map([...normal].filter(([p])=>p.startsWith('sur-v2/')));
  if(!stable){assert(policy.genesisApproved&&observed.size===0,'unauthorized v2 genesis');assert(await dir('feed/objects',sha,{optional:true})===null&&await dir('feed/releases',sha,{optional:true})===null,'empty stable with historical inventory');return {sha,m:null,stable:null}}
  const expected=new Map([['sur-v2/stable.json',stable]]),objects=await dir('feed/objects',sha),releases=await dir('feed/releases',sha);
  for(const n of objects){assert(HEX.test(n),'invalid history object');const b=await file('feed/objects/'+n,sha);assert(sha256(b)===n,'corrupt history object');expected.set('sur-v2/objects/'+n,b)}
  const m=strictJson(stable);inspectV2(m,stable,policy.publicPin);
  for(const n of releases){
   assert(/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.json$/.test(n),'history release path');
   const raw=await file('feed/releases/'+n,sha),v=strictJson(raw);inspectV2(v,raw,policy.publicPin);
   assert(n===v.releaseId+'.json'&&v.buildNumber<=m.buildNumber,'history release or floor mismatch');
   for(const f of v.files)assert(expected.get('sur-v2/objects/'+f.sha256)?.length===f.sizeBytes,'missing historical object');
   expected.set('sur-v2/releases/'+n,raw);
  }
  assert(expected.get('sur-v2/releases/'+m.releaseId+'.json')?.equals(stable)&&exact(expected,observed),'history archive mismatch');return {sha,m,stable};
 }
 async function live(path,source,expected){
  assert(safePath(path),'public path scope');const u=new URL(path.split('/').map(encodeURIComponent).join('/'),WEB);
  assert(u.origin===new URL(WEB).origin&&u.pathname.startsWith('/Pheme/'),'live origin scope');
  u.searchParams.set('sur-verify',source);
  const r=await fetchImpl(u.href,{method:'GET',redirect:'error',headers:{'User-Agent':'somniel-pheme-signer','Cache-Control':'no-cache'},signal:AbortSignal.timeout(30000)});
  if(expected===null){assert(r.status===404,'unexpected live v2 pointer');await r.body?.cancel().catch(()=>{});return}
  assert(r.status===200,'missing live path '+path);assert((await boundedBytes(r,Math.min(expected.length+1,MAX_FILE))).equals(expected),'live bytes differ '+path);
 }
 return {async inspect({dispatch:q,requestArtifactId,requestArtifactDigest,policy:p}){
  request(q);assert(p.repository===REPO&&p.appId===APP&&p.repositoryId===REPO_ID&&p.ownerId===OWNER_ID&&p.workflowPath==='.github/workflows/deploy-pages.yml'&&DIGEST.test(p.workflowDigest)&&ID.test(requestArtifactId)&&DIGEST.test(requestArtifactDigest),'PHEME-specific policy required');appPin(p.publicPin,p.reviewedRegistry);
  const identity=await json('');assert(String(identity.id)===REPO_ID&&String(identity.owner?.id)===OWNER_ID&&identity.full_name===REPO&&identity.private===false,'repo identity');
  assert(await branch('main')===q.source_sha,'main moved');const wf=await file(p.workflowPath,q.source_sha);assert('sha256:'+sha256(wf)===p.workflowDigest,'unapproved workflow');
  const {run,job}=await runCheck(q);const d=await json('/pages/deployments/'+q.source_sha);assert(d.status==='succeed','Pages not successful');
  const archives=await artifacts(q,run,job,requestArtifactId,requestArtifactDigest);
  const normal=readTar(singleZipMember(archives.normal.bytes,'artifact.tar')),qualified=readTar(singleZipMember(archives.qualified.bytes,'pheme-web.tar'));
  const tree=new Map();for(const path of NORMAL)tree.set(path,await file(path,q.source_sha));
  const signedSource=new Map(FILES.map(p=>[p,tree.get(p)]));
  assert(exact(qualified,signedSource),'qualified signed source differs from Git tree');
  assert(exact(normalProjection(tree,q.source_sha),new Map([...normal].filter(([p])=>!p.startsWith('sur/')&&!p.startsWith('sur-v2/')))),'normal Pages differs from exact source');
  const old=await legacy(q.source_sha,normal,p),h=await history(normal,p);
  // No unverified redirects or token forwarding; compare every byte served.
  for(const [path,b] of normal)await live(path,q.source_sha,b);
  if(!h.stable)await live('sur-v2/stable.json',q.source_sha,null);
  assert(await branch('main')===q.source_sha&&await branch('sur-content-history-v2')===h.sha,'source or history moved');
  return {tree,runNumber:run.run_number,startedAt:run.run_started_at,floor:Math.max(old.buildNumber,h.m?.buildNumber??0),prior:h.m,proof:{historySha:h.sha,legacySha:LEGACY_SHA,stableHash:h.stable?sha256(h.stable):null,normalId:String(archives.normal.id),normalDigest:archives.normal.digest,qualifiedId:String(archives.qualified.id),qualifiedDigest:archives.qualified.digest,requestId:String(archives.req.id),requestDigest:archives.req.digest,event:run.event,sourceSha:q.source_sha}};
 }};
}
