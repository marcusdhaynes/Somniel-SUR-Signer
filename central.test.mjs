import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {deflateRawSync} from 'node:zlib';
import {canonical,payload,sha256,verify,KEY_ID} from './protocol.mjs';
import {crc32,readTar,singleZipMember,readMetabolicPagesArchive,METABOLIC_PAGES_ARCHIVE_MAX} from './archive.mjs';
import {createPullDiscovery} from './github-discovery.mjs';
import {createGithubEvidenceAdapter} from './github-evidence-v2.mjs';
import {approvedPolicy,qualifyDispatch,revalidatePrepared,signReceipt,parsePrepared,outputLine,APP,KEY,BLOB,JOBS,REPO} from './central-authority.mjs';
import {GitLedger} from './git-ledger.mjs';
function tarOf(entries){
 const chunks=[];
 for(const [name,data,type=48] of entries){
   const h=Buffer.alloc(512);
   const field=(s,off,n)=>{const bytes=Buffer.from(s);assert.ok(bytes.length<=n);bytes.copy(h,off)};
   field(name,0,100);field('0000644\0',100,8);field('0000000\0',108,8);field('0000000\0',116,8);
   field(data.length.toString(8).padStart(11,'0')+'\0',124,12);field('00000000000\0',136,12);
   h.fill(32,148,156);h[156]=type;field('ustar\0',257,6);field('00',263,2);
   field([...h].reduce((sum,v)=>sum+v,0).toString(8).padStart(6,'0')+'\0 ',148,8);
   chunks.push(h,data,Buffer.alloc((512-data.length%512)%512));
 }
 return Buffer.concat([...chunks,Buffer.alloc(1024)]);
}
function zipOf(bytes,name='metabolic-web.tar',compressed=false){
 const packed=compressed?deflateRawSync(bytes):bytes,descriptor=compressed?Buffer.alloc(16):Buffer.alloc(0);
 const n=Buffer.from(name),local=Buffer.alloc(30),central=Buffer.alloc(46),e=Buffer.alloc(22),crc=crc32(bytes);
 local.writeUInt32LE(0x04034b50,0);local.writeUInt16LE(20,4);local.writeUInt32LE(crc,14);local.writeUInt32LE(bytes.length,18);local.writeUInt32LE(bytes.length,22);local.writeUInt16LE(n.length,26);
 central.writeUInt32LE(0x02014b50,0);central.writeUInt16LE(20,4);central.writeUInt16LE(20,6);central.writeUInt32LE(crc,16);central.writeUInt32LE(bytes.length,20);central.writeUInt32LE(bytes.length,24);central.writeUInt16LE(n.length,28);
 e.writeUInt32LE(0x06054b50,0);e.writeUInt16LE(1,8);e.writeUInt16LE(1,10);e.writeUInt32LE(46+n.length,12);e.writeUInt32LE(30+n.length+bytes.length,16);
 if(compressed){
   local.writeUInt16LE(8,6);local.writeUInt16LE(8,8);local.fill(0,14,26);
   central.writeUInt16LE(8,8);central.writeUInt16LE(8,10);central.writeUInt32LE(packed.length,20);
   e.writeUInt32LE(30+n.length+packed.length+descriptor.length,16);
   descriptor.writeUInt32LE(0x08074b50,0);descriptor.writeUInt32LE(crc,4);descriptor.writeUInt32LE(packed.length,8);descriptor.writeUInt32LE(bytes.length,12);
 }
 return Buffer.concat([local,n,packed,descriptor,central,n,e]);
}
const source='a'.repeat(40),newSource='b'.repeat(40),runId='9999',attempt='1',now=Date.parse('2026-12-23T13:00:00Z');
const workflow=Buffer.from('# independently reviewed fixture workflow\n'),policy=approvedPolicy('sha256:'+sha256(workflow));
const key=crypto.generateKeyPairSync('ec',{namedCurve:'prime256v1'}),legacy=crypto.generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const pin=key.publicKey.export({format:'der',type:'spki'}).toString('base64'),oldPin=legacy.publicKey.export({format:'der',type:'spki'}).toString('base64');
const sign=bytes=>crypto.sign('sha256',bytes,{key:key.privateKey,dsaEncoding:'der'});
const raw=new Map([['index.html',Buffer.from('<meta name="metabolic-build" content="'+source+'">fixture')],['main.js',Buffer.from('synthetic')],['sw.js',Buffer.from('excluded from SUR only')],['main.js.map',Buffer.from('excluded map')]]);
const archive=zipOf(tarOf([...raw])),normalZip=zipOf(tarOf([...raw]),'artifact.tar',true);
function candidate(){
 const files=[...raw].filter(([p])=>p!=='sw.js'&&!p.endsWith('.map')).sort((a,b)=>a[0]<b[0]?-1:1).map(([p,b])=>({path:p,kind:'interface',sha256:sha256(b),sizeBytes:b.length}));
 const tree=sha256(Buffer.from(files.map(f=>f.path+':'+f.sha256).join('\n'))).slice(0,16),buildNumber=1_000_042;
 return {schemaVersion:2,appId:APP,channel:'stable',releaseId:'metabolic-'+tree+'-'+buildNumber,version:'1.0.0',buildNumber,createdAt:'2026-12-23T12:59:00Z',expiresAt:null,minNativeVersion:'1.0.0',minSurVersion:'0.1.0',bridge:{min:1,max:1},entrypoint:'index.html',blobBaseUrl:BLOB,files,totalSizeBytes:files.reduce((a,f)=>a+f.sizeBytes,0),rollout:{percent:100},health:{timeoutMs:8000,requiredChecks:['booted','first-render']}};
}
const request={request_id:'12345678-1234-4123-8123-123456789abc',repository:REPO,app_id:APP,source_sha:source,run_id:runId,run_attempt:attempt,artifact_id:'12345',artifact_digest:'sha256:'+sha256(archive),created_at:candidate().createdAt,descriptor_sha256:sha256(payload(candidate()))};
function runFixture({legacyFeed=false,v2Feed=false,v2WrongKey=false,largeHistory=false,alter,mutateRequest=false}={}){
 const normal=new Map(raw);
 let legacyStable=null;
 if(legacyFeed){
   const m={...candidate(),releaseId:'metabolic-legacy-fixture',buildNumber:8,blobBaseUrl:'https://marcusdhaynes.github.io/MeTABolic/sur/objects/'};
   m.signature={algorithm:'ecdsa-p256-sha256',keyId:KEY_ID,value:crypto.sign('sha256',payload(m),{key:legacy.privateKey,dsaEncoding:'der'}).toString('base64')};
   legacyStable=Buffer.from(JSON.stringify(m));normal.set('sur/stable.json',legacyStable);normal.set('sur/releases/'+m.releaseId+'.json',legacyStable);
   for(const f of m.files)normal.set('sur/objects/'+f.sha256,raw.get(f.path));
 }
 let v2Stable=null;
 if(v2Feed){
   const m={...candidate(),releaseId:'metabolic-v2-prior',buildNumber:1_000_041};
   const signer=v2WrongKey?legacy.privateKey:key.privateKey;
   m.signature={algorithm:'ecdsa-p256-sha256',keyId:KEY,value:crypto.sign('sha256',payload(m),{key:signer,dsaEncoding:'der'}).toString('base64')};
   v2Stable=Buffer.from(JSON.stringify(m));normal.set('sur-v2/stable.json',v2Stable);normal.set('sur-v2/releases/'+m.releaseId+'.json',v2Stable);
   for(const f of m.files)normal.set('sur-v2/objects/'+f.sha256,raw.get(f.path));
 }
 if(largeHistory){
   assert.ok(v2Feed,'large fixture requires current signed history');
   // Two prior signed releases retain six distinct 24MiB rollback objects. Each
   // manifest and per-file limit remains unchanged; aggregate Pages history >128MiB.
   for(let release=0;release<4;release++){
     const files=[];
     for(let part=0;part<3;part++){
       const b=Buffer.alloc(24*1024*1024,1+release*3+part),digest=sha256(b),file=part===0?'index.html':'chunk-'+part+'.bin';
       normal.set('sur-v2/objects/'+digest,b);files.push({path:file,kind:'interface',sha256:digest,sizeBytes:b.length});
     }
     const m={...candidate(),releaseId:'metabolic-v2-history-'+release,buildNumber:1_000_035+release,files,totalSizeBytes:files.reduce((n,f)=>n+f.sizeBytes,0)};
     m.signature={algorithm:'ecdsa-p256-sha256',keyId:KEY,value:crypto.sign('sha256',payload(m),{key:key.privateKey,dsaEncoding:'der'}).toString('base64')};
     normal.set('sur-v2/releases/'+m.releaseId+'.json',Buffer.from(JSON.stringify(m)));
   }
 }
 const realPages=legacyFeed||v2Feed?zipOf(tarOf([...normal]),'artifact.tar',true):normalZip;
 const descriptor=mutateRequest?{...request,run_attempt:'2'}:request;
 const reqZip=zipOf(Buffer.from(JSON.stringify(descriptor)),'request.json',true);
 const make=(id,name,bytes,time)=>({id,name,expired:false,size_in_bytes:bytes.length,digest:'sha256:'+sha256(bytes),created_at:time,workflow_run:{id:9999,head_sha:source,repository_id:1485984160,head_repository_id:1485984160}});
 const qa=make(12345,'metabolic-qualified-web',archive,'2026-12-23T12:58:20Z'),pa=make(22222,'github-pages',realPages,'2026-12-23T12:58:21Z'),rq=make(33333,'sur-sign-request-1',reqZip,'2026-12-23T12:59:10Z');
 const run={id:9999,run_attempt:1,repository:{id:1485984160},head_repository:{id:1485984160},head_sha:source,head_branch:'main',event:'push',path:'.github/workflows/release.yml',run_number:42,run_started_at:'2026-12-23T12:58:00Z',status:'in_progress',conclusion:null};
 const jobs=JOBS.map((name,i)=>({id:i+1,name,status:'completed',conclusion:'success',run_id:9999,head_sha:source,started_at:name==='package'?'2026-12-23T12:58:10Z':'2026-12-23T12:58:40Z',completed_at:name==='package'?'2026-12-23T12:58:30Z':'2026-12-23T12:58:50Z'}));
 jobs.push({name:'Publish qualified MeTABolic app-scoped v2 content',status:'in_progress',run_id:9999,head_sha:source,steps:[{name:'Publish immutable SUR signing request',status:'completed',conclusion:'success',started_at:'2026-12-23T12:59:05Z',completed_at:'2026-12-23T12:59:15Z'}]});
 const state={main:source,protected:true,run,jobs,qa,pa,rq,normal,legacyStable,v2Stable,v2History:'c'.repeat(40),legacyHistory:'d'.repeat(40),pagesStatus:'succeed',reqPresent:true};
 const base='https://api.github.com/repos/'+REPO,requests=[];
 const content=b=>({type:'file',encoding:'base64',content:b.toString('base64'),size:b.length});
 const json=(body,status=200)=>Response.json(body,{status});
 const fetchImpl=async(url,opts)=>{
   url=String(url);requests.push(url);alter?.(state,url);
   assert.equal(opts.method,'GET');
   if(url===base)return json({id:1485984160,owner:{id:16930129},full_name:REPO,private:false});
   if(url.startsWith(base+'/')){
     const route=url.slice(base.length);
     if(route==='/branches/main')return json({protected:state.protected,commit:{sha:state.main}});
     if(route==='/actions/workflows/release.yml/runs?branch=main&per_page=10')return json({workflow_runs:[state.run]});
     if(route==='/actions/runs/9999'||route==='/actions/runs/9999/attempts/1')return json(state.run);
     if(route==='/actions/runs/9999/attempts/1/jobs?per_page=100')return json({total_count:state.jobs.length,jobs:state.jobs});
     if(route==='/actions/runs/9999/artifacts?per_page=100'){const a=[state.qa,state.pa,...(state.reqPresent?[state.rq]:[])];return json({total_count:a.length,artifacts:a})}
     if(route==='/actions/artifacts/12345')return json(state.qa);
     if(route==='/actions/artifacts/22222')return json(state.pa);
     if(route==='/actions/artifacts/33333')return json(state.rq);
     if(route==='/actions/artifacts/12345/zip')return new Response(archive);
     if(route==='/actions/artifacts/22222/zip')return new Response(realPages);
     if(route==='/actions/artifacts/33333/zip')return new Response(reqZip);
     if(route==='/pages/deployments/'+source)return json({status:state.pagesStatus});
     if(route==='/contents/.github/workflows/release.yml?ref='+source)return json(content(workflow));
     if(route==='/git/ref/heads/sur-content-history-v2')return json({object:{type:'commit',sha:state.v2History}});
     if(route==='/branches/sur-content-history-v2')return json({protected:true,commit:{sha:state.v2History}});
     if(route==='/git/ref/heads/sur-content-history')return legacyFeed?json({object:{type:'commit',sha:state.legacyHistory}}):json({},404);
     if(route==='/branches/sur-content-history')return json({protected:true,commit:{sha:state.legacyHistory}});
     if(route.startsWith('/contents/pending.json?ref='))return json({},404);
     if(route==='/contents/feed/stable.json?ref='+state.v2History)return state.v2Stable?json(state.v2ContentOverride||content(state.v2Stable)):json({},404);
     if(route==='/contents/feed/stable.json?ref='+state.legacyHistory)return json(content(state.legacyStable));
     throw Error('unexpected API route '+route);
   }
   assert.equal(opts.headers?.Authorization,undefined);
   if(url.startsWith('https://marcusdhaynes.github.io/MeTABolic/')){
     const u=new URL(url),name=decodeURIComponent(u.pathname.slice('/MeTABolic/'.length)),b=state.normal.get(name);
     return b?new Response(b):new Response('not found',{status:404});
   }
   throw Error('unexpected external destination '+url);
 };
 return {state,requests,pagesArchive:realPages,discover:createPullDiscovery({fetchImpl,now:()=>now}),adapter:createGithubEvidenceAdapter({fetchImpl,publicPin:pin,legacyPin:oldPin,genesisApproved:true})};
}
function fixtureGit(){
 const temp=fs.mkdtempSync(path.join(os.tmpdir(),'sur-central-git-fixture-'));fs.chmodSync(temp,0o700);
 const remote=path.join(temp,'repo.git'),local=path.join(temp,'checkout'),other=path.join(temp,'other');
 const git=(args,cwd=temp)=>{const r=spawnSync('git',args,{cwd,encoding:'utf8',env:{...process.env,GIT_AUTHOR_NAME:'fixture',GIT_AUTHOR_EMAIL:'fixture@example.invalid',GIT_COMMITTER_NAME:'fixture',GIT_COMMITTER_EMAIL:'fixture@example.invalid'},maxBuffer:1024*1024});assert.equal(r.status,0,r.stderr);return r.stdout};
 git(['init','--bare',remote]);git(['init',local]);fs.writeFileSync(path.join(local,'state.json'),'{"apps":{},"schemaVersion":1}\n');git(['add','state.json'],local);git(['commit','-m','genesis'],local);git(['branch','-M','sur-signer-state'],local);git(['remote','add','origin',remote],local);git(['push','origin','sur-signer-state'],local);
 git(['clone','--branch','sur-signer-state',remote,other]);
 return {a:new GitLedger({directory:local,publicPin:pin}),b:new GitLedger({directory:other,publicPin:pin}),close:()=>fs.rmSync(temp,{recursive:true,force:true})};
}
test('pull discovers exact immutable current attempt descriptor, verifies old legacy read-only and v2 archive/live parity, signs into durable Git branch',async()=>{
 const f=runFixture({legacyFeed:true}),g=fixtureGit();
 try{
   const found=await f.discover(policy);assert.deepEqual(found.dispatch,request);
   assert.equal(found.requestArtifactId,'33333');
   const q=await qualifyDispatch({...found,policy,evidenceAdapter:f.adapter,now:()=>now});
   assert.deepEqual(payload(q.prepared.manifest),payload(candidate()));
   // Old verified legacy floor does not control separate v2 channel.
   assert.equal(q.prepared.manifest.blobBaseUrl,BLOB);
   assert.equal(await f.discover(policy,{metadataOnly:true,expected:q.prepared}),true);
   assert.equal(f.requests.filter(u=>u.endsWith('/33333/zip')).length,1);
   const receipt=await revalidatePrepared({...q,dispatch:request,policy,evidenceAdapter:f.adapter,now:()=>now});
   const result=signReceipt({receipt,dispatch:request,policy,ledger:g.a,signCanonical:sign,publicPin:pin,now:()=>now});
   assert.ok(verify(result,{[KEY]:key.publicKey}));assert.equal(result.signature.keyId,KEY);
   const row=g.b.snapshot().state.apps.metabolic;assert.equal(row.status,'signed');assert.equal(row.path,'results/metabolic/'+source+'-'+runId+'-'+attempt+'-'+request.descriptor_sha256+'.json');
   const again=signReceipt({receipt,dispatch:request,policy,ledger:g.b,signCanonical:()=>{throw Error('must not re-sign')},publicPin:pin,now:()=>now});
   assert.equal(canonical(again),canonical(result));
 }finally{g.close()}
});
test('pull no request or pending upstream job yields no work, old attempt descriptor rejected',async()=>{
 const absent=runFixture({alter:s=>{s.reqPresent=false}});assert.equal(await absent.discover(policy),null);
 const early=runFixture({alter:s=>{s.jobs[0].conclusion='failure'}});assert.equal(await early.discover(policy),null);
 const wrong=runFixture({mutateRequest:true});await assert.rejects(()=>wrong.discover(policy),/provenance mismatch/);
});
test('descriptor artifact must be exact step window and immutable digest; final metadata change fails closed',async()=>{
 const old=runFixture({alter:s=>{s.rq.created_at='2026-12-23T12:00:00Z'}});await assert.rejects(()=>old.discover(policy),/step window/);
 const bad=runFixture({alter:s=>{s.rq.digest='sha256:'+'b'.repeat(64)}});await assert.rejects(()=>bad.discover(policy),/digest mismatch/);
 const f=runFixture(),found=await f.discover(policy),q=await qualifyDispatch({...found,policy,evidenceAdapter:f.adapter,now:()=>now});
 f.state.rq.digest='sha256:'+'b'.repeat(64);await assert.rejects(()=>f.discover(policy,{metadataOnly:true,expected:q.prepared}),/metadata changed/);
});
test('legacy pointer tamper or missing legacy overlay fails, source move or descriptor digest tamper prevents signing',async()=>{
 const f=runFixture({legacyFeed:true}),found=await f.discover(policy),q=await qualifyDispatch({...found,policy,evidenceAdapter:f.adapter,now:()=>now});
 f.state.normal.set('sur/stable.json',Buffer.from('different'));await assert.rejects(()=>revalidatePrepared({...q,dispatch:request,policy,evidenceAdapter:f.adapter,now:()=>now}),/live bytes differ/);
 const d=runFixture(),valid=await d.discover(policy);await assert.rejects(()=>qualifyDispatch({...valid,dispatch:{...request,descriptor_sha256:'b'.repeat(64)},policy,evidenceAdapter:d.adapter,now:()=>now}),/descriptor differs/);
 d.state.main=newSource;await assert.rejects(()=>qualifyDispatch({...valid,policy,evidenceAdapter:d.adapter,now:()=>now}),/main changed/);
});
test('Git ledger rejects stale/conflicting build and immutable result overwrite, resumes exact interruption, abandons only verified moved main',async()=>{
 const g=fixtureGit(),f=runFixture();try{
   const q=await qualifyDispatch({...await f.discover(policy),policy,evidenceAdapter:f.adapter,now:()=>now});
   const t=q.prepared.tuple;
   assert.deepEqual(g.a.reserve(t),{state:'reserved'});
   assert.deepEqual(g.b.reserve(t),{state:'reserved'}); // exact unpublished bytes only; workflow concurrency prevents competing signer jobs
   assert.throws(()=>g.b.reserve({...t,descriptorSha256:'b'.repeat(64)}),/stale\/conflicting/);
   assert.throws(()=>g.b.reserve({...t,buildNumber:t.buildNumber+1}),/unresolved/);
   assert.throws(()=>g.b.abandonAfterVerifiedMainMove(t,source),/not moved/);
   assert.equal(g.b.abandonAfterVerifiedMainMove(t,newSource).state,'abandoned');
   assert.throws(()=>g.a.reserve(t),/abandoned/);
   const t2={...t,sourceSha:newSource,buildNumber:t.buildNumber+1};assert.equal(g.a.reserve(t2).state,'reserved');
 }finally{g.close()}
});
test('strict proof transport, expired receipt, incorrect P256 signer and disabled CLI fail closed',async()=>{
 const f=runFixture(),g=fixtureGit();try{
   const q=await qualifyDispatch({...await f.discover(policy),policy,evidenceAdapter:f.adapter,now:()=>now});
   assert.deepEqual(parsePrepared(Buffer.from(canonical(q.prepared)).toString('base64'),q.preparedSha256),q.prepared);
   assert.throws(()=>parsePrepared(Buffer.from(canonical(q.prepared)).toString('base64'),'c'.repeat(64)));
   const receipt=await revalidatePrepared({...q,dispatch:request,policy,evidenceAdapter:f.adapter,now:()=>now});
   assert.throws(()=>signReceipt({receipt,dispatch:request,policy,ledger:g.a,signCanonical:sign,publicPin:pin,now:()=>now+61000}),/receipt expired/);
   assert.throws(()=>signReceipt({receipt,dispatch:request,policy,ledger:g.a,signCanonical:b=>crypto.sign('sha256',b,{key:legacy.privateKey,dsaEncoding:'der'}),publicPin:pin,now:()=>now}),/app key mismatch/);
   assert.equal(g.b.snapshot().state.apps.metabolic.status,'reserved');
   const proc=spawnSync(process.execPath,['central-cli.mjs','qualify'],{cwd:process.cwd(),encoding:'utf8',env:{...process.env,SUR_SIGNER_ENABLED:'false'}});
   assert.equal(proc.status,0);assert.match(proc.stdout,/disabled/);
 }finally{g.close()}
});

test('separate v2 history uses only new app pin/floor and refuses legacy-signed v2 content',async()=>{
 const f=runFixture({legacyFeed:true,v2Feed:true}),found=await f.discover(policy);
 const q=await qualifyDispatch({...found,policy,evidenceAdapter:f.adapter,now:()=>now});
 assert.equal(q.prepared.manifest.buildNumber,1_000_042);
 const bad=runFixture({v2Feed:true,v2WrongKey:true}),request=await bad.discover(policy);
 await assert.rejects(()=>qualifyDispatch({...request,policy,evidenceAdapter:bad.adapter,now:()=>now}),/historical manifest invalid/);
});
test('completed or failed app run and no-longer-waiting publisher cannot be newly signed',async()=>{
 const completed=runFixture({alter:s=>{s.run.status='completed';s.run.conclusion='success'}});
 assert.equal(await completed.discover(policy),null);
 const publisherDone=runFixture({alter:s=>{s.jobs.at(-1).status='completed';s.jobs.at(-1).conclusion='success'}});
 assert.equal(await publisherDone.discover(policy),null);
 const live=runFixture(),q=await qualifyDispatch({...await live.discover(policy),policy,evidenceAdapter:live.adapter,now:()=>now});
 live.state.jobs.at(-1).status='completed';live.state.jobs.at(-1).conclusion='failure';
 assert.equal(await live.discover(policy,{metadataOnly:true,expected:q.prepared}),null);
 await assert.rejects(()=>revalidatePrepared({...q,dispatch:request,policy,evidenceAdapter:live.adapter,now:()=>now}),/no longer waiting/);
});

test('actual Actions output field names allow bounded typed values and reject unknown names/injection',()=>{
 const h='a'.repeat(64),id='12345678-1234-4123-8123-123456789abc';
 for(const [k,v] of [['found','true'],['prepared_b64','e30='],['prepared_sha256',h],['manifest_sha256',h],['request_id',id]])assert.equal(outputLine(k,v),k+'='+v+'\n');
 for(const [k,v] of [['secret','anything'],['prepared_b64','e30=\nfound=true'],['prepared_sha256','not a digest'],['manifest_sha256','A'.repeat(64)],['request_id','123'],['found','yes']])assert.throws(()=>outputLine(k,v));
});


test('large MeTABolic Pages rollback history qualifies through independently selected exact file-backed Pages and verified qualified artifact',async()=>{
 const f=runFixture({v2Feed:true,largeHistory:true});
 const declared=f.pagesArchive.readUInt32LE(f.pagesArchive.readUInt32LE(f.pagesArchive.length-22+16)+24);
 assert(declared>264*1024*1024,'fixture must fail original 256MiB Pages/264MiB ZIP evidence policy');
 assert(declared>277_957_228,'fixture must cover measured actual MeTABolic Pages history footprint');
 assert.throws(()=>singleZipMember(f.pagesArchive,'artifact.tar'),/ZIP unsupported/);
 const q=await qualifyDispatch({...await f.discover(policy),policy,evidenceAdapter:f.adapter,now:()=>now});
 assert.deepEqual(payload(q.prepared.manifest),payload(candidate()));
 const live=f.requests.filter(u=>u.startsWith('https://marcusdhaynes.github.io/MeTABolic/sur-v2/objects/'));
 for(const [p] of f.state.normal)if(p.startsWith('sur-v2/objects/'))assert.ok(live.some(u=>new URL(u).pathname==='/MeTABolic/'+p),'every historical object live verified');
 // Damaged API size is refused even without a policy archive byte cap.
 const bad=runFixture({alter:s=>{s.qa.size_in_bytes=METABOLIC_PAGES_ARCHIVE_MAX}});
 const badFound=await bad.discover(policy);
 await assert.rejects(()=>qualifyDispatch({...badFound,policy,evidenceAdapter:bad.adapter,now:()=>now}),/artifact immutable API digest\/size mismatch/);
});
test('Pages-only reader preserves per-entry, path, duplicate, regular-member, flags, member-name, CRC and aggregate rejection',()=>{
 const small=zipOf(tarOf([['index.html',Buffer.from('fixture')]]),'artifact.tar',true);
 assert.equal(readMetabolicPagesArchive(small).get('index.html').toString(),'fixture');
 assert.throws(()=>readMetabolicPagesArchive(zipOf(tarOf([['index.html',Buffer.from('x')]]),'metabolic-web.tar',true)),/ZIP member name/);
 for(const list of [[['../escape',Buffer.from('x')]], [['index.html',Buffer.from('x'),50]], [['same',Buffer.from('x')],['SAME',Buffer.from('y')]]]){
   assert.throws(()=>readMetabolicPagesArchive(zipOf(tarOf(list),'artifact.tar',true)),/TAR unsafe path|TAR non-regular member|TAR duplicate/);
 }
 const unsupported=Buffer.from(small),central=unsupported.readUInt32LE(unsupported.length-22+16);unsupported.writeUInt16LE(9,6);unsupported.writeUInt16LE(9,central+8);
 assert.throws(()=>readMetabolicPagesArchive(unsupported),/ZIP unsupported/);
 const tooLarge=Buffer.from(small);tooLarge.writeUInt32LE(METABOLIC_PAGES_ARCHIVE_MAX+1,central+24);
 assert.throws(()=>readMetabolicPagesArchive(tooLarge),/ZIP unsupported/);
 const wrongCRC=Buffer.from(small);wrongCRC.writeUInt32LE((wrongCRC.readUInt32LE(central+16)^1)>>>0,central+16);
 assert.throws(()=>readMetabolicPagesArchive(wrongCRC),/ZIP descriptor|ZIP integrity/);
 const overFile=zipOf(tarOf([['large.bin',Buffer.alloc(25*1024*1024+1)]]),'artifact.tar',true);
 assert.throws(()=>readMetabolicPagesArchive(overFile),/TAR per-file limit/);
 const block=Buffer.alloc(25*1024*1024),entries=Array.from({length:15},(_,i)=>['big-'+i+'.bin',block]);entries.push(['extra.bin',Buffer.alloc(10*1024*1024)]);
 const overTar=tarOf(entries);
 assert.throws(()=>readTar(overTar),/TAR size/);
 assert.throws(()=>readMetabolicPagesArchive(zipOf(overTar,'artifact.tar',true)),/TAR aggregate limit/);
});

test('protected history metadata size and encoding are bounded before signed manifest parsing',async()=>{
 const large=runFixture({v2Feed:true,alter:s=>{s.v2Stable=Buffer.alloc(256*1024+1)}});
 await assert.rejects(async()=>qualifyDispatch({...await large.discover(policy),policy,evidenceAdapter:large.adapter,now:()=>now}),/content metadata/);
 const malformed=runFixture({v2Feed:true,alter:s=>{s.v2ContentOverride={type:'file',encoding:'base64',size:3,content:'x%%%'}}});
 await assert.rejects(async()=>qualifyDispatch({...await malformed.discover(policy),policy,evidenceAdapter:malformed.adapter,now:()=>now}),/content encoding/);
 const wrapped=runFixture({v2Feed:true,alter:s=>{const b=s.v2Stable.toString('base64');s.v2ContentOverride={type:'file',encoding:'base64',size:s.v2Stable.length,content:b.match(/.{1,60}/g).join('\n')+'\n'}}});
 assert(await qualifyDispatch({...await wrapped.discover(policy),policy,evidenceAdapter:wrapped.adapter,now:()=>now}));
});
