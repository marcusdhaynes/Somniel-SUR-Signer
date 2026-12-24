import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {deflateRawSync} from 'node:zlib';
import {canonical,payload,sha256,verify,PINNED_B64} from './protocol.mjs';
import {crc32} from './archive.mjs';
import {createPhemeEvidenceAdapter} from './github-pheme-evidence.mjs';
import {createPhemePullDiscovery} from './pheme-discovery.mjs';
import {APP,REPO,KEY,FILES,NORMAL,WEB,BLOB,reviewedPolicy,normalProjection,qualify,revalidateAndSign,preparedDigest,revalidatePrepared,signPhemeReceipt} from './pheme-authority.mjs';
import {PhemeGitLedger} from './pheme-git-ledger.mjs';
import {knownRegisteredPins,registry,rejectOtherAppPin} from './pheme-pin-registry.mjs';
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

const root=process.env.PHEME_FIXTURE_PATH;
assert(root,'exact PHEME fixture checkout required');
const source='a'.repeat(40),history='b'.repeat(40),now=Date.parse('2026-12-24T02:00:00Z');
const workflow=Buffer.from('# reviewed synthetic workflow fixture'),key=crypto.generateKeyPairSync('ec',{namedCurve:'prime256v1'}),wrong=crypto.generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const pin=key.publicKey.export({format:'der',type:'spki'}).toString('base64');
const policy=reviewedPolicy('sha256:'+sha256(workflow),pin,{genesisApproved:true});
const tree=new Map(NORMAL.map(p=>[p,fs.readFileSync(path.join(root,p))])),normal=normalProjection(tree,source);
const old=fs.readFileSync(path.join(root,'sur/stable.json')),objectNames=fs.readdirSync(path.join(root,'sur/objects')).sort();
normal.set('sur/stable.json',old);
for(const n of objectNames)normal.set('sur/objects/'+n,fs.readFileSync(path.join(root,'sur/objects',n)));
const files=FILES.map(p=>({path:p,kind:p.startsWith('data/')?'content':'interface',sha256:sha256(tree.get(p)),sizeBytes:tree.get(p).length}));
const rel=sha256(Buffer.from(files.map(f=>f.path+':'+f.sha256).join('\n'))).slice(0,16);
const manifest={schemaVersion:2,appId:APP,channel:'stable',releaseId:'pheme-'+rel+'-1000042',version:'1.0.0',buildNumber:1000042,createdAt:'2026-12-24T01:59:00Z',expiresAt:null,minNativeVersion:'1.0.0',minSurVersion:'0.1.0',bridge:{min:1,max:1},entrypoint:'index.html',blobBaseUrl:BLOB,files,totalSizeBytes:files.reduce((a,b)=>a+b.sizeBytes,0),rollout:{percent:100},health:{timeoutMs:8000,requiredChecks:['booted','pheme-news-object']}};
const qa=zipOf(tarOf(FILES.map(p=>[p,tree.get(p)])),'pheme-web.tar',true),pa=zipOf(tarOf([...normal]),'artifact.tar',true);
const dispatch={request_id:'12345678-1234-4123-8123-123456789abc',repository:REPO,app_id:APP,source_sha:source,run_id:'9999',run_attempt:'1',artifact_id:'12345',artifact_digest:'sha256:'+sha256(qa),created_at:manifest.createdAt,descriptor_sha256:sha256(payload(manifest))};
const rq=zipOf(Buffer.from(JSON.stringify(dispatch)),'request.json',true),requestDigest='sha256:'+sha256(rq);
function makeFixture({prior=false}={}){
 const page=new Map(normal),priorFiles=new Map();
 if(prior){
  const prevBytes=Buffer.from('historical index fixture');
  const previous=files.map(f=>f.path==='index.html'?{...f,sha256:sha256(prevBytes),sizeBytes:prevBytes.length}:f);
  const treeHash=sha256(Buffer.from(previous.map(f=>f.path+':'+f.sha256).join('\n'))).slice(0,16);
  const m={...manifest,releaseId:'pheme-'+treeHash+'-1000041',buildNumber:1000041,files:previous,totalSizeBytes:previous.reduce((a,b)=>a+b.sizeBytes,0)};
  m.signature={algorithm:'ecdsa-p256-sha256',keyId:KEY,value:crypto.sign('sha256',payload(m),key.privateKey).toString('base64')};
  const raw=Buffer.from(canonical(m));
  priorFiles.set('stable.json',raw);priorFiles.set('releases/'+m.releaseId+'.json',raw);
  for(const f of previous)priorFiles.set('objects/'+f.sha256,f.path==='index.html'?prevBytes:tree.get(f.path));
  for(const [name,b] of priorFiles)page.set('sur-v2/'+name,b);
 }
 const pageZip=prior?zipOf(tarOf([...page]),'artifact.tar',true):pa;
 const metadata=(id,name,bytes)=>({id,name,expired:false,size_in_bytes:bytes.length,digest:'sha256:'+sha256(bytes),created_at:'2026-12-24T01:58:20Z',workflow_run:{id:9999,head_sha:source,repository_id:1439118369,head_repository_id:1439118369}});
 const qmeta=metadata(12345,'pheme-sur-qualified-9999-1',qa),pmeta=metadata(22222,'github-pages-9999-1',pageZip),rmeta=metadata(33333,'pheme-sur-request-9999-1',rq);
 const run={id:9999,run_attempt:1,repository:{id:1439118369},head_repository:{id:1439118369},head_sha:source,head_branch:'main',event:'push',path:'.github/workflows/deploy-pages.yml',run_number:42,run_started_at:'2026-12-24T01:58:00Z',status:'in_progress'};
 const steps=['Check out PHEME','Confirm exact event checkout','Validate JavaScript','Stage static app','Upload PHEME site','Check that this edition is still current','Publish live edition','Confirm exact normal public bytes','Upload qualified PHEME static source','Publish immutable SUR signing request'].map(name=>({name,status:'completed',conclusion:'success',started_at:'2026-12-24T01:58:10Z',completed_at:'2026-12-24T01:59:10Z'}));
 steps.push({name:'Read immutable signed result from protected central pull authority',status:'in_progress'});
 const job={name:'Test and deploy PHEME',status:'in_progress',run_id:9999,head_sha:source,steps};
 const s={main:source,protected:true,history,pending:false,run,job,qmeta,pmeta,rmeta,live:new Map(page),tree:new Map(tree),legacy:old,priorFiles};
 const calls=[];
 const json=(b,status=200)=>Response.json(b,{status}),file=b=>({type:'file',encoding:b.length>1024*1024?'none':'base64',content:b.length>1024*1024?'':b.toString('base64'),size:b.length,sha:crypto.createHash('sha1').update(Buffer.from('blob '+b.length)).update(Buffer.from([0])).update(b).digest('hex')});
 const base='https://api.github.com/repos/'+REPO;
 const fetchImpl=async(url,opts)=>{
  url=String(url);calls.push(url);assert.equal(opts.method,'GET');
  if(url===base)return json({id:1439118369,owner:{id:16930129},full_name:REPO,private:false});
  if(url.startsWith(base+'/')){
   const r=url.slice(base.length);
   if(r==='/branches/main')return json({protected:s.protected,commit:{sha:s.main}});
   if(r==='/branches/sur-content-history-v2')return json({protected:true,commit:{sha:s.history}});
   if(r==='/actions/workflows/deploy-pages.yml/runs?branch=main&per_page=10')return json({workflow_runs:[s.run]});
   if(r==='/actions/runs/9999'||r==='/actions/runs/9999/attempts/1')return json(s.run);
   if(r==='/actions/runs/9999/attempts/1/jobs?per_page=100')return json({jobs:[s.job],total_count:1});
   if(r==='/actions/runs/9999/artifacts?per_page=100')return json({artifacts:[s.pmeta,s.qmeta,s.rmeta],total_count:3});
   if(r==='/actions/artifacts/12345')return json(s.qmeta);if(r==='/actions/artifacts/22222')return json(s.pmeta);if(r==='/actions/artifacts/33333')return json(s.rmeta);
   if(r==='/actions/artifacts/12345/zip')return new Response(qa);if(r==='/actions/artifacts/22222/zip')return new Response(pageZip);if(r==='/actions/artifacts/33333/zip')return new Response(rq);
   if(r==='/pages/deployments/'+source)return json({status:'succeed'});
   if(r==='/contents/.github/workflows/deploy-pages.yml?ref='+source)return json(file(workflow));
   if(r==='/contents/pending.json?ref='+s.history)return s.pending?json(file(Buffer.from('{}'))):json({},404);
   if(r.startsWith('/contents/feed/')&&r.endsWith('?ref='+s.history)){
    const name=r.slice('/contents/feed/'.length,r.indexOf('?'));
    if(s.priorFiles.has(name))return json(file(s.priorFiles.get(name)));
    if(['objects','releases'].includes(name)&&s.priorFiles.size)return json([...s.priorFiles.keys()].filter(p=>p.startsWith(name+'/')).map(p=>({type:'file',name:p.split('/')[1]})));
    return json({},404);
   }
   if(r==='/contents/sur/stable.json?ref='+source)return json(file(s.legacy));
   if(r==='/contents/sur/objects?ref='+source)return json(objectNames.map(name=>({name,type:'file'})));
   const p=r.match(/^\/contents\/(.+)\?ref=[a-f0-9]{40}$/)?.[1];
   if(s.tree.has(p)){const b=s.tree.get(p);return opts.headers?.Accept==='application/vnd.github.raw+json'?new Response(b):json(file(b));}
   if(normal.has(p)&&p.startsWith('sur/objects/'))return json(file(normal.get(p)));
   throw Error('unexpected API '+r);
  }
  assert.equal(opts.headers?.Authorization,undefined);
  if(url.startsWith(WEB)){const p=decodeURIComponent(new URL(url).pathname.slice('/Pheme/'.length));const b=s.live.get(p);return b?new Response(b):new Response('',{status:404})}
  throw Error('unexpected destination');
 };
 return {s,calls,adapter:createPhemeEvidenceAdapter({fetchImpl}),discover:createPhemePullDiscovery({fetchImpl,now:()=>now})};
}
const qualifyWith=(f,d=dispatch,p=policy)=>qualify({dispatch:d,requestArtifactId:'33333',requestArtifactDigest:requestDigest,policy:p,adapter:f.adapter,now:()=>now});
function localLedger(t){
 const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'pheme-ledger-fixture-'));t.after(()=>fs.rmSync(tmp,{recursive:true,force:true}));
 const remote=path.join(tmp,'remote.git'),dir=path.join(tmp,'work');
 const git=(cwd,args)=>{const r=spawnSync('git',args,{cwd,encoding:'utf8',env:{...process.env,GIT_AUTHOR_NAME:'Fixture',GIT_AUTHOR_EMAIL:'fixture@example.invalid',GIT_COMMITTER_NAME:'Fixture',GIT_COMMITTER_EMAIL:'fixture@example.invalid'}});assert.equal(r.status,0,r.stderr);return r.stdout.trim()};
 git(tmp,['init','--bare',remote]);git(tmp,['clone',remote,dir]);fs.writeFileSync(path.join(dir,'state.json'),'{"schemaVersion":1,"apps":{}}\n');git(dir,['add','state.json']);git(dir,['commit','-m','fixture']);git(dir,['push','origin','HEAD:refs/heads/sur-signer-state-pheme']);
 return {ledger:new PhemeGitLedger({directory:dir,publicPin:pin}),dir,remote,git};
}
test('independently qualify exact full web/source/request artifact and pinned real legacy feed, sign and recover durable PHEME result',async t=>{
 const f=makeFixture(),p=await qualifyWith(f);assert.deepEqual(p.manifest,manifest);
 const {ledger,dir,git}=localLedger(t);
 const signed=await revalidateAndSign({prepared:p,policy,adapter:f.adapter,ledger,signCanonical:b=>crypto.sign('sha256',b,key.privateKey),now:()=>now});
 assert(verify(signed,{[KEY]:pin}));
 const replay=await revalidateAndSign({prepared:p,policy,adapter:f.adapter,ledger,signCanonical:()=>{throw Error('must not resign')},now:()=>now});
 assert.deepEqual(replay,signed);
 const state=ledger.snapshot().state;assert.deepEqual(Object.keys(state.apps),[APP]);
 assert.throws(()=>ledger.reserve({...p.tuple,appId:'metabolic'}));
 assert(!git(dir,['ls-remote','--heads','origin']).includes('refs/heads/sur-signer-state\n'));
});
test('deny cross-app, stale/unsafe provenance, news path, missing web files, pinned legacy tamper and unexpected v2',async()=>{
 for(const mutate of [s=>s.protected=false,s=>s.run.event='schedule',s=>s.run.path='.github/workflows/news-refresh.yml',s=>s.run.run_attempt=2,s=>s.rmeta.created_at='2026-12-23T01:00:00Z',s=>s.qmeta.digest='sha256:'+'a'.repeat(64),s=>s.live.delete('updates/updates.js'),s=>s.tree.set('data/countries.json',Buffer.from('tamper')),s=>s.legacy=Buffer.from('tamper'),s=>s.pending=true,s=>s.live.set('sur-v2/stable.json',Buffer.from('unapproved')),s=>s.job.steps.pop()]){
  const f=makeFixture();mutate(f.s);await assert.rejects(qualifyWith(f));
 }
 const f=makeFixture();await assert.rejects(qualifyWith(f,{...dispatch,repository:'marcusdhaynes/MeTABolic',app_id:'metabolic'}));assert.equal(f.calls.length,0);
 await assert.rejects(qualifyWith(makeFixture(),dispatch,{...policy,genesisApproved:false}));
 assert.throws(()=>reviewedPolicy(policy.workflowDigest,PINNED_B64));
});
test('recheck whole live evidence at signing and reject unrelated signing key',async t=>{
 const f=makeFixture(),prepared=await qualifyWith(f),{ledger}=localLedger(t);f.s.live.set('styles.css',Buffer.from('drift'));
 await assert.rejects(revalidateAndSign({prepared,policy,adapter:f.adapter,ledger,signCanonical:()=>{throw Error('must not sign')},now:()=>now}),/live bytes differ/);
 const g=makeFixture();await assert.rejects(revalidateAndSign({prepared,policy,adapter:g.adapter,ledger,signCanonical:b=>crypto.sign('sha256',b,wrong.privateKey),now:()=>now}),/wrong app signing key/);
});

test('non-genesis historical signed v2 archive and live prior verified; tamper/rollback denied',async()=>{
 const policyNoGenesis={...policy,genesisApproved:false},f=makeFixture({prior:true});
 const result=await qualifyWith(f,dispatch,policyNoGenesis);assert.equal(result.manifest.buildNumber,1000042);assert(result.proof.stableHash);
 const g=makeFixture({prior:true});const name=[...g.s.priorFiles.keys()].find(n=>n.startsWith('objects/'));g.s.priorFiles.set(name,Buffer.from('tamper'));await assert.rejects(qualifyWith(g,dispatch,policyNoGenesis),/corrupt history object/);
 const h=makeFixture({prior:true});h.s.live.set('sur-v2/stable.json',Buffer.from('tamper'));await assert.rejects(qualifyWith(h,dispatch,policyNoGenesis),/live bytes differ/);
});

test('PHEME pin cannot reuse live MeTABolic or any independently registered app public SPKI',async()=>{
 const live=knownRegisteredPins.find(p=>p.appId==='metabolic');assert(live);
 assert.equal(sha256(Buffer.from(live.publicPin,'base64')),'c89c840d0abe2292058531e725476758aae704fef5d182365213091e362483aa');
 assert.throws(()=>reviewedPolicy(policy.workflowDigest,live.publicPin),/reuses/);
 assert.throws(()=>reviewedPolicy(policy.workflowDigest,PINNED_B64),/reuses/);
 const other=wrong.publicKey.export({format:'der',type:'spki'}).toString('base64'),extra=[{appId:'fixture-other',keyId:'fixture-other-2026-1',publicPin:other}];
 assert.throws(()=>reviewedPolicy(policy.workflowDigest,other,{additionalRegisteredPins:extra}),/reuses/);
 const p=reviewedPolicy(policy.workflowDigest,pin,{genesisApproved:true,additionalRegisteredPins:extra});
 assert.equal(p.reviewedRegistry.entries.length,3);
 assert.throws(()=>rejectOtherAppPin(pin,{...p.reviewedRegistry,entries:p.reviewedRegistry.entries.slice(1)}),/registry changed/);
 await assert.rejects(qualifyWith(makeFixture(),dispatch,{...p,reviewedRegistry:registry()}),/registry mismatch/);
 const f=makeFixture(),prepared=await qualifyWith(f);
 assert.equal(prepared.tuple.publicPinSha256,policy.publicPinSha256);assert.equal(prepared.tuple.registryDigest,policy.registryDigest);
 assert.notEqual(p.registryDigest,policy.registryDigest);
});

test('held PHEME pull discovery independently finds exact request, refuses scheduler/stale/nonwaiting/mutated request',async()=>{
 const f=makeFixture(),q=await f.discover(policy);
 assert.deepEqual(q,{dispatch,requestArtifactId:'33333',requestArtifactDigest:requestDigest});
 assert.equal(await f.discover(policy,{metadataOnly:true,expected:q}),true);
 const n=makeFixture();n.s.run.event='schedule';assert.equal(await n.discover(policy),null);
 const w=makeFixture();w.s.job.steps.pop();assert.equal(await w.discover(policy),null);
 const bad=makeFixture();bad.s.rmeta.digest='sha256:'+'a'.repeat(64);await assert.rejects(bad.discover(policy));
 await assert.rejects(f.discover(policy,{metadataOnly:true,expected:{...q,requestArtifactId:'33334'}}));
});
test('held pre-key receipt validates digest/freshness; old result remains readable after reviewed registry expansion',async t=>{
 const f=makeFixture(),prepared=await qualifyWith(f),digest=preparedDigest(prepared),local=localLedger(t);
 const receipt=await revalidatePrepared({prepared,digest,policy,adapter:f.adapter,now:()=>now});
 assert.throws(()=>signPhemeReceipt({receipt,policy,ledger:local.ledger,signCanonical:()=>{throw Error('must not access key')},now:()=>now+15001}),/expired/);
 await assert.rejects(revalidatePrepared({prepared:{...prepared,proof:{}},digest,policy,adapter:f.adapter,now:()=>now}),/tampered/);
 const signed=signPhemeReceipt({receipt,policy,ledger:local.ledger,signCanonical:b=>crypto.sign('sha256',b,key.privateKey),now:()=>now});
 const extra=[{appId:'fixture-other',keyId:'fixture-other-2026-1',publicPin:wrong.publicKey.export({format:'der',type:'spki'}).toString('base64')}];
 const next=new PhemeGitLedger({directory:local.dir,publicPin:pin,reviewedRegistry:registry(extra)});
 assert.deepEqual(next.resultIfSigned(prepared.tuple),signed);assert.throws(()=>next.reserve(prepared.tuple),/registry mismatch/);
});
test('draft production gates hard-fail closed even with fake external enable variable',()=>{
 const r=spawnSync(process.execPath,['pheme-central-cli-held.mjs','sign'],{encoding:'utf8',env:{...process.env,RUNNER_ENVIRONMENT:'github-hosted',GITHUB_REPOSITORY:'marcusdhaynes/Somniel-SUR-Signer',GITHUB_REF:'refs/heads/main',GITHUB_REF_PROTECTED:'true',SUR_PHEME_ENABLED:'true',SUR_PHEME_PRIVATE_KEY_B64:'synthetic-invalid-no-private-key'}});
 assert.equal(r.status,0,r.stderr);assert.match(r.stdout,/held; no network\/key\/state access/);
});
