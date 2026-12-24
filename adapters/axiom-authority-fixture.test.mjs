import test from 'node:test';import assert from 'node:assert/strict';
import fs from 'node:fs';import path from 'node:path';import crypto from 'node:crypto';import {pathToFileURL} from 'node:url';import {deflateRawSync} from 'node:zlib';
import {crc32} from '../archive.mjs';import {payload,sha256} from '../protocol.mjs';
import {KNOWN,assertNewAxiomPin,buildRegistry,fingerprint} from './axiom-pin-registry-fixture.mjs';
import {axiomFixturePolicy,recomputeAxiomFixture,validateAxiomDispatch,REPO,APP,FILES,WEB,REQUIRED} from './axiom-authority-fixture.mjs';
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
function zipOf(bytes,name='axiom-web.tar',compressed=false){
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

const point=(x,y)=>crypto.createPublicKey({key:{kty:'EC',crv:'P-256',x:Buffer.from(x,'hex').toString('base64url'),y:Buffer.from(y,'hex').toString('base64url')},format:'jwk'}).export({type:'spki',format:'der'}).toString('base64');
// Fixed standard public P-256 points only. No generated/private key, no signing.
const candidatePin=point('6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296','4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5');
const otherPin=point('7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978','07775510db8ed040293d9ac69f7430dbba7dade63ce982299e04b79d227873d1');
const source='ed575074db719c38f32e850f116408474130c590',dir=path.resolve('axiom-source/sur/v2-fixture-interface');
const publisher=await import(pathToFileURL(path.resolve('axiom-source/sur/v2/publisher.mjs')));
const currentWorkflow=fs.readFileSync('axiom-source/.github/workflows/pages.yml');
// Proposed future reviewed workflow bytes, synthetic only. Actual current Axiom
// workflow cannot qualify even if someone fabricates future job/evidence names.
const workflow=Buffer.from('# synthetic approved Axiom qualification workflow\n# axiom-qualified-web axiom-web.tar source-commit.txt Public delivery / exact Axiom bytes\n');
const workflowDigest='sha256:'+sha256(workflow),now=Date.parse('2026-12-23T13:00:00Z');
const other={appId:'pheme',keyId:'pheme-sur-2026-1',spki:otherPin}; // synthetic reviewed entry, not a real PHEME pin
function fixture(){
 const raw=new Map(FILES.map(p=>[p,fs.readFileSync(path.join(dir,p))]));raw.set('source-commit.txt',Buffer.from(source+'\n'));
 const archive=zipOf(tarOf(raw),'axiom-web.tar',true);
 const candidate=publisher.descriptor(dir,{sourceSha:source,runId:'9999',runAttempt:'1',runNumber:42,artifactId:'12345',artifactDigest:'sha256:'+sha256(archive),createdAt:'2026-12-23T12:59:00Z',requestId:'12345678-1234-4123-8123-123456789abc'});
 const q=candidate.dispatch,p=axiomFixturePolicy({approvedWorkflowDigest:workflowDigest,fixturePin:candidatePin,reviewedOtherApps:[other],fixtureGenesisApproved:true});
 const e={repo:{fullName:REPO,id:'1476790050',ownerId:'16930129'},main:{protected:true,sha:source},workflowBytes:workflow,
 run:{id:q.run_id,attempt:q.run_attempt,sourceSha:source,repositoryId:p.repositoryId,headRepositoryId:p.repositoryId,branch:'main',path:p.workflowPath,event:'push',runNumber:42,startedAt:'2026-12-23T12:58:00Z'},
 jobs:REQUIRED.map(name=>({name,runId:q.run_id,attempt:q.run_attempt,sourceSha:source,status:'completed',conclusion:'success',startedAt:'2026-12-23T12:58:10Z',completedAt:'2026-12-23T12:58:50Z'})),
 artifact:{id:q.artifact_id,name:p.artifactName,repositoryId:p.repositoryId,runId:q.run_id,runAttempt:q.run_attempt,sourceSha:source,expired:false,apiDigest:q.artifact_digest,bytes:archive,createdAt:'2026-12-23T12:58:20Z'},
 deployment:{status:'success',environment:p.environment,sourceSha:source,runId:q.run_id,runAttempt:q.run_attempt,artifactDigest:q.artifact_digest,pagesArtifactDigest:'sha256:'+'c'.repeat(64)},
 live:new Map([...raw].map(([name,b])=>[WEB+name,b])),legacy:{readOnlyChecked:true,status:404},v2History:{protected:true,readOnlyVerified:true,floor:0,liveStatus:404}};
 return {q,e,p,candidate,raw};
}
test('cross-app registry rejects legacy, MeTABolic, other app public pin reuse and spoofed IDs',()=>{
 assert.equal(KNOWN.length,2);assert.ok(fingerprint(KNOWN[0].spki));
 for(const known of KNOWN)assert.throws(()=>assertNewAxiomPin(known.spki),/reuse/);
 assert.throws(()=>assertNewAxiomPin(otherPin,[other]),/reuse/);
 assert.throws(()=>buildRegistry([{...other,spki:KNOWN[1].spki}]),/reuse/);
 assert.throws(()=>buildRegistry([{...other,keyId:'metabolic-sur-2026-1'}]),/app-scoped/);
 assert.throws(()=>buildRegistry([other,{...other}]),/reused key ID/);
 assert.throws(()=>assertNewAxiomPin(candidatePin,[{appId:'axiom',keyId:'axiom-sur-2026-1',spki:candidatePin}]),/already registered/);
 assert.equal(assertNewAxiomPin(candidatePin,[other]).appId,APP);
});
test('exact app artifact and independently reconstructed central descriptor match publisher byte-for-byte',()=>{
 const f=fixture();assert.equal(f.p.productionEnabled,false);
 assert.ok(payload(recomputeAxiomFixture(f.q,f.e,f.p,now)).equals(payload(f.candidate.manifest)));
 assert.equal(f.candidate.manifest.files.length,7);
 console.log('Axiom exact publisher/central descriptor parity, app files='+f.candidate.manifest.files.length+', bytes='+f.candidate.manifest.totalSizeBytes);
});
test('reject cross-app dispatch, stale/wrong run, source/workflow drift, missing jobs, artifact window, live mismatch, unapproved genesis and absent legacy proof',()=>{
 for(const [mutate,pattern] of [
  [(f)=>{f.q.app_id='metabolic'},/dispatch identity/],
  [(f)=>{f.e.run.attempt='2'},/run\/attempt/],
  [(f)=>{f.e.main.sha='b'.repeat(40)},/source mismatch/],
  [(f)=>{f.e.workflowBytes=Buffer.from('changed')},/workflow digest/],
  [(f)=>{f.e.jobs=f.e.jobs.slice(0,2)},/job evidence/],
  [(f)=>{f.e.artifact.createdAt='2026-12-23T12:00:00Z'},/build window/],
  [(f)=>{f.e.artifact.bytes=Buffer.from('other')},/artifact identity/],
  [(f)=>{f.e.deployment.status='failure'},/deployment evidence/],
  [(f)=>{f.e.live.set(WEB+'index.html',Buffer.from('other'))},/live Axiom object/],
  [(f)=>{f.e.legacy.readOnlyChecked=false},/legacy feed/],
  [(f)=>{f.p={...f.p,fixtureGenesisApproved:false}},/genesis not approved/],
  [(f)=>{f.e.v2History.floor=1_000_042;f.e.v2History.liveStatus=200;f.e.v2History.pinFingerprint=f.p.pinFingerprint},/nonmonotonic/],
  [(f)=>{f.q.descriptor_sha256='b'.repeat(64)},/descriptor differs/]
 ]){
  const f=fixture();mutate(f);assert.throws(()=>recomputeAxiomFixture(f.q,f.e,f.p,now),pattern);
 }
});
test('current ordinary Pages lacks mandatory qualified source marker/artifact, fails explicit reviewed policy gate',()=>{
 const f=fixture();
 const old={...f.p,workflowDigest:'sha256:'+sha256(currentWorkflow)};
 assert.throws(()=>recomputeAxiomFixture(f.q,{...f.e,workflowBytes:currentWorkflow},old,now),/qualified workflow capability missing/);
 f.e.artifact.name='github-pages';
 assert.throws(()=>recomputeAxiomFixture(f.q,f.e,f.p,now),/qualified artifact/);
 f.e.artifact.name=f.p.artifactName;delete f.e.deployment.artifactDigest;
 assert.throws(()=>recomputeAxiomFixture(f.q,f.e,f.p,now),/deployment evidence/);
});
