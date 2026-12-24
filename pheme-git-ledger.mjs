import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {canonical,payload,sha256,verify,validate} from './protocol.mjs';
import {strictJson} from './strict-json.mjs';
import {assert} from './archive.mjs';
import {rejectOtherAppPin} from './pheme-pin-registry.mjs';
// Deliberate hard hold; only separately approved reviewed code can release it.
const PHEME_PRODUCTION_LEDGER_RELEASED=false;
const BRANCH='refs/heads/sur-signer-state-pheme';
const REPO='marcusdhaynes/Somniel-SUR-Signer';
const APP='pheme', KEY_ID='pheme-sur-2026-1';
const SHA=/^[0-9a-f]{40}$/, HASH=/^[0-9a-f]{64}$/, ID=/^[1-9][0-9]{0,19}$/;
const resultName=t=>'results/'+APP+'/'+t.sourceSha+'-'+t.runId+'-'+t.runAttempt+'-'+t.descriptorSha256+'.json';
function validateTuple(t){
 assert(t?.appId===APP&&t.keyId===KEY_ID&&SHA.test(t.sourceSha)&&ID.test(t.runId)&&ID.test(t.runAttempt)&&HASH.test(t.descriptorSha256)&&Number.isSafeInteger(t.buildNumber)&&t.buildNumber>0&&/^sha256:[0-9a-f]{64}$/.test(t.artifactDigest)&&/^sha256:[0-9a-f]{64}$/.test(t.workflowDigest)&&HASH.test(t.registryDigest)&&HASH.test(t.publicPinSha256),'invalid release tuple');
 return t;
}
function same(a,b){return canonical(a)===canonical(b)}
export class PhemeGitLedger {
 constructor({directory,fixtureOnly=true,productionEnabled=false,publicPin,reviewedRegistry}){
   this.directory=directory;this.publicPin=publicPin;const proof=rejectOtherAppPin(publicPin,reviewedRegistry);this.pinSha256=proof.sha256;this.registryDigest=proof.registryDigest;
   assert(typeof directory==='string'&&path.isAbsolute(directory),'absolute checkout required');
   const remote=this.git(['remote','get-url','origin']).trim();
   if(fixtureOnly)assert(productionEnabled===false&&path.isAbsolute(remote),'PHEME fixture requires local isolated origin');
   else assert(PHEME_PRODUCTION_LEDGER_RELEASED&&productionEnabled===true&&process.env.RUNNER_ENVIRONMENT==='github-hosted'&&process.env.GITHUB_REPOSITORY===REPO&&process.env.GITHUB_REF==='refs/heads/main'&&process.env.GITHUB_REF_PROTECTED==='true'&&['https://github.com/'+REPO,'https://github.com/'+REPO+'.git'].includes(remote),'PHEME production ledger held or wrong central origin/ref');
 }
 git(args,{input,env,allowFailure=false}={}){
   const childEnv={...process.env,GIT_TERMINAL_PROMPT:'0',...env};
   for(const name of ['SUR_METABOLIC_PRIVATE_KEY_B64','SUR_PHEME_PRIVATE_KEY_B64','SUR_READ_TOKEN','SUR_READ_APP_PRIVATE_KEY','SUR_PHEME_READ_TOKEN','SUR_PHEME_READ_APP_PRIVATE_KEY'])delete childEnv[name];
   const result=spawnSync('git',['-C',this.directory,...args],{input,encoding:'utf8',env:childEnv,maxBuffer:2*1024*1024,timeout:30000});
   if(allowFailure)return {ok:result.status===0,stdout:result.stdout||''};
   assert(result.status===0,'central git operation failed: '+args[0]);
   return result.stdout;
 }
 snapshot(){
   this.git(['fetch','--no-tags','origin',BRANCH]);const head=this.git(['rev-parse','FETCH_HEAD']).trim();assert(SHA.test(head),'invalid state branch');
   const state=strictJson(this.git(['show',head+':state.json']));
   assert(state?.schemaVersion===1&&state.apps&&Object.keys(state.apps).every(k=>k===APP),'invalid central state');
   const record=state.apps[APP];
   if(record){validateTuple(record.tuple);assert(['reserved','signed','abandoned'].includes(record.status),'invalid reservation state');if(record.status==='signed')assert(record.path===resultName(record.tuple)&&HASH.test(record.resultSha256),'invalid result pointer')}
   return {head,state};
 }
 mutate(fn){
   for(let i=0;i<3;i++){
     const snap=this.snapshot(),change=fn(snap.state,snap.head);
     if(!change.changed)return change.result;
     const temp=fs.mkdtempSync(path.join(os.tmpdir(),'sur-git-index-'));fs.chmodSync(temp,0o700);const env={GIT_INDEX_FILE:path.join(temp,'index'),GIT_AUTHOR_NAME:'Somniel SUR Signer',GIT_AUTHOR_EMAIL:'somniel-signer@users.noreply.github.com',GIT_COMMITTER_NAME:'Somniel SUR Signer',GIT_COMMITTER_EMAIL:'somniel-signer@users.noreply.github.com'};
     try{
       this.git(['read-tree',snap.head],{env});
       const files=new Map([['state.json',canonical(snap.state)+'\n'],...(change.files||[])]);
       for(const [name,bytes] of files){
         assert(name==='state.json'||/^results\/pheme\/[a-f0-9]{40}-[1-9][0-9]*-[1-9][0-9]*-[a-f0-9]{64}\.json$/.test(name),'invalid state path');
         const hash=this.git(['hash-object','-w','--stdin'],{input:bytes,env}).trim();
         assert(SHA.test(hash),'invalid blob');
         this.git(['update-index','--add','--cacheinfo','100644,'+hash+','+name],{env});
       }
       const tree=this.git(['write-tree'],{env}).trim();
       const commit=this.git(['commit-tree',tree,'-p',snap.head],{input:'Durable SUR state transition\n',env}).trim();
       assert(SHA.test(commit),'invalid state commit');
       // Never force. Commit parent is exact observed remote tip, so another
       // writer causes non-fast-forward rejection. Reread/re-evaluate bounded.
       const push=this.git(['push','--porcelain','origin',commit+':'+BRANCH],{allowFailure:true});
       if(push.ok)return change.result;
       if(this.snapshot().head===snap.head)throw Error('state push denied/branch unavailable');
     }finally{fs.rmSync(temp,{recursive:true,force:true})}
   }
   throw Error('concurrent state changed repeatedly');
 }
 resultIfSigned(tuple){
   validateTuple(tuple);const {head,state}=this.snapshot(),prior=state.apps[APP];
   if(!prior||!same(prior.tuple,tuple)||prior.status!=='signed')return null;
   const raw=this.git(['show',head+':'+prior.path]);assert(sha256(Buffer.from(raw))===prior.resultSha256,'stored result digest mismatch');
   const m=strictJson(raw);this.verifyResult(tuple,m);return m;
 }
 reserve(tuple){
   validateTuple(tuple);assert(tuple.publicPinSha256===this.pinSha256&&tuple.registryDigest===this.registryDigest,'ledger pin/registry mismatch');
   return this.mutate((state,head)=>{
     const prior=state.apps[APP];
     if(prior){
       if(same(prior.tuple,tuple)){
         if(prior.status==='signed'){
           const raw=this.git(['show',head+':'+prior.path]);
           assert(sha256(Buffer.from(raw))===prior.resultSha256,'stored result digest mismatch');
           const manifest=strictJson(raw);
           this.verifyResult(tuple,manifest);
           return {changed:false,result:{state:'signed',manifest}};
         }
         assert(prior.status==='reserved','abandoned reservation cannot resume');
         return {changed:false,result:{state:'reserved'}};
       }
       assert(tuple.buildNumber>prior.tuple.buildNumber,'stale/conflicting build');
       assert(prior.status!=='reserved','prior reservation unresolved');
     }
     state.apps[APP]={tuple,status:'reserved'};
     return {changed:true,result:{state:'reserved'}};
   });
 }
 // A pending reservation may be abandoned only by a trusted runner after
 // independently proving protected main moved and no result was published.
 abandonAfterVerifiedMainMove(tuple,verifiedNewMain){
   validateTuple(tuple);assert(SHA.test(verifiedNewMain)&&verifiedNewMain!==tuple.sourceSha,'main has not moved');
   return this.mutate((state,head)=>{
     const prior=state.apps[APP];assert(prior?.status==='reserved'&&same(prior.tuple,tuple),'reservation unavailable');
     const exists=this.git(['cat-file','-e',head+':'+resultName(tuple)],{allowFailure:true});
     assert(!exists.ok,'result already exists');
     state.apps[APP]={tuple,status:'abandoned',newMain:verifiedNewMain};
     return {changed:true,result:{state:'abandoned'}};
   });
 }
 verifyResult(tuple,manifest){
   // A historical result remains readable after reviewed registry extension; new reserve/complete still require the current registry.
   assert(tuple.publicPinSha256===this.pinSha256&&manifest?.appId===APP&&manifest.channel==='stable'&&manifest.buildNumber===tuple.buildNumber&&manifest.signature?.keyId===KEY_ID&&sha256(payload(manifest))===tuple.descriptorSha256&&verify(manifest,{[KEY_ID]:this.publicPin})&&validate(manifest,{rawBytes:Buffer.byteLength(canonical(manifest))}).ok,'signed result invalid');
 }
 complete(tuple,manifest){
   validateTuple(tuple);assert(tuple.registryDigest===this.registryDigest,'new result registry mismatch');this.verifyResult(tuple,manifest);
   const raw=canonical(manifest)+'\n',file=resultName(tuple);
   return this.mutate((state,head)=>{
     const prior=state.apps[APP];assert(prior&&same(prior.tuple,tuple),'reservation lost');
     if(prior.status==='signed'){
       const existing=this.git(['show',head+':'+file]);assert(existing===raw,'signed result immutable conflict');
       return {changed:false,result:manifest};
     }
     assert(prior.status==='reserved','reservation not signable');
     assert(!this.git(['cat-file','-e',head+':'+file],{allowFailure:true}).ok,'unexpected preexisting result');
     state.apps[APP]={tuple,status:'signed',path:file,resultSha256:sha256(Buffer.from(raw))};
     return {changed:true,files:[[file,raw]],result:manifest};
   });
 }
}
