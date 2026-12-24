// PHEME-only DRAFT central CLI. Hard-disabled independent of external variables.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {canonical,sha256} from './protocol.mjs';
import {strictJson} from './strict-json.mjs';
import {assert} from './archive.mjs';
import {reviewedPolicy,qualify,revalidatePrepared,signPhemeReceipt,preparedDigest,HEX,APP} from './pheme-authority.mjs';
import {createPhemeEvidenceAdapter} from './github-pheme-evidence.mjs';
import {createPhemePullDiscovery} from './pheme-discovery.mjs';
import {PhemeGitLedger} from './pheme-git-ledger.mjs';
const PHEME_ACTIVATION_RELEASED=false;
const MAIN_OK=process.env.RUNNER_ENVIRONMENT==='github-hosted'&&process.env.GITHUB_REPOSITORY==='marcusdhaynes/Somniel-SUR-Signer'&&process.env.GITHUB_REF==='refs/heads/main'&&process.env.GITHUB_REF_PROTECTED==='true';
if(!PHEME_ACTIVATION_RELEASED||!MAIN_OK||process.env.SUR_PHEME_ENABLED!=='true'){console.log('PHEME central signer held; no network/key/state access');process.exit(0)}
const mode=process.argv[2],publicPin=process.env.SUR_PHEME_PUBLIC_SPKI_B64;
assert(typeof process.env.SUR_PHEME_OTHER_PINS_JSON==='string'&&process.env.SUR_PHEME_OTHER_PINS_JSON.length<=32768,'reviewed public registry required');
const additionalRegisteredPins=strictJson(process.env.SUR_PHEME_OTHER_PINS_JSON);
const policy=reviewedPolicy(process.env.SUR_PHEME_APPROVED_WORKFLOW_SHA256,publicPin,{genesisApproved:process.env.SUR_PHEME_GENESIS_APPROVED==='true',additionalRegisteredPins});
assert(policy.registryDigest===process.env.SUR_PHEME_PUBLIC_REGISTRY_SHA256,'independent reviewed registry digest mismatch');
const readToken=process.env.SUR_PHEME_READ_TOKEN?async()=>process.env.SUR_PHEME_READ_TOKEN:null;
const adapter=createPhemeEvidenceAdapter({readToken});
const discover=createPhemePullDiscovery({readToken});
const ledger=()=>new PhemeGitLedger({directory:path.resolve(process.cwd()),fixtureOnly:false,productionEnabled:true,publicPin,reviewedRegistry:policy.reviewedRegistry});
const receiptPath=()=>{const t=process.env.RUNNER_TEMP;assert(typeof t==='string'&&path.isAbsolute(t),'runner temp required');return path.join(t,'pheme-revalidated.json')};
function output(k,v){
 assert(typeof v==='string'&&!/[\r\n]/.test(v)&&(['found','prepared_b64','prepared_sha256','manifest_sha256'].includes(k)),'invalid output');
 assert(k==='found'?['true','false'].includes(v):k==='prepared_b64'?v.length<=409600&&/^[A-Za-z0-9+/]+={0,2}$/.test(v):HEX.test(v),'output bounds');
 fs.appendFileSync(process.env.GITHUB_OUTPUT,k+'='+v+'\n',{mode:0o600});
}
async function assertStateProtected(l){
 const r=await fetch('https://api.github.com/repos/marcusdhaynes/Somniel-SUR-Signer/branches/sur-signer-state-pheme',{method:'GET',redirect:'error',headers:{Accept:'application/vnd.github+json','User-Agent':'somniel-pheme-signer'},signal:AbortSignal.timeout(15000)});
 assert(r.status===200,'protected PHEME central state unavailable');
 const b=await r.json(),s=l.snapshot();assert(b.protected===true&&b.commit?.sha===s.head,'PHEME central state unprotected or moved');
 return s.state;
}
if(mode==='qualify'){
 const item=await discover(policy);
 if(!item){output('found','false');console.log('No exact current PHEME request');process.exit(0)}
 const l=ledger(),state=await assertStateProtected(l),prior=state.apps[APP],q=item.dispatch;
 if(prior?.status==='signed'&&prior.tuple.sourceSha===q.source_sha&&prior.tuple.runId===q.run_id&&prior.tuple.runAttempt===q.run_attempt&&prior.tuple.descriptorSha256===q.descriptor_sha256){
  assert(l.resultIfSigned(prior.tuple),'durable signed result unavailable');output('found','false');process.exit(0);
 }
 const prepared=await qualify({...item,policy,adapter}),raw=Buffer.from(canonical(prepared));
 assert(raw.length<=300*1024,'prepared proof too large');output('prepared_b64',raw.toString('base64'));output('prepared_sha256',preparedDigest(prepared));output('found','true');
 console.log('Exact PHEME request qualified; no key accessed');
}else if(mode==='revalidate'){
 const digest=process.env.PREPARED_SHA256,encoded=process.env.PREPARED_B64;
 assert(HEX.test(digest)&&typeof encoded==='string'&&encoded.length<=409600&&/^[A-Za-z0-9+/]+={0,2}$/.test(encoded),'prepared transport bounds');
 const raw=Buffer.from(encoded,'base64');assert(raw.toString('base64')===encoded&&sha256(raw)===digest,'prepared transport mismatch');const prepared=strictJson(raw);
 assert(canonical(prepared)===raw.toString('utf8'),'noncanonical prepared proof');
 assert(await discover(policy,{metadataOnly:true,expected:prepared})===true,'exact PHEME request moved');
 const receipt=await revalidatePrepared({prepared,digest,policy,adapter});
 assert(await discover(policy,{metadataOnly:true,expected:prepared})===true,'request stopped waiting');
 await assertStateProtected(ledger());receipt.checkedAt=Date.now();
 fs.writeFileSync(receiptPath(),canonical(receipt),{mode:0o600,flag:'wx'});
 console.log('Exact PHEME pre-sign receipt; no key accessed');
}else if(mode==='sign'){
 // This isolated step receives only the app-specific content signer. No
 // untrusted archive or raw app network evidence is consumed with key present.
 const receipt=strictJson(fs.readFileSync(receiptPath()));
 const encoded=process.env.SUR_PHEME_PRIVATE_KEY_B64;assert(typeof encoded==='string'&&encoded.length<=16384,'held PHEME private key missing');
 const raw=Buffer.from(encoded,'base64');delete process.env.SUR_PHEME_PRIVATE_KEY_B64;
 const key=crypto.createPrivateKey({key:raw,format:'der',type:'pkcs8'});raw.fill(0);
 assert(crypto.createPublicKey(key).export({format:'der',type:'spki'}).toString('base64')===publicPin,'PHEME key does not match reviewed public pin');
 const signed=signPhemeReceipt({receipt,policy,ledger:ledger(),signCanonical:bytes=>crypto.sign('sha256',bytes,{key,dsaEncoding:'der'})});
 output('manifest_sha256',sha256(Buffer.from(canonical(signed)+'\n')));
 console.log('PHEME immutable signed result committed in distinct state namespace');
}else throw Error('unsupported PHEME central mode');
