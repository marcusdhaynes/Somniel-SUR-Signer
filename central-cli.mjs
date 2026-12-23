import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {canonical,sha256} from './protocol.mjs';
import {assert} from './archive.mjs';
import {strictJson} from './strict-json.mjs';
import {approvedPolicy,qualifyDispatch,revalidatePrepared,signReceipt,parsePrepared} from './central-authority.mjs';
import {createGithubEvidenceAdapter} from './github-evidence-v2.mjs';
import {createPullDiscovery} from './github-discovery.mjs';
import {GitLedger} from './git-ledger.mjs';
// This prototype cannot execute production operations unless explicitly
// provisioned in exact central repo, protected main and enabled variable.
// Local tests call pure functions/direct local bare Git fixtures instead.
const mode=process.argv[2];
const enabled=process.env.SUR_SIGNER_ENABLED==='true'&&process.env.GITHUB_REPOSITORY==='marcusdhaynes/Somniel-SUR-Signer'&&process.env.GITHUB_REF==='refs/heads/main'&&process.env.GITHUB_REF_PROTECTED==='true';
if(!enabled){console.log('Central signer disabled; no work or key access');process.exit(0)}
const publicPin=process.env.SUR_METABOLIC_PUBLIC_SPKI_B64;
const policy=approvedPolicy(process.env.SUR_APPROVED_METABOLIC_WORKFLOW_SHA256);
const pin=crypto.createPublicKey({key:Buffer.from(publicPin||'','base64'),format:'der',type:'spki'});
assert(pin.asymmetricKeyType==='ec'&&pin.asymmetricKeyDetails?.namedCurve==='prime256v1','reviewed app P256 public pin required');
const readToken=process.env.SUR_READ_TOKEN?async()=>process.env.SUR_READ_TOKEN:null;
const adapter=createGithubEvidenceAdapter({publicPin,readToken,genesisApproved:process.env.SUR_V2_GENESIS_APPROVED==='true'});
const discover=createPullDiscovery({readToken});
const ledger=()=>new GitLedger({directory:path.resolve(process.cwd()),fixtureOnly:false,productionEnabled:true,publicPin});
function output(key,value){assert(/^[a-z_]+$/.test(key)&&typeof value==='string'&&!/[\r\n]/.test(value),'invalid output');fs.appendFileSync(process.env.GITHUB_OUTPUT,key+'='+value+'\n',{mode:0o600})}
function receiptFile(){const temp=process.env.RUNNER_TEMP;assert(typeof temp==='string'&&path.isAbsolute(temp),'isolated runner temp required');return path.join(temp,'sur-revalidated.json')}
if(mode==='qualify'){
 const discovered=await discover(policy);
 if(!discovered){output('found','false');console.log('No qualifying immutable request');process.exit(0)}
 const request=discovered.dispatch,state=ledger().snapshot().state.apps.metabolic;
 if(state?.status==='signed'&&state.tuple.sourceSha===request.source_sha&&state.tuple.runId===request.run_id&&state.tuple.runAttempt===request.run_attempt&&state.tuple.descriptorSha256===request.descriptor_sha256){
   assert(ledger().resultIfSigned(state.tuple),'stored result unavailable');output('found','false');console.log('Exact signed result already present');process.exit(0);
 }
 const result=await qualifyDispatch({...discovered,policy,evidenceAdapter:adapter});
 const raw=Buffer.from(canonical(result.prepared));assert(raw.length<=300*1024,'qualification proof output too large');
 output('prepared_b64',raw.toString('base64'));output('prepared_sha256',result.preparedSha256);output('found','true');
 console.log('Qualified one exact app descriptor; no signing key accessed');
}else if(mode==='revalidate'){
 const digest=process.env.PREPARED_SHA256,prepared=parsePrepared(process.env.PREPARED_B64,digest);
 assert(await discover(policy,{metadataOnly:true,expected:prepared})===true,'exact pull descriptor no longer current');
 const receipt=await revalidatePrepared({prepared,preparedSha256:digest,dispatch:prepared.dispatch,policy,evidenceAdapter:adapter});
 assert(await discover(policy,{metadataOnly:true,expected:prepared})===true,'publisher stopped waiting during live revalidation');
 receipt.checkedAt=Date.now();
 fs.writeFileSync(receiptFile(),canonical(receipt),{mode:0o600,flag:'wx'});
 console.log('Exact pre-sign evidence revalidated; no signing key accessed');
}else if(mode==='sign'){
 // This is the only step receiving the content private key. Do not print,
 // persist or forward it. No app archive parsing/network evidence occurs here.
 const receipt=strictJson(fs.readFileSync(receiptFile()));
 const encoded=process.env.SUR_METABOLIC_PRIVATE_KEY_B64;
 assert(typeof encoded==='string'&&encoded.length<=16_384,'protected private key missing');
 const raw=Buffer.from(encoded,'base64');delete process.env.SUR_METABOLIC_PRIVATE_KEY_B64;
 const key=crypto.createPrivateKey({key:raw,format:'der',type:'pkcs8'});raw.fill(0);
 assert(crypto.createPublicKey(key).export({format:'der',type:'spki'}).toString('base64')===publicPin,'protected app key pin mismatch');
 const signed=signReceipt({receipt,dispatch:receipt.prepared.dispatch,policy,ledger:ledger(),publicPin,signCanonical:b=>crypto.sign('sha256',b,{key,dsaEncoding:'der'})});
 const result=path.join(process.env.RUNNER_TEMP,'signed-manifest.json');
 fs.writeFileSync(result,canonical(signed)+'\n',{mode:0o600,flag:'wx'});
 output('request_id',receipt.prepared.dispatch.request_id);
 output('manifest_sha256',sha256(Buffer.from(canonical(signed)+'\n')));
 console.log('Exact signed result committed durably to signer state branch');
}else throw Error('unsupported signer mode');
