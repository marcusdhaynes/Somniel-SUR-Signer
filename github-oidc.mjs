import crypto from 'node:crypto';
import {assert} from './archive.mjs';
import {strictJson} from './strict-json.mjs';
export const ISSUER='https://token.actions.githubusercontent.com';
export const DISCOVERY=ISSUER+'/.well-known/openid-configuration';
export const JWKS=ISSUER+'/.well-known/jwks';
export async function boundedBytes(response,max){
 const declared=response.headers.get('content-length');
 if(declared!==null)assert(/^\d+$/.test(declared)&&Number(declared)<=max,'response exceeds limit');
 if(!response.body)return Buffer.alloc(0);
 const reader=response.body.getReader(),chunks=[];let total=0;
 try{while(true){const {done,value}=await reader.read();if(done)break;total+=value.byteLength;assert(total<=max,'response exceeds limit');chunks.push(Buffer.from(value))}}
 catch(e){await reader.cancel().catch(()=>{});throw e}finally{reader.releaseLock()}
 return Buffer.concat(chunks,total);
}
export async function readJson(response,max=2*1024*1024){
 assert(response.status===200,'HTTP status denied');
 return strictJson(await boundedBytes(response,max));
}
function tokenKid(token){
 assert(typeof token==='string'&&token.length<=16_384,'JWT length');
 const parts=token.split('.');assert(parts.length===3&&/^[A-Za-z0-9_-]+$/.test(parts[0]),'JWT format');
 const h=strictJson(Buffer.from(parts[0],'base64url'));
 assert(h.alg==='RS256'&&typeof h.kid==='string'&&/^[A-Za-z0-9_.-]{1,128}$/.test(h.kid),'JWT algorithm/key');
 return h.kid;
}
export function createGithubJwks({fetchImpl=fetch,now=()=>Date.now(),ttlMs=300_000,minRefreshMs=15_000}={}){
 let keys=new Map(),last=0,loading=null,verifiedDiscovery=false;
 async function get(url){
   return readJson(await fetchImpl(url,{redirect:'error',headers:{Accept:'application/json'},signal:AbortSignal.timeout(10000)}),256*1024);
 }
 async function refresh(){
   if(loading)return loading;
   loading=(async()=>{
     try{
       if(!verifiedDiscovery){
         const d=await get(DISCOVERY);
         assert(d.issuer===ISSUER&&d.jwks_uri===JWKS,'OIDC discovery mismatch');
         verifiedDiscovery=true;
       }
       const j=await get(JWKS);assert(Array.isArray(j.keys)&&j.keys.length>0&&j.keys.length<=32,'JWKS limits');
       const next=new Map();
       for(const k of j.keys){
         if(k.kty!=='RSA'||(k.alg&&k.alg!=='RS256')||(k.use&&k.use!=='sig'))continue;
         assert(typeof k.kid==='string'&&!next.has(k.kid),'JWKS duplicate/invalid kid');
         const key=crypto.createPublicKey({key:{kty:'RSA',n:k.n,e:k.e},format:'jwk'});
         assert(key.asymmetricKeyDetails?.modulusLength>=2048,'JWKS key strength');
         next.set(k.kid,key);
       }
       assert(next.size>0,'JWKS no RSA signing keys');
       keys=next;last=now();
     }finally{loading=null}
   })();return loading;
 }
 return async token=>{
   const kid=tokenKid(token),age=now()-last;
   if(keys.size===0||age>ttlMs||(!keys.has(kid)&&age>=minRefreshMs))await refresh();
   assert(keys.has(kid),'unknown issuer key');
   return keys;
 };
}
