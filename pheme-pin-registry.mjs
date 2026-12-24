// Reviewed PUBLIC SPKI only. No secret, key generation, app environment, or production registration.
import crypto from 'node:crypto';
import {assert} from './archive.mjs';
import {canonical,sha256,PINNED_B64} from './protocol.mjs';
const METABOLIC='MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEXV8TJ1SgOPkgouYQIo69wVa5W88suuSOtl/JAbCqVMMJ3yrAzGnSF+K/ZuZAk4fWzHRdHD63zQ/jhatnwZpb+Q==';
export function spki(pin){
 assert(typeof pin==='string','public SPKI string required');
 const bytes=Buffer.from(pin,'base64');assert(bytes.length===91&&bytes.toString('base64')===pin,'canonical SPKI required');
 const key=crypto.createPublicKey({key:bytes,format:'der',type:'spki'});assert(key.asymmetricKeyType==='ec'&&key.asymmetricKeyDetails?.namedCurve==='prime256v1','P-256 pin required');
 return {key,sha256:sha256(bytes)};
}
export const knownRegisteredPins=Object.freeze([
 Object.freeze({keyId:'somniel-sur-2026-1',appId:'legacy-shared',publicPin:PINNED_B64}),
 Object.freeze({keyId:'metabolic-sur-2026-1',appId:'metabolic',publicPin:METABOLIC})
]);
/** Additional records must come from the independently reviewed deploy registry,
 * never from the app request or the candidate evidence. Known live keys are
 * always included and cannot be removed/overridden.
 */
export function registry(additional=[]){
 assert(Array.isArray(additional)&&additional.length<=128,'invalid public registry');
 const byId=new Map(),hashes=new Set();
 for(const p of [...knownRegisteredPins,...additional]){
  assert(p&&Object.keys(p).sort().join(',')==='appId,keyId,publicPin'&&/^[a-z0-9][a-z0-9-]{1,63}$/.test(p.appId)&&/^[a-z0-9][a-z0-9-]{1,95}$/.test(p.keyId)&&p.appId!=='pheme'&&p.keyId!=='pheme-sur-2026-1','invalid other-app public registry entry');
  const h=spki(p.publicPin).sha256;
  assert(!byId.has(p.keyId)&&!hashes.has(h),'duplicate registered public key');
  byId.set(p.keyId,Object.freeze({...p}));hashes.add(h);
 }
 const entries=Object.freeze([...byId.values()].sort((a,b)=>a.keyId<b.keyId?-1:a.keyId>b.keyId?1:0));
 return Object.freeze({entries,additional:Object.freeze(additional.map(p=>Object.freeze({...p}))),digest:sha256(Buffer.from(canonical(entries)))});
}
export function rejectOtherAppPin(pin,reviewedRegistry){
 const r=registry(reviewedRegistry?.additional??[]);
 if(reviewedRegistry)assert(reviewedRegistry.digest===r.digest&&canonical(reviewedRegistry.entries)===canonical(r.entries),'reviewed registry changed or missing entry');
 const k=spki(pin);
 assert(!r.entries.some(p=>spki(p.publicPin).sha256===k.sha256),'PHEME pin reuses a registered other-app or legacy public key');
 return {...k,registryDigest:r.digest};
}
