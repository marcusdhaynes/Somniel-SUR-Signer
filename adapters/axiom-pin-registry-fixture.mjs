// Review-only public key registry. No private keys, network, or production entry point.
import crypto from 'node:crypto';
import {assert} from '../archive.mjs';
const LEGACY=Object.freeze({appId:'legacy-shared',keyId:'somniel-sur-2026-1',spki:'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEA0fCB3qZud+CflzAu+VH17+TOp1UrrFOyNGmkoZ/ItM9VtG+VlQ0r2mcIgtsjUJslwfSAM+UXjkCVZmDCjR/wA=='});
const METABOLIC=Object.freeze({appId:'metabolic',keyId:'metabolic-sur-2026-1',spki:'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEXV8TJ1SgOPkgouYQIo69wVa5W88suuSOtl/JAbCqVMMJ3yrAzGnSF+K/ZuZAk4fWzHRdHD63zQ/jhatnwZpb+Q=='});
export const KNOWN=Object.freeze([LEGACY,METABOLIC]);
export function fingerprint(spki){
 assert(typeof spki==='string'&&spki.length<=256&&/^[A-Za-z0-9+/]+={0,2}$/.test(spki),'invalid public pin encoding');
 const der=Buffer.from(spki,'base64');assert(der.toString('base64')===spki,'noncanonical public pin');
 const key=crypto.createPublicKey({key:der,type:'spki',format:'der'});
 assert(key.asymmetricKeyType==='ec'&&key.asymmetricKeyDetails.namedCurve==='prime256v1','P256 only');
 assert(key.export({type:'spki',format:'der'}).equals(der),'noncanonical SPKI');
 return crypto.createHash('sha256').update(der).digest('hex');
}
function reviewed(entry,legacy=false){
 assert(entry&&Object.keys(entry).sort().join('|')==='appId|keyId|spki','invalid public registry entry');
 assert(/^[a-z0-9][a-z0-9-]{1,63}$/.test(entry.appId),'bad app ID');
 assert(legacy?entry.keyId==='somniel-sur-2026-1':entry.keyId.startsWith(entry.appId+'-sur-')&&/^\d{4}-[1-9][0-9]*$/.test(entry.keyId.slice(entry.appId.length+5)),'key ID not app-scoped');
 return {...entry,fingerprint:fingerprint(entry.spki)};
}
export function buildRegistry(independentlyReviewedAdditionalApps=[]){
 assert(Array.isArray(independentlyReviewedAdditionalApps),'reviewed registry array required');
 const entries=[reviewed(LEGACY,true),reviewed(METABOLIC),...independentlyReviewedAdditionalApps.map(e=>reviewed(e))];
 const ids=new Set(),apps=new Set(),pins=new Set();
 for(const e of entries){
  assert(!ids.has(e.keyId),'reused key ID');
  assert(!apps.has(e.appId),'duplicate app registry entry');
  assert(!pins.has(e.fingerprint),'cross-app public pin reuse');
  ids.add(e.keyId);apps.add(e.appId);pins.add(e.fingerprint);
 }
 return Object.freeze(entries.map(e=>Object.freeze(e)));
}
export function assertNewAxiomPin(spki,independentlyReviewedAdditionalApps=[]){
 const registered=buildRegistry(independentlyReviewedAdditionalApps);
 const candidate=reviewed({appId:'axiom',keyId:'axiom-sur-2026-1',spki});
 for(const prior of registered){
  assert(prior.appId!==candidate.appId,'Axiom already registered; use explicit rotation review');
  assert(prior.keyId!==candidate.keyId&&prior.fingerprint!==candidate.fingerprint,'cross-app/legacy pin reuse');
 }
 return Object.freeze(candidate);
}
