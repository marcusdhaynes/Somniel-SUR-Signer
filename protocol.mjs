// SUR schema-2 shared protocol (fresh implementation, 2026-12-21)
// ECDSA P-256 SHA-256 DER only. Raw objects, gzip = HTTP transport only.
import crypto from 'node:crypto';
export const KEY_ID='somniel-sur-2026-1';
export const PINNED_B64='MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEA0fCB3qZud+CflzAu+VH17+TOp1UrrFOyNGmkoZ/ItM9VtG+VlQ0r2mcIgtsjUJslwfSAM+UXjkCVZmDCjR/wA==';
export const sha256=d=>crypto.createHash('sha256').update(d).digest('hex');
export function canonical(v){
 if(v===null)return'null'; if(typeof v==='boolean')return String(v);
 if(typeof v==='number'){if(!Number.isSafeInteger(v))throw TypeError('safe int only');return String(v)}
 if(typeof v==='string'){let o='"';for(let i=0;i<v.length;i++){const c=v.charCodeAt(i);
   if(c>=0xd800&&c<=0xdbff){const d=v.charCodeAt(i+1);if(!(d>=0xdc00&&d<=0xdfff))throw TypeError('lone surrogate');o+=v[i]+v[++i];continue}
   if(c>=0xdc00&&c<=0xdfff)throw TypeError('lone surrogate');
   o+=c===34?'\\"':c===92?'\\\\':c===8?'\\b':c===12?'\\f':c===10?'\\n':c===13?'\\r':c===9?'\\t':c<32?'\\u'+c.toString(16).padStart(4,'0'):v[i]}return o+'"'}
 if(Array.isArray(v))return'['+v.map(canonical).join(',')+']';
 if(v&&typeof v==='object')return'{'+Object.keys(v).sort().map(k=>canonical(k)+':'+canonical(v[k])).join(',')+'}';
 throw TypeError('bad canonical value')}
export const payload=m=>{const{signature,...r}=m;return Buffer.from(canonical(r),'utf8')};
export function isDer(b){if(!Buffer.isBuffer(b)||b.length<8||b.length>72||b[0]!==0x30||b[1]!==b.length-2)return false;let p=2;
 for(let n=0;n<2;n++){if(b[p]!==2)return false;const l=b[p+1];if(!l||l>33||p+2+l>b.length||(b[p+2]&0x80))return false;
  if(l>1&&b[p+2]===0&&!(b[p+3]&0x80))return false;p+=2+l}return p===b.length}
const p256=k=>k.asymmetricKeyType==='ec'&&k.asymmetricKeyDetails?.namedCurve==='prime256v1';
export function sign(m,key,keyId=KEY_ID){const k=key.asymmetricKeyType?key:crypto.createPrivateKey(key);
 if(!p256(k))throw TypeError('P-256 only');const o={...m};delete o.signature;
 o.signature={algorithm:'ecdsa-p256-sha256',keyId,value:crypto.sign('sha256',payload(o),{key:k,dsaEncoding:'der'}).toString('base64')};return o}
export function signOrReuse(m,prev,key,pub,keyId=KEY_ID){try{if(prev?.signature?.keyId===keyId&&payload(prev).equals(payload(m))&&verify(prev,{[keyId]:pub}))return{manifest:prev,reused:true}}catch{}return{manifest:sign(m,key,keyId),reused:false}}
export function verify(m,trusted){try{const s=m?.signature;if(!s||s.algorithm!=='ecdsa-p256-sha256'||!trusted[s.keyId])return false;
 const sig=Buffer.from(s.value||'','base64');if(!isDer(sig))return false;
 let k=trusted[s.keyId]; if(typeof k==='string')k=crypto.createPublicKey({key:Buffer.from(k,'base64'),format:'der',type:'spki'});
 return p256(k)&&crypto.verify('sha256',payload(m),{key:k,dsaEncoding:'der'},sig)}catch{return false}}
const safe=p=>typeof p==='string'&&p&&p.length<=512&&!p.startsWith('/')&&!/[\\\0]/.test(p)&&!p.includes('//')&&p.split('/').every(s=>s&&s!=='.'&&s!=='..');
const TOP=new Set('schemaVersion appId channel releaseId version buildNumber createdAt expiresAt minNativeVersion minSurVersion bridge entrypoint blobBaseUrl files totalSizeBytes rollout health signature'.split(' '));
export function validate(m,{allowLoopback=false,rawBytes=0}={}){const e=[];const bad=(a,b)=>e.push(a+': '+b);
 if(!m||typeof m!=='object'||Array.isArray(m))return{ok:false,errors:['not object']};
 for(const k of Object.keys(m))if(!TOP.has(k))bad(k,'unknown');
 if(rawBytes>256*1024)bad('manifest','>256KB');
 if(m.schemaVersion!==2)bad('schemaVersion','must 2');
 if(!/^[a-z0-9][a-z0-9-]{1,63}$/.test(m.appId||''))bad('appId','bad');
 if(!['stable','beta','internal'].includes(m.channel))bad('channel','bad');
 if(!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(m.releaseId||'')||m.releaseId?.includes('..'))bad('releaseId','bad');
 for(const f of['version','minNativeVersion','minSurVersion'])if(!/^\d+\.\d+\.\d+$/.test(m[f]||''))bad(f,'x.y.z');
 if(!Number.isSafeInteger(m.buildNumber)||m.buildNumber<0)bad('buildNumber','bad');
 const D=/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/;
 if(!D.test(m.createdAt||''))bad('createdAt','UTC Z no millis');
 if(m.expiresAt!==null&&!D.test(m.expiresAt||''))bad('expiresAt','null|UTC');
 if(!Number.isSafeInteger(m.bridge?.min)||!Number.isSafeInteger(m.bridge?.max)||m.bridge.min>m.bridge.max)bad('bridge','bad');
 if(!safe(m.entrypoint))bad('entrypoint','unsafe');
 const b=m.blobBaseUrl||'';
 if(!(b.startsWith('https://')||(allowLoopback&&/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?\//.test(b)))||!b.endsWith('/'))bad('blobBaseUrl','https trailing /');
 if(!Array.isArray(m.files)||!m.files.length||m.files.length>4096)bad('files','1..4096');else{
  const seen=new Set();let total=0;
  for(const f of m.files){for(const k of Object.keys(f))if(!['path','kind','sha256','sizeBytes'].includes(k))bad('file.'+k,'unknown');
   if(!safe(f.path))bad('path','unsafe '+f.path);else if(seen.has(f.path.toLowerCase()))bad('path','dup');else seen.add(f.path.toLowerCase());
   if(!['interface','logic','assets','content'].includes(f.kind))bad('kind','bad');
   if(!/^[0-9a-f]{64}$/.test(f.sha256||''))bad('sha256','bad');
   if(!Number.isSafeInteger(f.sizeBytes)||f.sizeBytes<0)bad('size','bad');else total+=f.sizeBytes}
  if(m.totalSizeBytes!==total)bad('totalSizeBytes','sum mismatch');
  if(!m.files.some(f=>f.path===m.entrypoint))bad('entrypoint','not in files')}
 if(!Number.isSafeInteger(m.rollout?.percent)||m.rollout.percent<0||m.rollout.percent>100)bad('rollout','bad');
 if(!Number.isSafeInteger(m.health?.timeoutMs)||m.health.timeoutMs<=0||!m.health.requiredChecks?.length)bad('health','bad');
 if(m.signature&&(m.signature.algorithm!=='ecdsa-p256-sha256'||!isDer(Buffer.from(m.signature.value||'','base64'))))bad('signature','DER P-256');
 return{ok:!e.length,errors:e}}
export function gates(m,{appId='metabolic',channel='stable',native='1.0.0',sur='0.1.0',bridge=1,installId='x',floorBuild=0,now=Date.now()}={}){
 const cmp=(a,b)=>{const x=a.split('.').map(Number),y=b.split('.').map(Number);for(let i=0;i<3;i++)if(x[i]!==y[i])return x[i]-y[i];return 0};
 if(m.appId!==appId||m.channel!==channel)return'app/channel';
 if(cmp(native,m.minNativeVersion)<0||cmp(sur,m.minSurVersion)<0)return'native-too-old';
 if(bridge<m.bridge.min||bridge>m.bridge.max)return'bridge';
 if(m.expiresAt&&Date.parse(m.expiresAt)<=now)return'expired';
 if(m.buildNumber<floorBuild)return'downgrade-floor';
 const h=crypto.createHash('sha256').update(installId+':'+m.releaseId).digest();
 if(h.readUInt32BE(0)%100>=m.rollout.percent)return'rollout';
 return null}
export function buildManifest(o){const objects=new Map();
 const files=[...o.files].sort((a,b)=>a.path<b.path?-1:1).map(f=>{const s=sha256(f.data);objects.set(s,f.data);
  return{path:f.path,kind:f.kind||'interface',sha256:s,sizeBytes:f.data.length}});
 const tree=sha256(Buffer.from(files.map(f=>f.path+':'+f.sha256).join('\n'))).slice(0,16);
 return{objects,manifest:{schemaVersion:2,appId:o.appId||'metabolic',channel:o.channel||'stable',
  releaseId:o.releaseId||`${o.appId||'metabolic'}-${tree}`,version:o.version,buildNumber:o.buildNumber,
  createdAt:o.createdAt,expiresAt:o.expiresAt??null,minNativeVersion:o.minNativeVersion||'1.0.0',
  minSurVersion:'0.1.0',bridge:o.bridge||{min:1,max:1},entrypoint:o.entrypoint||'index.html',
  blobBaseUrl:o.blobBaseUrl,files,totalSizeBytes:files.reduce((a,f)=>a+f.sizeBytes,0),
  rollout:{percent:o.rolloutPercent??100},health:o.health||{timeoutMs:8000,requiredChecks:['booted']}}}}

