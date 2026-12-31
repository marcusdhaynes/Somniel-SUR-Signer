import {inflateRawSync} from 'node:zlib';
import {sha256} from './protocol.mjs';
const MAX=128*1024*1024, ENTRY_MAX=25*1024*1024, ARCHIVE_MAX=MAX+8*1024*1024;
// MeTABolic ordinary Pages includes its independently verified immutable rollback overlay.
// Only the fixed Pages evidence reader uses this separately bounded aggregate.
// Temporary MeTABolic-only evidence resource bound: the already-authenticated
// immutable rollback overlay now totals >256MiB including ordinary web bytes.
// Preserve all qualified-web, per-entry, ZIP/TAR, provenance, digest and
// archive checks. A separate file-backed streaming migration will replace
// this operational RAM bound with verified sizes and actual platform storage.
const METABOLIC_PAGES_MAX=384*1024*1024;
export const METABOLIC_PAGES_ARCHIVE_MAX=METABOLIC_PAGES_MAX+8*1024*1024;
const utf8=new TextDecoder('utf-8',{fatal:true});
export function assert(ok,msg){if(!ok)throw Error(msg)}
function bounds(b,start,n){assert(Number.isSafeInteger(start)&&Number.isSafeInteger(n)&&start>=0&&n>=0&&start+n<=b.length,'archive bounds')}
function b16(b,p){bounds(b,p,2);return b.readUInt16LE(p)}
function b32(b,p){bounds(b,p,4);return b.readUInt32LE(p)}
function str(b,start,n){bounds(b,start,n);return utf8.decode(b.subarray(start,start+n))}
const CRC_TABLE=Uint32Array.from({length:256},(_,v)=>{for(let i=0;i<8;i++)v=(v>>>1)^((v&1)?0xedb88320:0);return v>>>0});
function crc32(bytes){let crc=0xffffffff;for(const value of bytes)crc=(crc>>>8)^CRC_TABLE[(crc^value)&255];return (crc^0xffffffff)>>>0}
export {crc32};
// Intentionally conservative classic ZIP reader: one expected file, no zip64,
// encryption, multi-volume, symlink, unexpected extra records or filesystem extraction.
function singleZipMemberBounded(b,expected,archiveMax){
 assert(Buffer.isBuffer(b)&&b.length<=archiveMax&&b.length>=22,'ZIP size');
 const e=b.length-22;
 assert(b32(b,e)===0x06054b50&&b16(b,e+4)===0&&b16(b,e+6)===0&&b16(b,e+8)===1&&b16(b,e+10)===1&&b16(b,e+20)===0,'ZIP EOCD');
 const c=b32(b,e+16), len=b32(b,e+12);assert(c+len===e,'ZIP central length');
 assert(b32(b,c)===0x02014b50,'ZIP central signature');
 const flags=b16(b,c+8), method=b16(b,c+10), crc=b32(b,c+16), packed=b32(b,c+20), size=b32(b,c+24);
 const names=b16(b,c+28), extra=b16(b,c+30), comment=b16(b,c+32), disk=b16(b,c+34), off=b32(b,c+42);
 assert(off===0&&disk===0&&c+46+names+extra+comment===e,'ZIP single member');
 assert((flags&~0x808)===0&&(method===0||method===8)&&size<=archiveMax&&packed<=archiveMax,'ZIP unsupported');
 assert(str(b,c+46,names)===expected,'ZIP member name');
 assert(b32(b,0)===0x04034b50&&b16(b,6)===flags&&b16(b,8)===method,'ZIP local record');
 const nl=b16(b,26), xl=b16(b,28);assert(str(b,30,nl)===expected,'ZIP local name');
 const start=30+nl+xl;bounds(b,start,packed);let end=start+packed;
 if(flags&8){
   if(b32(b,end)===0x08074b50)end+=4;
   assert(b32(b,end)===crc&&b32(b,end+4)===packed&&b32(b,end+8)===size,'ZIP descriptor');
   assert(end+12===c,'ZIP descriptor bounds');
 }else{
   assert(end===c&&b32(b,14)===crc&&b32(b,18)===packed&&b32(b,22)===size,'ZIP local size');
 }
 const data=b.subarray(start,start+packed);
 const out=method===0?data:inflateRawSync(data,{maxOutputLength:archiveMax});
 assert(out.length===size&&crc32(out)===crc,'ZIP integrity');
 return out;
}
export function singleZipMember(b,expected){return singleZipMemberBounded(b,expected,ARCHIVE_MAX)}
function textField(h,p,n){const f=h.subarray(p,p+n),zero=f.indexOf(0);return utf8.decode(zero<0?f:f.subarray(0,zero))}
function oct(h,p,n){const s=textField(h,p,n).trim();assert(/^[0-7]+$/.test(s),'TAR non-octal field');const v=parseInt(s,8);assert(Number.isSafeInteger(v),'TAR numeric range');return v}
function safePath(s){
 assert(typeof s==='string'&&s.length<=512&&!s.startsWith('/')&&!s.includes('\\')&&!/[\x00-\x1f\x7f]/.test(s)&&!s.split('/').some(v=>!v||v.startsWith('.')),'TAR unsafe path');
 return s;
}
function readTarBounded(tar,aggregateMax,archiveMax){
 assert(Buffer.isBuffer(tar)&&tar.length<=archiveMax&&tar.length%512===0,'TAR size');
 let offset=0, total=0, ended=false;const seen=new Set(), files=new Map();
 while(offset+512<=tar.length){
   const h=tar.subarray(offset,offset+512);offset+=512;
   if(h.every(v=>v===0)){
     assert(offset+512<=tar.length&&tar.subarray(offset).every(v=>v===0),'TAR trailing bytes');ended=true;break;
   }
   assert(h.subarray(257,262).toString('ascii')==='ustar','TAR unsupported format');
   const checksum=oct(h,148,8);let sum=0;for(let i=0;i<512;i++)sum+=i>=148&&i<156?32:h[i];
   assert(sum===checksum,'TAR checksum');
   const type=h[156];assert(type===0||type===48||type===53,'TAR non-regular member');
   let name=textField(h,0,100);const prefix=textField(h,345,155);
   if(prefix&&h[262]===0)name=prefix+'/'+name;
   // GNU TAR magic uses a nonzero sixth byte; its prefix field is not USTAR.
   if(name.startsWith('./'))name=name.slice(2);
   if(type===53&&name.endsWith('/'))name=name.slice(0,-1);
   const size=oct(h,124,12);assert(size<=ENTRY_MAX,'TAR per-file limit');
   if(type===53){assert(size===0,'TAR directory content');if(!name||name==='.')continue;}
   safePath(name);const folded=name.toLowerCase();
   assert(!seen.has(folded)&&seen.size<8192,'TAR duplicate/member limit');seen.add(folded);
   if(type===53)continue;
   assert(total+size<=aggregateMax&&files.size<4096,'TAR aggregate limit');total+=size;
   bounds(tar,offset,size);files.set(name,tar.subarray(offset,offset+size));
   offset+=Math.ceil(size/512)*512;assert(offset<=tar.length,'TAR truncated');
 }
 assert(ended&&files.size>0,'TAR incomplete');
 const foldedFiles=new Set([...files.keys()].map(name=>name.toLowerCase()));
 for(const name of foldedFiles){
   let parent=name;while(parent.includes('/')){parent=parent.slice(0,parent.lastIndexOf('/'));assert(!foldedFiles.has(parent),'TAR conflicting parent file')}
 }
 return files;
}
export function readTar(tar){return readTarBounded(tar,MAX,ARCHIVE_MAX)}
// Fixed member name; no caller-supplied limit or alternate member escapes the normal parser limits.
export function readMetabolicPagesArchive(archive){
 return readTarBounded(singleZipMemberBounded(archive,'artifact.tar',METABOLIC_PAGES_ARCHIVE_MAX),METABOLIC_PAGES_MAX,METABOLIC_PAGES_ARCHIVE_MAX);
}
export function metabolicManifestFiles(archive,sourceSha){
 const raw=readTar(singleZipMember(archive,'metabolic-web.tar'));
 const marker=Buffer.from('name="metabolic-build" content="'+sourceSha+'"','utf8');
 assert(raw.has('index.html')&&raw.get('index.html').includes(marker),'source marker mismatch');
 const files=[];
 for(const [path,data] of raw){
   if(['sw.js','service-worker.js','server.cjs'].includes(path)||path.endsWith('.map'))continue;
   files.push({path,kind:'interface',sha256:sha256(data),sizeBytes:data.length});
 }
 files.sort((a,b)=>a.path<b.path?-1:a.path>b.path?1:0);
 assert(files.length>0&&files.length<=4096,'manifest file count');
 return files;
}
