// Held MeTABolic-only prototype of file-backed classic ZIP + TAR verification.
// Never extracts arbitrary member names. ZIP32 format itself has 4GiB fields;
// not a client content policy. All files remain untrusted until digest checks.
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import {createHash} from 'node:crypto';
import {createInflateRaw} from 'node:zlib';
import {Transform,Readable} from 'node:stream';
import {pipeline} from 'node:stream/promises';
import {assert} from './archive.mjs';
const UTF8=new TextDecoder('utf-8',{fatal:true}), CHUNK=1024*1024;
const CRC=Uint32Array.from({length:256},(_,v)=>{for(let i=0;i<8;i++)v=(v>>>1)^((v&1)?0xedb88320:0);return v>>>0});
const precise=(offset,n,size)=>assert(Number.isSafeInteger(offset)&&Number.isSafeInteger(n)&&offset>=0&&n>=0&&offset<=size&&n<=size-offset,'archive bounds');
function read(fd,offset,n,size){precise(offset,n,size);const b=Buffer.allocUnsafe(n);let got=0;while(got<n){const m=fs.readSync(fd,b,got,n-got,offset+got);assert(m>0,'archive truncated');got+=m}return b}
function metadata(fd){const stat=fs.fstatSync(fd);assert(stat.isFile()&&stat.nlink===1&&Number.isSafeInteger(stat.size),'unsafe archive storage');return stat.size}
function u16(b,o){return b.readUInt16LE(o)}function u32(b,o){return b.readUInt32LE(o)}
function crcUpdate(crc,b){for(const value of b)crc=(crc>>>8)^CRC[(crc^value)&255];return crc}
async function diskFor(file,bytes){const stats=await fsp.statfs(path.dirname(file),{bigint:true});assert(stats.bavail*stats.bsize>=BigInt(bytes)+16n*1024n*1024n,'insufficient physical evidence storage')}
// Stream an exact artifact selected by independent GitHub metadata.
// Verify the API digest before accepting any member inventory.
export async function spoolExactResponse(response,output,expectedDigest,expectedSize,progress=()=>{}){
 assert(response.status===200&&/^sha256:[a-f0-9]{64}$/.test(expectedDigest),'artifact response/digest');
 assert(Number.isSafeInteger(expectedSize)&&expectedSize>0,'artifact API byte size');
 assert(!fs.existsSync(output),'artifact spool already exists');
 await diskFor(output,expectedSize);
 let total=0;const digest=createHash('sha256');
 const meter=new Transform({transform(chunk,_enc,cb){try{progress();total+=chunk.length;assert(total<=expectedSize,'archive response exceeds exact API size');digest.update(chunk);cb(null,chunk)}catch(e){cb(e)}}});
 const owned=await fsp.open(output,'wx',0o600);
 try{
  await pipeline(Readable.fromWeb(response.body),meter,owned.createWriteStream());
  assert(total===expectedSize&&'sha256:'+digest.digest('hex')===expectedDigest,'artifact immutable API digest/size mismatch');
 }catch(e){await owned.close().catch(()=>{});await fsp.rm(output,{force:true});throw e}
 return {path:output,size:total,digest:expectedDigest};
}
export function digestRange(fd,start,size,fileSize){precise(start,size,fileSize);const h=createHash('sha256');for(let n=0;n<size;){const b=read(fd,start+n,Math.min(CHUNK,size-n),fileSize);n+=b.length;h.update(b)}return h.digest('hex')}
export function digestExactFile(file){const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);try{const size=metadata(fd);return {size,sha256:digestRange(fd,0,size,size)}}finally{fs.closeSync(fd)}}
export async function extractMetabolicTar(zip,tar,expected){
 assert(['metabolic-web.tar','artifact.tar'].includes(expected),'unapproved MeTABolic archive member');
 const fd=fs.openSync(zip,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
 let start,packed,size,method,wantedCRC;
 try{
  const length=metadata(fd);assert(length>=22,'ZIP size');
  const e=length-22,end=read(fd,e,22,length);
  assert(u32(end,0)===0x06054b50&&[4,6,20].every(i=>u16(end,i)===0)&&u16(end,8)===1&&u16(end,10)===1,'ZIP EOCD');
  const c=u32(end,16),len=u32(end,12);assert(c+len===e,'ZIP central length');
  const central=read(fd,c,46,length);
  assert(u32(central,0)===0x02014b50,'ZIP central signature');
  const flags=u16(central,8);method=u16(central,10);wantedCRC=u32(central,16);packed=u32(central,20);size=u32(central,24);
  const names=u16(central,28),extra=u16(central,30),comment=u16(central,32),disk=u16(central,34),off=u32(central,42);
  assert(off===0&&disk===0&&c+46+names+extra+comment===e,'ZIP single member');
  assert((flags&~0x808)===0&&(method===0||method===8)&&packed>0&&size>0&&size!==0xffffffff&&packed!==0xffffffff,'ZIP unsupported');
  assert(UTF8.decode(read(fd,c+46,names,length))===expected,'ZIP member name');
  const local=read(fd,0,30,length);
  assert(u32(local,0)===0x04034b50&&u16(local,6)===flags&&u16(local,8)===method,'ZIP local record');
  const nl=u16(local,26),xl=u16(local,28);assert(UTF8.decode(read(fd,30,nl,length))===expected,'ZIP local name');
  start=30+nl+xl;precise(start,packed,length);let endOffset=start+packed;
  if(flags&8){
    if(u32(read(fd,endOffset,4,length),0)===0x08074b50)endOffset+=4;
    const descriptor=read(fd,endOffset,12,length);
    assert(u32(descriptor,0)===wantedCRC&&u32(descriptor,4)===packed&&u32(descriptor,8)===size&&endOffset+12===c,'ZIP descriptor');
  }else assert(endOffset===c&&u32(local,14)===wantedCRC&&u32(local,18)===packed&&u32(local,22)===size,'ZIP local size');
  if(method===0)assert(packed===size,'ZIP stored lengths differ');
 }finally{fs.closeSync(fd)}
 assert(!fs.existsSync(tar),'TAR spool already exists');
 await diskFor(tar,size);
 let actual=0,crc=0xffffffff;
 const meter=new Transform({transform(chunk,_enc,cb){try{actual+=chunk.length;assert(actual<=size,'ZIP declared expanded size exceeded');crc=crcUpdate(crc,chunk);cb(null,chunk)}catch(e){cb(e)}}});
 const owned=await fsp.open(tar,'wx',0o600);
 try{
  const source=fs.createReadStream(zip,{start,end:start+packed-1});
  const target=owned.createWriteStream();
  if(method===8){
   const inflater=createInflateRaw();
   await pipeline(source,inflater,meter,target);
   assert(inflater.bytesWritten===packed,'ZIP trailing packed bytes');
  }else await pipeline(source,meter,target);
  assert(actual===size&&((crc^0xffffffff)>>>0)===wantedCRC,'ZIP integrity');
 }catch(e){await owned.close().catch(()=>{});await fsp.rm(tar,{force:true});throw e}
 return tar;
}
function textField(h,p,n){const f=h.subarray(p,p+n),zero=f.indexOf(0);return UTF8.decode(zero<0?f:f.subarray(0,zero))}
function oct(h,p,n){const s=textField(h,p,n).trim();assert(/^[0-7]+$/.test(s),'TAR non-octal field');const v=parseInt(s,8);assert(Number.isSafeInteger(v),'TAR numeric range');return v}
function safePath(s){assert(typeof s==='string'&&s.length<=512&&!s.startsWith('/')&&!s.includes('\\')&&!/[\x00-\x1f\x7f]/.test(s)&&!s.split('/').some(v=>!v||v.startsWith('.')),'TAR unsafe path');return s}
function zeroRange(fd,offset,n,size){for(let index=0;index<n;){const b=read(fd,offset+index,Math.min(CHUNK,n-index),size);assert(b.every(v=>v===0),'TAR trailing or padding bytes');index+=b.length}}
export function readTarInventory(file){
 const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
 try{
  const length=metadata(fd);assert(length%512===0,'TAR size');
  let offset=0,total=0,ended=false;const seen=new Set(),files=new Map();
  while(offset+512<=length){
   const h=read(fd,offset,512,length);offset+=512;
   if(h.every(v=>v===0)){assert(offset+512<=length,'TAR missing terminator');zeroRange(fd,offset,length-offset,length);ended=true;break}
   assert(h.subarray(257,262).toString('ascii')==='ustar','TAR unsupported format');
   let sum=0;for(let i=0;i<512;i++)sum+=i>=148&&i<156?32:h[i];assert(sum===oct(h,148,8),'TAR checksum');
   const type=h[156];assert(type===0||type===48||type===53,'TAR non-regular member');
   let name=textField(h,0,100);const prefix=textField(h,345,155);
   if(prefix&&h[262]===0)name=prefix+'/'+name;if(name.startsWith('./'))name=name.slice(2);if(type===53&&name.endsWith('/'))name=name.slice(0,-1);
   const size=oct(h,124,12);
   if(type===53){assert(size===0,'TAR directory content');if(!name||name==='.')continue}
   safePath(name);const folded=name.toLowerCase();assert(!seen.has(folded)&&seen.size<8192,'TAR duplicate/member limit');seen.add(folded);
   if(type===53)continue;
   total+=size;assert(Number.isSafeInteger(total)&&files.size<4096,'TAR size/member overflow');
   precise(offset,size,length);
   files.set(name,{sourceFile:file,offset,sizeBytes:size,sha256:digestRange(fd,offset,size,length)});
   const padded=Math.ceil(size/512)*512;precise(offset,padded,length);zeroRange(fd,offset+size,padded-size,length);offset+=padded;
  }
  assert(ended&&files.size>0,'TAR incomplete');
  const folded=new Set([...files.keys()].map(name=>name.toLowerCase()));
  for(const name of folded){let parent=name;while(parent.includes('/')){parent=parent.slice(0,parent.lastIndexOf('/'));assert(!folded.has(parent),'TAR conflicting parent file')}}
  return files;
 }finally{fs.closeSync(fd)}
}
export function smallEntry(entry,max=2*1024*1024){
 assert(entry&&entry.sizeBytes<=max,'metadata size');
 const fd=fs.openSync(entry.sourceFile,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
 try{const bytes=read(fd,entry.offset,entry.sizeBytes,metadata(fd));assert(createHash('sha256').update(bytes).digest('hex')===entry.sha256,'metadata changed');return bytes}finally{fs.closeSync(fd)}
}
export function sameEntry(a,b){return !!a&&!!b&&a.sizeBytes===b.sizeBytes&&a.sha256===b.sha256}

export async function verifyExactResponse(response,descriptor,progress=()=>{}){
 assert(response.status===200,'live object not reachable');
 const h=createHash('sha256');let total=0;const reader=response.body?.getReader();
 try{
  if(reader)for(;;){const {done,value}=await reader.read();if(done)break;progress();total+=value.byteLength;assert(Number.isSafeInteger(total)&&total<=descriptor.sizeBytes,'live bytes differ: size overflow');h.update(value)}
  assert(total===descriptor.sizeBytes&&h.digest('hex')===descriptor.sha256,'live bytes differ: digest or size');
 }catch(e){await reader?.cancel().catch(()=>{});throw e}finally{reader?.releaseLock()}
}

export function entryContains(entry,needle){
 assert(entry&&Buffer.isBuffer(needle)&&needle.length>0&&needle.length<=1024,'source marker shape');
 const fd=fs.openSync(entry.sourceFile,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW);
 try{
  const length=metadata(fd);let carry=Buffer.alloc(0);
  for(let offset=0;offset<entry.sizeBytes;){
   const b=read(fd,entry.offset+offset,Math.min(CHUNK,entry.sizeBytes-offset),length);offset+=b.length;
   const joined=Buffer.concat([carry,b]);if(joined.includes(needle))return true;
   carry=joined.subarray(Math.max(0,joined.length-needle.length+1));
  }
  return false;
 }finally{fs.closeSync(fd)}
}
