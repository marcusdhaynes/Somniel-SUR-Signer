import test from 'node:test';import assert from 'node:assert/strict';import fs from 'node:fs';import path from 'node:path';import os from 'node:os';import {spawnSync} from 'node:child_process';import {sha256} from './protocol.mjs';
import {spoolExactResponse,digestExactFile,extractMetabolicTar,readTarInventory,smallEntry,sameEntry} from './metabolic-archive-stream.mjs';
function command(cmd,args,cwd){const r=spawnSync(cmd,args,{cwd,encoding:'utf8'});assert.equal(r.status,0,r.stderr)}
function tmp(){return fs.mkdtempSync(path.join(os.tmpdir(),'metabolic-archive-stream-'))}
test('real 416MiB Pages history beyond prior 384MiB cap, actual ZIP and TAR, exact digests and bounded memory',async()=>{
 const work=tmp();try{const input=path.join(work,'input');fs.mkdirSync(input);fs.writeFileSync(path.join(input,'index.html'),'synthetic exact index');
 for(let i=0;i<13;i++){const fd=fs.openSync(path.join(input,'part'+i+'.bin'),'wx');fs.ftruncateSync(fd,32*1024*1024);fs.writeSync(fd,Buffer.from('part '+i),0,6,0);fs.closeSync(fd)}
 const tar=path.join(work,'artifact.tar'),zip=path.join(work,'artifact.zip'),received=path.join(work,'download.zip'),unpacked=path.join(work,'unpacked.tar');
 command('tar',['--format=ustar','-cf',tar,'-C',input,'.'],work);command('zip',['-q',zip,'artifact.tar'],work);
 const d=digestExactFile(zip);await spoolExactResponse(new Response(fs.createReadStream(zip),{status:200}),received,'sha256:'+d.sha256,d.size);
 await extractMetabolicTar(received,unpacked,'artifact.tar');
 const f=readTarInventory(unpacked);assert.equal(f.size,14);assert.equal(smallEntry(f.get('index.html')).toString(),'synthetic exact index');
 assert.ok([...f.values()].reduce((n,v)=>n+v.sizeBytes,0)>384*1024*1024);
 for(let i=0;i<13;i++){const d=digestExactFile(path.join(input,'part'+i+'.bin'));assert.ok(sameEntry(f.get('part'+i+'.bin'),{sizeBytes:d.size,sha256:d.sha256}))}
 console.log('Exact streamed TAR bytes:',fs.statSync(unpacked).size,'process max RSS KiB:',process.resourceUsage().maxRSS);
 await assert.rejects(spoolExactResponse(new Response('wrong',{status:200}),path.join(work,'bad.zip'),'sha256:'+d.sha256,5),/digest/);
 assert.ok(!fs.existsSync(path.join(work,'bad.zip')));
 const bad=path.join(work,'bad-crc.zip');fs.copyFileSync(received,bad);
 const fd=fs.openSync(bad,'r+');const len=fs.statSync(bad).size;let e=Buffer.alloc(22);fs.readSync(fd,e,0,22,len-22);const c=e.readUInt32LE(16);
 let length=Buffer.alloc(4);fs.readSync(fd,length,0,4,c+16);length[0]^=1;fs.writeSync(fd,length,0,4,c+16);fs.closeSync(fd);
 await assert.rejects(extractMetabolicTar(bad,path.join(work,'bad.tar'),'artifact.tar'),/ZIP/);
 }finally{fs.rmSync(work,{recursive:true,force:true})}
});
test('explicit strict TAR link/unsafe path/case collision and trailing bytes rejected',()=>{
 const work=tmp();try{const input=path.join(work,'input');fs.mkdirSync(input);fs.writeFileSync(path.join(input,'foo'),'hello');fs.writeFileSync(path.join(input,'Foo'),'world');
 const tar=path.join(work,'case.tar');command('tar',['--format=ustar','-cf',tar,'-C',input,'.'],work);assert.throws(()=>readTarInventory(tar),/duplicate/);
 fs.unlinkSync(path.join(input,'Foo'));fs.symlinkSync('foo',path.join(input,'link'));const linked=path.join(work,'link.tar');command('tar',['--format=ustar','-cf',linked,'-C',input,'.'],work);assert.throws(()=>readTarInventory(linked),/non-regular/);
 fs.unlinkSync(path.join(input,'link'));const clean=path.join(work,'clean.tar');command('tar',['--format=ustar','-cf',clean,'-C',input,'.'],work);const original=readTarInventory(clean);assert.equal(original.get('foo').sha256,sha256(Buffer.from('hello')));
 fs.appendFileSync(clean,Buffer.alloc(512,1));assert.throws(()=>readTarInventory(clean),/trailing/);
 }finally{fs.rmSync(work,{recursive:true,force:true})}
});

import {randomFillSync,createHash} from 'node:crypto';
import {deflateRawSync} from 'node:zlib';
import {crc32} from './archive.mjs';
function tarFixture(entries){
 const chunks=[];
 for(const [name,data,type=48] of entries){
  const h=Buffer.alloc(512);const field=(s,o,n)=>{const b=Buffer.from(s);assert(b.length<=n);b.copy(h,o)};
  field(name,0,100);field('0000644\0',100,8);field('0000000\0',108,8);field('0000000\0',116,8);field(data.length.toString(8).padStart(11,'0')+'\0',124,12);field('00000000000\0',136,12);
  h.fill(32,148,156);h[156]=type;field('ustar\0',257,6);field('00',263,2);field([...h].reduce((a,b)=>a+b,0).toString(8).padStart(6,'0')+'\0 ',148,8);
  chunks.push(h,data,Buffer.alloc((512-data.length%512)%512));
 }
 return Buffer.concat([...chunks,Buffer.alloc(1024)]);
}
function zipFixture(bytes,name='artifact.tar',{garbage=Buffer.alloc(0),compressed=true,size=bytes.length,crc=crc32(bytes),flags=compressed?8:0}={}){
 const data=compressed?Buffer.concat([deflateRawSync(bytes),garbage]):bytes,n=Buffer.from(name),local=Buffer.alloc(30),central=Buffer.alloc(46),desc=flags&8?Buffer.alloc(16):Buffer.alloc(0),end=Buffer.alloc(22),method=compressed?8:0;
 local.writeUInt32LE(0x04034b50,0);local.writeUInt16LE(20,4);local.writeUInt16LE(flags,6);local.writeUInt16LE(method,8);local.writeUInt16LE(n.length,26);
 if(!(flags&8)){local.writeUInt32LE(crc,14);local.writeUInt32LE(data.length,18);local.writeUInt32LE(size,22)}
 central.writeUInt32LE(0x02014b50,0);central.writeUInt16LE(20,4);central.writeUInt16LE(20,6);central.writeUInt16LE(flags,8);central.writeUInt16LE(method,10);central.writeUInt32LE(crc,16);central.writeUInt32LE(data.length,20);central.writeUInt32LE(size,24);central.writeUInt16LE(n.length,28);
 if(desc.length){desc.writeUInt32LE(0x08074b50,0);desc.writeUInt32LE(crc,4);desc.writeUInt32LE(data.length,8);desc.writeUInt32LE(size,12)}
 end.writeUInt32LE(0x06054b50,0);end.writeUInt16LE(1,8);end.writeUInt16LE(1,10);end.writeUInt32LE(46+n.length,12);end.writeUInt32LE(30+n.length+data.length+desc.length,16);
 return Buffer.concat([local,n,data,desc,central,n,end]);
}
test('actual streaming ZIP rejects malformed packed bytes, names, flags, sizes, CRC, records, descriptor and trailing bytes',async()=>{
 const work=tmp();try{
  const bytes=tarFixture([['index.html',Buffer.from('valid archive object')]]);
  let i=0;
  const fail=async(b,reason)=>{const z=path.join(work,'bad'+i+'.zip'),t=path.join(work,'bad'+i+++'.tar');fs.writeFileSync(z,b);await assert.rejects(extractMetabolicTar(z,t,'artifact.tar'),reason);assert(!fs.existsSync(t))};
  const clean=zipFixture(bytes);
  const z=path.join(work,'good.zip'),t=path.join(work,'good.tar');fs.writeFileSync(z,clean);await extractMetabolicTar(z,t,'artifact.tar');assert.equal(smallEntry(readTarInventory(t).get('index.html')).toString(),'valid archive object');
  await fail(zipFixture(bytes,'artifact.tar',{garbage:Buffer.from('trailing synthetically invalid bytes') }),/ZIP trailing packed bytes/);
  await fail(zipFixture(bytes,'metabolic-web.tar'),/ZIP member name/);
  await fail(zipFixture(bytes,'../escape.tar'),/ZIP member name/);
  await fail(zipFixture(bytes,'artifact.tar',{flags:9}),/ZIP unsupported/);
  await fail(zipFixture(bytes,'artifact.tar',{size:bytes.length-1}),/ZIP declared expanded size exceeded/);
  await fail(zipFixture(bytes,'artifact.tar',{size:bytes.length+1}),/ZIP integrity/);
  await fail(zipFixture(bytes,'artifact.tar',{crc:(crc32(bytes)^1)>>>0}),/ZIP integrity/);
  await fail(Buffer.concat([clean,Buffer.from('junk')]),/ZIP EOCD/);
  await fail(clean.subarray(0,clean.length-1),/ZIP EOCD/);
  const wrong=Buffer.from(clean);wrong.writeUInt16LE(9,6);await fail(wrong,/ZIP local record/);
  const multi=Buffer.from(clean);multi.writeUInt16LE(2,multi.length-22+8);await fail(multi,/ZIP EOCD/);
  const descriptor=Buffer.from(clean),c=descriptor.readUInt32LE(descriptor.length-22+16);descriptor[c-4]^=1;await fail(descriptor,/ZIP descriptor/);
  const impossible=zipFixture(bytes,'artifact.tar',{size:0xfffffffe});await fail(impossible,/storage|ZIP integrity/);
  const owned=path.join(work,'owned.tar');fs.writeFileSync(owned,'other owner');await assert.rejects(extractMetabolicTar(z,owned,'artifact.tar'),/exists/);assert.equal(fs.readFileSync(owned,'utf8'),'other owner');
 }finally{fs.rmSync(work,{recursive:true,force:true})}
});
test('actual streaming TAR rejects unsafe paths, links, case collision, nonzero padding, header checksum, partial and conflicting tree',()=>{
 const work=tmp();try{let i=0;const put=b=>{const f=path.join(work,'bad'+i+++'.tar');fs.writeFileSync(f,b);return f},x=Buffer.from('x');
 for(const entries of [[['../escape',x]],[['/absolute',x]],[['x\\bad',x]],[['a/.hidden',x]],[['index.html',x,50]],[['link',x,49]],[['aa',x],['AA',x]],[['file',x],['file/child',x]]])assert.throws(()=>readTarInventory(put(tarFixture(entries))),/unsafe path|non-regular|duplicate|conflicting parent/);
 const pad=tarFixture([['x',x]]);pad[513]=1;assert.throws(()=>readTarInventory(put(pad)),/padding/);
 const header=tarFixture([['x',x]]);header[0]^=1;assert.throws(()=>readTarInventory(put(header)),/checksum/);
 const term=tarFixture([['x',x]]).subarray(0,1536);assert.throws(()=>readTarInventory(put(term)),/missing terminator/);
 assert.throws(()=>readTarInventory(put(Buffer.alloc(511))),/TAR size/);
 const metadata=readTarInventory(put(tarFixture([['manifest.json',Buffer.alloc(257*1024)]])));assert.throws(()=>smallEntry(metadata.get('manifest.json'),256*1024),/metadata size/);
 }finally{fs.rmSync(work,{recursive:true,force:true})}
});
test('actual streaming spool interrupted or dishonest size/digest cleans only its own files',async()=>{
 const work=tmp();try{
  const expected=Buffer.from('exact synthetic bytes'),sha='sha256:'+createHash('sha256').update(expected).digest('hex');
  const owned=path.join(work,'owned.zip');fs.writeFileSync(owned,'other owner');await assert.rejects(spoolExactResponse(new Response(expected),owned,sha,expected.length),/already exists/);assert.equal(fs.readFileSync(owned,'utf8'),'other owner');
  let n=0;const stream=new ReadableStream({pull(c){if(n++===0)c.enqueue(expected.subarray(0,5));else c.error(new Error('interrupted synthetic transfer'))}});
  const partial=path.join(work,'interrupted.zip');await assert.rejects(spoolExactResponse(new Response(stream),partial,sha,expected.length),/interrupted/);assert(!fs.existsSync(partial));
  const overflow=path.join(work,'overflow.zip');await assert.rejects(spoolExactResponse(new Response(expected),overflow,sha,expected.length-1),/size/);assert(!fs.existsSync(overflow));
 }finally{fs.rmSync(work,{recursive:true,force:true})}
});
test('actual incompressible archive itself and TAR exceed 384MiB with bounded stream verification',async()=>{
 const work=tmp();try{
  const input=path.join(work,'input');fs.mkdirSync(input);
  const expected=new Map(),block=Buffer.alloc(1024*1024);
  for(let i=0;i<13;i++){const file=path.join(input,'random-'+i+'.bin'),fd=fs.openSync(file,'wx'),digest=createHash('sha256');for(let j=0;j<32;j++){randomFillSync(block);fs.writeSync(fd,block);digest.update(block)}fs.closeSync(fd);expected.set(path.basename(file),digest.digest('hex'))}
  const tar=path.join(work,'artifact.tar'),zip=path.join(work,'artifact.zip'),received=path.join(work,'download.zip'),unpacked=path.join(work,'unpacked.tar');
  command('tar',['--format=ustar','-cf',tar,'-C',input,'.'],work);command('zip',['-q',zip,'artifact.tar'],work);
  const d=digestExactFile(zip);assert(d.size>384*1024*1024,'actual compressed ZIP must exceed former aggregate cap');
  await spoolExactResponse(new Response(fs.createReadStream(zip),{status:200}),received,'sha256:'+d.sha256,d.size);
  await extractMetabolicTar(received,unpacked,'artifact.tar');
  const inventory=readTarInventory(unpacked);assert.equal(inventory.size,expected.size);
  for(const [name,sha] of expected){assert.equal(inventory.get(name).sha256,sha);assert.equal(inventory.get(name).sizeBytes,32*1024*1024)}
  console.log('Actual incompressible ZIP evidence bytes',d.size,'TAR',fs.statSync(unpacked).size,'maxRSSKiB',process.resourceUsage().maxRSS);
 }finally{fs.rmSync(work,{recursive:true,force:true})}
});
