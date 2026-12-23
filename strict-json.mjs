import {assert} from './archive.mjs';
const decoder=new TextDecoder('utf-8',{fatal:true});
// JSON grammar preflight. JSON.parse remains the semantic parser; this scan
// rejects duplicate decoded object keys, invalid structure and nesting bombs.
export function strictJson(raw){
 const text=typeof raw==='string'?raw:decoder.decode(raw);
 let i=0;
 const ws=()=>{while(i<text.length&&/[ \r\n\t]/.test(text[i]))i++};
 function string(){
   const start=i;assert(text[i++]==='"','JSON string expected');
   while(i<text.length){
     const c=text[i++];if(c==='"')return JSON.parse(text.slice(start,i));
     if(c==='\\'){assert(i<text.length,'JSON escape truncated');i++}
     else assert(c.charCodeAt(0)>=32,'JSON control character');
   }
   throw Error('JSON unterminated string');
 }
 function value(depth){
   assert(depth<=64,'JSON nesting limit');ws();
   const c=text[i];
   if(c==='"'){string();return}
   if(c==='{'){
     i++;ws();const keys=new Set();
     if(text[i]==='}'){i++;return}
     for(;;){ws();const k=string();assert(!keys.has(k),'JSON duplicate key');keys.add(k);ws();assert(text[i++]===':','JSON missing colon');value(depth+1);ws();
       const end=text[i++];if(end==='}')return;assert(end===',','JSON object delimiter');
     }
   }
   if(c==='['){
     i++;ws();if(text[i]===']'){i++;return}
     for(;;){value(depth+1);ws();const end=text[i++];if(end===']')return;assert(end===',','JSON array delimiter')}
   }
   const match=/^(?:true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)/.exec(text.slice(i));
   assert(match,'JSON value invalid');i+=match[0].length;
 }
 value(0);ws();assert(i===text.length,'JSON trailing bytes');
 return JSON.parse(text);
}
