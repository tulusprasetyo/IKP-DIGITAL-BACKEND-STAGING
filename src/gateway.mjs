import {createHash,createHmac,timingSafeEqual,randomBytes} from 'node:crypto';
const fail=()=>{throw Error('GATEWAY_REJECTED')};
const allowed=['cookie','origin','referer','sec-fetch-site','content-type','x-csrf-token'];
const digest=b=>createHash('sha256').update(b).digest('hex');
function key(k){if(!/^[a-f0-9]{64,128}$/.test(k))fail();return Buffer.from(k,'hex')}
function target(p){if(!/^\/api\/v1(?:\/|$)/.test(p)||/[\\\r\n#]/.test(p)||/%(?:2f|5c|2e|00)/i.test(p)||p.includes('..'))fail();return p}
export function envelope({method,path,body=Buffer.alloc(0),headers,ip,origin},secret,now=Date.now()){
 const o=new URL(origin);if(o.protocol!=='https:'||o.origin!==origin||!ip||ip.length>64||body.length>32768)fail();
 const h={};for(const n of allowed){const v=headers.get(n);if(v!==null)h[n]=v}
 const value={v:1,method,path:target(path),hash:digest(body),headers:h,ip,origin,at:now,nonce:randomBytes(24).toString('hex')};
 const payload=Buffer.from(JSON.stringify(value)).toString('base64url');return {payload,signature:createHmac('sha256',key(secret)).update(payload).digest('hex')};
}
// consumeNonce MUST be an atomic shared TTL claim. No in-memory production fallback.
export async function verifyEnvelope(proof,request,{secret,origin,consumeNonce,now=Date.now()}){
 if(!proof||typeof proof.payload!=='string'||proof.payload.length>16000||! /^[a-f0-9]{64}$/.test(proof.signature??''))fail();
 const mac=createHmac('sha256',key(secret)).update(proof.payload).digest();if(!timingSafeEqual(mac,Buffer.from(proof.signature,'hex')))fail();
 let v;try{v=JSON.parse(Buffer.from(proof.payload,'base64url').toString())}catch{fail()}
 if(v.v!==1||v.origin!==origin||v.method!==request.method||target(v.path)!==request.path||v.hash!==digest(request.body)||!Number.isSafeInteger(v.at)||Math.abs(now-v.at)>30000||! /^[a-f0-9]{48}$/.test(v.nonce)||typeof consumeNonce!=='function')fail();
 if(!await consumeNonce(v.nonce,60000))fail();return v;
}
export const privateHeaders=Object.freeze({'cache-control':'no-store, private','cdn-cache-control':'no-store','netlify-cdn-cache-control':'no-store','pragma':'no-cache','vary':'Cookie, Origin','x-content-type-options':'nosniff','referrer-policy':'no-referrer'});
// Netlify Functions v2 event Request + trusted platform context, never client X-Forwarded-For.
export function createGateway({origin,upstream,secret,fetchImpl=fetch}){
 const u=new URL(upstream);if(u.protocol!=='https:'||u.username||u.password||u.search||u.hash||u.pathname!=='/'||u.hostname==='localhost'||!u.hostname.includes('.'))fail();
 return async(request,context)=>{
 try{const input=new URL(request.url);if(input.origin!==origin||!['GET','POST','PUT','PATCH','DELETE'].includes(request.method))fail();
 if(request.headers.has('content-encoding'))fail();
 const p=target(input.pathname+input.search);if(Number(request.headers.get('content-length')??0)>32768)fail();
 const reader=request.body?.getReader(),parts=[];let size=0;if(reader)while(true){const r=await reader.read();if(r.done)break;size+=r.value.byteLength;if(size>32768){await reader.cancel();fail()}parts.push(Buffer.from(r.value))}
 const body=Buffer.concat(parts),proof=envelope({method:request.method,path:p,body,headers:request.headers,ip:context.ip,origin},secret);
 const headers=new Headers({'x-ikp-envelope':proof.payload,'x-ikp-signature':proof.signature});const ct=request.headers.get('content-type');if(ct)headers.set('content-type',ct);
 const response=await fetchImpl(new URL(p,u),{method:request.method,headers,body:['GET','HEAD'].includes(request.method)?undefined:body,redirect:'manual',signal:AbortSignal.timeout(10000)});
 if(response.status>=300&&response.status<400)fail();
 const resultHeaders=new Headers(privateHeaders);resultHeaders.set('content-type','application/json; charset=utf-8');
 for(const cookie of response.headers.getSetCookie()){if(/;\s*Domain=/i.test(cookie)||!cookie.startsWith('__Host-')||! /;\s*Secure(?:;|$)/i.test(cookie)||! /;\s*HttpOnly(?:;|$)/i.test(cookie)||! /;\s*Path=\/(?:;|$)/i.test(cookie)||! /;\s*SameSite=Strict(?:;|$)/i.test(cookie))fail();resultHeaders.append('set-cookie',cookie)}
 return new Response(response.body,{status:response.status,headers:resultHeaders});
 }catch{return new Response(JSON.stringify({error:'gateway_unavailable'}),{status:503,headers:{...privateHeaders,'content-type':'application/json'}})}
 }
}
