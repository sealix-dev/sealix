import http from "node:http";
import { x25519, ed25519 } from "@noble/curves/ed25519";
import { secp256k1 } from "@noble/curves/secp256k1";
import { keccak_256 } from "@noble/hashes/sha3";
import * as A from "../client/aci.js";
import W, { signInMessage } from "../gateway/src/worker.js";
const te=new TextEncoder();let pass=0,fail=0;const ok=(c,m)=>{c?pass++:(fail++,console.log("FAIL",m))};
// ---- mock enclave ----
const encPriv=x25519.utils.randomPrivateKey(),encPub=A.hex(x25519.getPublicKey(encPriv));
const sigPriv=ed25519.utils.randomPrivateKey(),sigPub=A.hex(ed25519.getPublicKey(sigPriv));
const keyset={not_after:Math.floor(Date.now()/1000)+86400,receipt_signing_keys:[{key_id:"rk",algo:"ed25519",public_key:sigPub}],e2ee_public_keys:[{key_id:"ek",algo:"x25519-aes-256-gcm-hkdf-sha256",public_key:encPub}],tls_public_keys:[],subject:null};
const report={workload_keyset_digest:"sha256:"+A.hex(await A.sha256(A.jcs(keyset))),attestation:{workload_keyset:keyset}};
const receipts={};let seenAuth=null;
const srv=http.createServer(async(req,res)=>{let b="";for await(const c of req)b+=c;seenAuth=req.headers.authorization;
 if(req.url.startsWith("/aci/receipts/")){const r=receipts[req.url.split("/").pop()];res.writeHead(r?200:404,{"content-type":"application/json"});return res.end(JSON.stringify(r||{}));}
 const body=JSON.parse(b),h=req.headers,nonce=h["x-e2ee-nonce"],ts=Number(h["x-e2ee-timestamp"]);
 const plain=JSON.parse(b);for(let i=0;i<body.messages.length;i++){plain.messages[i].content=await A.openField({x25519},encPriv,body.messages[i].content,{purpose:"aci.e2ee.request.v2",algo:"x25519-aes-256-gcm-hkdf-sha256",model:body.model,field:`messages.${i}.content`,nonce,ts});}
 const answer="I read: "+plain.messages[plain.messages.length-1].content.slice(0,40);
 const id="chat-1";const sealed=await A.sealField({x25519},h["x-client-pub-key"],answer,{purpose:"aci.e2ee.response.v2",algo:"x25519-aes-256-gcm-hkdf-sha256",model:body.model,id,field:"choices.0.message.content",nonce,ts});
 const resText=JSON.stringify({id,object:"chat.completion",choices:[{index:0,message:{role:"assistant",content:sealed}}]});
 const rc={api_version:"aci/1",receipt_id:"rcpt-1",workload_keyset_digest:report.workload_keyset_digest,model:body.model,event_log:[{type:"request.received",body_hash:"sha256:"+A.hex(await A.sha256(JSON.stringify(plain)))},{type:"upstream.verified",result:"verified",required:true,model_id:body.model},{type:"response.returned",body_hash:"sha256:"+A.hex(await A.sha256(resText))}],key_id:"rk"};
 rc.signature=A.hex(ed25519.sign(te.encode(A.jcs(rc)),sigPriv));receipts["rcpt-1"]=rc;
 res.writeHead(200,{"content-type":"application/json","x-receipt-id":"rcpt-1","x-e2ee-applied":"true"});res.end(resText);});
await new Promise(r=>srv.listen(8977,r));
// ---- KV + env ----
const store=new Map();const KV={delete:async(k)=>store.delete(k),get:async(k,t)=>{const v=store.get(k);return v==null?null:t==="json"?JSON.parse(v.v):v.v},put:async(k,v,o={})=>store.set(k,{v,m:o.metadata}),list:async({prefix})=>({keys:[...store].filter(([k])=>k.startsWith(prefix)).map(([name,v])=>({name,metadata:v.m}))})};
const env={RUNS:KV,PHALA_KEY:"test-key",UPSTREAM:"http://127.0.0.1:8977",DAILY_RUNS:"2"};
const call=(path,init={})=>W.fetch(new Request("https://gw.test"+path,init),env);
// ---- sign in ----
const wk=secp256k1.utils.randomPrivateKey();const wpub=secp256k1.getPublicKey(wk,false);const wallet="0x"+A.hex(keccak_256(wpub.slice(1)).slice(12));
const msg=await (await call(`/v1/auth/message?wallet=${wallet}&origin=https://site.test`)).json();
const personal=(m)=>{const b=te.encode(m);return keccak_256(new Uint8Array([...te.encode("\x19Ethereum Signed Message:\n"+b.length),...b]))};
const sg=secp256k1.sign(personal(msg.message),wk);const sigHex=A.hex(sg.toCompactRawBytes())+(27+sg.recovery).toString(16);
let r=await call("/v1/auth",{method:"POST",body:JSON.stringify({wallet,issued:msg.issued,signature:sigHex,origin:"https://site.test"})});const auth=await r.json();ok(auth.token&&auth.wallet===wallet,"sign in "+JSON.stringify(auth));
r=await call("/v1/auth",{method:"POST",body:JSON.stringify({wallet,issued:msg.issued,signature:sigHex,origin:"https://evil.test"})});ok(r.status===401,"other origin rejected "+r.status);
const H={authorization:"Bearer "+auth.token};
ok((await call("/v1/runs")).status===401,"needs session");
// plaintext refused
r=await call("/v1/run",{method:"POST",headers:H,body:JSON.stringify({model:"z-ai/glm-5.3",messages:[{role:"user",content:"hi"}],max_tokens:10})});ok(r.status===400,"plaintext refused");
// ---- sealed run ----
const myPriv=x25519.utils.randomPrivateKey(),myPub=x25519.getPublicKey(myPriv);
const run=await A.buildRun({x25519},report,myPub,{model:"z-ai/glm-5.3",messages:[{role:"system",content:"You are a sealed agent."},{role:"user",content:"Audit vault.sol withdraw path"}],max_tokens:500});
ok(!run.wire.includes("vault.sol"),"wire has no plaintext");
r=await call("/v1/run",{method:"POST",headers:{...H,...run.headers},body:run.wire});const resText=await r.text();ok(r.status===200,"run ok "+resText.slice(0,100));ok(seenAuth==="Bearer test-key","api key added upstream");
const ans=await A.openAnswer({x25519},myPriv,resText,run.ctx);ok(ans.content==="I read: Audit vault.sol withdraw path","answer opened: "+ans.content);
const runId=r.headers.get("x-run-id");ok(r.headers.get("x-runs-left")==="1","runs left");
const list=await (await call("/v1/runs",{headers:H})).json();ok(list.runs.length===1&&list.runs[0].receipt_id==="rcpt-1","list");
const rec=await (await call("/v1/runs/"+runId,{headers:H})).json();ok(rec.response===resText,"stored response is the exact wire bytes");
const again=await A.openAnswer({x25519},myPriv,rec.response,{algo:"x25519-aes-256-gcm-hkdf-sha256",model:rec.model,nonce:rec.ctx.nonce,ts:rec.ctx.ts});ok(again.content===ans.content,"reopen from history");
const rc=await (await call(`/v1/runs/${runId}/receipt`,{headers:H})).json();
const checks=await A.checkReceipt({ed25519},rc,report,run.plainBody,resText);ok(checks.every(c=>c.ok),"receipt checks "+JSON.stringify(checks.filter(c=>!c.ok)));
// limit
const b2=await A.buildRun({x25519},report,myPub,{model:"z-ai/glm-5.3",messages:[{role:"user",content:"2"}],max_tokens:50});
await call("/v1/run",{method:"POST",headers:{...H,...b2.headers},body:b2.wire});
const b3=await A.buildRun({x25519},report,myPub,{model:"z-ai/glm-5.3",messages:[{role:"user",content:"3"}],max_tokens:50});
r=await call("/v1/run",{method:"POST",headers:{...H,...b3.headers},body:b3.wire});ok(r.status===429,"daily limit "+r.status);
// other wallet can't read run
// api keys
const store2=store;KV.delete=async(k)=>store2.delete(k);
let kr=await (await call("/v1/keys",{method:"POST",headers:H,body:JSON.stringify({name:"ci bot"})})).json();ok(/^slx_[0-9a-f]{48}$/.test(kr.key),"key created");
const KH={authorization:"Bearer "+kr.key};const me=await (await call("/v1/me",{headers:KH})).json();ok(me.wallet===wallet,"key acts as wallet");
ok((await call("/v1/keys",{method:"POST",headers:KH,body:"{}"})).status===403,"key cannot mint keys");
const kl=await (await call("/v1/keys",{headers:H})).json();ok(kl.keys.length===1&&kl.keys[0].name==="ci bot"&&!JSON.stringify(kl).includes(kr.key),"list hides key");
ok((await call("/v1/keys/"+kr.id,{method:"DELETE",headers:H})).status===200,"delete key");ok((await call("/v1/me",{headers:KH})).status===401,"deleted key refused");
console.log("pass",pass,"fail",fail);srv.close();
