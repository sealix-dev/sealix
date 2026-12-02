import { x25519, ed25519 } from "@noble/curves/ed25519";
import * as A from "../client/aci.js";
const te=new TextEncoder();let pass=0,fail=0;const ok=(c,m)=>{c?pass++:(fail++,console.log("FAIL",m))};
// AAD vector
ok(A.jcs({purpose:"aci.e2ee.request.v2",algo:"x25519-aes-256-gcm-hkdf-sha256",model:"demo-model",field:"messages.0.content",nonce:"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",ts:1750000000})==='{"algo":"x25519-aes-256-gcm-hkdf-sha256","field":"messages.0.content","model":"demo-model","nonce":"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f","purpose":"aci.e2ee.request.v2","ts":1750000000}',"aad vector");
ok(A.hex(x25519.getPublicKey(new Uint8Array(32).fill(3)))==="5dfedd3b6bd47f6fa28ee15d969d5bb0ea53774d488bdaf9df1c6e0124b3ef22","x25519 vector");
// seal round trip with own key
const priv=x25519.utils.randomPrivateKey(),pub=A.hex(x25519.getPublicKey(priv));const aad={a:1};
const blob=A.unhex(await A.sealField({x25519},pub,"hello secret",aad));
const sh=x25519.getSharedSecret(priv,blob.slice(0,32));const ikm=await crypto.subtle.importKey("raw",sh,"HKDF",false,["deriveKey"]);
const key=await crypto.subtle.deriveKey({name:"HKDF",hash:"SHA-256",salt:new Uint8Array(0),info:te.encode("aci.e2ee.v2.x25519")},ikm,{name:"AES-GCM",length:256},false,["decrypt"]);
const pt=new TextDecoder().decode(await crypto.subtle.decrypt({name:"AES-GCM",iv:blob.slice(32,44),additionalData:te.encode(A.jcs(aad))},key,blob.slice(44)));ok(pt==="hello secret","roundtrip");
let bad=false;try{await crypto.subtle.decrypt({name:"AES-GCM",iv:blob.slice(32,44),additionalData:te.encode('{"a":2}')},key,blob.slice(44))}catch{bad=true}ok(bad,"aad bound");
// live attestation
const att=await A.fetchAttestation();const ch=await A.checkAttestation(att);for(const c of ch){console.log(c.ok===null?"  ·":c.ok?"  ✓":"  ✗",c.label,"|",c.detail.slice(0,70));if(c.ok===false)fail++;else if(c.ok)pass++;}
// wrong nonce must fail freshness
const ch2=await A.checkAttestation({nonce:"00".repeat(32),report:att.report});ok(ch2.find(c=>c.id==="fresh").ok===false,"stale nonce rejected");
// seal live
const s=await A.sealMessage({x25519},att.report,"review my code");ok(s.sealed.length===(32+12+14+16)*2,"live seal length");
// receipt with local key
const sk=ed25519.utils.randomPrivateKey(),pk=A.hex(ed25519.getPublicKey(sk));
const rep={workload_keyset_digest:"sha256:abc",attestation:{workload_keyset:{receipt_signing_keys:[{key_id:"k1",algo:"ed25519",public_key:pk}]}}};
const rc={api_version:"aci/1",receipt_id:"rcpt-x",workload_keyset_digest:"sha256:abc",key_id:"k1",event_log:[{type:"request.received",body_hash:"sha256:"+A.hex(await A.sha256("REQ"))},{type:"upstream.verified",result:"verified",required:true,model_id:"m"},{type:"response.returned",body_hash:"sha256:"+A.hex(await A.sha256("RES"))}]};
rc.signature=A.hex(ed25519.sign(te.encode(A.jcs(rc)),sk));
let r=await A.checkReceipt({ed25519},rc,rep,"REQ","RES");ok(r.every(x=>x.ok),"receipt ok");
r=await A.checkReceipt({ed25519},{...rc,served_at:5},rep,"REQ","RES");ok(!r[2].ok,"tampered receipt rejected");
r=await A.checkReceipt({ed25519},rc,rep,"REQ2","RES");ok(!r[3].ok,"wrong request rejected");
console.log("pass",pass,"fail",fail);
