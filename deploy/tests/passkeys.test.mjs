import test from "node:test";
import assert from "node:assert/strict";
import {authenticate, register, supported} from "../../crates/alpha-cli/src/admin/web/passkeys.mjs";

const rp = "panel.example.test";
const ticket = "x".repeat(42) + "A";
const challenge = "A".repeat(43);
const id = "-_8";
const descriptor = {type:"public-key", id, transports:["internal","hybrid"]};
const creation = {ticket, publicKey:{
  rp:{id:rp, name:"Protocol Alpha"}, user:{id:"AQI", name:"admin", displayName:"Admin"},
  challenge, pubKeyCredParams:[{type:"public-key",alg:-7}],
  authenticatorSelection:{userVerification:"required"}, excludeCredentials:[descriptor]
}};
const assertion = {ticket, publicKey:{
  challenge, rpId:rp, userVerification:"required", allowCredentials:[descriptor]
}};

function platform(t, credentials, api=class {}) {
  const globals = {isSecureContext:true, location:new URL("https://"+rp),
    PublicKeyCredential:api, navigator:{credentials}};
  for (const [name, value] of Object.entries(globals)) {
    const old = Object.getOwnPropertyDescriptor(globalThis,name);
    Object.defineProperty(globalThis,name,{configurable:true,writable:true,value});
    t.after(() => {
      if (old) Object.defineProperty(globalThis,name,old);
      else delete globalThis[name];
    });
  }
}

test("only the HTTPS panel with both WebAuthn operations offers passkeys", t => {
  platform(t,{create(){},get(){}});
  assert.equal(supported(),true);
  globalThis.isSecureContext=false;
  assert.equal(supported(),false);
  globalThis.isSecureContext=true;
  globalThis.location=new URL("http://localhost:8787");
  assert.equal(supported(),false);
  // The panel has its own port when the tunnel takes 443.
  globalThis.location=new URL("https://"+rp+":8443");
  assert.equal(supported(),true);
  globalThis.location=new URL("https://"+rp);
  delete navigator.credentials.get;
  assert.equal(supported(),false);
});

test("legacy registration and sign-in preserve bytes and transport hints",async t => {
  const rawId = new Uint8Array([251,255]).buffer;
  const clientDataJSON = new Uint8Array([128,255,0]).buffer;
  const response = {type:"public-key",id,rawId};
  let reg,auth;
  platform(t,{
    create(options) {
      reg=options;
      return {...response,response:{clientDataJSON,attestationObject:new Uint8Array([1]).buffer,
        getTransports:()=>["internal","hybrid"]}};
    },
    get(options) {
      auth=options;
      return {...response,response:{clientDataJSON,authenticatorData:new Uint8Array([0,255]).buffer,
        signature:new Uint8Array([61,62,63]).subarray(1),userHandle:null}};
    }
  });
  const before=JSON.stringify([creation,assertion]);
  const {signal}=new AbortController();
  const first=await register(creation,signal);
  assert.equal(reg.signal,signal);
  assert.deepEqual(new Uint8Array(reg.publicKey.challenge),new Uint8Array(32));
  assert.deepEqual(new Uint8Array(reg.publicKey.user.id),new Uint8Array([1,2]));
  assert.deepEqual(new Uint8Array(reg.publicKey.excludeCredentials[0].id),new Uint8Array(rawId));
  assert.equal(first.ticket,ticket);
  assert.deepEqual(first.credential.response,{clientDataJSON:"gP8A",attestationObject:"AQ",
    transports:["internal","hybrid"]});
  const next=await authenticate(assertion);
  assert.deepEqual(new Uint8Array(auth.publicKey.allowCredentials[0].id),new Uint8Array(rawId));
  assert.deepEqual(auth.publicKey.allowCredentials[0].transports,descriptor.transports);
  assert.deepEqual(next.credential.response,{clientDataJSON:"gP8A",authenticatorData:"AP8",
    signature:"Pj8",userHandle:null});
  assert.equal(next.credential.rawId,id);
  assert.equal(next.credential.id,id);
  assert.equal(JSON.stringify([creation,assertion]),before);
});

test("native JSON methods are paired with the correct operation and omit unused fields",async t => {
  const calls=[];
  class Native {
    static parseCreationOptionsFromJSON(options) {calls.push(options);return "create";}
    static parseRequestOptionsFromJSON(options) {calls.push(options);return "get";}
    constructor(response){this.response=response;}
    toJSON() {
      return {id,rawId:id,type:"public-key",response:this.response,
        clientExtensionResults:{prf:{results:{first:"unneeded"}}}};
    }
  }
  platform(t,{
    create:({publicKey})=>{assert.equal(publicKey,"create");return new Native({
      clientDataJSON:"AQ",attestationObject:"Ag",publicKey:"unneeded"});},
    get:({publicKey})=>{assert.equal(publicKey,"get");return new Native({
      clientDataJSON:"AQ",signature:"Ag",authenticatorData:"Aw",userHandle:"BA"});}
  },Native);
  const created=await register(creation);
  const logged=await authenticate(assertion);
  assert.deepEqual(calls,[creation.publicKey,assertion.publicKey]);
  assert.equal(logged.credential.response.userHandle,"BA");
  assert.equal(created.credential.response.attestationObject,"Ag");
  assert.doesNotMatch(JSON.stringify([created,logged]),/unneeded/);
});

test("untrusted options cannot start a browser prompt",async t => {
  let calls=0;
  platform(t,{create(){calls++;},get(){calls++;}});
  for (const change of [{rpId:"example.test"},{challenge:"**"},{allowCredentials:[]},
    {userVerification:"preferred"}]) {
    await assert.rejects(authenticate({ticket,publicKey:{...assertion.publicKey,...change}}));
  }
  await assert.rejects(register({...creation,ticket:"wrong"}));
  await assert.rejects(register({ticket,publicKey:{...creation.publicKey,rp:{id:"other.test"}}}));
  assert.equal(calls,0);
});

test("cancelling never returns a late credential even when the platform ignores the signal",async t => {
  let calls=0,resolve;
  platform(t,{create(){calls++;},get(){calls++;return new Promise(done=>{resolve=done;});}});
  const controller=new AbortController();
  const pending=authenticate(assertion,controller.signal);
  controller.abort(Error("private detail"));
  await assert.rejects(pending,{name:"AbortError"});
  resolve(null);
  await assert.rejects(register(creation,controller.signal),{name:"AbortError"});
  assert.equal(calls,1);
});

test("platform errors cannot expose their original messages",async t => {
  const reject=name=>{throw new DOMException("private detail",name);};
  platform(t,{create:()=>reject("InvalidStateError"),get:()=>reject("NotAllowedError")});
  for (const f of [register(creation),authenticate(assertion)]) {
    await assert.rejects(f,e=>!e.message.includes("private detail"));
  }
});
