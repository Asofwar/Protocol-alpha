import test from "node:test";
import assert from "node:assert/strict";
import {deviceFlow, keysView, keyForm, keyRequest} from "../../crates/alpha-cli/src/admin/web/keys.mjs";

const item = {id:"a".repeat(43),name:"<Личный> & рабочий",created:1766550000};
const list = {entries:[item],totp:true};

test("list separates public key handles and labels, permits revocation without credentials API", () => {
  const rows = keysView(list,false);
  assert.match(rows,/&lt;Личный&gt; &amp; рабочий/);
  assert.doesNotMatch(rows,/<Личный>|add-passkey/);
  assert.match(rows,/data-unlink="a{43}"/);
  assert.match(rows,/WebAuthn/);
  assert.match(keysView({entries:[]},true),/add-passkey/);
  assert.doesNotMatch(keysView({entries:Array(8).fill(item)},true),/add-passkey/);
});

test("add and remove require administrator confirmation and the configured factor", () => {
  const [,remove] = keyForm(list,item.id);
  assert.match(remove,/data-passkey="remove"/);
  assert.match(remove,/factor-key/);
  assert.match(remove,/factor-code/);
  assert.doesNotMatch(remove,/<Личный>|device-name/);
  const [,add] = keyForm({...list,totp:false});
  assert.match(add,/device-name/);
  assert.match(add,/factor-key/);
  assert.doesNotMatch(add,/factor-code/);
  assert.throws(()=>keyForm(list,"missing"));
});

test("registration accepts a short name and never sends an unrelated handle", () => {
  const add = {op:"add",key:" alpha ",name:" Рабочий 2.0-А_Б ",id:item.id};
  assert.deepEqual(keyRequest(add),{op:"add",key:"alpha",name:"Рабочий 2.0-А_Б"});
  for (const name of ["", "  ", "т".repeat(49), "a/b", "\u200fа"]) {
    assert.throws(()=>keyRequest({...add,name}));
  }
  const remove = {...add,op:"remove",code:"012345"};
  assert.deepEqual(keyRequest(remove),{op:"remove",key:"alpha",code:"012345",id:item.id});
  for (const invalid of [{op:"login"},{id:"0"},{id:undefined},{key:" "},{code:""},{code:"1234ab"}]) {
    assert.throws(()=>keyRequest({...remove,...invalid}));
  }
});

test("device login sends the one-time code only alongside the signed response", async () => {
  const calls = [];
  const send = async (url,body) => { calls.push([url,body]); return {ticket:"challenge"}; };
  const prompt = async options => ({ticket:options.ticket,credential:{id:"device"}});
  const {signal} = new AbortController();
  await deviceFlow(send,prompt,signal,undefined,"012345");
  assert.deepEqual(calls,[["/passkeys",{op:"login"}],
    ["/passkeys/signin",{ticket:"challenge",credential:{id:"device"},code:"012345"}]]);
  await assert.rejects(()=>deviceFlow(send,prompt,signal,undefined,"123"));
  assert.equal(calls.length,2);
});

test("registration does not pass administrator credentials to the device or submit them twice", async () => {
  const calls = [];
  const command = {op:"add",key:"alpha",code:"666666",name:"Браузер"};
  const send = async (url,body) => { calls.push([url,body]);return {ticket:"challenge"}; };
  const prompt = async options => {
    assert.deepEqual(options,{ticket:"challenge"});
    return {ticket:options.ticket,credential:{}};
  };
  await deviceFlow(send,prompt,new AbortController().signal,command);
  assert.deepEqual(calls,[["/passkeys",command],["/passkeys/finish",{ticket:"challenge",credential:{}}]]);
});

test("dismissal before or during a prompt and expired sessions never finish the ceremony", async () => {
  for (const when of ["before","fetch","prompt","expired"]) {
    const calls = [];
    const c = new AbortController();
    if (when === "before") c.abort();
    const send = async url => { calls.push(url); if(when === "fetch") c.abort(); return when === "expired" ? null : {}; };
    const prompt = async () => { calls.push("prompt"); c.abort(); return {}; };
    assert.equal(await deviceFlow(send,prompt,c.signal),null);
    assert.deepEqual(calls,when === "before" ? [] : when === "prompt" ? ["/passkeys","prompt"] : ["/passkeys"]);
  }
});
