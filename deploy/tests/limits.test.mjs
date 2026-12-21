import test from "node:test";
import assert from "node:assert/strict";
import {active, activity, csv} from "../../crates/alpha-cli/src/admin/web/model.mjs";
import {clientLinks, limitSummary, limitView, fieldsFor} from "../../crates/alpha-cli/src/admin/web/limits.mjs";

const entry = {role:"entry",reserve:true,ok:true};
const client = {route:"primary",down_mbps:12,up_mbps:0,quota_mib:2,used_bytes:2*1048576,enabled:true,traffic:{last:8}};
test("routes are offered only on an entry and only when configured",()=>{
  assert.deepEqual(Object.keys(clientLinks({role:"server"})),[]);
  assert.equal(clientLinks(entry).reserve,"Резервный выход");
  assert.equal(clientLinks({...entry,reserve:false}).reserve,undefined);
  assert.match(limitView("client_path",client,entry),/value="primary" selected/);
  assert.throws(()=>fieldsFor("client_path",{route:"reserve"},{...entry,reserve:false}));
  assert.throws(()=>fieldsFor("client_path",{route:"toString"},entry));
  assert.equal(fieldsFor("client_path",{route:"local"},entry).route,"local");
});

test("a spent allowance cannot show the client as active",()=>{
  assert.equal(active(client,10),false);
  assert.equal(activity(client,10,true),"Лимит исчерпан");
  assert.equal(activity({...client,expired:true},10,true),"Срок истёк");
  assert.equal(activity({...client,quota_mib:0},10,true),"Сейчас");
  assert.equal(activity(client,10,false),"Нет данных");
  assert.match(limitSummary(client,entry),/100%/);
  assert.match(limitSummary(client,entry),/Основной каскад/);
  assert.doesNotMatch(limitSummary({...client,route:"<img>"},entry),/<img>/);
  assert.match(csv({at:10,clients:[client]}),/"primary";"2";"2097152";"12";"0"/);
});

test("changing the rate cannot reset a grant",()=>{
  assert.deepEqual(fieldsFor("rate",{up:"0",down:"10000",mib:"150"},entry),{up_mbps:0,down_mbps:10000});
  for (const down of ["-1","10001","0.1","1e2",""]) assert.throws(()=>fieldsFor("rate",{up:"1",down},entry));
  assert.deepEqual(fieldsFor("quota",{mib:"104857600"},entry),{mib:104857600});
  assert.deepEqual(fieldsFor("quota",{mib:"0"},entry),{mib:0});
  assert.throws(()=>fieldsFor("quota",{mib:"104857601"},entry));
  assert.match(limitView("quota",client,entry),/заменит/);
  assert.doesNotMatch(limitView("rate",client,entry),/name="mib"/);
});
