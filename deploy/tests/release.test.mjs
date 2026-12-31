import test from "node:test";
import assert from "node:assert/strict";
import {releaseView, hopDetails} from "../../crates/alpha-cli/src/admin/web/topology.mjs";

const release = {version:"0.1.6",revision:"a".repeat(40),rollback:"copy",previous:"b".repeat(40)};
const show = (data,live = true) => releaseView(data,JSON.stringify,live);

test("the local release distinguishes the running agent, installed revision and previous copy", () => {
  const text = show(release);
  assert.match(text,/0\.1\.6.*?aaaaaaaaaaaa.*?bbbbbbbbbbbb/s);
  assert.match(text,/совместимост/i);
  assert.doesNotMatch(text,/готов|a{13}|b{13}/i);
  assert.equal(show(undefined),"");
  assert.match(show({...release,rollback:"pending"}),/не завершено/);
  assert.match(show({...release,rollback:"none"}),/Нет копии/);
  for (const state of ["pending","none","unknown","other","__proto__"])
    assert.doesNotMatch(show({...release,rollback:state}),/bbbb/);
});

test("a stale or incomplete response cannot offer a rollback", () => {
  const stale = show(release,false);
  assert.match(stale,/Нет свежих/);
  assert.doesNotMatch(stale,/0\.1\.6|aaaa|bbbb/);
  for (const previous of [undefined,"invalid","<script>","42".repeat(21)]) {
    const html = show({...release,revision:"<a>",previous});
    assert.match(html,/Нет данных/);
    assert.doesNotMatch(html,/<a>|<script>|совместимост|готов/i);
  }
});

test("the server build only belongs to the first node", () => {
  const state = {at:100,release,network:[{at:99,index:0,next:{reached:true}},{at:98,index:1,next:null}],
    clients:[],reserve:true,exits:{at:98}};
  const details = index => hopDetails(state,index,JSON.stringify)[1];
  assert.match(details(0),/0\.1\.6/);
  for (const index of [1,9]) assert.doesNotMatch(details(index),/0\.1\.6|aaaa|bbbb/);
});
