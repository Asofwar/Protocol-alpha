import test from "node:test";
import assert from "node:assert/strict";
import {releaseView, hopDetails, releaseTarget, preparedUpdate, sameUpdate, updateProgress} from "../../crates/alpha-cli/src/admin/web/topology.mjs";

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

const managed = {
  at:200, endpoint:"192.0.2.1:2443", next:"[2001:db8::1]:2443", clients:[],
  network:[
    {index:0,at:199,next:{reached:true,tcp:true},alpha:[{name:"pa-down",generation:2}]},
    {index:1,managed:true,at:197,next:{reached:true,tcp:false},alpha:[{name:"pa-down",generation:7}]},
    {index:2,managed:true,at:193,next:null,resources:{uptime:500}}
  ]
};

test("only an unbroken delegated path has a release action", () => {
  const show = (view,index,live = true) => hopDetails(view,index,JSON.stringify,[],live)[1];
  for (const index of [1,2]) assert.match(show(managed,index),/id="inspect-release"/);
  for (const index of [0,9])
    assert.doesNotMatch(show({...managed,reserve:true},index),/id="inspect-release"/);
  assert.doesNotMatch(show(managed,1,false),/id="inspect-release"/);
  for (const index of [-1,0,3,9,1.5]) assert.equal(releaseTarget(managed,index),null);
  for (const off of [1,2]) {
    const view = structuredClone(managed);
    view.network[off].managed = false;
    assert.equal(releaseTarget(view,2),null);
    assert.doesNotMatch(show(view,2),/id="inspect-release"/);
  }
});

test("a remote release is scoped to the current connection, node and report generation", () => {
  const valid = releaseTarget(managed,2);
  assert.ok(valid(managed));
  const now = structuredClone(managed);
  now.at++;
  now.network[1].at++;
  now.network[1].next.rx_bps = 1234;
  assert.ok(valid(now));
  for (const change of [
    s => {s.next = "192.0.2.9:2443";}, s => {s.endpoint = "192.0.2.8:2443";},
    s => {s.network.pop();}, s => {s.network[0].next.reached = false;},
    s => {s.network[1].managed = false;}, s => {s.network[1].at--;},
    s => {s.network[0].next.tcp = false;}, s => {s.network[1].alpha[0].generation++;},
    s => {s.network[2].resources.uptime = 3;}, s => {s.network[2].index = 8;}
  ]) {
    const other = structuredClone(managed);
    change(other);
    assert.equal(valid(other),false);
  }
  assert.equal(valid(null),false);
  const near = releaseTarget(managed,1);
  now.network.pop();
  now.network[1].next = null;
  assert.ok(near(now));
});

test("only a package prepared on this server for this active revision is eligible", () => {
  const version = release.revision;
  const prepared = {base:version,target:"c".repeat(40),id:"d".repeat(64)};
  const state = {endpoint:"host",release,prepared};
  const item = preparedUpdate(state,true);
  assert.deepEqual(item,{endpoint:"host",...prepared});
  for (const invalid of [null,{}, {...state,release:null}, {...state,endpoint:""},
    {...state,release:{...release,rollback:"pending"}}, {...state,prepared:null}])
    assert.equal(preparedUpdate(invalid,true),null);
  assert.equal(preparedUpdate(state,false),null);
  for (const patch of [{base:prepared.target},{target:version},{target:""},
    {id:"D".repeat(64)},{id:prepared.id.slice(1)},{target:"<img>"},{base:null},{id:[prepared.id]}])
    assert.equal(preparedUpdate({...state,prepared:{...prepared,...patch}},true),null);
  assert.equal(sameUpdate(item,{...state,clients:[1,2]},true),true);
  assert.equal(sameUpdate(item,state,false),false);
  assert.equal(sameUpdate(item,{...state,endpoint:"other"},true),false);
  for (const patch of [{id:"f".repeat(64)},{target:"e".repeat(40)}])
    assert.equal(sameUpdate(item,{...state,prepared:{...prepared,...patch}},true),false);
});

test("a queued update and a lost answer never count as a completed installation", () => {
  const item = {endpoint:"host",base:release.revision,target:"e".repeat(40),id:"d".repeat(64)};
  const state = {endpoint:"host",release};
  assert.match(updateProgress(item,state,true),/подтвердить/i);
  assert.match(updateProgress({...item,queued:true},state,true),/принят/i);
  assert.match(updateProgress(item,{...state,release:{...release,revision:item.target,rollback:"pending"}},true),/заверш/i);
  const installed = {...state,release:{...release,revision:item.target,previous:item.base}};
  assert.match(updateProgress(item,installed,true),/установлена/i);
  assert.doesNotMatch(updateProgress(item,installed,false),/установлена/i);
  assert.doesNotMatch(updateProgress(item,{...state,release:{...release,revision:item.target}},true),/установлена/i);
  assert.equal(updateProgress(item,{...installed,endpoint:"other"},true),"");
  assert.equal(updateProgress(null,state,true),"");
});
