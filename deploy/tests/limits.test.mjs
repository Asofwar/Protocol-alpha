import test from "node:test";
import assert from "node:assert/strict";
import {active, activity, csv} from "../../crates/alpha-cli/src/admin/web/model.mjs";
import {clientsAtHop, clientPath, clientLinks, limitSummary, limitView, fieldsFor} from "../../crates/alpha-cli/src/admin/web/limits.mjs";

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

test("client follows the selected exit unless pinned, regardless of the other exit's status",()=>{
  const network = [{index:0,next:{reached:true}}, {index:1,next:null}];
  const live = {...entry,network,labels:{1:"Север",9:"Юг"},direct:1,
    exits:{active:"reserve",reserve_connected:true,reserve_ok:true,primary_ok:false}};
  const follow = clientPath({route:"default"},live);
  assert.equal(follow.exit,"reserve");
  assert.equal(follow.hop,9);
  assert.match(follow.summary,/Как у сервера.*Юг.*[Дд]оступен/);
  assert.match(follow.summary,/прямы.*вход/i);
  const pinned = clientPath({route:"primary"},live);
  assert.equal(pinned.hop,1);
  assert.match(pinned.summary,/Север.*[Нн]едоступен/);
  const local = clientPath({route:"local"},live);
  assert.equal(local.hop,0);
  assert.doesNotMatch(local.summary,/Юг|Север|[Нн]едоступен|прямы/i);
  assert.equal(clientPath({}, {...live,reserve:false,exits:null}).exit,"primary");
  assert.equal(clientPath({}, {role:"server"}),null);
});

test("incomplete or stale observations cannot promise a working client exit",()=>{
  const partial = {...entry,reserve:false,network:[{index:0,next:{reached:true}}]};
  assert.equal(clientPath({},partial).hop,null);
  assert.match(clientPath({},partial).summary,/Нет свежих данных/);
  assert.match(clientPath({}, {...partial,network:[{index:0,next:{reached:false}}]}).summary,/Нет связи/);
  const probe = {index:1,next:null,internet:{check6:true,ipv6:null}};
  const complete = {...partial,network:[...partial.network,probe],labels:{1:"<b>Узел</b>"}};
  const broken = clientPath({},complete);
  assert.match(broken.summary,/Недоступен/);
  assert.doesNotMatch(broken.summary,/<b>/);
  assert.match(broken.summary,/&lt;b&gt;/);
  assert.match(clientPath({}, {...complete,reserve:true}).summary,/Нет свежих данных/);
  assert.match(clientPath({},complete,false).summary,/Нет свежих данных/);
  assert.equal(clientPath({},complete,false).hop,null);
  assert.equal(clientPath({route:"reserve"},partial).exit,null);
  assert.equal(clientPath({route:"constructor"},entry).exit,null);
  assert.equal(clientPath(undefined,complete),null);
});

test("node scope tracks profile routes through a switch without dropping paused profiles",()=>{
  const clients = [
    {id:1,route:"local"}, {id:2,route:"primary",enabled:false}, {id:3,route:"reserve"},
    {id:4,route:"default"}, {id:5}, {id:6,route:"obsolete"}
  ];
  const state = {...entry,clients,network:[{index:0},{index:1},{index:2}],exits:{active:"reserve"}};
  const at = (index,live) => clientsAtHop(state,index,live).clients.map(c=>c.id);
  assert.deepEqual(at(0),[1,2,3,4,5,6]);
  assert.deepEqual(at(1),[2]);
  assert.deepEqual(at(9),[3,4,5]);
  state.exits.active = "primary";
  assert.deepEqual(at(9),[3]);
  assert.deepEqual(at(2),[2,4,5]);
  assert.deepEqual(at(2,false),[2]);
  assert.equal(clientsAtHop(state,2,false).unknown,3);
  state.exits = null;
  assert.deepEqual(at(9),[3]);
  assert.equal(clientsAtHop(state,9).unknown,3);
  state.reserve = false;
  assert.deepEqual(at(2),[2,4,5]);
  assert.equal(clientsAtHop(state,9),null);
  state.network.pop();
  assert.equal(clientsAtHop(state,2),null);
});

test("set and clear a router label independently of routes and grants",()=>{
  for (const platform of ["openwrt","routeros","keenetic","unknown"]) {
    const html = limitView("client_platform",{...client,platform},entry);
    assert.match(html,/data-action="client_platform"/);
    assert.match(html,/select [^>]*name="platform"/);
    assert.match(html,new RegExp('value="'+platform+'" selected'));
    assert.match(html,/id="daily-back"/);
    assert.doesNotMatch(html,/name="(?:route|mib|group|term)"/);
    assert.deepEqual(fieldsFor("client_platform",{platform,route:"local",mib:"0"},entry),{platform});
  }
  const html = limitView("client_platform",client,{role:"server"});
  assert.match(html,/value="unknown" selected/);
  assert.match(html,/0\.1\.5/);
  for (const platform of ["","linux","toString","Keenetic",undefined,null,["openwrt"]]) {
    assert.throws(()=>fieldsFor("client_platform",{platform},entry),/платформ/i);
  }
});
