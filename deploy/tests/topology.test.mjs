import test from "node:test";
import assert from "node:assert/strict";
import {speedTarget, speedView, exitRows, pathChange, selectAllowed, canSwitch, switchResult, bits, commandFor, pendingLink, checkRoute, routeMap, exits, hopDetails, changes} from "../../crates/alpha-cli/src/admin/web/topology.mjs";

const node = {index:0, at:99, next:{tcp:true,reached:true,rtt_us:2300,attempts:10,missed:1,tx_bps:1200000,rx_bps:null}};
const exit = {index:1,at:93,next:null,internet:{check6:true,ipv6:"2001:db8::80",at:87}};
const state = {at:100,network:[node,exit],endpoint:"[2001:db8::1]:53",pool:"10.24.0.0/24",direct:123};

test("separate report, link, and egress failures", () => {
  assert.equal(checkRoute(state),"");
  assert.match(checkRoute({network:[]}),/Нет свежего/);
  assert.match(checkRoute({network:[node]}),/не передаёт/);
  assert.match(checkRoute({network:[{...node,next:{reached:false}}]}),/1 и 2/);
  assert.match(checkRoute({network:[node,{...exit,internet:{check6:true}}]}),/IPv6/);
  assert.equal(checkRoute({network:[{index:0}]}),"");
  assert.doesNotMatch(exits({...state,network:[node]},JSON.stringify),/2001:db8/);
});

test("a diagram and details reflect actual addresses, units, loss and split routes", () => {
  const diagram = routeMap(state);
  for (const content of ["TCP","Прямой выход","2,3","Мбит/с","2. Выход"]) assert.ok(diagram.includes(content));
  assert.match(hopDetails(state,0,JSON.stringify)[1],/10.%.+1 из 10/);
  assert.equal(hopDetails(state,2,JSON.stringify),null);
  assert.match(exits(state,JSON.stringify),/2001:db8::80/);
  assert.equal(bits(null),"—");
  assert.equal(bits(1000),"1\u00a0Кбит/с");
  assert.equal(bits(0),"0\u00a0бит/с");
  assert.doesNotMatch(routeMap({...state,pool:"<img>",endpoint:"<b>unsafe</b>"}),/<img>|<b>unsafe/);
  assert.equal(hopDetails({},1,JSON.stringify),null);
  assert.doesNotMatch(routeMap({...state,domain:"<b>test</b>"}),/<b>test/);
});

test("a sustained fault or recovery emits once", () => {
  const emit = changes();
  assert.deepEqual(["","down","","down","down","down","lost","lost","","",""].map(emit),
    ["","","","","down","","","lost","","Связь восстановлена",""]);
});

test("a code belongs to the pending leg and the command contains only checked words", () => {
  const waiting = {...state, network:[node,{index:1,available:true,next:{reached:false}}]};
  assert.equal(pendingLink(state),null);
  assert.equal(pendingLink(waiting),1);
  assert.equal(pendingLink({network:[{index:8,available:true,next:{reached:false}}]}),null);
  assert.match(commandFor(waiting,"relay","[2001:db8::1]:8443","udp"),/--role relay .*--next '\[2001:db8::1\]:8443' --link udp$/);
  assert.match(commandFor({...waiting,domain:"admin.example.org"},"exit"),/--join admin.example.org --managed yes$/);
  assert.match(commandFor({...waiting,domain:"admin.example.org:8443"},"exit"),/--join admin.example.org:8443 --managed yes$/);
  assert.equal(commandFor({...waiting,domain:"admin.host && ls"},"exit"),"");
  assert.equal(commandFor({...waiting,domain:"admin.host:8443 && ls"},"exit"),"");
  for (const addr of ["","999.2.1.2:8443","1.2.3.4:80","1.2.3.4:65536","[::1]:8443; id","1.1.1.1:8443'"]) {
    assert.equal(commandFor(waiting,"relay",addr),"");
  }
});
test("transport control requires consent along the entire path", () => {
  const middle = {...node,index:1,managed:true};
  const route = {...state,network:[node,middle,{...exit,index:2,managed:true}]};
  assert.equal(canSwitch(state,0),false);
  assert.equal(canSwitch(route,0),true);
  assert.equal(canSwitch(route,1),true);
  assert.equal(canSwitch(route,2),false);
  assert.equal(canSwitch(route,-1),false);
  assert.match(hopDetails(route,1,JSON.stringify)[1],/Перейти на UDP/);
  assert.doesNotMatch(hopDetails(state,0,JSON.stringify)[1],/Перейти/);
  const job = {hop:1,tcp:false,until:500};
  assert.equal(switchResult(route,job,400).done,false);
  assert.match(switchResult(route,job,500).message,/не подтверждён/);
  middle.next = {...node.next,tcp:false,reached:false};
  assert.equal(switchResult(route,job,450).done,false);
  middle.next.reached = true;
  assert.match(switchResult(route,job,470).message,/работает по UDP/);
  middle.managed = false;
  assert.equal(canSwitch(route,1),false);
});
test("backup enrollment has a separate target and no relay role", () => {
  const entry = {...state,reserve:true,reserve_available:true};
  assert.equal(pendingLink(entry,true),9);
  assert.equal(pendingLink(entry,false),null);
  assert.equal(commandFor(entry,"relay","[2001:db8::1]:9443","https",true),"");
  assert.match(commandFor(entry,"exit","","https",true),/--role exit --join 127.0.0.1:8787$/);
  assert.equal(commandFor(state,"exit","","https",true),"");
});

test("show the selected egress, notify on transition and deny unusable choices", () => {
  const e = {mode:"auto",active:"reserve",primary_ok:false,reserve_connected:true,reserve_ok:true,
    reserve_exit:{check6:true,ipv6:"2001:db8::4",at:88}};
  const current = {...state,reserve:true,exits:e};
  assert.equal(selectAllowed(current,"auto"),false);
  assert.equal(selectAllowed(current,"primary"),false);
  assert.equal(selectAllowed(current,"reserve"),true);
  assert.equal(selectAllowed(current,"other"),false);
  assert.deepEqual(exitRows(current)[1],["Резерв","Используется",true]);
  assert.equal(pathChange(null,e),"");
  assert.equal(pathChange(e,e),"");
  assert.match(pathChange({active:"primary"},e),/резерв/);
  assert.match(pathChange(e,{active:"primary"}),/основной/);
  assert.match(exits(current,JSON.stringify),/2001:db8::4/);
  assert.doesNotMatch(exits(current,JSON.stringify),/2001:db8::80|Узел 10/);
  assert.doesNotMatch(exits({...current,exits:null},JSON.stringify),/2001:db8/);
  assert.match(routeMap(current),/Резервный выход · выбран/);
  assert.match(checkRoute({...current,exits:{...e,reserve_ok:false}}),/недоступен/);
});
test("local node names, resource samples and the separate backup card", () => {
  const view = {...state,labels:["Вход <b>","Стокгольм"],reserve:true,exits:{at:100,reserve_ok:true},
    network:[node,{...exit,resources:{cpu:0,memory:33,uptime:93660}}]};
  view.labels[9] = "<img>";
  assert.match(routeMap(view),/2. Стокгольм/);
  assert.doesNotMatch(routeMap(view),/<img>|Вход <b>/);
  const [title,card] = hopDetails(view,1,JSON.stringify);
  assert.equal(title,"2. Стокгольм");
  assert.match(card,/1 дн. 2 ч 1 мин/);
  assert.match(card,/Процессор","0 %/);
  assert.match(card,/Занято памяти","33 %/);
  assert.match(hopDetails(view,9,JSON.stringify)[1],/Изменить название/);
  assert.equal(hopDetails(state,9,JSON.stringify),null);
});
test("measure only connected legs reachable via authorized relays", () => {
  assert.equal(speedTarget(state,0).transport,"TCP");
  assert.equal(speedTarget(state,0).allow,true);
  assert.ok(hopDetails(state,0,JSON.stringify)[1].includes("Измерить скорость"));
  for (const n of [1,-1,8,9,null]) assert.equal(speedTarget(state,n),null);
  const relay = {...node,index:1,next:{tcp:false,reached:true}};
  const series = {...state,network:[node,relay,{...exit,index:2,managed:true}]};
  assert.equal(speedTarget(series,1),null);
  relay.managed = true;
  assert.equal(speedTarget(series,1).transport,"UDP");
  assert.equal(speedTarget(series,1).allow,false);
  relay.next.reached = false;
  assert.equal(speedTarget(series,1),null);
  assert.equal(speedTarget({...state,reserve:true},9),null);
  assert.equal(speedTarget({...state,reserve:true,exits:{reserve_connected:true}},9).hop,9);
});

test("confirmed goodput uses bits per second and rejects stale or incomplete samples", () => {
  const target = speedTarget({...state,labels:["<entry>","Выход"]},0);
  const data = {hop:0,up:{bytes:1048576,us:1000000},down:{bytes:2097152,us:1000000}};
  const html = speedView(data,target);
  assert.match(html,/8,39\sМбит\/с/);
  assert.match(html,/16,78\sМбит\/с/);
  assert.match(html,/&lt;entry&gt;/);
  for (const bad of [null, {...data,hop:1}, {...data,down:null},
      {...data,up:{bytes:65536,us:0}},{...data,up:{bytes:1,us:1}},
      {...data,down:{bytes:128*1024**2,us:20000}}]) {
    assert.equal(speedView(bad,target),null);
  }
});
