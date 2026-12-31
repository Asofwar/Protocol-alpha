import test from "node:test";
import assert from "node:assert/strict";
import {speedTarget, speedCommand, speedView, speedHistory, exitRows, pathChange, selectAllowed, canSwitch, switchResult, bits, commandFor,
  pendingLink, checkRoute, routeMap, exits, hopDetails, changes, sampleLinks, linkReadings, slowLinks, matchExit, exitComparison} from "../../crates/alpha-cli/src/admin/web/topology.mjs";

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
  assert.match(hopDetails(state,1,JSON.stringify)[1],/Профили на маршруте/);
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
  assert.match(card,/CPU узла.*?<strong>0\s%<\/strong>/s);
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

test("the chain test names only the length of the complete primary route", () => {
  const entry = {...state,ok:true,role:"entry",next:"peer",labels:["<in>","Middle","Exit"]};
  const single = speedTarget(entry,"chain");
  assert.equal(single.hops,1);
  assert.equal(single.allow,true);
  assert.deepEqual(speedCommand(single),{action:"speedtest_chain",hops:1});
  assert.deepEqual(speedCommand(speedTarget(state,0)),{action:"speedtest",hop:0});
  const relay = {...node,index:1,managed:true,next:{reached:true,tcp:false}};
  const end = {...exit,index:2,managed:true};
  const full = {...entry,network:[node,relay,end],reserve:true,exits:{active:"reserve"}};
  const target = speedTarget(full,"chain");
  assert.equal(target.hops,2);
  assert.equal(target.allow,false);
  assert.equal(target.transport,"TCP → UDP");
  assert.deepEqual(speedCommand(target),{action:"speedtest_chain",hops:2});
  const sample = {bytes:67108864,us:2000000};
  const report = {hops:2,up:sample,down:sample};
  const html = speedView(report,target);
  assert.match(html,/&lt;in&gt;.*Exit/);
  assert.match(html,/К выходу.*268,44\sМбит\/с.*64 МиБ.*2 с/s);
  assert.doesNotMatch(html,/К соседу|<in>/);
  for (const bad of [null,{...report,hops:1},{...report,hop:0},{hop:1,up:sample,down:sample}])
    assert.equal(speedView(bad,target),null);
  assert.equal(speedView(report,speedTarget(state,0)),null);
  const long = Array.from({length:8},(_,index) => ({...relay,index}));
  assert.equal(speedTarget({...entry,network:[...long,{...exit,index:8}]},"chain").hops,8);
  for (const invalid of [
    {ok:false},{role:"relay"},{next:null},{network:[node]},{network:[node,relay]},
    {network:[node,exit,end]},{network:[node,{...relay,managed:false},end]},
    {network:[node,{...relay,next:{reached:false,tcp:true}},end]},
    {network:[node,{...relay,index:0},end]},{network:[node,{...exit,next:undefined}]},
    {network:[node,{...exit,at:54}]},{network:[node,{...exit,at:106}]},
    {network:[...long,{...relay,index:8},{...exit,index:9}]}
  ]) assert.equal(speedTarget({...entry,...invalid},"chain"),null);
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

const measured = {...state,role:"entry",ok:true,next:"peer",reserve:true,
  exits:{active:"reserve",reserve_connected:true},labels:["<in>","Выход"]};
const transfer = {up:{bytes:1048576,us:1000000},down:{bytes:2097152,us:1000000}};
const measuredAt = new Date(2026,11,31,18,3,2).getTime();

test("manual measurements retain both directions, time, names and distinct test paths", () => {
  const history = speedHistory();
  assert.equal(history(measured,measuredAt),"");
  history(measured,measuredAt,speedTarget(measured,"chain"),{hops:1,...transfer});
  history(measured,measuredAt+60000,speedTarget(measured,0),{hop:0,...transfer});
  const html = history(measured,measuredAt+120000,speedTarget(measured,9),{hop:9,...transfer});
  assert.match(html,/Резерв.*18:05:02.*Участок.*18:04:02.*Каскад.*18:03:02/s);
  assert.match(html,/&lt;in&gt;.*Выход.*TCP.*8,39.*16,78/s);
  assert.doesNotMatch(html,/<in>|Узел 10|%|\[2001:db8/);
  const udp = {...measured,network:[{...node,next:{...node.next,tcp:false}},exit]};
  const changed = history(udp,measuredAt+180000,speedTarget(udp,0),{hop:0,...transfer});
  assert.match(changed,/UDP.*TCP/s);
  assert.doesNotMatch(changed,/%/);
});

test("a failed, unknown or late measurement never displaces a confirmed result", () => {
  const history = speedHistory(), target = speedTarget(measured,0);
  const valid = {hop:0,...transfer};
  const first = history(measured,measuredAt,target,valid);
  for (const bad of [null,{error:"speedtest"},{...valid,status:"unknown"},{...valid,down:null},
      {...valid,hop:1},{...valid,hops:1}])
    assert.equal(history(measured,measuredAt+1000,target,bad),first);
  for (const changed of [{...measured,network:[]},{...measured,next:"other"},
      {...measured,network:[{...node,next:{...node.next,tcp:false}},exit]}])
    assert.equal(history(changed,measuredAt+1000,target,valid),first);
  assert.equal(speedTarget({...measured,network:[{...node,next:{reached:true}},exit]},0),null);
  assert.equal(speedTarget({...measured,exits:{reserve_connected:"unknown"}},9),null);
});

test("speed history expires, is capped and cannot cross entries or signed-out sessions", () => {
  const history = speedHistory(), target = speedTarget(measured,0);
  const add = time => history(measured,time,target,{hop:0,...transfer});
  for (let i=0; i<14; i++) add(measuredAt+i*60000);
  const latest = measuredAt+13*60000;
  const html = history(measured,latest);
  assert.equal(html.match(/<tr>/g).length,12);
  assert.doesNotMatch(html,/18:03:02|18:04:02/);
  assert.equal(history(measured,latest+3600000),"");
  add(latest);
  assert.equal(history({...measured,endpoint:"other"},latest+1000,target,{hop:0,...transfer}),"");
  assert.equal(history(measured,latest+2000),"");
  add(latest+3000);
  assert.equal(history(null,latest+4000),"");
  assert.equal(history(measured,latest+5000),"");
});

const paths = {...measured,since:60,exits:{...measured.exits,at:99,since:90,
  mode:"auto",primary_ok:true,reserve_ok:true}};
const slow = {bytes:1048576,us:2000000}, fast = {bytes:1048576,us:1000000};
const primaryTest = {hops:1,up:slow,down:fast}, reserveTest = {hop:9,up:fast,down:slow};
const difference = /Резерв относительно основного/;

function measure(history,ms,report,view=paths) {
  return history(view,measuredAt+ms,speedTarget(view,report.hop ?? "chain"),report);
}

test("compare the latest independent whole routes in each direction before rounding", () => {
  const history = speedHistory();
  measure(history,0,{hop:0,...transfer});
  assert.doesNotMatch(measure(history,1000,reserveTest),difference);
  measure(history,2000,{hops:1,...transfer});
  measure(history,62000,primaryTest);
  const html = measure(history,63000,{hop:0,...transfer});
  const first = html.split("</tr>")[0];
  assert.match(first,difference);
  assert.match(first,/Независимые замеры.*Основной.*18:04:04.*Резерв.*18:03:03/s);
  // 8.388608 - 4.194304 rounds to 4.19, whereas 8.39 - 4.19 gives 4.20.
  assert.match(first,/>\+4,19<.*>−4,19</s);
  assert.doesNotMatch(first,/%|переключ|NaN|Infinity|<in>/);
  const equal = measure(history,64000,{hop:9,up:slow,down:fast}).split("</tr>")[0];
  assert.match(equal,/>0<.*>0</s);
  assert.doesNotMatch(equal,/[+−-]0</);
  const close = measure(history,65000,{hop:9,up:{...slow,us:1999999},down:{...fast,us:1000001}});
  assert.match(close.split("</tr>")[0],/>≈0<.*>≈0</s);
});

test("losing verification or either path drops the comparison without losing history", () => {
  for (const change of [null,{ok:false},{next:"other"},{since:99},{network:[node]},
      {network:[{...node,next:{...node.next,tcp:false}},exit]},
      {network:[node,{...exit,at:54}]},{labels:["Other"]},{exits:null},
      ...[{primary_ok:false},{reserve_ok:false},{reserve_connected:false},{at:79},{at:121},
        {active:"primary"},{mode:"reserve"},{since:91},{active:"unknown"},{reserve_exit:{ipv4:"192.0.2.1"}}
      ].map(x => ({exits:{...paths.exits,...x}}))]) {
    const history = speedHistory();
    measure(history,0,primaryTest);
    assert.match(measure(history,1000,reserveTest),difference);
    const html = history({...paths,...change},measuredAt+2000,null,null,change !== null);
    assert.doesNotMatch(html,difference);
    assert.match(html,/Резерв.*Каскад/s);
    assert.doesNotMatch(measure(history,61000,primaryTest),difference);
    assert.match(measure(history,62000,reserveTest),difference);
  }
});

test("a comparison cannot outlive either observation or use an invalid report", () => {
  const history = speedHistory();
  measure(history,0,primaryTest);
  assert.doesNotMatch(measure(history,1000,{...reserveTest,down:null}),difference);
  assert.match(measure(history,2000,reserveTest),difference);
  assert.doesNotMatch(history(paths,measuredAt+3600000),difference);
  measure(history,3601000,primaryTest);
  assert.match(measure(history,3602000,reserveTest),difference);
  for (let i=0; i<11; i++) measure(history,3603000+i,{hop:0,...transfer});
  const html = history(paths,measuredAt+3604000);
  assert.doesNotMatch(html,difference);
  assert.equal(html.match(/<tr>/g).length,12);
});

test("link charts use a distinct, bounded series per segment and transport", () => {
  const relay = {...node,index:1,at:100};
  let log = sampleLinks([], [node,relay,exit]);
  assert.deepEqual(log.map(series => series.length),[1,1,0]);
  log = sampleLinks(log,[node,{...relay,at:104}]);
  assert.deepEqual(log.map(series => series.length),[1,2]);
  for (let at=100; at<=420; at++) log = sampleLinks(log,[{...node,at}]);
  assert.ok(log[0].length <= 100);
  assert.equal(log[0].at(-1).at,420);
  assert.equal(sampleLinks(log,[{...node,at:721}])[0].length,1);
  assert.equal(sampleLinks(log,[node])[0].length,1);
  assert.equal(sampleLinks(log,[{...node,at:424,next:{...node.next,tcp:false}}])[0].length,1);
  assert.deepEqual(sampleLinks(log,[]),[]);
});

function host(hop,at,cpu,uptime=at+120) {
  return {...hop,at,managed:hop.index > 0,resources:{uptime,cpu,memory:33}};
}

test("host CPU uses all cores and a fixed scale, including the last hop", () => {
  const first = [host(node,100,47),host(exit,96,50)];
  const second = [host(node,104,63),host(exit,100,0)];
  second[0].alpha = [{name:"pa-down",at:104,cpu:177}];
  const log = sampleLinks(sampleLinks([],first),second);
  const view = {...state,at:104,network:second};
  const entry = hopDetails(view,0,JSON.stringify,log)[1];
  assert.match(entry,/CPU узла.*?63\s%.*?Пик 63\s%/s);
  assert.match(entry,/Процессы Alpha.*?177\s%.*?одному логическому ядру/s);
  assert.match(linkReadings(log[0],0),/CPU узла 63\s%.*?177\s% CPU/s);
  const last = hopDetails(view,1,JSON.stringify,log)[1];
  assert.match(last,/CPU узла.*?0\s%.*?Пик 50\s%/s);
  // Half of the machine's capacity must sit on the middle gridline.
  assert.match(last,/M0\.0 22\.0h0L200\.0 40\.0/);
  assert.doesNotMatch(last,/link-readings|До узла|Процессы Alpha|177\s%/);
});

test("a standalone CPU chart breaks on missing values and long intervals", () => {
  const server = {...node,next:null};
  const reports = [host(server,100,80),host(server,104,null),host(server,108,27),host(server,121,35)];
  const log = reports.reduce((history,hop) => sampleLinks(history,[hop]),[]);
  const show = hop => hopDetails({...state,at:hop.at,network:[hop]},0,JSON.stringify,
    sampleLinks(log,[hop]))[1];
  const html = show(reports.at(-1));
  assert.match(html,/Пик 80\s%/);
  const path = html.match(/<path d="([^"]+)"/)[1];
  assert.equal(path.match(/M/g).length,3);
  assert.doesNotMatch(path,/L|NaN|Infinity/);
  assert.doesNotMatch(show(server),/CPU узла|Пик|NaN|undefined/);
  for (const missing of [null,undefined,"9",-1,101]) {
    const card = show(host(server,125,missing));
    assert.match(card,/CPU узла.*?<strong>—<\/strong>/s);
    assert.doesNotMatch(card,/NaN|undefined|null|Пик 101/);
  }
});

test("host history follows report timestamps, five minutes and machine uptime", () => {
  const server = {...node,next:null};
  const before = host(server,100,95), latest = host(server,400,9);
  const log = sampleLinks(sampleLinks([],[before]),[latest]);
  assert.equal(sampleLinks(log,[latest])[0].length,2);
  const chart = (history,hop) => hopDetails({...state,at:hop.at,network:[hop]},0,JSON.stringify,
    sampleLinks(history,[hop]))[1];
  assert.match(chart(log,latest),/Пик 95\s%/);
  assert.match(chart(log,host(server,404,11)),/Пик 11\s%/);
  for (const fresh of [host(server,404,7,1),host(server,390,7)]) {
    assert.doesNotMatch(chart(log,fresh),/Пик|class="trend"/);
  }
  assert.doesNotMatch(chart([],latest),/Пик|class="trend"/);
  assert.doesNotMatch(chart(sampleLinks(log,[]),latest),/Пик|class="trend"/);
});

test("a reboot restarts the host chart without erasing link diagnostics", () => {
  const before = host(reading(100),100,99);
  const reboot = host(reading(104),104,null,1);
  const log = sampleLinks(sampleLinks([],[before]),[reboot]);
  const card = hopDetails({...state,at:104,network:[reboot,exit]},0,JSON.stringify,log)[1];
  assert.match(card,/CPU узла.*?<strong>—<\/strong>.*?Нет замеров/s);
  assert.doesNotMatch(card,/Пик 99\s%/);
  assert.match(card,/id="link-readings"/);
  assert.match(linkReadings(log[0],0),/Новая серия счётчиков.*?CPU узла 99\s%/s);
});

test("plots break across missing readings and long pauses without inventing zeros", () => {
  const sample = (at,rtt_us) => ({...node,at,next:{...node.next,rx_bps:0,rtt_us}});
  let log=[];
  for (const hop of [sample(90,4400),sample(94,null),sample(98,1000),sample(124,1200)]) {
    log = sampleLinks(log,[hop]);
  }
  const html = hopDetails({...state,network:[sample(124,1200),exit]},0,JSON.stringify,log)[1];
  assert.match(html,/4,4\sмс/);
  assert.match(html,/1,2\sМбит\/с/);
  assert.match(html,/0\sбит\/с/);
  assert.doesNotMatch(html,/NaN|Infinity/);
  assert.match(html,/id="link-readings"/);
  // All three valid RTT observations must stand alone: one missing echo
  // followed by a long pause. No line may connect them.
  const path = html.match(/class="line latency".*?<path d="([^"]+)"/s)[1];
  assert.equal(path.match(/M/g).length,3);
  assert.doesNotMatch(path,/L/);
  const readings=linkReadings(log[0],0);
  assert.match(readings,/Нет замера/);
  assert.match(readings,/data-hop="0"/);
  assert.doesNotMatch(readings,/NaN|Infinity/);
});

test("optional process metrics are distinct from host utilization and unrelated packet loss", () => {
  const alpha = [
    {name:"pa-down",at:98,cpu:177,rss_bytes:42000000,queue_drops:0,tcp_retrans:23},
    {name:"pa-users",cpu:null,rss_bytes:null,queue_drops:null,tcp_retrans:null},
    {name:"<b>client</b>",cpu:987}
  ];
  const html = hopDetails({...state,network:[{...node,alpha},exit]},0,JSON.stringify)[1];
  assert.match(html,/177\s%/);
  assert.match(html,/42\sМБ/);
  assert.match(html,/Повторы TCP.+23/);
  assert.match(html,/Сбросы.+0/);
  assert.doesNotMatch(html,/<b>client|987|null|undefined|<script/);
  assert.doesNotMatch(hopDetails(state,0,JSON.stringify)[1],/Процессы Alpha|Сбросы|Повторы TCP/);
});

function lossChart(...links) {
  const hops = links.map(([at,missed,attempts]) => reading(at,{missed,attempts}));
  const history = hops.reduce((log,hop) => sampleLinks(log,[hop]),[]);
  const view = {...state,network:[hops.at(-1),exit]};
  const html = hopDetails(view,0,JSON.stringify,history)[1];
  return html.slice(html.indexOf("Потери ICMP")).split("</section>")[0];
}

test("ICMP loss shows the actual fraction on a fixed zero to 100 percent scale", () => {
  const html = lossChart([100,0,3],[104,1,2],[108,1,3]);
  assert.match(html,/33,33\s%.+1 из 3/);
  assert.match(html,/M0\.0 40\.0h0L100\.0 22\.0L200\.0 28\.0/);
  assert.match(html,/Пик 50\s%/);
  assert.match(lossChart([100,10,10],[104,0,10]),/Пик 100\s%/);
});

test("missing attempts and gaps do not manufacture successful ICMP checks", () => {
  const empty = lossChart([100,0,0],[104,0,0]);
  assert.match(empty,/Нет замеров/);
  assert.doesNotMatch(empty,/Пик|0 из 0|class="trend"|NaN|Infinity/);
  const gaps = lossChart([100,1,4],[104,0,0],[108,1,10],[121,0,10],[125,0,0]);
  assert.match(gaps,/Пик 25\s%/);
  const path = gaps.match(/<path d="([^"]+)"/)[1];
  assert.equal(path.match(/M/g).length,3);
  assert.doesNotMatch(path,/L|NaN|Infinity/);
  assert.doesNotMatch(lossChart([100,0,10]),/Пик|class="trend"/);
});

test("a reporting peer can miss every ICMP echo", () => {
  const silent = {...node,next:{...node.next,rtt_us:null,missed:10}};
  const report = {...state,network:[silent,exit]};
  assert.equal(checkRoute(report),"");
  assert.match(routeMap(report),/Потери ICMP 100\s%/);
  const html = hopDetails(report,0,JSON.stringify)[1];
  assert.match(html,/передаёт отчёты/);
  assert.doesNotMatch(html,/id="link-readings"|0\sмс/);
});

function reading(at,link={},process={}) {
  return {...node,at,next:{...node.next,...link},resources:{uptime:at+120},
    alpha:[{name:"pa-users",cpu:28,queue_drops:500},
      {name:"pa-down",at,generation:4,cpu:18,rss_bytes:1000000,queue_drops:20,tcp_retrans:2,...process}]};
}

function previousReadings(...nodes) {
  const [points] = nodes.reduce((log,hop) => sampleLinks(log,[hop]),[]);
  return linkReadings(points,0);
}

test("a rate drop keeps only the relevant historical measurements", () => {
  const dip = reading(104,{tx_bps:600000,rtt_us:18500,missed:2},{cpu:123,rss_bytes:78000000,queue_drops:23,tcp_retrans:7});
  const series = sampleLinks(sampleLinks([],[reading(100)]),[dip]);
  dip.alpha[1].cpu=9;
  const html = linkReadings(sampleLinks(series,[reading(108,{tx_bps:1000000},{generation:5})])[0],0);
  const recent = html.split("<details")[0];
  assert.match(recent,/Отправка снизилась.+1,2\sМбит\/с.+600\sКбит\/с/);
  assert.match(recent,/Задержка.+18,5\sмс/);
  assert.match(recent,/ICMP.+2 из 10/);
  assert.match(recent,/123\s% CPU.+78\sМБ RSS/);
  assert.match(recent,/Сбросы HTTPS \+3.+Повторы TCP \+5/);
  assert.doesNotMatch(recent,/9\s% CPU|500|undefined|NaN/);
  assert.match(html,/Новая серия счётчиков/);
  assert.doesNotMatch(JSON.stringify(sampleLinks([],[reading(1,{token:"private"},{secret:"private"})])),/private/);
});

test("ordinary idling, clock gaps, stale counters and resets do not explain a slowdown", () => {
  const slow = {tx_bps:400000};
  const base = reading(100);
  for (const report of [reading(104,slow), reading(104,{tx_bps:0,rtt_us:45000}),
    reading(104,{...slow,rtt_us:12300}),reading(104,{tx_bps:600001,missed:2}),
    reading(104,{...slow,tx_bps:null,missed:4}),reading(104,slow,{at:99,tcp_retrans:8}),
    reading(104,slow,{generation:5,queue_drops:100}),
    reading(104,slow,{generation:null,tcp_retrans:15}),
    reading(104,slow,{queue_drops:10,tcp_retrans:15}),
    reading(104,slow,{at:100,tcp_retrans:18}),
    {...reading(104,slow,{tcp_retrans:15}),resources:{uptime:1}},
    reading(120,{...slow,missed:3},{tcp_retrans:9})]) {
    assert.doesNotMatch(previousReadings(base,report),/class="group episodes"/);
  }
  for (const report of [reading(104,slow,{tcp_retrans:3}),reading(104,slow,{queue_drops:21}),
    reading(104,{...slow,missed:2}),reading(104,{...slow,rtt_us:12301})]) {
    assert.match(previousReadings(base,report),/class="group episodes"/);
  }
  const mirrored = reading(100,{rx_bps:2000,rtt_us:40000},{generation:0});
  assert.doesNotMatch(previousReadings(mirrored,reading(104,{rx_bps:1000,rtt_us:60000})),/class="group episodes"/);
  assert.match(previousReadings(mirrored,reading(104,{rx_bps:1000},{generation:0,queue_drops:21})),/Приём снизился/);
});

test("an outage is reported once, even without counters, and recent episodes are bounded", () => {
  const offline={...node,next:{...node.next,reached:false,tx_bps:null,rtt_us:null}};
  const log = previousReadings(node,{...offline,at:103},{...offline,at:107});
  assert.equal(log.split("<details")[0].match(/Узел не ответил/g).length,1);
  const events = Array.from({length:12},(_,i)=>({...((i%2) ? offline : node),at:100+i*4}));
  const all = previousReadings(...events);
  assert.equal(all.split("<details")[0].match(/Узел не ответил/g).length,3);
  assert.doesNotMatch(all,/undefined|NaN|CPU|RSS/);
});

test("router counts follow the assigned path and do not imply connected devices", () => {
  const clients = [
    {platform:"openwrt",route:"primary",enabled:false},
    {platform:"openwrt",route:"default"},
    {platform:"routeros",route:"reserve"},
    {platform:"keenetic",route:"local"},
    {name:"Keenetic",group:"OpenWrt",route:"primary"},
  ];
  const live = {...state,role:"entry",clients,reserve:true,exits:{active:"primary"}};
  const body = (index,s = live,ok = true) => hopDetails(s,index,() => "",[],ok)[1];
  assert.match(body(0),/OpenWrt · 2/);
  assert.match(body(0),/Keenetic · 1/);
  assert.match(body(1),/OpenWrt · 2/);
  assert.doesNotMatch(body(1),/Keenetic|MikroTik/);
  assert.match(body(9),/MikroTik RouterOS · 1/);
  assert.doesNotMatch(body(9),/OpenWrt/);
  const switched = {...live,exits:{active:"reserve"}};
  assert.match(body(9,switched),/OpenWrt · 1/);
  assert.match(body(1,switched),/OpenWrt · 1/);
  assert.doesNotMatch(body(9,switched,false),/OpenWrt/);
  assert.doesNotMatch(body(0,{...live,clients:[clients[4]]}),/OpenWrt|Профили роутеров/);
});

function followRates() {
  let history = [];
  const check = slowLinks();
  return (hop,now = hop?.at) => {
    history = sampleLinks(history,hop ? [hop] : []);
    return check(history,now);
  };
}

test("a slowdown alert needs a fresh confirmation in the same direction", () => {
  for (const signal of [{missed:2},{rtt_us:15000},{tcp_retrans:5},{queue_drops:21}]) {
    const step = followRates();
    assert.equal(step(reading(100)),"");
    const dip = reading(104,{tx_bps:600000,...signal},signal);
    assert.equal(step(dip),"");
    assert.equal(step(dip),"");
    const slow = reading(108,{tx_bps:580000},signal);
    assert.equal(step(slow),"Снизилась скорость на участке 1 → 2. Проверьте замеры в разделе «Сеть».");
    assert.equal(step(slow),"");
    assert.equal(step(reading(112)),"");
    assert.equal(step(reading(116,{tx_bps:30000,missed:5})),"");
    assert.equal(step(reading(120,{tx_bps:80000})),"");
  }
});

test("an isolated dip, finished transfer, gap, reboot or outage cannot confirm a slowdown", () => {
  for (const current of [reading(108,{tx_bps:600001}),reading(108,{tx_bps:0}),
    reading(108,{rx_bps:20,tx_bps:null}),reading(108,{tx_bps:3000,reached:false}),
    reading(108,{tx_bps:3000,tcp:false}),reading(117,{tx_bps:3000}),
    host(reading(108,{tx_bps:3000}),108,10,1),reading(108,{tx_bps:3000},{generation:5}),null]) {
    const step = followRates();
    step(reading(100));
    step(reading(104,{tx_bps:600000,missed:3}));
    assert.equal(step(current),"");
  }
  for (const [link,at] of [[{tx_bps:2000},104],[{tx_bps:3000,missed:2},119]]) {
    const step = followRates();
    step(reading(100));
    step(reading(104,link),at);
    assert.equal(step(reading(108,{tx_bps:8000})),"");
  }
});

test("alerts track each link, expire after a minute and forget the previous session", () => {
  let history = [];
  const check = slowLinks();
  function report(at,rx_bps,missed) {
    const hop = reading(at,{rx_bps,missed});
    history = sampleLinks(history,[hop,{...hop,index:1}]);
    return check(history,at);
  }
  for (const first of [100,160]) {
    assert.equal(report(first,1500000,0),"");
    assert.equal(report(first+4,120000,1),"");
    assert.equal(slowLinks()(history,first+4),"");
    const text = report(first+8,100000,2);
    assert.match(text,/участках 1 → 2, 2 → 3/);
    assert.doesNotMatch(text,/Мбит|Кбит|CPU|pa-down/);
    assert.equal(slowLinks()(history,first+8),"");
    for (let at=first+12;at<first+60;at+=4) assert.equal(report(at,500000,2),"");
  }
});

test("a missing report or long pause cancels confirmation without lifting the minute limit", () => {
  for (const pause of [true,false]) {
    const step = followRates();
    const episode = at => {
      step(reading(at));
      step(reading(at+4,{tx_bps:400000,missed:2}));
      return step(reading(at+8,{tx_bps:420000}));
    };
    assert.match(episode(100),/Снизилась/);
    if (!pause) step(null,112);
    assert.equal(episode(pause ? 124 : 116),"");
    assert.match(episode(160),/Снизилась/);
  }
});

test("compare an IPv6 address by value and return only the matching node", () => {
  assert.deepEqual(matchExit(state," 2001:0DB8:0000:0000:0000:0000:0000:0080 "),{
    status:"match",family:6,compared:1,matches:[{index:1,role:"primary"}]
  });
  assert.deepEqual(matchExit(state,"2001:db8::1"),{status:"different",family:6,compared:1,matches:[]});
  const mapped = {...exit.internet,ipv6:"::ffff:192.0.2.1"};
  const single = {at:100,network:[{...exit,index:0,internet:mapped}]};
  assert.deepEqual(matchExit(single,"::FFFF:c000:201").matches,[{index:0,role:"primary"}]);
  assert.deepEqual(matchExit(single,"192.0.2.1"),{status:"unchecked",family:4,compared:0,matches:[]});
});

test("reject non-literal input, ports and non-decimal or abbreviated IPv4 spellings", () => {
  for (const input of [null,123,"","host","0x7f.0.0.1","0177.0.0.1","127.0.0.01","127.1","2130706433",
    "1.2.3.256","1.2.3.4.","-1.2.3.4","1.2.3.4:80","https://1.2.3.4","id@1.2.3.4","1.2.3.4/32",
    "1::2::3","fe80::1%eth0","[::1]","[::1]:80","2001:db8::1/64","::ffff:192.0.2.01",
    "2001:db8::\t80","2001:db8::80\n::1","1:2:3:4:5:6:7:8:9","aaaaa::1"]) {
    assert.deepEqual(matchExit(state,input),{status:"invalid",family:null,compared:0,matches:[]},String(input));
  }
});

const probe4 = {at:100,check4:true,ipv4:"192.0.2.255"};
const spare = {at:100,reserve_connected:true,reserve_exit:probe4};

test("shared public addresses keep all matches including relays and the inactive reserve", () => {
  const entry = {...node,internet:probe4};
  const relay = {...entry,index:1};
  const network = [entry,relay,{...exit,index:2,internet:{...probe4,ipv4:"192.0.2.2"}}];
  const view = {...state,network,reserve:true,exits:{...spare,active:"primary"}};
  assert.deepEqual(matchExit(view,probe4.ipv4),{status:"match",family:4,compared:4,
    matches:[{index:0,role:"direct"},{index:1,role:"relay"},{index:9,role:"reserve"}]});
  assert.deepEqual(matchExit({...view,direct:0,reserve:false,network:[entry,relay]},probe4.ipv4).matches,
    [{index:0,role:"entry"},{index:1,role:"relay"}]);
});

test("distinguish missing or expired reports from a fresh node without a usable family check", () => {
  const single = (at,internet) => ({at:100,network:[{index:0,next:null,at,internet}]});
  for (const view of [null,{}, {at:100,network:[]}, single(54,probe4),single(106,probe4),
    single(99,{...probe4,at:9}),single(99,{...probe4,at:191}),single(null,probe4),
    single(99,{...probe4,at:null}),{...single(99,probe4),at:undefined}])
    assert.deepEqual(matchExit(view,probe4.ipv4),{status:"unavailable",family:4,compared:0,matches:[]});
  for (const internet of [null,exit.internet,{...probe4,check4:false},{...probe4,ipv4:null},
    {...probe4,ipv4:"192.0.2.0255"},{...probe4,ipv4:"::1"}])
    assert.equal(matchExit(single(99,internet),probe4.ipv4).status,"unchecked");
  for (const view of [single(55,{...probe4,at:10}),single(105,{...probe4,at:190})])
    assert.equal(matchExit(view,probe4.ipv4).status,"match");
});

test("the reserve requires a separate fresh controller status and address probe", () => {
  const check = overrides => matchExit({at:100,reserve:true,network:[],exits:{...spare,...overrides}},probe4.ipv4);
  for (const overrides of [{at:79},{at:121},{at:null},{reserve_connected:false},{reserve_exit:{...probe4,at:9}}])
    assert.equal(check(overrides).status,"unavailable");
  for (const at of [80,120])
    assert.deepEqual(check({at}),{status:"match",family:4,compared:1,matches:[{index:9,role:"reserve"}]});
});

test("exit comparison labels every match as text without repeating the address", () => {
  const where = (view,ip = probe4.ipv4) => exitComparison(view,ip);
  const entry = {...node,internet:probe4};
  const view = {...state,reserve:true,exits:spare,network:[entry,exit],labels:["Офис"]};
  const text = where(view);
  assert.match(text,/совпадает.*1\. Офис.*Резервный выход/i);
  assert.match(text,/нескольк|общий/i);
  assert.ok(!text.includes(probe4.ipv4));
  assert.match(where(state,exit.internet.ipv6),/2\. Выход/);
  assert.match(where(state,"::1"),/не совпал/i);
  assert.match(where(state),/нет.*IPv4/i);
  assert.match(where(null),/свеж/i);
  assert.match(where(view,"192.0.2.1:42"),/порт/i);
});
