import test from "node:test";
import assert from "node:assert/strict";
import {bits, checkRoute, routeMap, exits, hopDetails, changes} from "../../crates/alpha-cli/src/admin/web/topology.mjs";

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
  assert.doesNotMatch(routeMap({...state,domain:"<b>test</b>"}),/<b>test/);
});

test("a sustained fault or recovery emits once", () => {
  const emit = changes();
  assert.deepEqual(["","down","","down","down","down","lost","lost","","",""].map(emit),
    ["","","","","down","","","lost","","Связь восстановлена",""]);
});
