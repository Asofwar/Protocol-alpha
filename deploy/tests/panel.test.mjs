import test from "node:test";
import { readFileSync } from "node:fs";
import assert from "node:assert/strict";
import { activity, active, matching, groups, termNote, escape, initials, size, total, transfer, csv } from "../../crates/alpha-cli/src/admin/web/model.mjs";

test("each panel control has a unique target, distinct from SVG symbols", () => {
  const html = readFileSync(new URL("../../crates/alpha-cli/src/admin/web/index.html",import.meta.url),"utf8");
  const ids = [...html.matchAll(/\bid="([^"]+)"/g)].map(result => result[1]);
  const duplicates = ids.filter((id, index) => ids.indexOf(id) !== index);
  assert.deepEqual(duplicates,[]);
  const buttons = new Set([...html.matchAll(/<button\b[^>]*\bid="([^"]+)"/g)].map(result => result[1]));
  for (const id of ["logout","logout-mobile"]) assert.ok(buttons.has(id),id);
  const symbols = new Set([...html.matchAll(/<symbol id="([^"]+)"/g)].map(result => result[1]));
  for (const ref of html.matchAll(/<use href="#([^"]+)"/g)) assert.ok(symbols.has(ref[1]),ref[1]);
});

const client = {id:1, name:"Анна • ноутбук", enabled:true, ip:"10.84.0.2",ipv6:"fd61::2",
  traffic:{received:2700,sent:500,last:960}};
const data = {at:1000, since:950, ok:true, clients:[
  client,
  {...client,id:2,ip:"10.84.0.3",name:"Телефон",enabled:false},
  {...client,id:3,ip:"10.84.0.4",name:"Планшет",traffic:null}
]};

test("access is independent from activity and missing statistics", () => {
  assert.equal(active(client,1000),true);
  assert.equal(active(client,1020),false);
  assert.equal(active(data.clients[1],1000),false);
  assert.equal(activity(data.clients[1],1000,true),"На паузе");
  assert.equal(activity(data.clients[2],1000,true),"Нет трафика");
  assert.equal(activity(client,1000,false),"Нет данных");
  assert.equal(activity(client,1080,true),"2 мин назад");
  assert.equal(total(data.clients[2]),0);
  assert.equal(total(client),3200);
  assert.match(size(total(client),true),/^3,2\sКБ\/с$/u);
});

test("per-client traffic pairs totals with the matching live byte rates", () => {
  const profile = {...client,traffic:{...client.traffic,rx:3250000,tx:0}};
  assert.deepEqual(transfer(profile,true),[
    {name:"Получено",kind:"rx",volume:"2,7\u00a0КБ",rate:"3,3\u00a0МБ/с"},
    {name:"Отправлено",kind:"tx",volume:"500\u00a0Б",rate:"0\u00a0Б/с"}
  ]);
  assert.equal(transfer(profile,false)[0].volume,"2,7\u00a0КБ");
  assert.equal(transfer(profile,false)[0].rate,null);
  assert.equal(transfer(client,true)[1].rate,null);
  assert.equal(transfer(data.clients[2],true)[0].volume,"Нет данных");
});

test("search, filters and unicode initials", () => {
  assert.deepEqual(matching(data,"active"," анНА "),[client]);
  assert.equal(matching(data,"paused","ТЕЛЕФОН").length,1);
  assert.equal(matching(data,"all","10.84.0.4")[0].id,3);
  assert.deepEqual(matching({...data,ok:false},"active",""),[]);
  assert.equal(initials(client.name),"АН");
  assert.equal(initials("…"),"?");
});

test("names cannot create HTML or spreadsheet formulas", () => {
  assert.equal(escape('<b>"O\'Brien" &</b>'),"&lt;b&gt;&quot;O&#39;Brien&quot; &amp;&lt;/b&gt;");
  const text=csv({...data,clients:[{...client,name:'=cmd;"test"'}]});
  assert.ok(text.startsWith("\uFEFF"));
  assert.ok(text.includes('"\u0027=cmd;""test"""'));
  assert.equal(text.trim().split("\r\n").length,2);
});

test("groups, deadlines and manual pauses are separate", () => {
  const grouped = {...client,group:"Семья",expires_at:10000};
  const other = {...client,id:3,group:"Семья офиса",expired:true,enabled:false};
  const snapshot = {...data,clients:[grouped,data.clients[1],other]};
  assert.deepEqual(groups([...snapshot.clients,grouped]),["Семья","Семья офиса"]);
  assert.deepEqual(matching(snapshot,"expired","оФиС"),[other]);
  assert.deepEqual(matching(snapshot,"all","","Семья"),[grouped]);
  assert.deepEqual(matching(snapshot,"paused",""),[data.clients[1]]);
  assert.equal(activity(other,1500,true),"Срок истёк");
  assert.match(termNote(grouped),/^до .+ · Семья$/);
  assert.equal(termNote(other),"Семья офиса");
  assert.equal(termNote(client),"");
  assert.ok(csv({...data,clients:[{...grouped,group:"=formula"}]}).includes("\"'=formula\""));
});
