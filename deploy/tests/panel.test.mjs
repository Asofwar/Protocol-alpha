import test from "node:test";
import { readFileSync } from "node:fs";
import { File } from "node:buffer";
import assert from "node:assert/strict";
import { activity, active, matching, groups, termNote, exitGuide, escape, initials, size, total, transfer, csv, profileFiles, shareProfile } from "../../crates/alpha-cli/src/admin/web/model.mjs";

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

const sample = {id:7,profile:"[interface]\n# Тест\n",qr:"iVBORw0KGgoA/4A="};

test("both downloads retain bytes and use the same readable, safe name", () => {
  const {toml,png,file} = profileFiles(" Анна • ноу" + "тбук/..\\\n\u202e",sample,{});
  assert.deepEqual(toml,{name:"Alpha-Анна-ноутбук-7.toml",type:"application/toml",data:sample.profile});
  assert.equal(png.name,"Alpha-Анна-ноутбук-7.png");
  assert.equal(png.type,"image/png");
  assert.deepEqual(png.data,Uint8Array.from(Buffer.from(sample.qr,"base64")));
  assert.equal(file,null);
  assert.equal(profileFiles("../\u0000💻",sample,{}).toml.name,"Alpha-7.toml");
  assert.equal(profileFiles("CON.exe",sample,{}).toml.name,"Alpha-CON-exe-7.toml");
  assert.ok(Buffer.byteLength(profileFiles("界".repeat(500),sample,{}).toml.name) < 255);
});

test("the TOML remains available without a usable QR or a file share target", () => {
  const share = () => assert.fail("no user gesture");
  for (const browser of [{}, {navigator:{share}}, {File,navigator:{canShare:()=>true}},
    {File,navigator:{share,canShare:()=>false}}, {File,navigator:{share,canShare:()=>{throw Error();}}}]) {
    for (const qr of [undefined,"bad!","bm90LXBuZw=="]) {
      const files = profileFiles("Дом",{...sample,qr},browser);
      assert.equal(files.file,null);
      assert.equal(files.png,null);
      assert.equal(files.toml.data,sample.profile);
    }
  }
});

test("only a trusted active gesture shares the checked TOML file, without a URL or text",async () => {
  const calls = [];
  let checked;
  const nav = {canShare:data=>{ checked=data;return true; },share:data=>calls.push(data)};
  const {file,toml} = profileFiles("Телефон",sample,{File,navigator:nav});
  assert.ok(file instanceof File);
  assert.deepEqual(checked,{files:[file]});
  assert.equal(file.name,toml.name);
  assert.equal(file.type,toml.type);
  assert.equal(await file.text(),sample.profile);
  await shareProfile(file,{isTrusted:false},nav);
  await shareProfile(file,{isTrusted:true},{...nav,userActivation:{isActive:false}});
  await shareProfile(null,{isTrusted:true},nav);
  assert.equal(calls.length,0);
  const send = shareProfile(file,{isTrusted:true},nav);
  assert.deepEqual(calls,[{files:[file]}]);
  assert.equal(calls[0].files[0],file);
  assert.equal(await send,"");
});

test("a cancelled share is silent, other failures cannot echo profile data",async () => {
  const file = new File([sample.profile],"Alpha-7.toml");
  const send = share => shareProfile(file,{isTrusted:true},{share});
  assert.equal(await send(async()=>{throw new DOMException("cancel","AbortError");}),"");
  const error = await send(()=>{throw new Error(sample.profile);});
  assert.match(error,/Скачайте TOML/);
  assert.ok(!error.includes(sample.profile));
  assert.equal(await file.text(),sample.profile);
});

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

test("router labels are explicit and intersect group, search and access filters", () => {
  const home = {...client,platform:"openwrt",group:"Дом"};
  const old = {...client,id:10,group:"OpenWrt",name:"Keenetic"};
  const paused = {...client,id:11,platform:"routeros",group:"Дом",enabled:false};
  const other = {...client,id:12,platform:"keenetic",expired:true,enabled:false};
  const snapshot = {...data,clients:[old,home,paused,other]};
  assert.deepEqual(matching(snapshot,"all","","","unknown"),[old]);
  assert.deepEqual(matching(snapshot,"all","","","openwrt"),[home]);
  assert.deepEqual(matching(snapshot,"active","10.84","Дом","openwrt"),[home]);
  assert.deepEqual(matching(snapshot,"paused","mikrotik","Дом","routeros"),[paused]);
  assert.deepEqual(matching(snapshot,"expired","","","keenetic"),[other]);
  assert.deepEqual(matching(snapshot,"paused","","Дом","openwrt"),[]);
  assert.deepEqual(matching(snapshot,"all","","OpenWrt","openwrt"),[]);
  assert.deepEqual(matching(snapshot,"all","no match","","routeros"),[]);
  assert.equal(termNote(home),"OpenWrt · Дом");
  assert.match(termNote(paused),/MikroTik/);
  assert.match(termNote(other),/Keenetic/);
});

test("exit instructions follow the explicit router label and its available checks", () => {
  const openwrt = exitGuide({platform:"openwrt"});
  const keenetic = exitGuide({platform:"keenetic"});
  assert.match(openwrt,/LuCI.*Состояние → Protocol Alpha.*одному серверу/);
  assert.match(keenetic,/Keenetic.*Выход роутера/);
  for (const text of [openwrt,keenetic]) {
    assert.match(text,/Проверить IPv4.*Проверить IPv6.*за роутером/);
    assert.doesNotMatch(text,/Android/);
  }
  const routeros = exitGuide({platform:"routeros"});
  assert.match(routeros,/MikroTik.*alpha routeros check-exit v4.*alpha routeros check-exit v6.*ip/);
  assert.match(routeros,/устройств.*туннель/);
  assert.doesNotMatch(routeros,/Проверить IPv|Android/);
  assert.match(exitGuide(),/На Android/);
  for (const platform of [undefined,"unknown","toString",["openwrt"]])
    assert.equal(exitGuide({platform,name:"Keenetic",group:"OpenWrt"}),exitGuide());
});

test("only recognized platforms appear in rows and traffic exports", () => {
  const text = csv({...data,clients:[{...client,platform:"routeros"},client]});
  const [head,router,legacy] = text.trim().split("\r\n");
  assert.match(head,/;"Платформа роутера"$/);
  assert.match(router,/;"MikroTik RouterOS"$/);
  assert.match(legacy,/;""$/);
  for (const platform of ["unknown",null,"constructor","<unlisted>",["openwrt"]]) {
    const c = {...client,platform};
    assert.equal(termNote(c),"");
    assert.deepEqual(matching({...data,clients:[c]},"all","","","unknown"),[c]);
    assert.equal(csv({...data,clients:[c]}).trim().split("\r\n")[1],legacy);
  }
});
