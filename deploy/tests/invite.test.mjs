import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {parseLink, clientLink, androidIntent, redeem} from "../../crates/alpha-cli/src/admin/web/invite.mjs";

const code = "_-a"+"3".repeat(40);
const domain = "alpha.example.org";
const url = "https://"+domain+"/invite#"+code;
test("the code is only in the fragment, with an explicit Android recipient",()=>{
  assert.equal(clientLink(domain,code),url);
  const ticket = parseLink(url);
  assert.deepEqual(ticket,{domain,code});
  assert.equal(androidIntent(ticket),"intent://profile/#Intent;scheme=protocolalpha;package=io.github.asofwar.protocolalpha;S.server="+domain+";S.code="+code+";end");
  for(const host of ["example.","x@a.com","alpha.example/path","127.0.0.1","alpha:100","-a.test","a..b","a.b\n"]) {
    assert.throws(()=>clientLink(host,code));
  }
  for(const link of [url.slice(0,-1),url+";",url.replace("https","http"),url.replace("#","?x=#"),
    url.replace("alpha","a@alpha"),url.replace("invite","other"),url.replace("/invite",":444/invite"),url.replace("/invite",":08443/invite")]) {
    assert.equal(parseLink(link),null);
  }
});
test("the panel may have a port of its own",()=>{
  const link=url.replace(domain,domain+":8443");
  assert.equal(clientLink(domain+":8443",code),link);
  const ticket=parseLink(link);
  assert.deepEqual(ticket,{domain:domain+":8443",code});
  assert.match(androidIntent(ticket),/;S\.server=alpha\.example\.org:8443;S\.code=/);
  for(const port of ["","443","80","08443","65536","8443:1","8443/","x"]) {
    assert.throws(()=>clientLink(domain+":"+port,code));
  }
});
test("opening a link does not redeem it and the download stays same-origin",async()=>{
  const ticket = parseLink(url);
  const sent=[];
  const blob = await redeem(ticket,async(path,opts)=>{
    sent.push([path,opts]);
    return new Response("profile",{headers:{"Content-Type":"application/toml"}});
  });
  assert.equal(await blob.text(),"profile");
  assert.equal(sent.length,1);
  const [[path,req]]=sent;
  assert.equal(path,"/claim");
  assert.equal(req.body,code);
  assert.equal(req.method,"POST");
  assert.equal(req.credentials,"omit");
  assert.equal(req.redirect,"error");
  await assert.rejects(redeem(ticket,async()=>new Response("",{status:410})),/новую ссылку/);
  await assert.rejects(redeem(ticket,async()=>new Response("login")));
  const html=readFileSync(new URL("../../crates/alpha-cli/src/admin/web/invite.html",import.meta.url),"utf8");
  assert.doesNotMatch(html,/app\.js|autofocus|https?:\/\//);
});
