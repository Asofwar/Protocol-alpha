import test from "node:test";
import {readFileSync} from "node:fs";
import assert from "node:assert/strict";
import {installPanel, instructions} from "../../crates/alpha-cli/src/admin/web/install.mjs";

const root = new URL("../../crates/alpha-cli/src/admin/web/",import.meta.url);
test("installation starts at the origin, without invitation, route or session data", () => {
  const html = readFileSync(new URL("index.html",root),"utf8");
  const manifest = JSON.parse(readFileSync(new URL("manifest.webmanifest",root),"utf8"));
  assert.match(html,/rel="manifest" href="\/manifest.webmanifest"/);
  assert.match(html,/rel="apple-touch-icon" sizes="192x192" href="\/icon-192.png"/);
  for (const key of ["start_url","id","scope"]) assert.equal(manifest[key],"/");
  assert.equal(manifest.display,"standalone");
  for (const [size,file] of [[192,"icon-192.png"],[512,"../../../../../apps/desktop/icons/protocol-alpha.png"]]) {
    const png = readFileSync(new URL(file,root));
    assert.equal(png.readUInt32BE(16),size);
    assert.equal(png.readUInt32BE(20),size);
    assert.ok(manifest.icons.some(i => i.src === "/icon-"+size+".png" &&
      i.sizes === size+"x"+size && i.type === "image/png"));
  }
});

function fixture(standalone=false,ios=false) {
  const events = {}, button = {hidden:true};
  const win = {navigator:{standalone:ios},matchMedia:() => ({matches:standalone}),
    addEventListener:(name,fn) => { events[name]=fn; }};
  let guides=0;
  installPanel(win,button,() => { guides++; });
  return {events,button,guides:() => guides};
}

test("standalone, direct installation and SSH instructions",async () => {
  assert.equal(fixture(true).button.hidden,true);
  assert.equal(fixture(false,true).button.hidden,true);
  const {button,guides} = fixture();
  assert.equal(button.hidden,false);
  await button.onclick();
  assert.equal(guides(),1);
  assert.match(instructions(true),/SSH/);
  assert.doesNotMatch(instructions(false),/SSH/);
});

test("each system prompt runs once, a failed prompt leaves instructions available",async () => {
  const {events,button,guides} = fixture();
  let calls=0;
  for (const fail of [false,true]) {
    events.beforeinstallprompt({preventDefault(){},async prompt(){
      calls++;
      if(fail) throw Error();
    }});
    await button.onclick();
    assert.equal(button.disabled,false);
    assert.equal(guides(),Number(fail));
  }
  await button.onclick();
  assert.equal(calls,2);
  assert.equal(guides(),2);
  events.appinstalled();
  assert.equal(button.hidden,true);
});
