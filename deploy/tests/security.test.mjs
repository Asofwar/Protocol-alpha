import assert from "node:assert/strict";
import test from "node:test";
import {securityView, enrollmentView, factorRequest, loginBody, pauseText, codeNotice} from "../../crates/alpha-cli/src/admin/web/security.mjs";

const sample = "A".repeat(32);
const uri = "otpauth://totp/Protocol%20Alpha:admin?secret=" + sample + "&issuer=Protocol%20Alpha&algorithm=SHA1&digits=6&period=30";

test("the login key alone stays compatible and codes preserve leading zeros", () => {
  assert.equal(loginBody(" abc ",""),"abc");
  assert.equal(loginBody(" abc ","000923"),"abc\n000923");
  assert.deepEqual(factorRequest("confirm","unused","001223"), {op:"confirm",code:"001223"});
  assert.deepEqual(factorRequest("begin"," abc "), {op:"begin",key:"abc"});
  assert.deepEqual(factorRequest("disable"," abc ","099999"), {op:"disable",key:"abc",code:"099999"});
  assert.throws(() => factorRequest("disable","abc","00000"));
  assert.throws(() => factorRequest("confirm",null,"１２３４５６"));
  assert.throws(() => factorRequest("begin"," "));
  assert.throws(() => factorRequest("other","abc","654321"));
});

test("enrollment has a manual fallback and never navigates to a secret", () => {
  const text = enrollmentView({uri,qr:"iVBORw0KGgo="});
  assert.match(text,/data:image\/png;base64,iVBORw0KGgo=/);
  assert.match(text,/one-time-code/);
  assert.ok(text.includes(sample));
  assert.doesNotMatch(text,/href=|otpauth:|factor-key|<details open/);
  for (const qr of [null, "", 'iVBOR" onload="alert(1)']) {
    const manual = enrollmentView({uri, qr});
    assert.match(manual,/<details open/);
    assert.doesNotMatch(manual,/onload=|<img/);
  }
  assert.throws(() => enrollmentView({uri:uri.replace(sample,'<svg>')}));
});

test("the active state asks for both credentials, no seed in status view", () => {
  const off = securityView({totp:false});
  assert.match(off,/data-security="begin"/);
  assert.doesNotMatch(off,/one-time-code/);
  const on = securityView({totp:true,uri});
  assert.match(on,/data-security="disable"/);
  assert.match(on,/one-time-code/);
  assert.match(on,/type="password"/);
  assert.ok(!on.includes(sample));
});

test("the pause is told in words that fit its length", () => {
  assert.match(pauseText(1),/через 1 с\./);
  assert.match(pauseText(59),/через 59 с\./);
  assert.match(pauseText(60),/через 1 мин\./);
  assert.match(pauseText(61),/через 2 мин\./);
  assert.match(pauseText(3600),/через 60 мин\./);
  for (const bad of [undefined,null,0,-1,1.5,"60",1e9]) assert.match(pauseText(bad),/Подождите минуту/);
});

test("only wrong codes entered elsewhere raise the alarm", () => {
  assert.equal(codeNotice(0,0),"");
  assert.equal(codeNotice(2,2),"");
  assert.equal(codeNotice(undefined,0),"");
  assert.match(codeNotice(7,2),/кодов: 5\./);
  assert.match(codeNotice(7,2),/sudo alphactl reset-access/);
  assert.doesNotMatch(codeNotice("<b>",0),/</);
});
