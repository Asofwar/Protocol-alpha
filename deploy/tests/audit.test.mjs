import assert from "node:assert/strict";
import test from "node:test";
import {auditView} from "../../crates/alpha-cli/src/admin/web/audit.mjs";
import {date} from "../../crates/alpha-cli/src/admin/web/model.mjs";

const at = 1798083900;
const report = {entries:[
  {at,event:{action:"transport_tcp",number:1},outcome:"unknown"},
  {at,event:{action:"pause",number:57},outcome:"ok"},
  {at,event:{action:"login_totp"},outcome:"denied"}
]};

test("show newest first with local times, public targets and distinct outcomes", () => {
  const html = auditView(report);
  assert.equal(html.match(/role="listitem"/g).length,3);
  assert.ok(html.includes(date(at)));
  assert.match(html,/Переход на TCP · Участок 2–3.*Нет подтверждения.*Профиль №57.*Выполнено.*одноразовым кодом.*Отклонено/s);
  assert.match(auditView({entries:[{at,event:{action:"speedtest",number:8}}]}),/Замер скорости · Весь каскад/);
  assert.doesNotMatch(auditView({entries:[{at,event:{action:"transport_tcp",number:8}}]}),/Весь каскад/);
  assert.match(auditView({entries:[{at,event:{action:"speedtest",number:9}}]}),/Замер скорости · Резерв/);
});

test("client platform changes identify only the profile in the clients log", () => {
  const entries = [{at,event:{action:"terms",number:17},outcome:"ok"}];
  assert.match(auditView({entries},"clients"),/Изменение группы, срока или платформы · Профиль №17/);
  assert.doesNotMatch(auditView({entries},"network"),/Профиль №17/);
});

test("each filter is a native button with a single pressed state", () => {
  for (const [filter,expected] of [["access","Вход"],["clients","Профиль №57"],["network","Участок 2–3"]]) {
    const html = auditView(report,filter);
    assert.equal(html.match(/<button type="button" data-audit-filter=/g).length,4);
    assert.equal(html.match(/aria-pressed="true"/g).length,1);
    assert.ok(html.includes('data-audit-filter="'+filter+'" aria-pressed="true"'));
    assert.equal(html.match(/role="listitem"/g).length,1);
    assert.ok(html.includes(expected));
  }
});

test("warn even when the list or selected category is empty", () => {
  assert.match(auditView({entries:[],warning:true}),/role="alert".*могут пропасть.*Здесь появятся/s);
  assert.match(auditView({entries:report.entries.slice(0,1)},"access"),/пока нет записей/);
  assert.doesNotMatch(auditView(report),/role="alert"/);
});

test("never interpolate unexpected values or identifiers for invitations", () => {
  const secret = "<private>";
  const html = auditView({entries:[
    {at:secret,event:{action:"__proto__"},outcome:secret},
    {at:1e16,event:{action:secret},outcome:secret},
    {at,event:{action:"rate",number:secret},outcome:secret},
    {at,event:{action:"claim",number:5214},grant:secret,outcome:"ok"},
    {at,event:{action:"offer",number:5214},outcome:"ok"}
  ]},secret);
  assert.doesNotMatch(html,/private|5214/);
  assert.match(html,/Неизвестное действие/);
  assert.match(html,/Время неизвестно/);
  assert.match(html,/data-audit-filter="all" aria-pressed="true"/);
});

test("all login and enrollment methods have precise access labels", () => {
  const entries = ["begin_totp","begin_passkey","login_passkey_totp","add_passkey","remove_passkey"]
    .map(action=>({at,event:{action},outcome:"ok"}));
  const html = auditView({entries},"access");
  assert.match(html,/Запрос QR-кода.*Начало регистрации ключа.*Вход по ключу доступа и коду.*Добавление ключа.*Отзыв ключа/s);
  assert.equal(html.match(/role="listitem"/g).length,5);
  assert.doesNotMatch(html,/Неизвестное/);
});

test("pagination applies to the selected category, reports exact counts and stops", () => {
  const entries = Array.from({length:23},(_,n)=>({at:at-n,event:{action:"pause",number:23-n},outcome:"ok"}));
  entries.splice(2,0,report.entries[0]);
  const page = auditView({entries},"clients");
  assert.equal(page.match(/role="listitem"/g).length,20);
  assert.match(page,/20 из 23/);
  assert.match(page,/Показать ещё 3/);
  assert.doesNotMatch(page,/Профиль №3</);
  const all = auditView({entries},"clients",40);
  assert.equal(all.match(/role="listitem"/g).length,23);
  assert.doesNotMatch(all,/Показать ещё/);
  assert.match(all,/Профиль №3</);
});
