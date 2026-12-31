'use strict';
const assert = require('node:assert/strict');
const {state,explanation,duration,exitPanel} = require('../../crates/alpha-cli/src/platform/keenetic/web/status.js');
const link = {slot:0, role:'client',enabled:false,stats:null};
assert.equal(state(link),'Выключено');
link.enabled = true;
assert.equal(state(link),'Ожидает запуска');
assert.match(explanation(link,[{slot:1,code:'occupied'},{slot:0,code:'missing_device'}]),/ещё не создала/);
link.stats = {sessions:[]};
assert.equal(state(link),'Запускается…');
const session = {connected:false,attempts:0};
link.stats.sessions.push(session);
assert.equal(state(link),'Ожидает трафика');
assert.match(explanation(link,[]),/первый пакет/);
session.attempts++;
assert.equal(state(link),'Подключение…');
session.connected = true;
assert.equal(state(link),'Подключено');
assert.equal(explanation(link,[]),'');
link.role = 'server';
link.stats.sessions.push({connected:false});
link.peers = [{},{}];
assert.equal(state(link),'В сети 1 из 2');
assert.equal(duration(61),'1 мин 1 с');
assert.equal(duration(3679),'1 ч 1 мин');

require('node:test')('exit checks are explicit, bound to the visible client and never retried', async () => {
  const client = {slot:2,id:'0123456789abcdef',role:'client',enabled:true,stats:{sessions:[{connected:true}]}};
  const calls = [];
  let finish;
  global.api = request => new Promise(resolve => { calls.push(request); finish = resolve; });
  global.el = (tag,cls,text) => ({
    tag, className:cls, textContent:text, dataset:{}, children:[], isConnected:true,
    setAttribute(name,value) { this[name] = value; },
    append(...children) { this.children.push(...children); }
  });
  global.button = (id,text,onclick) => Object.assign(el('button','',text),{id,onclick});
  for (const other of [{role:'server'}, {enabled:false}, {stats:null}, {stats:{sessions:[{connected:false}]}}]) {
    assert.deepEqual(exitPanel({...client,...other}),[]);
  }
  const [block] = exitPanel(client);
  const buttons = block.children.find(node => node.className === 'group exit-actions').children;
  const result = block.children.find(node => node.role === 'status');
  assert.equal(calls.length,0);
  assert.equal(buttons.length,2);
  assert.ok(block.children.some(node => /Cloudflare/.test(node.textContent)));
  const first = buttons[0].onclick();
  assert.ok(buttons.every(item => item['aria-disabled'] === 'true'));
  await buttons[1].onclick();
  assert.deepEqual(calls,[{slot:2,id:client.id,action:{kind:'check_exit',family:'v4'}}]);
  assert.equal(exitPanel({...client},block)[0],block);
  finish({ip:'192.0.2.7',country:'GB'});
  await first;
  assert.ok(buttons.every(item => item['aria-disabled'] === 'false'));
  assert.match(result.textContent,/IPv4.*192\.0\.2\.7.*GB/);
  const second = buttons[1].onclick();
  assert.doesNotMatch(result.textContent,/192\.0\.2\.7/);
  assert.equal(calls[1].action.family,'v6');
  const [other] = exitPanel({...client,id:'fedcba9876543210'},block);
  assert.notEqual(other,block);
  assert.notEqual(exitPanel({...client,slot:3},block)[0],block);
  block.isConnected = false;
  finish({ip:'2001:db8::9',country:'GB'});
  await second;
  assert.doesNotMatch(result.textContent,/2001:db8/);
  assert.equal(calls.length,2);
  const retry = other.children.find(node => node.className === 'group exit-actions').children[1];
  const message = other.children.find(node => node.role === 'status');
  global.errors = {401:'auth'};
  global.api = async () => { throw new Error('Тайм-аут'); };
  await retry.onclick();
  assert.equal(message.textContent,'Тайм-аут');
  assert.equal(retry['aria-disabled'],'false');
  global.api = async () => ({ip:'2001:db8::8',country:'FR'});
  await retry.onclick();
  assert.match(message.textContent,/IPv6.*2001:db8::8.*FR/);
});
