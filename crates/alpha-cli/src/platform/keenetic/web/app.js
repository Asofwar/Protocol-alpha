'use strict';
const $ = id => document.getElementById(id);
function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text != null) node.textContent = text;
  return node;
}
const icons = id => {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  const use = document.createElementNS(svg.namespaceURI, 'use');
  svg.setAttribute('aria-hidden', 'true');
  use.setAttribute('href', '#' + id);
  svg.append(use);
  return svg;
};
const events = {
  overlap:'Конфликт с существующей сетью',
  invalid_profile:'Не удалось прочитать профиль', occupied:'Интерфейс занят', missing_device:'Интерфейс недоступен',
  start_failed:'Не удалось запустить службу', started:'Служба запущена', stopped:'Служба остановлена',
  interrupted:'Служба завершилась с ошибкой', connected:'Соединение установлено', disconnected:'Связь прервана',
  created:'Профиль создан', enabled:'Включён автозапуск', disabled:'Автозапуск отключён', renamed:'Имя изменено',
  issued:'Выдан доступ', revoked:'Доступ отозван', https:'Настройки HTTPS изменены',
  registered:'Интерфейс добавлен в KeeneticOS', mode:'Изменён режим интерфейса', removed:'Профиль удалён'
};
const errors = {
  401:'Проверьте ключ администратора.', 403:'Откройте панель по адресу, заданному на роутере.',
  503:'Роутер занят. Повторите позже.', stale:'Список изменился. Проверьте выбранный профиль.',
  storage:'Проверьте свободное место и права на каталог Alpha.', occupied:'Этот номер уже занят.',
  exit_unavailable:'Не удалось определить адрес. Проверьте подключение и поддержку выбранной версии IP в туннеле.',
  overlap:'Проверьте адреса интерфейсов. Подсеть туннеля может пересекаться с сетью роутера.',
  profile:'Проверьте профиль и файлы ключей.', active:'Сначала выключите подключение.'
};
let key = '', generation = 0, reading = false, writing = false, selected;
let data = {links:[], events:[]};
function alertText(message = '') {
  $('alert').textContent = message;
  $('alert').hidden = !message;
}
function logout() {
  generation++;
  closeSheet();
  created = undefined;
  key = '';
  data = {links:[], events:[]};
  selected = undefined;
  $('signIn').reset();
  $('panel').hidden = true;
  $('panel').classList.remove('open');
  for (const id of ['detail', 'links', 'title']) $(id).replaceChildren();
  $('login').hidden = false;
  alertText();
}
async function api(change) {
  const controller = new AbortController();
  const checking = change?.action?.kind === 'check_exit';
  const timer = setTimeout(() => controller.abort(), checking ? 20000 : change ? 44000 : 9000);
  const headers = {Authorization:'Bearer ' + key};
  if (change) headers['Content-Type'] = 'application/json';
  try {
    const res = await fetch(change ? '/api/change' : '/api/status', {
      method:change ? 'POST' : 'GET', headers, body:JSON.stringify(change),
      redirect:'error', credentials:'omit', mode:'same-origin',
      referrerPolicy:'same-origin', signal:controller.signal
    });
    const result = await res.json();
    if (!res.ok) throw new Error(errors[result.error] || 'Роутер отклонил запрос. Проверьте настройки.');
    return result;
  } catch (error) {
    if (error instanceof TypeError || controller.signal.aborted) {
      if (checking) throw new Error('Роутер не ответил. Повторите проверку позже.');
      throw new Error(change ? 'Ответ потерян. Проверьте результат перед повтором.' : 'Нет связи с роутером. Повторяем запрос…');
    }
    if (error instanceof SyntaxError) throw new Error('Роутер вернул неполный ответ. Обновите страницу.');
    throw error;
  } finally { clearTimeout(timer); }
}
async function refresh() {
  if (!key || reading || writing) return;
  const at = generation;
  const signingIn = !$('login').hidden;
  reading = true;
  try {
    const status = await api();
    if (at !== generation) return;
    data = status;
    $('login').hidden = true;
    $('panel').hidden = false;
    $('version').textContent = 'Keenetic · ' + status.version;
    alertText();
    render();
  } catch (error) {
    if (at !== generation) return;
    if (!$('login').hidden || error.message === errors[401]) logout();
    alertText(signingIn && error.message.startsWith('Нет связи') ? 'Нет связи с роутером. Проверьте адрес или SSH-подключение.' : error.message);
  } finally { reading = false; }
}
async function change(link, action, done) {
  if (!key || writing) return;
  const at = ++generation;
  writing = true;
  try {
    const result = await api({slot:link.slot, id:link.id, action});
    if (at === generation) done?.(result);
  } catch (error) {
    if (at === generation) {
      if (error.message === errors[401]) logout();
      if ($('sheet').open) problem(error.message);
      else alertText(error.message);
    }
    return;
  } finally { writing = false; }
  await refresh();
}
$('signIn').onsubmit = async event => {
  event.preventDefault();
  if (reading) return;
  key = $('secret').value.trim();
  if (!key) return alertText(errors[401]);
  $('secret').value = '';
  const submit = $('signIn').querySelector('button');
  submit.disabled = true;
  await refresh();
  submit.disabled = false;
};
$('logout').onclick = logout;
window.addEventListener('pagehide', logout);
document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(); });
setInterval(() => { if (!document.hidden && $('login').hidden) refresh(); }, 5000);

function bytes(n) {
  if (n == null) return '—';
  const i = Math.min(4, Math.floor(Math.log(Math.max(1,n)) / Math.log(1024)));
  return (n / (1024 ** i)).toLocaleString('ru', {maximumFractionDigits:1}) + ' ' + ['Б','КиБ','МиБ','ГиБ','ТиБ'][i];
}
function row(link) {
  const node = $('row').content.firstElementChild.cloneNode(true);
  node.dataset.id = link.id;
  node.querySelector('.pick').onclick = () => openDetail(link.id);
  node.querySelector('.badge').classList.add(link.role);
  node.querySelector('use').setAttribute('href', '#' + link.role);
  node.querySelector('.switch').onclick = () => {
    const current = data.links.find(x => x.id === link.id);
    if (current && !writing) {
      const toggle = node.querySelector('.switch');
      toggle.setAttribute('aria-busy','true');
      change(current, {kind:'set', enabled:!current.enabled}).finally(() => toggle.removeAttribute('aria-busy'));
    }
  };
  return node;
}
function openDetail(id) {
  selected = id;
  $('panel').classList.add('open');
  render();
  if (matchMedia('(max-width:760px)').matches) window.scrollTo(0,0);
  $('title').focus();
}
$('journal').onclick = () => openDetail(null);
$('return').onclick = () => {
  $('exitCheck')?.remove();
  $('panel').classList.remove('open');
  ($('links').querySelector('.active .pick') || $('journal')).focus();
};
function line(label, value) {
  const node = el('div','line bar');
  node.append(el('span','',label), el('span','',value));
  return node;
}
function journal() {
  const group = el('div','group');
  for (const item of data.events) {
    const at = new Date(item.at * 1000).toLocaleString('ru');
    const label = el('div','',events[item.code] || item.code);
    label.append(el('small','',at));
    const event = line('', 'OpkgTun' + item.slot);
    event.firstChild.replaceWith(label);
    group.append(event);
  }
  return [el('p','',data.events.length ? 'Последние события с момента запуска службы' : 'Событий пока нет.'),group];
}
function detail(link) {
  const live = link.stats && (link.role === 'server' || link.stats.sessions[0]?.connected);
  const totals = el('div','metrics group');
  for (const [icon,title,value] of [['down','Принято',link.stats?.rx],['up','Отправлено',link.stats?.tx]]) {
    const block = el('div');
    const label = el('span','bar',title);
    label.prepend(icons(icon));
    block.append(label,el('b','',bytes(value)));
    totals.append(block);
  }
  const group = el('div','group');
  const transport = link.transport === 'auto' ? 'UDP и HTTPS' : link.transport.toUpperCase();
  group.append(line('Интерфейс','OpkgTun' + link.slot),line('Адрес',link.addresses.join(', ')),line('Транспорт',transport));
  const session = link.stats?.sessions[0];
  if (link.role === 'client' && session) {
    if (session.age != null) group.append(line('Сеанс',duration(session.age)));
    group.append(line('Попытки подключения',session.attempts),line('Потери до подключения',session.dropped));
  }
  const status = el('p',live ? 'live' : 'status',state(link));
  const hint = explanation(link,data.events);
  return hint ? [status,el('p','explanation',hint),totals,group] : [status,totals,group];
}
function render() {
  const focus = $('detail').contains(document.activeElement) && document.activeElement.id;
  const links = data.links;
  if (created != null) {
    const fresh = links.find(l => l.slot === created);
    if (fresh) {
      selected = fresh.id;
      $('panel').classList.add('open');
    }
    created = undefined;
  }
  if (selected !== null && !links.some(link => link.id === selected)) selected = links[0]?.id;
  const list = $('links');
  if (list.dataset.order !== links.map(l => l.id).join() || !list.childElementCount) {
    list.dataset.order = links.map(l => l.id).join();
    list.replaceChildren();
    for (const [role,heading] of [['client','Клиенты'],['server','Серверы']]) {
      const group = el('div','group');
      for (const link of links.filter(l => l.role === role)) group.append(row(link));
      if (group.childElementCount) list.append(el('h2','',heading),group);
    }
    if (!links.length) list.append(el('p','','Подключений пока нет.'));
  }
  for (const node of list.querySelectorAll('.row')) {
    const link = links.find(l => l.id === node.dataset.id);
    node.classList.toggle('active', link.id === selected);
    node.querySelector('.pick').setAttribute('aria-current',link.id === selected ? 'true' : 'false');
    node.querySelector('b').textContent = link.name;
    node.querySelector('small').textContent = state(link);
    const toggle = node.querySelector('.switch');
    toggle.setAttribute('aria-label',link.name + ' и автозапуск');
    toggle.setAttribute('aria-checked',String(link.enabled));
  }
  $('journal').setAttribute('aria-current',selected === null ? 'true' : 'false');
  const current = links.find(l => l.id === selected);
  $('title').textContent = selected === null ? 'Журнал событий' : current?.name || 'Первое подключение';
  $('detail').replaceChildren(...(current ? [...detail(current), ...exitPanel(current,$('exitCheck')), ...controls(current)] :
    selected === null ? journal() : firstSteps()));
  if (focus) $(focus)?.focus({preventScroll:true});
}
