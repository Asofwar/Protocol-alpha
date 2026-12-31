'use strict';
Object.assign(errors, {
  400:'Проверьте формат адреса и порт. Для IPv6 нужны квадратные скобки.',
  413:'Профиль слишком большой. Размер файла не должен превышать 64 КиБ.',
  app_filters:'В профиле есть правила для приложений. Уберите их перед импортом на роутер.',
  name:'Введите имя длиной от 1 до 48 символов.',
  subnet:'Укажите IPv4-адрес сервера с длиной префикса, например 10.76.0.1/24.',
  server:'Проверьте адрес сервера, частную подсеть, DNS и свободный порт.',
  unknown_files:'В папке есть посторонние файлы. Проверьте её по SSH перед удалением.'
});
Object.assign(errors,{
  issue:'Проверьте, свободны ли имя и адрес, и включён ли выбранный транспорт.',
  tls:'Проверьте адрес HTTPS, файлы сертификатов, ключ и права на каталог.'
});
let created;
const sheet = $('sheet');
const fields = $('body');
function problem(message = '') {
  $('problem').textContent = message;
  $('problem').hidden = !message;
}
function closeSheet() {
  const canvas = fields.querySelector('canvas');
  if (canvas) canvas.width = 0;
  sheet.close();
  fields.replaceChildren();
  $('edit').onsubmit = null;
  problem();
}
$('close').onclick = closeSheet;
sheet.oncancel = event => {
  event.preventDefault();
  if (!$('close').disabled) closeSheet();
};
function show(title, label, submit, danger = false) {
  fields.replaceChildren();
  problem();
  $('heading').textContent = title;
  $('save').textContent = label || '';
  $('save').hidden = !label;
  $('save').classList.toggle('danger',danger);
  $('edit').onsubmit = async event => {
    event.preventDefault();
    if (writing || !submit || $('save').disabled) return;
    problem();
    $('save').disabled = $('close').disabled = true;
    try { await submit(); }
    catch { problem('Не удалось прочитать файл. Выберите другой файл или вставьте текст.'); }
    finally { $('save').disabled = $('close').disabled = false; }
  };
  if (!sheet.open) sheet.showModal();
  sheet.scrollTop = 0;
}
function button(id, text, onclick, cls) {
  const node = el('button',cls,text);
  node.type = 'button';
  node.id = id;
  node.onclick = onclick;
  return node;
}
function field(id, title, value = '', tag = 'input') {
  const label = el('label','',title);
  const input = el(tag);
  label.htmlFor = input.id = id;
  input.required = true;
  input.autocapitalize = 'none';
  input.spellcheck = false;
  input.value = value;
  fields.append(label,input);
  return input;
}
function nameField(value = '') {
  const name = field('label','Название',value);
  name.maxLength = 48;
  name.pattern = '.*\\S.*';
  return name;
}
function note(text) { fields.append(el('p','',text)); }
function firstSteps() {
  return [el('p','','Подключитесь к существующему серверу или настройте собственный.'),
    button('import','Импорт профиля',() => create(false),'primary'),
    button('serve','Создать сервер',() => create(true))];
}
$('add').onclick = () => {
  show('Добавить подключение');
  const choices = el('div','actions');
  choices.append(button('clientChoice','Клиент · импорт профиля',() => create(false)),
    button('serverChoice','Сервер · новое подключение',() => create(true)));
  fields.append(choices);
  choices.firstChild.focus();
};
function create(server) {
  show(server ? 'Новый сервер' : 'Импорт клиента', server ? 'Создать' : 'Импортировать', async () => {
    const slot = Number(number.value);
    const action = {name:name.value.trim(),kind:server ? 'server' : 'import'};
    if (server) {
      action.address = $('address').value.trim();
      action.endpoint = $('endpoint').value.trim();
      action.port = Number($('port').value) || null;
      action.dns = $('dns').value.trim() || null;
    } else {
      const file = $('file').files[0];
      const source = $('profile').value;
      if (file && source.trim()) return problem('Выберите один источник. Очистите текст или уберите файл.');
      if (!file && !source.trim()) return problem('Выберите файл TOML или вставьте содержимое профиля.');
      if ((file?.size ?? new Blob([source]).size) > 65536) return problem(errors[413]);
      action.profile = file ? await file.text() : source;
    }
    if (sheet.open) await change({slot},action,() => { created = slot; closeSheet(); });
  });
  const name = nameField();
  const number = field('slot','Интерфейс','','select');
  for (let i=0; i<16; i++) {
    if (!data.links.some(x => x.slot === i)) number.add(new Option('OpkgTun' + i,String(i)));
  }
  if (!number.length) {
    $('save').hidden = true;
    return problem('Все 16 номеров заняты.');
  }
  note('Выберите номер, свободный и в KeeneticOS. Подключение останется выключенным.');
  if (server) {
    field('address','Адрес внутри туннеля','10.76.0.1/24');
    note('Укажите частную подсеть, которая не пересекается с вашими сетями.');
    field('endpoint','Внешний IP и порт UDP').placeholder = '203.0.113.10:27416';
    const port = field('port','Локальный порт, если отличается');
    port.type = 'number';
    port.min = 1;
    port.max = 65535;
    port.required = false;
    field('dns','DNS для клиентов, если нужен').required = false;
    note('Доступ из интернета, NAT и правила для домашней сети настраиваются в KeeneticOS.');
  } else {
    const file = field('file','Файл приложения Alpha');
    file.required = false;
    file.type = 'file';
    file.accept = '.toml,text/plain';
    file.onchange = () => {
      if (!name.value && file.files[0]) name.value = file.files[0].name.replace(/\.toml$/i,'').slice(0,48);
    };
    const text = field('profile','Или вставьте текст TOML','','textarea');
    text.required = false;
    text.maxLength = 65536;
    text.rows = 4;
    note('Правила маршрутизации и DNS роутера при импорте сохранятся.');
  }
  name.focus();
}
function rename(link) {
  show('Название подключения','Сохранить',() => change(link,{kind:'rename',name:name.value.trim()},closeSheet));
  const name = nameField(link.name);
  name.select();
}
function removeLink(link) {
  show('Удалить «' + link.name + '»?', 'Удалить подключение', () => change(link,{kind:'remove'},() => {
    closeSheet();
    selected = undefined;
    $('panel').classList.remove('open');
  }),true);
  note(link.role === 'server' ? 'Сервер и его ключи будут удалены. Все выданные профили перестанут работать.' :
    'Ключи и настройки этого профиля будут удалены с роутера.');
  note('Интерфейс OpkgTun' + link.slot + ' и его правила в KeeneticOS нужно убрать отдельно.');
  $('close').focus();
}
function controls(link) {
  const actions = el('div','actions group');
  const del = button('remove','Удалить подключение',() => removeLink(link),'danger');
  del.disabled = !!(link.enabled || link.stats);
  actions.append(button('rename','Переименовать',() => rename(link)),del);
  const hint = el('p','hint',del.disabled ? 'Перед удалением выключите подключение.' :
    'Включите подключение в списке, чтобы запускать его вместе с роутером.');
  const clients = link.role === 'server' ? devices(link) : [];
  return [...clients, ...keenetic(link), actions, hint];
}
