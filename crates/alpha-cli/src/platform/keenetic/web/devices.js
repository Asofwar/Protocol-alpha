'use strict';
function liveChange(link) {
  if (link.enabled) note('Остальные устройства сохранят связь. Если сервер не примет изменения, он перезапустится.');
}
function issue(link) {
  show('Новый профиль','Выдать профиль',() => change(link,
    {kind:'issue', name:name.value.trim(), transport:transport.value},
    result => deliver(name.value.trim(), result)));
  const name = nameField();
  name.placeholder = 'Например, телефон';
  const transport = field('transport','Транспорт','','select');
  if (link.https) {
    transport.add(new Option('Автоматически · UDP и HTTPS','auto'));
    transport.add(new Option('Только HTTPS','https'));
  }
  transport.add(new Option('Только UDP','udp'));
  note('Профиль направляет весь IPv4-трафик устройства через сервер. Настройте выход в интернет в KeeneticOS.');
  liveChange(link);
  name.focus();
}
// The encoder packs bits continuously, without padding at the end of each row.
function cells(size, encoded, black) {
  if (!Number.isInteger(size) || size < 21 || size > 177 || size % 4 !== 1) return false;
  const bits = atob(encoded);
  if (bits.length !== Math.ceil(size * size / 8)) return false;
  for (let i=0; i<size * size; i++) {
    if (bits.charCodeAt(i >> 3) & (128 >> (i % 8))) black(4 + i % size,4 + Math.floor(i / size));
  }
  return true;
}
if (typeof module !== 'undefined') module.exports = cells;
function drawCode(size, encoded) {
  if (!Number.isInteger(size) || size < 21 || size > 177) return;
  const canvas = el('canvas');
  canvas.setAttribute('role','img');
  canvas.setAttribute('aria-label','QR-код для импорта профиля в приложение Alpha');
  const step = 5;
  canvas.width = canvas.height = (size + 8) * step;
  const ctx = canvas.getContext('2d');
  if (!ctx) return;
  ctx.fillStyle = '#fff';
  ctx.fillRect(0,0,canvas.width,canvas.height);
  ctx.fillStyle = '#000';
  if (cells(size,encoded,(x,y) => ctx.fillRect(x * step,y * step,step,step))) return canvas;
}
function deliver(name, result) {
  show('Профиль «' + name + '»');
  note('Сохраните профиль сейчас. После закрытия этого окна понадобится выдать новый.');
  if (result.pending) note('Сервер ожидает запуска. Проверьте журнал.');
  const download = button('download','Скачать TOML',() => {
    const link = el('a');
    link.href = URL.createObjectURL(new Blob([result.profile],{type:'application/toml'}));
    link.download = 'Alpha-' + name.replace(/[^\p{L}\p{N} ._-]/gu,'_') + '.toml';
    fields.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(link.href),1000);
  },'primary');
  fields.append(download);
  let code;
  if (result.qr) {
    try { code = drawCode(result.size,result.qr); }
    catch { /* The TOML is sufficient even if the device cannot render a QR. */ }
  }
  if (code) fields.append(code);
  else note('QR-код недоступен. Проверьте, установлен ли qrencode. Некоторые профили с сертификатом помещаются только в файл.');
  note('Файл и QR-код содержат закрытые ключи. Передайте их только владельцу устройства.');
  download.focus({preventScroll:true});
}
function revoke(link, peer) {
  show('Отозвать доступ?', 'Отозвать доступ',() => change(link,{kind:'revoke',peer:peer.id},closeSheet),true);
  note('Устройство «' + peer.name + '» (' + peer.ip + ') больше не сможет подключаться по этому профилю.');
  liveChange(link);
  $('close').focus();
}
function https(link) {
  show('HTTPS для клиентов','Сохранить',() => change(link,{
    kind:'https', endpoint:endpoint.value.trim() || null, private_ca:ca.value === 'private'
  },closeSheet));
  const endpoint = field('tlsEndpoint','Внешнее имя или IP с портом',link.https || '');
  endpoint.placeholder = 'home.example.org:8443';
  endpoint.required = false;
  const ca = field('ca','Центр сертификации','','select');
  ca.add(new Option('Общедоступный','public'));
  ca.add(new Option('Свой · вложить ca.der в профиль','private'));
  ca.value = link.custom_ca ? 'private' : 'public';
  note('Сначала положите fullchain.pem и tls.key на роутер, для своего центра добавьте ca.der. Права на файлы 0600, на каталог 0700.');
  fields.append(el('code','','/opt/etc/alpha-keenetic/tls-' + link.slot + '/'));
  note('Разрешите входящий TCP-порт в KeeneticOS. Оставьте адрес пустым, чтобы отключить HTTPS. Порт UDP продолжит работать.');
  if (link.https && link.peers.length) note('После смены адреса или центра сертификации потребуется перевыпустить профили с HTTPS.');
}
function devices(link) {
  const group = el('div','group');
  link.peers.forEach((peer,i) => {
    const row = el('div','bar line');
    const label = el('div','grow',peer.name);
    const session = link.stats?.sessions[i];
    const connected = session?.connected;
    const status = connected ? 'В сети' : session ? 'Нет связи' : 'Нет данных';
    label.append(el('small',connected ? 'live' : '',peer.ip + ' · ' + status));
    const remove = button('peer-' + peer.id,'Отозвать',() => revoke(link,peer),'danger');
    remove.setAttribute('aria-label','Отозвать доступ · ' + peer.name);
    row.append(label,remove);
    group.append(row);
  });
  if (!group.childElementCount) group.append(el('p','line','Выданных профилей пока нет.'));
  const create = button('issue','Выдать профиль',() => issue(link));
  const heading = el('div','bar devices');
  heading.append(el('h2','grow','Устройства'),create);
  const tls = el('div','actions group');
  const edit = button('https',link.https ? 'Изменить HTTPS' : 'Включить HTTPS',() => https(link));
  edit.disabled = !!(link.stats || link.enabled);
  tls.append(line('UDP',link.endpoint),line('Локальный порт',link.port),line('HTTPS',link.https || 'Выключен'),edit);
  const hint = el('p','hint','Выключите сервер, чтобы изменить HTTPS.');
  hint.hidden = !edit.disabled;
  return [heading,group,el('h2','','Адреса сервера'),tls,hint];
}
