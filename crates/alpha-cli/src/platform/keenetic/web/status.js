'use strict';
function state(link) {
  if (!link.enabled) return 'Выключено';
  if (!link.stats) return 'Ожидает запуска';
  if (link.role === 'server') return 'В сети ' + link.stats.sessions.filter(s => s.connected).length + ' из ' + link.peers.length;
  const session = link.stats.sessions[0];
  if (!session) return 'Запускается…';
  if (session.connected) return 'Подключено';
  return session.attempts > 0 ? 'Подключение…' : 'Ожидает трафика';
}
function explanation(link, events) {
  if (!link.enabled) return '';
  if (!link.stats) {
    const last = events.find(e => e.slot === link.slot);
    const why = {
      overlap:'Проверьте адреса туннеля. Подсеть может пересекаться с другой сетью роутера.',
      occupied:'Интерфейс уже занят. Проверьте его номер и режим постоянного TUN.',
      missing_device:'KeeneticOS ещё не создала интерфейс. Проверьте его номер и режим.',
      start_failed:'Проверьте поддержку TUN, адрес, MTU и свободные порты.',
      interrupted:'Служба прервалась. Проверьте журнал событий.'
    };
    return (why[last?.code] || 'Пока не удалось запустить службу.') + ' Alpha повторит запуск автоматически.';
  }
  if (link.role === 'server') return '';
  const session = link.stats.sessions[0];
  if (!session || session.connected) return '';
  return session.attempts > 0 ? 'Сервер пока не ответил. Проверьте его адрес, порт и правила доступа.' :
    'Клиент готов. Сеанс начнётся, когда через интерфейс пройдёт первый пакет. Проверьте маршруты или политику в KeeneticOS.';
}
function duration(seconds) {
  const h = Math.floor(seconds / 3600);
  const m = Math.floor(seconds / 60) % 60;
  return h ? h + ' ч ' + m + ' мин' : m + ' мин ' + seconds % 60 + ' с';
}
function exitPanel(link, previous) {
  if (link.role !== 'client' || !link.enabled || !link.stats?.sessions[0]?.connected) return [];
  const {slot,id} = link;
  const profile = slot + '/' + id;
  // Keep only the current DOM across status refreshes. A new selection gets an empty result.
  if (previous?.dataset.profile === profile) return [previous];
  const block = el('section');
  block.id = 'exitCheck';
  block.dataset.profile = profile;
  const actions = el('div','group exit-actions');
  const result = el('p','hint');
  result.setAttribute('role','status');
  let busy = false;
  async function check(version) {
    if (busy || !block.isConnected) return;
    busy = true;
    for (const item of actions.children) item.setAttribute('aria-disabled','true');
    result.className = 'hint';
    result.textContent = 'Проверяем IPv' + version + '…';
    try {
      const {ip,country} = await api({slot,id,action:{kind:'check_exit',family:'v' + version}});
      if (block.isConnected) result.textContent = 'IPv' + version + ' · ' + ip + ' · ' + country;
    } catch (error) {
      if (!block.isConnected) return;
      if (error.message === errors[401]) { logout(); alertText(error.message); return; }
      result.className = 'hint danger';
      result.textContent = error.message;
    } finally {
      busy = false;
      for (const item of actions.children) item.setAttribute('aria-disabled','false');
    }
  }
  for (const version of [4,6]) actions.append(button('exit' + version,'Проверить IPv' + version,() => check(version)));
  block.append(el('h2','','Выход роутера'),
    el('p','hint','Cloudflare увидит внешний IP-адрес роутера через этот туннель. Устройства в локальной сети могут использовать другой маршрут.'),
    actions,result);
  return [block];
}
if (typeof module !== 'undefined') module.exports = {state,explanation,duration,exitPanel};
