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
if (typeof module !== 'undefined') module.exports = {state,explanation,duration};
