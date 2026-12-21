import {date, escape as esc} from "./model.mjs";

function ago(seconds) {
  if (seconds < 60) return "Активен сейчас";
  return seconds < 3600 ? `${Math.floor(seconds/60)} мин назад` : `${Math.floor(seconds/3600)} ч назад`;
}

const name = device => device === "Web" ? "Браузер" : device === "Macintosh" ? "Mac" : esc(device);

export function sessionsView(list) {
  const rows = list.map(entry => {
    const label = name(entry.device);
    const when = date(entry.created);
    const action = entry.current ? "" :
      `<button class="plain red" data-revoke="${esc(entry.id)}" aria-label="Завершить сеанс ${label}, ${when}">Завершить</button>`;
    return `<div class="line session">
      <div><strong>${label}</strong>
      <small>Вход · ${when}</small>
      <small class="${entry.current ? "live" : ""}">${entry.current ? "Этот сеанс" : ago(entry.idle)}</small></div>${action}
    </div>`;
  });
  return `<div class="group">${rows.join("")}</div>` + (list.length > 1 ?
    '<button class="wide plain red" data-revoke="others">Завершить все другие сеансы</button>' :
    '<p class="foot">На других устройствах открытых сеансов нет.</p>');
}

export function confirmRevoke(id) {
  const all = id === "others";
  return [all ? "Завершить другие сеансы?" : "Завершить сеанс?",
    `<p>${all ? "В остальных браузерах" : "В выбранном браузере"} придётся войти заново. Подключения клиентов продолжат работать.</p>
    <button class="primary wide destroy" data-end="${esc(id)}">Завершить</button>
    <button class="plain wide" id="keep-session">Отмена</button>`];
}
