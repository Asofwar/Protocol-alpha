import {date, escape as esc} from "./model.mjs";

const filters = {all:"Все", access:"Доступ", clients:"Клиенты", network:"Сеть"};

const profile = id => Number.isSafeInteger(id) && id > 0 ? "Профиль №" + id : "";
const server = hop => hop === 9 ? "Резерв" : Number.isInteger(hop) && hop >= 0 && hop <= 7 ? "Узел " + (hop+2) : "";
const node = hop => hop === 9 ? "Резерв" : Number.isInteger(hop) && hop >= 0 && hop <= 8 ? "Узел " + (hop+1) : "";
const link = hop => hop === 9 ? "Резерв" : Number.isInteger(hop) && hop >= 0 && hop <= 7 ? `Участок ${hop+1}–${hop+2}` : "";

const actions = {
  login_token:["access","Вход по ключу администратора"],
  login_totp:["access","Вход с одноразовым кодом"],
  login_passkey:["access","Вход по ключу доступа"],
  login_passkey_totp:["access","Вход по ключу доступа и коду"],
  begin_totp:["access","Запрос QR-кода для входа"],
  begin_passkey:["access","Начало регистрации ключа доступа"],
  logout:["access","Выход из панели"],
  revoke:["access","Завершение сеанса"],
  revoke_others:["access","Завершение других сеансов"],
  enable_totp:["access","Включение проверки по коду"],
  disable_totp:["access","Отключение проверки по коду"],
  add_passkey:["access","Добавление ключа доступа"],
  remove_passkey:["access","Отзыв ключа доступа"],
  issue_server:["network","Приглашение для сервера",server],
  cancel_server:["network","Отмена приглашения для сервера"],
  take_invite:["network","Получение настроек сервера",server],
  label_node:["network","Переименование узла",node],
  exit_primary:["network","Выбор основного маршрута"],
  exit_reserve:["network","Выбор резервного выхода"],
  exit_auto:["network","Автоматический выбор выхода"],
  transport_tcp:["network","Переход на TCP",link],
  transport_udp:["network","Переход на UDP",link],
  speedtest:["network","Замер скорости",n => n === 8 ? "Весь каскад" : link(n)],
  create:["clients","Создание профиля"],
  rate:["clients","Изменение лимита скорости",profile],
  quota:["clients","Изменение лимита трафика",profile],
  client_path:["clients","Изменение маршрута",profile],
  terms:["clients","Изменение группы, срока или платформы",profile],
  rename:["clients","Переименование клиента",profile],
  resume:["clients","Возобновление доступа",profile],
  pause:["clients","Приостановка доступа",profile],
  offer:["clients","Создание ссылки на профиль"],
  cancel_offer:["clients","Отмена ссылки на профиль"],
  claim:["clients","Получение профиля по ссылке"],
  reissue:["clients","Замена профиля",profile],
  delete:["clients","Удаление профиля",profile]
};

export function auditView(report, filter = "all", limit = 20) {
  if (typeof filter !== "string" || !Object.hasOwn(filters,filter)) filter = "all";
  const buttons = Object.entries(filters).map(([value,label]) =>
    `<button type="button" data-audit-filter="${value}" aria-pressed="${value === filter}">${label}</button>`);
  const rows = [];
  for (const {event, at, outcome} of report.entries) {
    const [category,name,target] = typeof event?.action === "string" && Object.hasOwn(actions,event.action) ?
      actions[event.action] : ["all","Неизвестное действие"];
    if (filter !== "all" && category !== filter) continue;
    const number = target?.(event?.number);
    const when = Number.isSafeInteger(at) && at > 0 && at <= 8640000000000 ? date(at) : "Время неизвестно";
    const status = outcome === "ok" ? "Выполнено" : outcome === "denied" ? "Отклонено" : "Нет подтверждения";
    rows.push(`<div class="line session" role="listitem"><div>
      <strong>${esc(name)}${number ? " · " + esc(number) : ""}</strong>
      <small>${esc(when)} · <span class="${outcome === "denied" ? "red" : ""}">${status}</span></small>
    </div></div>`);
  }
  const warning = report.warning ?
    '<p role="alert" class="red">Панель не может сохранить журнал. При перезапуске новые записи могут пропасть. Проверьте права на каталог журнала и место на диске.</p>' : "";
  const empty = report.entries.length ? "В этом разделе пока нет записей." : "Здесь появятся входы в панель и изменения настроек.";
  const next = Math.min(20, rows.length - limit);
  const summary = rows.length ? "Показано " + Math.min(limit, rows.length) + " из " + rows.length : "Записей нет";
  const total = `<div class="audit-total"><span role="status">${summary}</span>
    <button class="plain" type="button" id="update-audit">Обновить</button></div>`;
  const list = rows.length ? `<div class="group" role="list">${rows.slice(0,limit).join("")}</div>` :
    `<p class="foot">${empty}</p>`;
  const more = next > 0 ? `<button class="plain wide" type="button" id="more-audit">Показать ещё ${next}</button>` : "";
  return `<div class="segments audit-filters" role="group" aria-label="Тип действия">${buttons.join("")}</div>` +
    total + warning + list + more;
}
