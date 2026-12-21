// Presentation helpers. All byte counts and rates are from the client's POV.
const decimal = new Intl.NumberFormat("ru-RU", {maximumFractionDigits: 1});
const dateFormat = new Intl.DateTimeFormat("ru-RU", {day:"numeric", month:"short", year:"numeric", hour:"2-digit", minute:"2-digit"});
export const date = seconds => dateFormat.format(seconds * 1000);
export const total = c => (c.traffic?.received || 0) + (c.traffic?.sent || 0);
export function size(value, rate = false) {
  let index = 0;
  while (value >= 1000 && index < 4) { value /= 1000; index++; }
  return decimal.format(value) + "\u00a0" + ["Б","КБ","МБ","ГБ","ТБ"][index] + (rate ? "/с" : "");
}

export function active(c, at) {
  return c.enabled && !!c.traffic?.last && at - c.traffic.last < 60;
}

export function activity(c, at, ok) {
  if (!c.enabled) return "На паузе";
  if (!ok) return "Нет данных";
  if (!c.traffic?.last) return "Нет трафика";
  if (active(c, at)) return "Сейчас";
  const delta = at - c.traffic.last;
  if (delta < 3600) return Math.floor(delta / 60) + " мин назад";
  if (delta < 86400) return Math.floor(delta / 3600) + " ч назад";
  return Math.floor(delta / 86400) + " дн назад";
}

export function matching(state, filter, query) {
  const needle = query.trim().toLowerCase();
  return state.clients.filter(c => {
    if (filter === "active" && (!state.ok || !active(c, state.at))) return false;
    if (filter === "paused" && c.enabled) return false;
    return !needle || [c.name, c.ip, c.ipv6].some(text => text.toLowerCase().includes(needle));
  });
}

export function escape(text) {
  return String(text).replace(/[&<>"']/g, ch =>
    ({"&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#39;"})[ch]);
}

export function initials(name) {
  return (name.match(/[\p{L}\p{N}]+/gu) || ["?"]).slice(0,2).map(part => Array.from(part)[0]).join("").toUpperCase();
}

// Quote CSV fields, including values that a spreadsheet would treat as a formula.
function field(value) {
  const text = String(value);
  return '"' + (/^[\s=+\-@]/u.test(text) ? "'" : "") + text.replaceAll('"','""') + '"';
}

export function csv(data) {
  const iso = value => value ? new Date(value * 1000).toISOString() : "";
  const rows = [["ID","Клиент","IPv4","IPv6","Доступ","Принято, байт","Отправлено, байт","Последняя активность, UTC","Начало сбора, UTC","Время выгрузки, UTC"]];
  for (const c of data.clients) {
    rows.push([c.id, c.name, c.ip, c.ipv6, c.enabled ? "Да" : "Нет", c.traffic?.received ?? "",
      c.traffic?.sent ?? "", iso(c.traffic?.last), iso(data.since), iso(data.at)]);
  }
  return "\uFEFF" + rows.map(row => row.map(field).join(";")).join("\r\n") + "\r\n";
}
