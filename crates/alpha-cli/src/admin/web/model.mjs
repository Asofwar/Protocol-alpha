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

// Rates are bytes per second, like the aggregate chart. Stored totals
// outlive a failed poll, but its rates can no longer be shown as current.
export function transfer(client,live) {
  const t = client.traffic;
  const row = (name,kind,bytes) => ({name,kind,
    volume:bytes == null ? "Нет данных" : size(bytes),
    rate:live && t?.[kind] != null ? size(t[kind],true) : null
  });
  return [row("Получено","rx",t?.received),row("Отправлено","tx",t?.sent)];
}

export const exhausted = c => c.quota_mib > 0 && c.used_bytes >= c.quota_mib * 1048576;

export function active(c, at) {
  return c.enabled && !exhausted(c) && !!c.traffic?.last && at - c.traffic.last < 60;
}

export function activity(c, at, ok) {
  if (c.expired) return "Срок истёк";
  if (!c.enabled) return "На паузе";
  if (!ok) return "Нет данных";
  if (exhausted(c)) return "Лимит исчерпан";
  if (!c.traffic?.last) return "Нет трафика";
  if (active(c, at)) return "Сейчас";
  const delta = at - c.traffic.last;
  if (delta < 3600) return Math.floor(delta / 60) + " мин назад";
  if (delta < 86400) return Math.floor(delta / 3600) + " ч назад";
  return Math.floor(delta / 86400) + " дн назад";
}

export function groups(clients) {
  return [...new Set(clients.map(c => c.group).filter(Boolean))].sort((a,b) => a.localeCompare(b,"ru"));
}

export const platforms = Object.freeze({
  unknown:"Без метки", openwrt:"OpenWrt", keenetic:"Keenetic", routeros:"MikroTik RouterOS"
});

export function platformOf(c) {
  return typeof c.platform === "string" && Object.hasOwn(platforms,c.platform) ? c.platform : "unknown";
}

export function exitGuide(client) {
  const platform = client && platformOf(client);
  if (platform === "routeros")
    return "В оболочке клиентского контейнера MikroTik выполните «alpha routeros check-exit v4» или «alpha routeros check-exit v6». " +
      "Вставьте адрес из поля ip. Для старого образа проверьте IP на устройстве, которое выходит через туннель Alpha.";
  if (platform === "openwrt" || platform === "keenetic") {
    const path = platform === "openwrt"
      ? "В LuCI на OpenWrt откройте «Состояние → Protocol Alpha». У клиента, подключённого к одному серверу, нажмите"
      : "В панели Alpha на Keenetic выберите подключённый клиент. В разделе «Выход роутера» нажмите";
    return path + " «Проверить IPv4» или «Проверить IPv6». Вставьте сюда только IP. У устройств за роутером внешний адрес может отличаться.";
  }
  return "Подключите устройство к Alpha и проверьте его внешний адрес. На Android откройте «Выход в интернет» в подключённом профиле.";
}

function platformLabel(c) {
  const key = platformOf(c);
  return key === "unknown" ? "" : platforms[key];
}

const shortDate = new Intl.DateTimeFormat("ru-RU",{day:"numeric",month:"short"});
export function termNote(c) {
  const until = c.expires_at && !c.expired ? "до " + shortDate.format(c.expires_at*1000) : "";
  return [platformLabel(c),until,c.group].filter(Boolean).join(" · ");
}

export function matching(state, filter, query, group = "", platform = "") {
  const needle = query.trim().toLowerCase();
  return state.clients.filter(c => {
    if (filter === "active" && (!state.ok || !active(c, state.at))) return false;
    if (filter === "paused" && (c.enabled || c.expired)) return false;
    if (filter === "expired" && !c.expired) return false;
    if (group && c.group !== group) return false;
    if (platform && platformOf(c) !== platform) return false;
    return !needle || [c.name, c.ip, c.ipv6, c.group || "", platformLabel(c)].some(text => text.toLowerCase().includes(needle));
  });
}

export function escape(text) {
  return String(text).replace(/[&<>"']/g, ch =>
    ({"&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#39;"})[ch]);
}

export function initials(name) {
  return (name.match(/[\p{L}\p{N}]+/gu) || ["?"]).slice(0,2).map(part => Array.from(part)[0]).join("").toUpperCase();
}

// Keep one readable stem across the two downloads and the system share sheet.
// The fixed prefix also protects names reserved by Windows.
export function profileFiles(name,{id,profile,qr},browser = window) {
  const words = Array.from(name.normalize("NFC")).slice(0,48).join("").match(/[\p{L}\p{N}]+/gu) || [];
  const stem = ["Alpha",...words,Number.isSafeInteger(id) ? id : null].filter(Boolean).join("-");
  const toml = {name:stem+".toml",type:"application/toml",data:profile};
  let png = null, file = null;
  if (qr) {
    try {
      const bytes = atob(qr);
      if (bytes.startsWith("\x89PNG\r\n\x1a\n")) {
        png = {name:stem+".png",type:"image/png",data:Uint8Array.from(bytes,c=>c.charCodeAt(0))};
      }
    } catch { /* The TOML is enough to import the profile. */ }
  }
  const nav = browser.navigator;
  if (typeof browser.File === "function" && typeof nav?.share === "function" && typeof nav.canShare === "function") {
    try {
      const candidate = new browser.File([profile],toml.name,{type:toml.type});
      if (nav.canShare({files:[candidate]})) file = candidate;
    } catch { /* Downloads remain available when file sharing is blocked. */ }
  }
  return {toml,png,file};
}

// Call from the click itself. A profile must never become a link or a text preview.
export async function shareProfile(file,event,nav = navigator) {
  if (!file || !event.isTrusted || nav.userActivation?.isActive === false) return "";
  try {
    await nav.share({files:[file]});
  } catch (error) {
    if (error?.name !== "AbortError") return "Не удалось передать файл. Скачайте TOML и отправьте его вручную.";
  }
  return "";
}

// Quote CSV fields, including values that a spreadsheet would treat as a formula.
function field(value) {
  const text = String(value);
  return '"' + (/^[\s=+\-@]/u.test(text) ? "'" : "") + text.replaceAll('"','""') + '"';
}

export function csv(data) {
  const iso = value => value ? new Date(value * 1000).toISOString() : "";
  const rows = [["ID","Клиент","IPv4","IPv6","Доступ","Принято, байт","Отправлено, байт","Последняя активность, UTC","Начало сбора, UTC","Время выгрузки, UTC","Группа","Доступ до, UTC","Срок истёк","Маршрут","Квота в МиБ","Из квоты, байт","Загрузка, Мбит/с","Отправка, Мбит/с","Платформа роутера"]];
  for (const c of data.clients) {
    rows.push([c.id, c.name, c.ip, c.ipv6, c.enabled && !exhausted(c) ? "Да" : "Нет", c.traffic?.received ?? "",
      c.traffic?.sent ?? "", iso(c.traffic?.last), iso(data.since), iso(data.at),c.group || "",iso(c.expires_at),c.expired ? "Да" : "Нет",
      c.route || "default",c.quota_mib || 0,c.used_bytes || 0,c.down_mbps || 0,c.up_mbps || 0,platformLabel(c)]);
  }
  return "\uFEFF" + rows.map(row => row.map(field).join(";")).join("\r\n") + "\r\n";
}
