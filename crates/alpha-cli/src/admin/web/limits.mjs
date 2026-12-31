import {escape as esc, exhausted, platforms, platformOf} from "./model.mjs";

const mib = new Intl.NumberFormat("ru-RU",{maximumFractionDigits:1});
const main = {default:"Как у сервера",primary:"Основной каскад"};
export function clientLinks(state) {
  if (state.role !== "entry") return {};
  return {...main,...(state.reserve ? {reserve:"Резервный выход"} : {}),local:"Входной сервер"};
}

const quotaText = c => c.quota_mib ? `${mib.format(c.used_bytes / 1048576)} из ${mib.format(c.quota_mib)} МиБ` : "Без лимита";
const routeName = (c,state) => clientLinks(state)[c.route || "default"] || "Проверьте выход";
function selectedExit(choice,state,live) {
  if (choice === "default") {
    if (!state.reserve) return "primary";
    const active = state.exits?.active;
    return live && (active === "primary" || active === "reserve") ? active : null;
  }
  if (choice === "local" || choice === "primary" || (choice === "reserve" && state.reserve)) return choice;
  return null;
}

// Every profile uses the entry. Beyond it, follow the configured route,
// even for paused profiles and for a pinned exit that is currently down.
export function clientsAtHop(state,index,live = true) {
  if (index === 0) return {clients:state.clients,unknown:0};
  if (index === 9 ? !state.reserve : !state.network?.[index]) return null;
  const target = index === 9 ? "reserve" : "primary";
  let unknown = 0;
  const clients = state.clients.filter(client => {
    const exit = selectedExit(client.route || "default",state,live);
    if (!exit) unknown++;
    return exit === target;
  });
  return {clients,unknown};
}

// The assigned path and its health are independent of recent client traffic.
export function clientPath(c,state,live = true) {
  if (!c || state.role !== "entry") return null;
  const choices = clientLinks(state);
  const choice = c.route || "default";
  const policy = Object.hasOwn(choices,choice) ? choices[choice] : null;
  const follow = choice === "default";
  const exit = selectedExit(choice,state,live);
  const route = state.network || [];
  let hop = null, ok, broken = false;
  if (live && exit) {
    if (exit === "reserve") {
      hop = 9;
      ok = state.exits?.reserve_ok;
    } else if (exit === "local") {
      if (route[0]) hop = 0;
    } else {
      const last = route.at(-1);
      if (last?.index > 0 && !last.next) hop = last.index;
      if (state.reserve) ok = state.exits?.primary_ok;
      else if (route.some(h => h.next && !h.next.reached)) broken = true;
      else if (hop !== null) {
        const probe = last.internet;
        ok = !((probe?.check4 && !probe.ipv4) || (probe?.check6 && !probe.ipv6));
      }
    }
  }
  const labels = [];
  if (follow && exit) labels.push(choices[exit]);
  if (hop !== null && state.labels?.[hop]) labels.push(state.labels[hop]);
  if (broken) labels.push("Нет связи");
  else if (ok != null) labels.push(ok ? "Доступен" : "Недоступен");
  else if (exit !== "local" || hop === null) labels.push("Нет свежих данных");
  const note = state.direct && exit !== "local" ? "<small>Прямые сети идут через вход.</small>" : "";
  const detail = labels.length ? `<small>${esc(labels.join(" · "))}</small>` : "";
  return {exit,hop,summary:esc(policy || "Проверьте маршрут") + detail + note};
}

const speed = n => n ? n + " Мбит/с" : "Без лимита";

export function limitSummary(c,state) {
  const rows = [
    ...(state.role === "entry" ? [["Выход",routeName(c,state),"client_path"]] : []),
    ["Скорость",`↓ ${speed(c.down_mbps)} · ↑ ${speed(c.up_mbps)}`,"rate"],
    ["Трафик",state.ok ? quotaText(c) : "Нет данных","quota"]
  ];
  const percent = c.quota_mib > 0 && state.ok ? Math.max(0,Math.min(exhausted(c) ? 100 : 99,Math.floor(c.used_bytes * 100 / (1048576*c.quota_mib)))) : null;
  const meter = percent == null ? "" : `<span class="quota-bar"><progress value="${percent}" max="100" aria-hidden="true"></progress>${percent}%</span>`;
  return `<div class="group">${rows.map(([name,value,action]) =>
    `<button class="line setting" data-edit="${action}"><span>${name}<small>${esc(value)}</small>${action==="quota"?meter:""}</span><svg aria-hidden="true" class="chev"><use href="#right"/></svg></button>`
  ).join("")}</div>
    <p class="foot">Изменения действуют сразу. Повторно выдавать профиль не нужно.</p>
    <button class="wide plain" id="daily-back">К профилю</button>`;
}

function field(name,label,value,unit) {
  return `<label for="limit-${name}">${label}</label>
    <div class="field"><input id="limit-${name}" name="${name}" type="text" inputmode="numeric" maxlength="9"
      required value="${esc(value)}" autocomplete="off"><span>${unit}</span></div>`;
}

export function limitView(action,c,state) {
  if (action === "client_platform") {
    const current = platformOf(c);
    return `<form class="limits" data-action="client_platform">
      <label for="client-platform">Платформа роутера</label>
      <select id="client-platform" name="platform">${Object.entries(platforms).map(([key,text])=>
        `<option value="${key}"${key === current ? " selected" : ""}>${text}</option>`).join("")}</select>
      <p class="foot">Метка помогает найти профиль на схеме сети. Доступ, маршрут и ключи останутся прежними.</p>
      <p class="foot">Перед откатом панели на 0.1.5 снимите все метки платформ.</p>
      <button class="wide primary">Сохранить</button>
      <button type="button" class="wide plain" id="daily-back">К профилю</button></form>`;
  }
  let html;
  if (action === "quota") {
    html = `<p>Сейчас · ${state.ok ? quotaText(c) : "нет данных"}</p>
      ${field("mib","Новый объём",c.quota_mib || "","МиБ")}
      <p class="foot">Новый объём заменит остаток. Приём и отправка расходуют один лимит. Введите 0, чтобы его снять.</p>
      <button class="wide primary">${c.quota_mib ? "Заменить лимит" : "Установить лимит"}</button>`;
  } else if (action === "rate") {
    html = `${field("down","Загрузка на устройство",c.down_mbps || 0,"Мбит/с")}
      ${field("up","Отправка с устройства",c.up_mbps || 0,"Мбит/с")}
      <p class="foot">От 1 до 10 000 Мбит/с. Введите 0 для направления без лимита.</p>
      <button class="wide primary">Сохранить скорость</button>`;
  } else {
    html = `<label for="client-route">Выход в интернет</label>
      <select id="client-route" name="route">${Object.entries(clientLinks(state)).map(([route,text])=>
        `<option value="${route}"${route === c.route ? " selected" : ""}>${text}</option>`).join("")}</select>
      <p class="foot">«Как у сервера» учитывает автоматическое переключение. Если закрепить каскад или резерв, при обрыве останутся только прямые сети.</p>
      <p class="foot">«Входной сервер» отправляет весь разрешённый трафик напрямую. При смене выхода соединения могут прерваться.</p>
      <button class="wide primary">Сохранить маршрут</button>`;
  }
  return `<form class="limits" data-action="${action}">${html}
    <button type="button" class="wide plain" data-edit="limits">Назад</button></form>`;
}

function number(value,limit) {
  if (!/^\d{1,9}$/.test(value) || Number(value)>limit) throw new Error("Введите целое число от 0 до "+mib.format(limit)+".");
  return Number(value);
}
export function fieldsFor(action,fields,state) {
  if (action === "client_platform") {
    if (typeof fields.platform !== "string" || !Object.hasOwn(platforms,fields.platform)) {
      throw new Error("Выберите платформу из списка.");
    }
    return {platform:fields.platform};
  }
  if (action === "quota") return {mib:number(fields.mib,104857600)};
  if (action === "rate") return {up_mbps:number(fields.up,10000),down_mbps:number(fields.down,10000)};
  if (action === "client_path" && Object.hasOwn(clientLinks(state),fields.route)) return {route:fields.route};
  throw new Error("Проверьте доступные выходы и выберите маршрут заново.");
}
