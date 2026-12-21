import {escape as esc} from "./model.mjs";

const number = new Intl.NumberFormat("ru-RU",{maximumFractionDigits:2});
const subnets = new Intl.PluralRules("ru");
const symbol = id => `<svg aria-hidden="true"><use href="#${id}"/></svg>`;

export function bits(value) {
  if (value == null) return "—";
  let unit = 0;
  while (value >= 1000 && unit < 4) {unit++; value /= 1000;}
  return number.format(value) + "\u00a0" + ["бит/с","Кбит/с","Мбит/с","Гбит/с","Тбит/с"][unit];
}
const delay = link => link.rtt_us == null ? "Нет замера" : number.format(link.rtt_us/1000) + "\u00a0мс";
const loss = link => link.attempts ? number.format(100*link.missed/link.attempts) + "\u00a0%" : "—";

export function checkRoute(state) {
  const route = state.network;
  if (!route?.length) return "Нет свежего отчёта о сети.";
  for (const hop of route) {
    const id = hop.index + 1;
    if (hop.next && !hop.next.reached) return `Нет связи между узлами ${id} и ${id+1}.`;
    if (hop.next && !route[id]) return `Узел ${id+1} отвечает, но не передаёт отчёт.`;
  }
  for (const hop of route) {
    const probe = hop.internet;
    if (!probe) continue;
    for (const version of [4,6]) {
      if (probe["check"+version] && !probe["ipv"+version]) {
        return `Узел ${hop.index+1} не прошёл проверку выхода по IPv${version}.`;
      }
    }
  }
  return "";
}

function name(hop) {
  if (!hop.index) return hop.next ? "Вход" : "Сервер";
  return hop.next ? "Промежуточный узел" : "Выход";
}
function label(hop) { return `${hop.index+1}. ${name(hop)}`; }

function point(icon, title, hint, index, tone) {
  const control = index == null ? "div" : "button";
  return `<${control} class="station ${tone}" ${index == null ? "" : `data-hop="${index}"`}>
    <span class="station-icon">${symbol(icon)}</span>
    <span><strong>${esc(title)}</strong><small>${esc(hint)}</small></span>
    ${index == null ? "" : symbol("right")}</${control}>`;
}

export function routeMap(state) {
  const route = state.network || [];
  if (!route.length) return '<p class="empty">Проверьте службу alpha-observer на сервере.</p>';
  let html = point("people","Клиенты",state.pool,null,"start");
  html += '<div class="track"><span>UDP · '+esc(state.endpoint)+'</span></div>';
  for (const hop of route) {
    const link = hop.next;
    const hint = hop.index ? "Узел на связи" : state.domain || state.endpoint;
    html += point(link ? "server" : "network",label(hop),hint,hop.index,link ? "transit" : "finish");
    if (!hop.index && state.direct) html += `<div class="fork">Прямой выход · ${state.direct} ${subnets.select(state.direct)==="one" ? "сеть" : subnets.select(state.direct)==="few" ? "сети" : "сетей"}</div>`;
    if (!link) continue;
    const status = link.reached ? delay(link) : "Нет ответа";
    html += `<div class="track hop-link${link.reached ? "" : " broken"}">
      <span><b>${link.tcp ? "TCP" : "UDP"}</b> · ${status}</span>
      <span class="flow"><span class="tx">${symbol("up")}<span class="sr">Отправка </span>${bits(link.tx_bps)}</span>
      <span class="rx">${symbol("down")}<span class="sr">Приём </span>${bits(link.rx_bps)}</span></span></div>`;
    if (!route[hop.index+1]) {
      html += point("server","Узел "+(hop.index+2),link.reached ? "Нет отчёта" : "Связь прервана",null,"lost");
    }
  }
  return html;
}

function checks(probe) {
  const rows = [];
  for (const version of [4,6]) {
    if (!probe?.["check"+version]) continue;
    const ip = probe["ipv"+version];
    rows.push(["IPv"+version,ip || "Нет ответа",Boolean(ip)]);
  }
  return rows;
}

export function exits(state, values) {
  const last = state.network?.at(-1);
  if (!last || last.next) {
    return '<div class="group line">Нет данных с выхода</div><p class="foot">Проверьте связь между узлами.</p>';
  }
  const rows = checks(last.internet);
  const primary = rows.length ? values(rows) +
    `<p class="foot">Узел ${last.index+1} · проверено ${Math.max(0,state.at-last.internet.at)} с назад.</p>` :
    '<div class="group line">Адрес не проверялся</div><p class="foot">Чтобы проверить IPv6, выполните на выходном сервере <code>sudo alphactl probe v6</code>. Для IPv4 укажите <code>v4</code>.</p>';
  if (!state.direct || !last.index) return primary;
  const local = checks(state.network[0].internet);
  return primary + "<h2>Прямой выход</h2>" + values([["Сетей",state.direct],...local]);
}

export function hopDetails(state, index, values) {
  const hop = state.network[index];
  if (!hop) return null;
  const info = [["Данные получены",Math.max(0,state.at-hop.at)+" с назад"]];
  if (!index) info.push(["Для клиентов",state.endpoint]);
  const link = hop.next;
  if (link) {
    info.push(["До узла "+(index+2),link.reached ? "На связи" : "Нет ответа",link.reached],
      ["Транспорт",link.tcp ? "HTTP/2 · TLS · TCP" : "UDP"],
      ["Задержка",delay(link)],["Потери ICMP",link.attempts ? `${loss(link)} · ${link.missed} из ${link.attempts}` : "Нет замеров"],
      ["Отправка",bits(link.tx_bps)],["Приём",bits(link.rx_bps)]);
  }
  const ips = checks(hop.internet);
  const html = values(info) + (ips.length ? "<h2>Внешний адрес узла</h2>"+values(ips) : "") +
    '<p class="foot">Для диагностики на сервере выполните <code>sudo alphactl doctor</code>.</p>';
  return [label(hop),html];
}

// One notification per sustained transition, including recovery. A
// transient missing report on first connection should not wake the user.
export function changes() {
  let current = "", previous = "";
  return issue => {
    const stable = previous === issue;
    previous = issue;
    if (!stable || current === issue) return "";
    current = issue;
    return issue || "Связь восстановлена";
  };
}
