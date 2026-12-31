import {escape as esc, size, date, platforms, platformOf} from "./model.mjs";
import {clientsAtHop} from "./limits.mjs";

const number = new Intl.NumberFormat("ru-RU",{maximumFractionDigits:2});
const subnets = new Intl.PluralRules("ru");
const symbol = id => `<svg aria-hidden="true"><use href="#${id}"/></svg>`;

export function bits(value) {
  if (value == null) return "—";
  let unit = 0;
  while (value >= 1000 && unit < 4) {unit++; value /= 1000;}
  return number.format(value) + "\u00a0" + ["бит/с","Кбит/с","Мбит/с","Гбит/с","Тбит/с"][unit];
}
const latency = us => us == null ? "Нет замера" : number.format(us/1000) + "\u00a0мс";
const percent = value => value == null ? "—" : number.format(value)+"\u00a0%";
const lossRate = link => link.attempts ? 100*link.missed/link.attempts : null;
const loss = link => percent(lossRate(link));

export const exitNames = {auto:"Автоматический выбор",primary:"Основной маршрут",reserve:"Резервный выход"};
export function selectAllowed(state,choice) {
  const exits = state?.exits;
  return !!exits && choice !== exits.mode && (choice === "auto" ||
    choice === "primary" && exits.primary_ok || choice === "reserve" && exits.reserve_ok);
}

export function exitRows(state) {
  const e = state.exits;
  if (!e) return [["Проверка путей","Нет данных",false]];
  const row = (mode,name,ok) => [name,ok ? (mode === e.active ? "Используется" : "Доступен") :
    (mode === "reserve" && state.reserve_available ? "Не подключён" : "Недоступен"),ok];
  return [row("primary","Основной",e.primary_ok),row("reserve","Резерв",e.reserve_ok)];
}

export function pathChange(previous,current) {
  if (!previous || !current || previous.active === current.active) return "";
  return current.active === "reserve" ? "Клиенты переведены на резервный выход." : "Клиенты вернулись на основной маршрут.";
}

export function checkRoute(state) {
  if (state.reserve && !state.exits) return "Нет данных о выборе выхода. Проверьте службу alpha-exit.";
  if (state.exits?.active === "reserve" && !state.exits.reserve_ok) return "Резервный выход недоступен.";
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
function label(state,hop) {
  const alias = state.labels?.[hop.index];
  return hop.index === 9 ? alias || "Резервный выход" : `${hop.index+1}. ${alias || name(hop)}`;
}
function uptime(seconds) {
  const days = Math.floor(seconds/86400);
  return (days ? days+" дн. " : "") + Math.floor(seconds/3600)%24+" ч "+Math.floor(seconds/60)%60+" мин";
}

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
    html += point(link ? "server" : "network",label(state,hop),state.labels?.[hop.index] ? name(hop)+" · "+hint : hint,hop.index,link ? "transit" : "finish");
    if (!hop.index && state.direct) html += `<div class="fork">Прямой выход · ${state.direct} ${subnets.select(state.direct)==="one" ? "сеть" : subnets.select(state.direct)==="few" ? "сети" : "сетей"}</div>`;
    if (!hop.index && state.reserve) {
      const status = state.exits?.active === "reserve" ? "выбран" : state.exits?.reserve_ok ? "готов" : "нет связи";
      html += '<button class="fork standby" data-hop="9">'+esc(label(state,{index:9}))+' · '+status+symbol("right")+'</button>';
    }
    if (!link) continue;
    const status = (link.reached ? latency(link.rtt_us) : "Нет ответа") +
      (link.missed ? " · Потери ICMP "+loss(link) : "");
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
  if (state.reserve && !state.exits) return '<div class="group line">Нет свежих данных о маршруте</div>';
  const reserve = state.exits?.active === "reserve";
  const last = reserve ? (state.exits.reserve_connected && {index:9,internet:state.exits.reserve_exit}) : state.network?.at(-1);
  if (!last || last.next) {
    return '<div class="group line">Нет данных с выхода</div><p class="foot">Проверьте связь между узлами.</p>';
  }
  const rows = checks(last.internet);
  const primary = last.internet && rows.length ? values(rows) +
    `<p class="foot">${reserve ? "Резервный выход" : "Узел "+(last.index+1)} · проверено ${Math.max(0,state.at-last.internet.at)} с назад.</p>` :
    '<div class="group line">Адрес не проверялся</div><p class="foot">Чтобы проверить IPv6, выполните на выходном сервере <code>sudo alphactl probe v6</code>. Для IPv4 укажите <code>v4</code>.</p>';
  if (!state.direct || !last.index) return primary;
  const local = checks(state.network?.[0]?.internet);
  return primary + "<h2>Прямой выход</h2>" + values([["Сетей",state.direct],...local]);
}

// Each intermediate node must have explicitly delegated control. A
// reachable observer on its own is never permission to change a link.
export function canSwitch(state,index) {
  const nodes = state.network || [];
  return Number.isInteger(index) && index >= 0 && index < 8 &&
    nodes.length > index+1 && nodes.slice(1,index+2).every((hop,k) =>
      hop.managed && nodes[k].next?.reached);
}

export function switchResult(state, job, time) {
  const link = state.network?.[job.hop]?.next;
  const segment = "Участок "+(job.hop+1)+" → "+(job.hop+2);
  const mode = job.tcp ? "TCP" : "UDP";
  if (link?.reached && link.tcp === job.tcp && state.network[job.hop+1])
    return {done:true, message:segment+" работает по "+mode+"."};
  if (time >= job.until) {
    const note = link?.reached ? "Сейчас используется "+(link.tcp ? "TCP" : "UDP")+"." : "Проверьте связь с узлом.";
    return {done:true, message:segment+". Переход на "+mode+" не подтверждён. "+note};
  }
  return {done:false, message:segment+". Проверяем связь по "+mode+"…"};
}

// Only segment indexes or the primary hop count may leave the browser.
export function speedCommand(target) {
  return target.hops ? {action:"speedtest_chain",hops:target.hops} : {action:"speedtest",hop:target.hop};
}

// A partial report can end at a relay. Only an explicit exit confirms the
// length of the primary route. The reserve, even if active, is a separate test.
function chainTarget(state,route) {
  if (state.role !== "entry" || !state.next || !state.ok || route.length < 2 || route.length > 9 ||
      !Number.isSafeInteger(state.at) || route.at(-1)?.next !== null) return null;
  const hops = route.length-1, modes = [];
  for (let i = 0; i <= hops; i++) {
    const hop = route[i];
    // Match the observer's clock skew and report expiry.
    if (hop?.index !== i || !Number.isSafeInteger(hop.at) || hop.at > state.at+5 || state.at-hop.at > 45) return null;
    if (i === hops) break;
    if (hop.next?.reached !== true || typeof hop.next.tcp !== "boolean" || (i && !hop.managed)) return null;
    modes.push(hop.next.tcp ? "TCP" : "UDP");
  }
  return {hops,entry:state.endpoint,first:state.next,title:label(state,route[0])+" → "+label(state,route[hops]),
    transport:modes.join(" → "),allow:!route[hops].managed};
}
export function speedTarget(state, index) {
  const route = state?.network;
  if (!route?.length) return null;
  if (index === "chain") return chainTarget(state,route);
  if (index === 9 && state.reserve === true && state.exits?.reserve_connected === true)
    return {hop:index,entry:state.endpoint,title:label(state,route[0])+" → "+label(state,{index}),transport:"TCP",allow:true};
  if (!Number.isInteger(index) || index < 0 || index >= 8 || !route[index+1] ||
      typeof route[index]?.next?.tcp !== "boolean" ||
      !route.slice(0,index+1).every((hop,i) => hop.next?.reached === true && (!i || hop.managed))) return null;
  return {hop:index,entry:state.endpoint,first:state.next,title:label(state,route[index])+" → "+label(state,route[index+1]),
    transport:route[index].next.tcp ? "TCP" : "UDP", allow:!route[index+1].managed};
}

// Recheck the route both at confirmation and when the reply arrives.
export function sameSpeedTarget(state,target) {
  const current = speedTarget(state,target.hops ? "chain" : target.hop);
  return !!current && current.entry === target.entry && current.first === target.first &&
    current.transport === target.transport && current.hops === target.hops &&
    current.title === target.title && current.allow === target.allow;
}

function speedSamples(report,target) {
  if (!target || !report || typeof report !== "object" || "error" in report || "status" in report) return null;
  const chain = target.hops != null;
  if (chain ? report.hops !== target.hops || "hop" in report :
      report.hop !== target.hop || "hops" in report) return null;
  const samples = [report.up,report.down];
  if (samples.some(s => !Number.isInteger(s?.bytes) || s.bytes <= 0 || s.bytes > 64*1024**2 ||
      s.bytes%32768 || !Number.isInteger(s.us) || s.us < 1 || s.us > 15000000)) return null;
  return samples;
}

const rate = s => s.bytes*8000000/s.us;

export function speedView(report,target) {
  const samples = speedSamples(report,target);
  if (!samples) return null;
  const chain = target.hops != null;
  return '<p>'+esc(target.title)+' · '+esc(target.transport)+'</p><div class="group speed-result">' +
    samples.map((s,i) => '<div class="line"><div class="rate">'+
      '<span class="'+(i ? 'rx' : 'tx')+'">'+symbol(i ? "down" : "up")+(i ? "Обратно" : chain ? "К выходу" : "К соседу")+
      '</span><strong>'+bits(rate(s))+'</strong></div><small>'+number.format(s.bytes/1024**2)+
      ' МиБ<br>за '+number.format(s.us/1000000)+' с</small></div>').join("") +
      '</div><p class="foot">'+(chain ? "Скорость одного потока от входа до основного выхода." :
        "Результат одного TCP-потока внутри туннеля.")+" Повторить проверку можно через минуту.</p>";
}

// A complete primary route and a connected reserve must both be healthy.
// Apply failover.rs's freshness window against the server's clock.
function speedContext(state) {
  const exits = state?.exits;
  if (state?.ok !== true || exits?.primary_ok !== true || exits.reserve_ok !== true ||
      !["primary","reserve"].includes(exits.active) || !Number.isSafeInteger(exits.at) ||
      Math.abs(state.at-exits.at) > 20) return null;
  const primary = speedTarget(state,"chain"), reserve = speedTarget(state,9);
  if (!primary || !reserve) return null;
  const ips = probe => [probe?.ipv4,probe?.ipv6];
  return JSON.stringify([state.since,state.domain,state.labels,primary,reserve,exits.mode,exits.active,exits.since,
    ips(state.network.at(-1).internet),ips(exits.reserve_exit)]);
}

function speedDifference(rows) {
  const main = rows.find(row => row.path === "primary"), spare = rows.find(row => row.path === "reserve");
  if (!main || !spare) return "";
  const delta = i => {
    const value = spare.rates[i]-main.rates[i];
    if (value && Math.abs(value) < 0.005) return "≈0";
    return (value < 0 ? "−" : value > 0 ? "+" : "") + number.format(Math.abs(value));
  };
  return `<tr class="speed-delta"><th scope="row">Резерв относительно основного
    <small>Независимые замеры<br>Основной · ${clock.format(main.at)}<br>Резерв · ${clock.format(spare.at)}</small></th>
    <td>${delta(0)}</td><td>${delta(1)}</td></tr>`;
}

// Preserve the history after an outage, but never revive an old pair.
export function speedHistory() {
  let entry, context, rows = [];
  return (state,now,target,report,live=true) => {
    if (!state?.endpoint || state.endpoint !== entry) rows = [];
    entry = state?.endpoint;
    rows = rows.filter(row => row.at <= now && now-row.at < 3600000);
    const samples = live && speedSamples(report,target);
    const current = live && (rows.length || samples) ? speedContext(state) : null;
    if (current !== context) for (const row of rows) row.path = null;
    context = current;
    if (entry && samples && sameSpeedTarget(state,target)) {
      const path = target.hops ? "primary" : target.hop === 9 ? "reserve" : null;
      const kind = path === "primary" ? "Каскад" : path === "reserve" ? "Резерв" : "Участок";
      const rates = samples.map(s => rate(s)/1e6);
      const html = `<tr><th scope="row">${kind} · ${clock.format(now)}
        <small>${esc(target.title)} · ${esc(target.transport)}</small></th>
        <td class="tx">${number.format(rates[0])}</td>
        <td class="rx">${number.format(rates[1])}</td></tr>`;
      rows = [{at:now,html,rates,path:context && path},...rows.slice(0,11)];
    }
    return speedDifference(rows) + rows.map(row => row.html).join("");
  };
}

// Three four-second observer intervals, also the lifetime of a process sample.
const maxGap = 12;
const hostCpu = cpu => Number.isInteger(cpu) && cpu >= 0 && cpu <= 100 ? cpu : null;

// Reports arrive independently at each hop. Never stitch two transports
// together. A terminal server can still report its own CPU utilization.
export function sampleLinks(previous, route = []) {
  return route.map(({index,at,next,alpha,resources}) => {
    if (!next && !resources) return [];
    const history = previous[index] || [], last = history.at(-1);
    const {tcp,reached,rx_bps,tx_bps,rtt_us,missed,attempts} = next || {};
    const sample = {at,tcp,reached,rx_bps,tx_bps,rtt_us,missed,attempts,
      uptime:resources?.uptime,cpu:hostCpu(resources?.cpu)};
    const proc = alpha?.find(p => p.name === "pa-down");
    if (proc && proc.at <= at && at-proc.at <= maxGap) {
      const {cpu,rss_bytes,generation,tcp_retrans,queue_drops} = proc;
      sample.proc = {at:proc.at,cpu,rss_bytes,generation,tcp_retrans,queue_drops};
    }
    if (!last || at < last.at || last.tcp !== tcp) return [sample];
    if (at === last.at) return history;
    return [...history.filter(p => at-p.at <= 300).slice(-99),sample];
  });
}

const clock = new Intl.DateTimeFormat("ru-RU",{hour:"2-digit",minute:"2-digit",second:"2-digit"});
const stamp = seconds => clock.format(seconds*1000);

function trend(points,key,format,ceiling) {
  const start = points[0].at, duration = points.at(-1).at-start;
  const valid = points.filter(p => Number.isFinite(p[key]));
  if (!valid.length) return "<small>Нет замеров</small>";
  if (!duration) return "<small>Первый замер</small>";
  const peak = Math.max(...valid.map(p => p[key]));
  let path = "", previous;
  for (const p of points) {
    if (!Number.isFinite(p[key])) { previous = null; continue; }
    const x = (200*(p.at-start)/duration).toFixed(1);
    const y = (40-36*p[key]/(ceiling || peak || 1)).toFixed(1);
    path += previous && p.at-previous.at <= maxGap ? `L${x} ${y}` : `M${x} ${y}h0`;
    previous = p;
  }
  return `<div class="trend"><svg aria-hidden="true" viewBox="0 0 200 44" preserveAspectRatio="none">
    <path class="gridline" d="M0 4h200M0 22h200M0 40h200"/><path d="${path}"/></svg>
    <small>Пик ${format(peak)}</small></div>`;
}

function cpuView(points) {
  // Keep the link's diagnostics across a reboot, but start a new host chart.
  let start = points.length-1;
  while (start > 0 && points[start].uptime >= points[start-1].uptime) start--;
  return `<div class="group link-stats"><div class="line">
    <div class="rate"><span>CPU узла</span><strong>${percent(points.at(-1).cpu)}</strong><small>Все ядра</small></div>
    ${trend(points.slice(start),"cpu",percent,100)}</div></div>`;
}

function linkView(index,link,points) {
  const row = (kind,title,key,format) => `<div class="line ${kind}">
    <div class="rate"><span>${title}</span><strong>${format(link[key])}</strong></div>
    ${trend(points,key,format)}</div>`;
  return `<section class="group link-stats" aria-label="Участок до узла ${index+2}">
    <div class="line"><strong>До узла ${index+2} · ${link.tcp ? "TCP" : "UDP"}</strong>
    ${link.reached ? '<span class="live">На связи</span>' : '<span class="red">Нет ответа</span>'}</div>
    ${row("rx",symbol("down")+"Приём","rx_bps",bits)}
    ${row("tx",symbol("up")+"Отправка","tx_bps",bits)}
    ${row("latency","Задержка","rtt_us",latency)}
    <div class="line">
      <div class="rate"><span>Потери ICMP</span><strong>${loss(link)}</strong>${link.attempts ? `<small>${link.missed} из ${link.attempts}</small>` : ""}</div>
      ${trend(points.map(p => ({at:p.at,loss:lossRate(p)})),"loss",percent,100)}</div>
    ${link.reached && link.attempts && link.missed === link.attempts
      ? '<div class="line">Узел передаёт отчёты, но не отвечает на запросы ICMP.</div>' : ""}
    ${points.length < 2 ? "" : `<button class="line" id="link-readings">Все замеры
      <small>${stamp(points[0].at)}–${stamp(points.at(-1).at)}</small>${symbol("right")}</button>`}
    </section>`;
}

const counters = [["queue_drops","Сбросы HTTPS"],["tcp_retrans","Повторы TCP"]];

// A lower rate alone can be a finished transfer. Only correlate observations
// on the same link. Counter samples have their own clock and restart marker.
function diagnose(p,i,points) {
  const prior = points[i-1];
  const before = prior && p.at-prior.at <= maxGap ? prior : null;
  const stats = [], signs = [], changes = [], dips = [];
  const now = p.proc, old = before?.proc;
  let increased = false;
  if (p.cpu != null) stats.push("CPU узла "+percent(p.cpu));
  if (now) {
    stats.push("Alpha в "+stamp(now.at));
    if (now.cpu != null) stats.push(number.format(now.cpu)+" % CPU");
    if (now.rss_bytes != null) stats.push(size(now.rss_bytes)+" RSS");
    const identified = old?.generation != null && now.generation != null;
    const restart = old && (p.uptime < before.uptime || (identified && old.generation !== now.generation) ||
      counters.some(([key]) => old[key] != null && now[key] != null && now[key] < old[key]));
    if (restart) stats.push("Новая серия счётчиков");
    const same = identified && !restart && now.at > before.at && now.at-old.at <= maxGap;
    for (const [key,name] of counters) {
      if (now[key] == null) continue;
      const delta = same && old[key] != null ? now[key]-old[key] : null;
      if (delta > 0) increased = true;
      stats.push(name+(delta == null ? " "+number.format(now[key]) : " +"+number.format(delta)));
    }
  }
  if (before?.reached) {
    if (!p.reached) changes.push("Узел не ответил");
    if (before.attempts && p.attempts >= before.attempts && p.missed > before.missed)
      signs.push(`Без ответа ICMP ${p.missed} из ${p.attempts}, раньше ${before.missed} из ${before.attempts}`);
    if (before.rtt_us > 0 && p.rtt_us > 1.5*before.rtt_us && p.rtt_us-before.rtt_us > 10000)
      signs.push("Задержка выросла с "+latency(before.rtt_us)+" до "+latency(p.rtt_us));
    if (p.reached && (increased || signs.length)) {
      for (const [key,label] of [["rx_bps","Приём снизился"],["tx_bps","Отправка снизилась"]])
        if (p[key] > 0 && p[key] <= before[key]/2) {
          changes.push(label+" с "+bits(before[key])+" до "+bits(p[key]));
          dips.push([key,before[key]/2]);
        }
    }
  }
  return {p,dips,stats:stats.join(" · "),event:changes.length ? [...changes,...signs].join(". ") : ""};
}

// Keep only the latest confirmation per link. sampleLinks reuses a sample
// while the observer's timestamp is unchanged, even across repeated polls.
export function slowLinks() {
  // A gap invalidates a pending dip, not the throttle for this session.
  const until = [];
  let watches = [];
  return (history,at) => {
    const affected = [];
    watches = history.map((points,index) => {
      const p = points.at(-1), prior = points.at(-2), watch = watches[index];
      if (!p?.reached || Math.abs(at-p.at) > maxGap) return null;
      if (watch?.last === p) return watch;
      if (!watch || watch.last !== prior || p.at-prior.at > maxGap ||
        p.uptime < prior.uptime || (p.proc?.generation != null && prior.proc?.generation != null &&
        p.proc.generation !== prior.proc.generation)) return {last:p};
      const next = {last:p};
      if (at >= (until[index] ?? 0) && watch.dips?.some(([key,limit]) => p[key] > 0 && p[key] <= limit)) {
        affected.push(`${index+1} → ${index+2}`);
        until[index] = at+60;
      } else {
        next.dips = diagnose(p,points.length-1,points).dips;
      }
      return next;
    });
    if (!affected.length) return "";
    const where = affected.length === 1 ? "на участке" : "на участках";
    return `Снизилась скорость ${where} ${affected.join(", ")}. Проверьте замеры в разделе «Сеть».`;
  };
}

export function linkReadings(points,index) {
  const rows = points.map(diagnose).reverse();
  const events = rows.filter(row => row.event).slice(0,3);
  return `<button class="wide plain" data-hop="${index}">К узлу ${index+1}</button>
    <h2>Просадки и сбои связи</h2>
    ${events.length ? `<ul class="group episodes">${events.map(({p,event,stats}) =>
      `<li><strong>${stamp(p.at)}</strong> ${event}${stats ? `<small>${stats}</small>` : ""}</li>`).join("")}</ul>` :
      '<p class="foot">За время наблюдения таких эпизодов не было.</p>'}
    <details class="criteria"><summary>Как панель выбирает эпизоды</summary>
      Панель сравнивает соседние отчёты с интервалом до ${maxGap} с и показывает три последних эпизода.
      Сюда попадают случаи, когда узел перестал отвечать. Для просадки скорость приёма или отправки
      должна упасть минимум вдвое и остаться выше нуля. В то же время должно вырасти число пропусков ICMP,
      сбросов HTTPS или повторов TCP. Подходит и рост задержки более чем на 50 % и 10 мс одновременно.
      Совпадение по времени не доказывает причину.
      Знак «+» показывает прирост счётчика с прошлого замера. Без него виден итог с запуска процесса.
    </details>
    <h2>Все замеры</h2>
    <dl class="group readings">${rows.map(({p,stats,event}) => `<div class="line">
      <dt>${stamp(p.at)}<small>${latency(p.rtt_us)}</small><small>Потери ICMP ${loss(p)}</small></dt>
      <dd><span class="rx">Приём ${bits(p.rx_bps)}</span>
      <span class="tx">Отправка ${bits(p.tx_bps)}</span></dd>
      ${event || stats ? `<dd class="observation">${event}<small>${stats}</small></dd>` : ""}
      </div>`).join("")}</dl>`;
}

const roles = new Map([["pa-users","Клиенты"],["pa-down","К следующему узлу"],
  ["pa-up","К предыдущему узлу"],["pa-spare","Резервный выход"]]);

function processes(hop) {
  const rows = (hop.alpha || []).map(p => {
    if (!roles.has(p.name)) return "";
    const stats = [["CPU",p.cpu,n => n+" %"],["Память (RSS)",p.rss_bytes,size],
      ["Повторы TCP",p.tcp_retrans,number.format],["Сбросы в очереди HTTPS",p.queue_drops,number.format]]
      .filter(([,n]) => Number.isSafeInteger(n) && n >= 0);
    if (!stats.length) return "";
    return `<div class="process"><strong>${roles.get(p.name)}</strong><small>${stamp(p.at ?? hop.at)}</small>
      <dl>${stats.map(([key,n,format]) => `<div><dt>${key}</dt><dd>${format(n)}</dd></div>`).join("")}</dl></div>`;
  }).join("");
  return rows ? `<h2>Процессы Alpha</h2><div class="group">${rows}</div>
    <p class="foot">100 % CPU соответствует одному логическому ядру. Панель показывает повторы TCP и сбросы с запуска процесса.</p>` : "";
}

function routerProfiles(state,index,live) {
  if (!state.clients?.length) return "";
  const counts = new Map();
  for (const c of clientsAtHop(state,index,live)?.clients || []) {
    const key = platformOf(c);
    if (key !== "unknown") counts.set(key,(counts.get(key) || 0)+1);
  }
  if (!counts.size) return "";
  const rows = Object.keys(platforms).filter(key => counts.has(key)).map(key => platforms[key]+" · "+counts.get(key));
  return '<h2>Профили роутеров</h2><p class="foot">'+rows.join(" / ")+"</p>";
}

export function hopDetails(state, index, values, history = [], live = true) {
  const spare = index === 9 && state.reserve;
  const hop = spare ? {index:9,at:state.exits?.at,internet:state.exits?.reserve_exit} : state.network?.[index];
  if (!hop) return null;
  const info = [];
  if (state.labels?.[index]) info.push(["Роль",spare ? "Резервный выход" : name(hop)]);
  if (hop.at) info.push(["Данные получены",Math.max(0,state.at-hop.at)+" с назад"]);
  if (spare) info.push(exitRows(state).at(-1));
  if (hop.resources) {
    const {memory,uptime:seconds} = hop.resources;
    info.push(["Время работы",uptime(seconds)],["Занято памяти",memory+" %"]);
  }
  if (!index) info.push(["Для клиентов",state.endpoint]);
  const link = hop.next;
  if (link) info.push(["Транспорт",link.tcp ? "HTTP/2 · TLS · TCP" : "UDP"]);
  const points = history[index]?.length ? history[index] : [{...link,at:hop.at,cpu:hostCpu(hop.resources?.cpu)}];
  const chart = link ? linkView(index,link,points) : "";
  const ips = checks(hop.internet);
  const html = (link ? "<h2>Сервер</h2>" : "") + (hop.resources ? cpuView(points) : "") +
    values(info) + processes(hop) +
    (index === 0 ? releaseView(state.release,values,live) : "") +
    (ips.length ? "<h2>Внешний адрес узла</h2>"+values(ips) : "") +
    '<p class="foot">Для диагностики на сервере выполните <code>sudo alphactl doctor</code>.</p>';
  const control = canSwitch(state,index)
    ? '<button class="wide soft" id="change-link" data-transport="'+(link.tcp ? "udp" : "tcp")+'">Перейти на '+(link.tcp ? "UDP" : "TCP")+'</button>' : "";
  const speed = speedTarget(state,index)
    ? '<button class="wide soft" id="speed-test">'+symbol("traffic")+'Измерить скорость</button>' : "";
  const body = link ? chart+speed+control+html : html+speed;
  const inspect = live && index > 0 && index <= 8 && canSwitch(state,index-1)
    ? '<button class="wide soft" id="inspect-release">Проверить версию и копию для отката</button>' : "";
  return [label(state,hop),body+inspect+routerProfiles(state,index,live)+
    '<button class="wide soft" id="node-clients">'+symbol("people")+'Профили на маршруте</button>'+
    '<button class="plain wide" id="name-node">Изменить название</button>'];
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
export function pendingLink(state,reserve = false) {
  if (reserve) return state?.reserve_available ? 9 : null;
  const tail = state?.network?.at(-1);
  if (!tail?.next || tail.index >= 8 || tail.next.reached) return null;
  return (tail.index === 0 ? state.invite_available : tail.available) ? tail.index : null;
}

export function commandFor(state, role, address = "", link = "https", reserve = false) {
  const index = pendingLink(state,reserve);
  if (index === null || !["exit","relay"].includes(role) ||
      !["https","udp"].includes(link) || (state.domain && !/^[a-z0-9.-]+(:[0-9]+)?$/.test(state.domain))) return "";
  const panel = state.domain || "127.0.0.1:8787";
  const run = /^[0-9a-f]{40}$/.test(state.version)
    ? `curl -fsSL https://raw.githubusercontent.com/Asofwar/Protocol-alpha/${state.version}/deploy/install.sh | sudo bash -s -- ${state.version}`
    : "sudo bash bundle/setup.sh";
  let command = `${run} --role ${role} --join ${panel}` + (reserve ? "" : " --managed yes");
  if (role === "relay") {
    if (index >= 7 || !/^(?:\[[0-9A-Fa-f:]+\]|(?:\d{1,3}\.){3}\d{1,3}):[1-9]\d{3,4}$/.test(address)) return "";
    try {
      const url = new URL("http://"+address);
      if (+url.port < 1024 || (url.hostname+":"+url.port) !== address.toLowerCase() && !address.startsWith("[")) return "";
    } catch { return ""; }
    command += ` --next '${address}' --link ${link}`;
  }
  return command;
}

function ipLiteral(value,family) {
  if (typeof value !== "string" || value.length > 45) return null;
  if (family === 4) {
    // URL parsing alone accepts shorthand, octal and hexadecimal IPv4.
    const parts = value.split(".");
    return parts.length === 4 && parts.every(p => /^(0|[1-9]\d{0,2})$/.test(p) && +p <= 255) ? value : null;
  }
  if (/[^a-f0-9:.]/i.test(value)) return null;
  try { return new URL("http://["+value+"]").hostname; }
  catch { return null; }
}

/** Compare only reported addresses. Shared addresses do not establish a client's route.
 * @returns {{status:"invalid"|"unavailable"|"unchecked"|"different"|"match", family:4|6|null,
 *   compared:number, matches:Array<{index:number,role:"entry"|"direct"|"relay"|"primary"|"reserve"}>}}
 */
export function matchExit(state,input) {
  const text = typeof input === "string" ? input.trim() : "";
  const family = text.includes(":") ? 6 : 4;
  const address = ipLiteral(text,family);
  if (!address) return {status:"invalid",family:null,compared:0,matches:[]};

  const matches = [];
  let compared = 0, fresh = false;
  const now = state?.at;
  // Match observation.rs and failover.rs against the server clock.
  const timestamp = t => Number.isSafeInteger(t) && t >= 0;
  const recent = (t,age,skew = age) => timestamp(t) && now-t <= age && t-now <= skew;
  function compare(index,role,probe) {
    if (probe && !recent(probe.at,90)) return;
    fresh = true;
    if (probe?.["check"+family] !== true) return;
    const reported = ipLiteral(probe["ipv"+family],family);
    if (!reported) return;
    compared++;
    if (reported === address) matches.push({index,role});
  }
  if (timestamp(now)) {
    const route = Array.isArray(state.network) ? state.network : [];
    for (const [index,hop] of route.entries()) {
      if (index > 8 || hop?.index !== index || !recent(hop.at,45,5)) continue;
      const role = hop.next === null ? "primary" : index ? "relay" : state.direct ? "direct" : "entry";
      compare(index,role,hop.internet);
    }
    const exits = state.exits;
    if (state.reserve && exits?.reserve_connected && recent(exits.at,20))
      compare(9,"reserve",exits.reserve_exit);
  }
  const status = matches.length ? "match" : compared ? "different" : fresh ? "unchecked" : "unavailable";
  return {status,family,compared,matches};
}

// Plain text only. The address stays in the local input.
export function exitComparison(state,input) {
  const {status,family,matches} = matchExit(state,input);
  if (status === "invalid") return "Введите один IPv4 или IPv6 без порта и длины префикса.";
  if (status === "unavailable") return "Нет свежих отчётов. Проверьте связь с узлами.";
  if (status === "unchecked") return `Нет результатов проверки IPv${family}. На нужном сервере выполните sudo alphactl probe v${family}.`;
  if (status === "different") return `Адрес не совпал ни с одним проверенным IPv${family}. Проверьте, какие сети идут напрямую.`;
  const names = matches.map(({index}) => label(state,index === 9 ? {index} : state.network[index]));
  return names.length === 1 ? `IP совпадает с адресом узла «${names[0]}».` :
    `IP совпадает у нескольких узлов — ${names.join(", ")}. По общему адресу нельзя определить выход.`;
}

function validRevision(sha) {
  return typeof sha === "string" && /^[a-f0-9]{40}$/.test(sha);
}

function validPackage(pack) {
  return pack && validRevision(pack.base) && validRevision(pack.target) && pack.base !== pack.target &&
    typeof pack.id === "string" && /^[a-f0-9]{64}$/.test(pack.id);
}

export function releaseView(data,values,live = true) {
  if (!data) return "";
  const title = "<h2>Версия и откат</h2>";
  if (!live) return title + '<div class="group line">Нет свежих данных о сборке.</div>';
  const short = sha => validRevision(sha) ? sha.slice(0,12) : null;
  const version = typeof data.version === "string" && /^\d+\.\d+\.\d+$/.test(data.version) ? data.version : null;
  const copy = data.rollback === "copy" && short(data.previous);
  const status = data.rollback === "pending" ? "Обновление не завершено" :
    data.rollback === "none" ? "Нет копии" : copy || "Нет данных";
  const info = [["Программа",version || "Нет данных"],["Сборка",short(data.revision) || "Нет данных"],
    ["Для отката",status]];
  const note = copy ? "Проверим совместимость копии перед откатом." :
    data.rollback === "pending" ? "Проверьте ход обновления на сервере. Если оно прервалось, выполните sudo alphactl rollback." : "";
  return title + values(info) + (note ? '<p class="foot">'+note+'</p>' : "");
}

// A slot number alone does not identify a live server. Match the delegated
// prefix and ignore traffic counters and changes beyond the requested node.
export function releaseTarget(state,index) {
  if (!canSwitch(state,index-1)) return null;
  const generation = (hop,name) => hop.alpha?.find(p => p.name === name)?.generation;
  const path = state.network.slice(0,index+1);
  return next => !!next && state.endpoint === next.endpoint && state.next === next.next &&
    canSwitch(next,index-1) && path.every((hop,i) => {
      const current = next.network[i];
      return current.index === i && hop.index === i && current.at >= hop.at &&
        !(current.resources?.uptime < hop.resources?.uptime) &&
        generation(current,"pa-up") === generation(hop,"pa-up") &&
        (i === index || (current.next?.tcp === hop.next?.tcp &&
          generation(current,"pa-down") === generation(hop,"pa-down")));
    });
}

// One local approval per package. Never put its ID in HTML or persistent storage.
export function preparedUpdate(state,live) {
  const pack = state?.prepared;
  const data = state?.release;
  if (!live || !validPackage(pack) || !data || !state.endpoint || data.rollback === "pending" ||
      data.revision !== pack.base) return null;
  return {endpoint:state.endpoint,id:pack.id,base:pack.base,target:pack.target};
}

export function sameUpdate(item,state,live) {
  const current = preparedUpdate(state,live);
  return !!item && !!current && current.endpoint === item.endpoint && current.id === item.id &&
    current.base === item.base && current.target === item.target;
}

const outcomes = new Map([
  ["started","Обновление началось. Итог пока неизвестен."],
  ["installed","Сервер подтвердил установку."],
  ["rolled_back","Сервер автоматически вернул прежнюю сборку."],
  ["rejected","Установка не началась."],
  ["recovery","Потребовалось ручное восстановление."]
]);

export function updateReceipt(item,state) {
  const last = state?.last_update;
  if (!validPackage(last) || Object.keys(last).length !== 5 || !outcomes.has(last.outcome) ||
      !Number.isSafeInteger(last.at) || last.at < 1000000000 || last.at > 9999999999 ||
      !Number.isSafeInteger(state.at) || last.at > state.at) return null;
  if (item && (state.endpoint !== item.endpoint || item.id !== last.id || item.base !== last.base ||
      item.target !== last.target || last.at <= (item.after ?? 0))) return null;
  return last;
}

export function updateProgress(item,state,live) {
  const last = live && updateReceipt(item,state);
  if (last) {
    const revision = state.release?.revision;
    const current = !validRevision(revision) ? "Текущая сборка неизвестна." :
      revision === last.target ? "Сейчас на сервере эта сборка." :
      "Сейчас на сервере сборка " + revision.slice(0,12) + ".";
    const result = last.outcome === "recovery" && state.release?.rollback === "pending" ?
      "Требуется ручное восстановление." : outcomes.get(last.outcome);
    return "Последняя попытка обновления до " + last.target.slice(0,12) + " — " + date(last.at) + ". " +
      result + " " + current;
  }
  if (!item || state?.endpoint !== item.endpoint) return "";
  const data = state.release;
  if (!live || !data) return "Связь с панелью прервалась. После входа сверьте сборку на сервере.";
  if (data.rollback === "pending") return "Обновление ещё не завершено.";
  if (state.last_update == null && data.revision === item.target && data.rollback === "copy" && data.previous === item.base)
    return "Установлена сборка " + item.target.slice(0,12) + ". Предыдущая сохранена для отката.";
  return (item.queued ? "Запрос принят." : "Не удалось подтвердить запуск.") +
    " Целевая сборка " + item.target.slice(0,12) + ". Если версия не меняется, проверьте sudo journalctl -u alpha-upgrade на сервере.";
}
