import {auditView} from "./audit.mjs";
import {keysView, keyForm, keyRequest, deviceFlow} from "./keys.mjs";
import {supported, register, authenticate} from "./passkeys.mjs";
import {securityView, enrollmentView, factorRequest, loginBody, pauseText, codeNotice} from "./security.mjs";
import {sessionsView, confirmRevoke} from "./access.mjs";
import {installPanel, instructions} from "./install.mjs";
import {clientLink} from "./invite.mjs";
import {clientPath, clientsAtHop, fieldsFor, limitSummary, limitView} from "./limits.mjs";
import {active, activity, exhausted, matching, groups, termNote, platforms, platformOf, exitGuide, escape as esc, initials, size, total, transfer, date, csv, profileFiles, shareProfile} from "./model.mjs";

import {speedTarget, sameSpeedTarget, speedCommand, speedView, speedHistory, exitNames, selectAllowed, exitRows, pathChange, canSwitch, switchResult, commandFor,
  pendingLink, checkRoute, routeMap, exits, hopDetails, releaseView, releaseTarget, preparedUpdate, sameUpdate, updateReceipt, updateProgress, changes, sampleLinks, linkReadings, slowLinks, exitComparison} from "./topology.mjs";

import {summarize, dailyCsv, historyView} from "./history.mjs";

const $ = id => document.getElementById(id);
const sheet = $("sheet");
const icon = (name, css = "") => `<svg aria-hidden="true" class="${css}"><use href="#${name}"/></svg>`;
const pages = {clients:"Клиенты",path:"Сеть",usage:"Трафик",host:"Сервер"};
const messages = {
  speedtest:"Не удалось измерить скорость. Проверьте доступ к соседу и версию Alpha на обоих узлах. Между замерами должна пройти минута.",
  chain:"Замер не завершён. Проверьте связь с выходом и версию Alpha на всех узлах. Повторите через минуту.",
  speed_busy:"Уже идёт замер. Дождитесь его окончания.",
  expired:"Срок доступа истёк. Продлите его в карточке клиента.",
  label:"Название уже изменилось или его не удалось сохранить. Откройте карточку заново.",
  exit:"Режим изменился или выход недоступен. Проверьте оба пути и повторите попытку.",
  transport:"Состояние участка изменилось. Обновите схему и проверьте доступ к узлам.",
  invite:"Приглашение уже использовано или удалено. Проверьте состояние узла.",
  security:"Панель не может прочитать или сохранить настройки входа. Проверьте службу alpha-web на сервере.",
  passkey:"Не удалось подтвердить ключ доступа. Попробуйте ещё раз или введите ключ администратора.",
  key_name:"Проверьте название и число ключей. Можно добавить до восьми.",
  verify:"Проверьте ключ администратора.",
  already_enabled:"Проверка уже включена. Откройте настройки заново.",
  enrollment:"Настройка истекла или открыта в другом сеансе. Запросите QR-код заново.",
  code_required:"Введите шестизначный код из приложения.",
  code:"Дождитесь нового кода и введите его. Проверьте время на устройстве.",
  busy:"С вашего адреса идёт слишком много запросов. Подождите несколько секунд и повторите попытку.",
  session_gone:"Этот сеанс уже завершён. Откройте список заново.",
  login:"Проверьте ключ. Получить его можно на сервере командой sudo alphactl login.",
  conflict:"Список клиентов изменился. Закройте окно и проверьте данные ещё раз.",
  origin:"Откройте адрес панели из команды sudo alphactl login.",
  full:"Нет свободных адресов. Удалите профиль, который больше не нужен.",
  invalid:"Проверьте введённые данные.",
  reload:"Изменения отменены. Сервер не принял обновлённый список клиентов.",
  rollback:"Службу клиентов пришлось остановить. Выполните sudo alphactl status на сервере.",
  storage:"Не удалось сохранить изменения. Проверьте место на сервере.",
  unavailable:"Нет связи со службой Alpha. Проверьте sudo alphactl status на сервере.",
  network:"Нет связи с панелью. Проверьте подключение и повторите попытку.",
  unknown:"Не удалось выполнить запрос. Проверьте состояние сервера."
};
let state = null;
let linkHistory = [];
const manualSpeeds = speedHistory();
let page = "clients";
let filter = "all";
let nodeFilter = null;
let pending = false;
let updating = false;
let generation = 0;
let issued = null;
let selected = null;
let codeTimer;
let toastTimer;
let measuring = null;
let transportJob = null;
let verified = true;

function message(el,text) {
  el.textContent = text;
  el.hidden = !text;
}

function toast(text) {
  clearTimeout(toastTimer);
  message($("toast"),text);
  toastTimer = setTimeout(() => { $("toast").hidden = true; },3000);
}

async function copy(text, button) {
  try {
    await navigator.clipboard.writeText(text);
    if (!button.isConnected) return;
    const original = button.innerHTML;
    button.innerHTML = icon("check") + "Скопировано";
    button.disabled = true;
    setTimeout(() => { button.innerHTML = original; button.disabled = false; },1800);
  } catch {
    if (!button.isConnected) return;
    if (sheet.open) message($("sheet-error"),button.id === "copy-profile" ? "Не удалось скопировать настройки. Скачайте TOML." :
      "Браузер не разрешил копирование. Скопируйте текст вручную.");
    else toast("Выделите команду и скопируйте вручную.");
  }
}
const profileDownloads = new Set();
function releaseDownload(url) {
  profileDownloads.delete(url);
  URL.revokeObjectURL(url);
}

function save(name, data, type) {
  const a = document.createElement("a");
  const url = URL.createObjectURL(new Blob([data],{type}));
  try {
    a.href = url;
    a.download = name;
    document.body.append(a);
    a.click();
    return url;
  } finally {
    a.remove();
    setTimeout(releaseDownload,3000,url);
  }
}

function clearProfile() {
  if (!issued) return;
  $("sheet-inner").querySelector(".profile .qr")?.removeAttribute("src");
  issued.png?.data.fill(0);
  issued = null;
  for (const url of profileDownloads) releaseDownload(url);
}

let enrollmentTimer;
function showLoginCode(visible) {
  const code = $("login-code");
  code.value = "";
  code.disabled = !visible;
  code.required = visible;
  $("login-second").hidden = !visible;
}

function clearSheet() {
  reviewedPackage = null;
  releaseRequest = null;
  auditReport = null;
  currentKeys = null;
  devicePrompt?.abort();
  clearTimeout(enrollmentTimer);
  delete sheet.dataset.nodeCode;
  clearTimeout(codeTimer);
  delete sheet.dataset.hop;
  dailyReport = null;
  clearProfile();
  selected = null;
  $("sheet-inner").replaceChildren();
  $("sheet-title").textContent = "";
  message($("sheet-error"),"");
}

function locked(reason = "",resume = false) {
  returnToServer = resume;
  installJob = null;
  measuring = null;
  transportJob = null;
  message($("transport-state"),"");
  generation++;
  alerts = false;
  transition = changes();
  slowdown = slowLinks();
  quietUntil = 0;
  state = null;
  linkHistory = [];
  renderSpeeds();
  if (sheet.open) sheet.close();
  clearSheet();
  for (const id of ["rows","breakdown","chart","rates","details","stations","egress","path-status"]) $(id).replaceChildren();
  $("shell").hidden = $("boot").hidden = true;
  $("gate").hidden = false;
  $("token").value = "";
  showLoginCode(false);
  $("token").type = "password";
  $("reveal").setAttribute("aria-pressed","false");
  $("reveal").setAttribute("aria-label","Показать ключ");
  $("query").value = "";
  filter = "all";
  nodeFilter = null;
  $("node-scope").hidden = true;
  $("scope-name").textContent = "";
  $("groups").replaceChildren(new Option("Все группы",""));
  $("groups").hidden = true;
  $("platform-filter").value = "";
  $("platform-filter").hidden = true;
  page = "clients";
  document.title = "Protocol Alpha";
  needsCode = false;
  discoverKeys(false);
  message($("login-error"),reason);
  $("token").focus({preventScroll:true});
}

async function request(url, data) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), data === undefined ? 11000 : 50000);
  const login = url === "/login";
  try {
    const response = await fetch(url, {
      method:data === undefined ? "GET" : "POST",
      headers:data === undefined ? {} : {"Content-Type":login ? "text/plain" : "application/json"},
      body:login ? data : JSON.stringify(data), signal:controller.signal, cache:"no-store", redirect:"error"
    });
    const result = await response.json();
    if (response.status === 401 && !login && url !== "/methods") {
      const resume = url === "/api" && data === undefined && installJob?.until > Date.now() &&
        state?.endpoint === installJob.endpoint && state.release?.revision !== installJob.target;
      if (resume) locked("Войдите ещё раз, чтобы сверить сборку после обновления.",true);
      else locked(state ? "Сеанс завершён. Войдите ещё раз." : "");
      return null;
    }
    if (!response.ok) {
      const text = result.error === "attempts" ? pauseText(result.wait) : messages[result.error] || messages.unknown;
      throw Object.assign(new Error(text),{code:result.error});
    }
    return result;
  } catch (e) {
    if (e.name === "AbortError" || e instanceof TypeError) throw new Error(messages.network);
    throw e;
  } finally { clearTimeout(timer); }
}

async function refresh() {
  if (pending || updating) return;
  const scope = generation;
  updating = true;
  try {
    const next = await request("/api");
    if (!next || scope !== generation) return;
    const opening = !state;
    const notice = pathChange(state?.exits,next.exits);
    if (notice) announce(notice,"alpha-path");
    if (state && (state.endpoint !== next.endpoint || state.next !== next.next)) {
      linkHistory = [];
      slowdown = slowLinks();
    }
    state = next;
    if (installJob) {
      const last = updateReceipt(installJob,state);
      if (last && last.outcome !== "started") installJob = null;
    }
    if (measuring && !sameSpeedTarget(state,measuring.target)) measuring.changed = true;
    linkHistory = sampleLinks(linkHistory,next.network);
    verified = true;
    $("boot").hidden = $("gate").hidden = true;
    $("shell").hidden = false;
    if (transportJob) {
      const progress = switchResult(state,transportJob,Date.now());
      if (progress.done) { transportJob = null; toast(progress.message); }
      message($("transport-state"),progress.message);
    }
    const issue = checkRoute(next);
    observe(issue);
    const track = alerts && !notice && !issue && !measuring && !transportJob && Date.now() >= quietUntil;
    const warning = slowdown(track ? linkHistory : [],next.at);
    if (warning) announce(warning,"alpha-speed");
    if (opening) {
      discoverKeys(true);
      navigate(returnToServer ? "host" : "clients",false);
      returnToServer = false;
    }
    else render();
  } catch (e) {
    if (scope !== generation) return;
    if (!state) locked(e.message);
    else {
      if (measuring) measuring.changed = true;
      verified = false;
      slowdown([]);
      observe("Нет связи с панелью.");
      render();
    }
  } finally { updating = false; }
}

function navigate(key, focus = true) {
  page = key;
  $("title").textContent = pages[key];
  document.title = pages[key] + " · Protocol Alpha";
  for (const entry of Object.keys(pages)) $(entry).hidden = entry !== key;
  for (const button of document.querySelectorAll("[data-page]")) {
    if (button.dataset.page === key) button.setAttribute("aria-current","page");
    else button.removeAttribute("aria-current");
  }
  $("add").hidden = key !== "clients";
  $("export").hidden = key !== "usage";
  render();
  if (focus) $("title").focus({preventScroll:true});
  window.scrollTo(0,0);
}

function person(c) {
  const note = termNote(c);
  const device = platformOf(c) === "unknown" ? "" : icon("devices")+'<span class="sr">Платформа роутера </span>';
  return `<span class="person">
    <span aria-hidden="true" class="avatar h${(c.id - 1) % 6}">${esc(initials(c.name))}</span>
    <span class="name"><strong>${esc(c.name)}</strong><small>${esc(c.ip)}</small>${note ? `<small class="client-term">${device}${esc(note)}</small>` : ""}</span>
  </span>`;
}

function resetFilters(node = null) {
  nodeFilter = node;
  filter = "all";
  $("groups").value = "";
  $("platform-filter").value = "";
  $("query").value = "";
}

function list() {
  const scope = nodeFilter === null ? null : clientsAtHop(state,nodeFilter,verified);
  const all = nodeFilter === null ? state.clients : scope?.clients || [];
  $("node-scope").hidden = nodeFilter === null;
  if (nodeFilter !== null) {
    const name = state.labels?.[nodeFilter] || (nodeFilter === 9 ? "Резервный выход" : "Узел "+(nodeFilter+1));
    const note = !scope ? "Нет отчёта об узле" : scope.unknown ? "Маршрут неизвестен для "+scope.unknown : "";
    $("scope-name").textContent = [name,note].filter(Boolean).join(" · ");
  }
  const group = $("groups");
  const names = groups(all);
  if (JSON.stringify([...group.options].slice(1).map(o => o.value)) !== JSON.stringify(names)) {
    const prev = group.value;
    group.replaceChildren(new Option("Все группы",""),...names.map(v => new Option(v,v)));
    if (names.includes(prev)) group.value = prev;
  }
  group.hidden = !names.length;
  const platform = $("platform-filter");
  platform.hidden = !platform.value && !all.some(c => platformOf(c) !== "unknown");
  const items = matching({...state,clients:all},filter,$("query").value,group.value,platform.value);
  for (const item of document.querySelectorAll("[data-filter]")) {
    item.setAttribute("aria-pressed",String(item.dataset.filter === filter));
  }
  const rows = $("rows");
  // Retain the row buttons and keyboard focus when only counters change.
  const previous = new Map([...rows.children].map(row => [Number(row.dataset.id),row]));
  for (const c of items) {
    let row = previous.get(c.id);
    previous.delete(c.id);
    if (!row) {
      row = document.createElement("li");
      row.className = "client";
      row.dataset.id = c.id;
      row.innerHTML = `<button data-view="${c.id}"><span class="identity"></span><span class="active-time"></span>
        <span class="total"></span>${icon("right","chev")}</button>
        <button data-switch="${c.id}" class="toggle" role="switch"></button>`;
      const insert = [...rows.children].find(r => Number(r.dataset.id) > c.id);
      rows.insertBefore(row,insert || null);
    }
    row.classList.toggle("paused",!c.enabled);
    const [details,toggle] = row.querySelectorAll("button");
    const who = details.querySelector(".identity");
    const identity = JSON.stringify([c.name,c.ip,platformOf(c),termNote(c)]);
    if (who.dataset.identity !== identity) {
      who.dataset.identity = identity;
      who.innerHTML = person(c);
    }
    const time = details.querySelector(".active-time");
    const live = state.ok && verified && active(c,state.at);
    time.classList.toggle("live",live);
    time.innerHTML = (live ? '<span class="indicator"></span>' : "") + activity(c,state.at,state.ok && verified);
    details.querySelector(".total").textContent = c.traffic ? size(total(c)) : "—";
    toggle.setAttribute("aria-label","Доступ для " + c.name + (exhausted(c) ? ". Нужно пополнить лимит" : ""));
    toggle.setAttribute("aria-checked",String(c.enabled));
    toggle.disabled = !verified || !!c.expired;
    row.classList.toggle("expired",!!c.expired || exhausted(c));
  }
  for (const orphan of previous.values()) orphan.remove();
  $("client-list").hidden = !items.length;
  $("empty").hidden = !!items.length;
  if (!items.length) {
    const empty = !state.clients.length;
    $("empty").querySelector("h2").textContent = empty ? "Пока нет клиентов" : "Нет совпадений";
    $("empty").querySelector("p").textContent = empty ? "Создайте профиль и передайте его владельцу устройства файлом или через QR-код." : "Измените запрос или сбросьте фильтр.";
    $("empty-action").textContent = empty ? "Создать профиль" : "Показать всех";
  }
  const enabled = items.filter(c => c.enabled && !exhausted(c)).length;
  const live = items.filter(c => active(c,state.at)).length;
  const summary = (items.length < all.length ? "Показано "+items.length+" из "+all.length+" · С доступом "+enabled :
    "С доступом "+enabled+" из "+all.length) +
    (verified && state.ok ? " · Активных за минуту — " + live : "");
  if ($("summary").textContent !== summary) $("summary").textContent = summary;
  $("summary").hidden = !all.length;
}

function values(items) {
  return '<dl class="group">' + items.map(([title,content,good]) =>
    `<div class="line"><dt>${esc(title)}</dt><dd class="${good ? "live" : ""}">${esc(content)}</dd></div>`).join("") + "</dl>";
}
function host() {
  const next = state.next;
  const info = [
    ["Режим",next ? "Вход в каскад" : "Отдельный сервер"],
    ["Для клиентов",state.endpoint + " · UDP"],
    ["Подсеть",state.pool],
    ["Профили",state.clients.length + " из 253"],
    ["Панель",state.domain || "Через SSH"],
  ];
  for (const iface of state.interfaces) info.push([iface.name,iface.up ? "Запущен" : "Остановлен",iface.up]);
  let html = values(info) + releaseView(state.release,values,verified);
  const progress = updateProgress(installJob,state,verified);
  if (progress) html += '<p class="foot" role="status">' + esc(progress) + '</p>';
  const focused = document.activeElement?.id === "review-package";
  const item = preparedUpdate(state,verified);
  if (item && item.id !== installJob?.id) {
    html += values([["Подготовлена сборка",item.target.slice(0,12)]]) +
      '<button id="review-package" class="wide soft"' + (measuring || transportJob ? " disabled" : "") +
      '>Посмотреть обновление</button>';
  }
  if (next) {
    const reach = state.reachable;
    html += "<h2>Каскад</h2>" + values([
      ["Между узлами",state.link === "https" ? "HTTP/2 · TLS" : "UDP"],
      ["Вход для узла",next],
      ["Следующий узел",reach === null ? "Проверка…" : reach ? "Отвечает" : "Нет ответа",reach],
      ["Прямой выход",state.direct ? "Сетей — " + state.direct : "Выключен"]
    ]) + '<p class="foot">Задержка и потери по участкам — в разделе «Сеть».</p>';
  }
  html += '<h2>Мониторинг</h2>' + values([["Метрики",state.ok ? "Сбор включён" : "Нет данных",state.ok],
    ["Начало сбора",date(state.since)],["Prometheus","/metrics"]]) +
    '<p class="foot">Для Prometheus нужен отдельный ключ. Выполните на сервере <code>sudo alphactl metrics-key</code>.</p>';
  $("details").innerHTML = html;
  if (focused) $("review-package")?.focus({preventScroll:true});
}

let reviewedPackage = null;
let installJob = null;
let returnToServer = false;
const changedPackage = "Пакет или версия сервера изменились. Откройте сведения об обновлении заново.";

function reviewPackage() {
  const item = preparedUpdate(state,verified);
  if (!item || item.id === installJob?.id || measuring || transportJob) return;
  openSheet("Установить обновление?",
    values([["Сервер",item.endpoint],["Сейчас",item.base],["После обновления",item.target]]) +
    '<p class="foot">Установится только пакет, подготовленный на этом сервере. Перед установкой сервер ещё раз проверит файлы. Если службы не запустятся, он попробует вернуть прежнюю сборку.</p>' +
    '<p class="foot">Связь с панелью и у клиентов может ненадолго прерваться. После входа сверьте сборку в разделе «Сервер».</p>' +
    '<button class="wide primary" id="install-package">Установить на сервере</button>' +
    '<button class="wide plain" id="cancel">Отмена</button>');
  reviewedPackage = item;
}

function checkPackage() {
  if (!reviewedPackage || pending) return;
  if (!sameUpdate(reviewedPackage,state,verified) || measuring || transportJob) {
    reviewedPackage = null;
    const button = $("install-package");
    if (button) button.disabled = true;
    message($("sheet-error"),verified ? changedPackage : messages.network);
  }
}

async function installPackage() {
  checkPackage();
  const item = reviewedPackage;
  if (!item || pending || !sheet.open) return;
  const scope = ++generation;
  const until = Date.now()+300000;
  // The server records whole seconds. Exclude a receipt already seen in this second.
  const after = Math.max(state.at-1,updateReceipt(item,state)?.at ?? 0);
  pending = true;
  reviewedPackage = null;
  const button = $("install-package");
  button.disabled = true;
  button.textContent = "Отправляем запрос…";
  try {
    const result = await request("/api",{action:"apply_prepared",id:item.id});
    if (scope !== generation) return;
    installJob = {...item,until,after,queued:result?.queued === true};
  } catch (error) {
    if (scope !== generation) return;
    if (error.code === "prepared_changed") {
      button.hidden = true;
      message($("sheet-error"),changedPackage);
      return;
    }
    // A restart can close the connection before the response arrives.
    // Never repeat this operation automatically.
    installJob = {...item,until,after,queued:false};
  } finally {
    pending = false;
    if (scope === generation) {
      if (installJob?.id === item.id) {
        sheet.close();
        host();
      }
      refresh();
    }
  }
}

let alerts = false;
let transition = changes();
let slowdown = slowLinks();
let quietUntil = 0;
function observe(issue) {
  const note = transition(issue);
  if (note) announce(note,"alpha-health");
}
function announce(note,tag) {
  toast(note);
  if (alerts && Notification.permission === "granted") {
    // Never include addresses or credentials on the lock screen.
    try {
      new Notification("Protocol Alpha",{body:note,tag});
    } catch {
      alerts = false;
      toast("На этом устройстве доступны сообщения только в панели.");
    }
  }
}

function refreshLinkButtons() {
  const chain = $("chain-test");
  chain.hidden = state?.role !== "entry" || !state.next;
  const ready = verified && speedTarget(state,"chain");
  chain.disabled = !ready || !!transportJob || !!measuring;
  const note = $("chain-note");
  note.hidden = chain.hidden || !!ready;
  if (!note.hidden) note.textContent = "Для замера нужны свежие отчёты всех узлов и управление на промежуточных серверах.";
  for (const id of ["speed-test","change-link"]) {
    if ($(id)) $(id).disabled = !!transportJob || !!measuring || !verified;
  }
}

function renderSpeeds(target,report,live = verified && !transportJob) {
  const html = manualSpeeds(state,Date.now(),target,report,live);
  const rows = $("speed-rows");
  if (rows.innerHTML !== html) rows.innerHTML = html;
  $("speed-history").hidden = !html;
}

function testLink(hop) {
  const chain = hop === "chain";
  const target = speedTarget(state,hop);
  if (!target || !verified || transportJob || measuring) return;
  delete sheet.dataset.hop;
  openSheet(chain ? "Проверить весь каскад" : "Измерить скорость",`
    <p>${esc(target.title)} · ${esc(target.transport)}</p>
    ${chain ? "<p>Проверим основной маршрут от входа до выхода. Подключение клиентов не изменится.</p>" : ""}
    <p>Проверка нагрузит канал на несколько секунд. Через туннель пройдёт до 64 МиБ в каждую сторону.</p>
    ${target.allow ? '<p>Перед замером выполните на '+(chain ? "выходе" : "соседнем узле")+
      ' <code>sudo alphactl speedtest allow</code>. Разрешение действует две минуты.</p>' : ""}
    <button class="wide primary" id="run-speed">Начать замер</button>
    <button class="wide plain" id="cancel">Отмена</button>`);
  const run = $("run-speed");
  run.onclick = async () => {
    if (measuring || transportJob) return;
    const changed = "Маршрут изменился или связь прервалась. Начните проверку заново.";
    if (!verified || !sameSpeedTarget(state,target)) {
      message($("sheet-error"),changed);
      return;
    }
    const job = {target}, scope = generation;
    const active = () => measuring === job && scope === generation && sheet.open && run.isConnected;
    measuring = job;
    refreshLinkButtons();
    run.disabled = true;
    run.textContent = "Измеряем скорость…";
    run.setAttribute("aria-busy","true");
    message($("sheet-error"),"");
    $("cancel").textContent = "Закрыть";
    try {
      const report = await request("/api",speedCommand(target));
      if (!active()) return;
      if (job.changed || !verified || !sameSpeedTarget(state,target)) throw new Error(changed);
      const html = speedView(report,target);
      if (!html) throw new Error(chain ? messages.chain : messages.speedtest);
      renderSpeeds(target,report);
      openSheet(chain ? "Скорость каскада" : "Скорость участка",html+'<button class="wide primary" id="cancel">Готово</button>');
    } catch (e) {
      if (!active()) return;
      message($("sheet-error"),chain && e.code === "speedtest" ? messages.chain : e.message);
      run.disabled = false;
      run.removeAttribute("aria-busy");
      run.textContent = "Повторить";
    } finally {
      if (measuring === job) {
        measuring = null;
        // Do not compare ordinary traffic to the tail of the manual test.
        quietUntil = Date.now()+12000;
        slowdown([]);
      }
      refreshLinkButtons();
    }
  };
}

function chooseLink(target) {
  const hop = Number(sheet.dataset.hop);
  if (!verified || transportJob || measuring || !canSwitch(state,hop)) return;
  delete sheet.dataset.hop;
  const tcp = target === "tcp";
  const label = tcp ? "TCP" : "UDP";
  openSheet("Перейти на "+label+"?",`
    <p>Между узлами ${hop+1} и ${hop+2} ненадолго прервётся связь. Если новый канал не заработает, узлы вернутся на прежний транспорт.</p>
    <button class="wide primary" id="apply-transport">Перейти на ${label}</button>
    <button class="wide plain" id="cancel">Отмена</button>`);
  $("apply-transport").onclick = async () => {
    if (pending || transportJob) return;
    if (!verified || !canSwitch(state,hop) || state.network[hop].next.tcp === tcp) {
      message($("sheet-error"),messages.transport);
      return;
    }
    const scope = ++generation;
    pending = true;
    for (const b of sheet.querySelectorAll("button")) b.disabled = true;
    try {
      const reply = await request("/api",{action:"transport",hop,tcp});
      if (!reply?.queued || generation !== scope) return;
      transportJob = {hop,tcp,until:Date.now()+45000};
      renderSpeeds();
      message($("transport-state"),switchResult(state,transportJob,Date.now()).message);
      sheet.close();
    } catch (e) {
      message($("sheet-error"),e.message);
    } finally {
      pending = false;
      for (const b of sheet.querySelectorAll("button")) b.disabled = false;
      refresh();
    }
  };
}

function editNode() {
  if (!verified) { message($("sheet-error"),messages.network); return; }
  const hop = Number(sheet.dataset.hop);
  const expected = state.labels?.[hop] || "";
  delete sheet.dataset.hop;
  openSheet("Название узла",`<form data-action="label_node">
    <label for="node-name">Название на схеме</label>
    <div class="field"><input id="node-name" maxlength="48" autocomplete="off" value="${esc(expected)}" placeholder="Например, Стокгольм"></div>
    <p class="foot">Название хранится на входном сервере. Чтобы вернуть подпись по умолчанию, очистите поле.</p>
    <button class="wide primary">Сохранить</button>
    <button class="plain wide" type="button" id="cancel">Отмена</button></form>`);
  $("node-name").form.onsubmit = async event => {
    event.preventDefault();
    event.stopPropagation();
    if (pending || !verified) return;
    const name = $("node-name").value.trim();
    const scope = ++generation;
    pending = true;
    for (const b of sheet.querySelectorAll("input,button,select")) b.disabled = true;
    try {
      const reply = await request("/api",{action:"label_node",hop,expected,name});
      if (reply?.saved && scope === generation) sheet.close();
    } catch (e) {message($("sheet-error"),e.message);}
    finally {
      pending = false;
      for (const b of sheet.querySelectorAll("input,button,select")) b.disabled = false;
      if (state) refresh();
    }
  };
}

function chooseExit(mode) {
  if (!verified || !selectAllowed(state,mode)) return;
  const expected = state.exits.mode;
  const note = mode === "auto" ? "Если основной путь перестанет отвечать, клиенты перейдут на доступный резерв. После восстановления они вернутся обратно." :
    "Панель закрепит этот путь и отключит автоматический выбор. Если адрес выхода изменится, часть соединений прервётся.";
  openSheet(exitNames[mode],`<p>${note} Прямые сети останутся на входе.</p>
    <button class="wide primary" id="apply-exit">Применить</button>
    <button class="wide plain" id="cancel">Отмена</button>`);
  $("apply-exit").onclick = async () => {
    if (pending) return;
    if (!verified || expected !== state.exits?.mode || !selectAllowed(state,mode)) {
      message($("sheet-error"),messages.exit);
      return;
    }
    pending = true;
    const scope = ++generation;
    for (const b of sheet.querySelectorAll("button")) b.disabled = true;
    try {
      const answer = await request("/api",{action:"select_exit",mode,expected});
      if (answer?.applied && scope === generation) {
        renderSpeeds(null,null,false);
        sheet.close();
      }
    } catch (e) { message($("sheet-error"),e.message); }
    finally {
      pending = false;
      for (const b of sheet.querySelectorAll("button")) b.disabled = false;
      if (state) refresh();
    }
  };
}

let releaseRequest = null;

function checkReleaseView() {
  const view = releaseRequest;
  if (!view) return;
  if (!view.box.isConnected) { releaseRequest = null; return; }
  if (verified && view.valid(state) && Date.now() < view.until) return;
  releaseRequest = null;
  view.box.textContent = "Данные устарели. Откройте узел и повторите проверку.";
}

async function inspectRelease(index) {
  const valid = verified && releaseTarget(state,index);
  if (!valid) return;
  delete sheet.dataset.hop;
  openSheet(`Сборка узла ${index+1}`,`
    <div id="release-result" role="status">Запрашиваем сведения о сборке…</div>
    <button class="wide plain" data-hop="${index}">К узлу ${index+1}</button>`);
  const box = $("release-result");
  const view = {box,valid,until:Date.now()+60000};
  releaseRequest = view;
  try {
    const reply = await request("/api",{action:"release_status",hop:index});
    checkReleaseView();
    if (view !== releaseRequest) return;
    if (reply?.target === index && reply.release)
      box.innerHTML = releaseView(reply.release,values);
    else box.textContent = "Нет данных о сборке. Проверьте связь и версию Alpha на каждом узле пути.";
  } catch (error) {
    checkReleaseView();
    if (view === releaseRequest) box.textContent = error.code === "release_busy"
      ? "Дождитесь окончания предыдущей проверки и повторите запрос."
      : "Не удалось узнать версию. Проверьте связь с узлом и повторите запрос.";
  }
}

function network() {
  const target = $("stations");
  // Keep controls attached while rates change, including during a long press.
  const draft = document.createElement("template");
  draft.innerHTML = routeMap(state);
  const items = [...draft.content.children];
  items.forEach((item,index) => {
    const previous = target.children[index];
    if (!previous) target.append(item);
    else if (!previous.isEqualNode(item)) {
      const restore = previous === document.activeElement;
      previous.replaceWith(item);
      if (restore) (item.matches("button") ? item : $("title")).focus({preventScroll:true});
    }
  });
  while (target.children.length > items.length) target.lastElementChild.remove();
  if (sheet.open && sheet.dataset.hop != null) {
    const [title, html] = hopDetails(state,Number(sheet.dataset.hop),values,linkHistory,verified) ||
      ["Узел недоступен",'<p>Нет свежего отчёта об этом узле.</p>'];
    const restore = ["change-link","name-node","speed-test","link-readings","inspect-release","node-clients"].find(id => document.activeElement?.id === id);
    $("sheet-title").textContent = title;
    $("sheet-inner").innerHTML = html;
    if (restore) ($(restore) || $("close-sheet")).focus({preventScroll:true});
  }
  refreshLinkButtons();
  $("path-choice").hidden = !state.reserve;
  if (state.reserve) {
    for (const button of document.querySelectorAll("[data-route]")) {
      const mode = button.dataset.route;
      const selected = mode === state.exits?.mode;
      button.setAttribute("aria-pressed",String(selected));
      button.disabled = !verified || (!selected && !selectAllowed(state,mode));
    }
    const report = values(exitRows(state));
    if ($("path-status").innerHTML !== report) $("path-status").innerHTML = report;
    $("add-reserve").hidden = !state.reserve_available;
    $("add-reserve").disabled = !verified;
  }
  $("egress").innerHTML = exits(state,values);
  const permission = window.Notification?.permission;
  if (permission !== "granted") alerts = false;
  $("notify").disabled = !permission || permission === "denied";
  $("notify").setAttribute("aria-checked",String(alerts));
  $("notify-note").textContent = !permission ? "Браузер не поддерживает уведомления." :
    permission === "denied" ? "Уведомления отключены в настройках сайта." :
    "Пока вкладка открыта, браузер сообщит об обрыве, восстановлении связи, смене выхода и резком снижении скорости.";
}

$("notify").onclick = async () => {
  if (!alerts) {
    try {
      alerts = await Notification.requestPermission() === "granted" && !!state;
    } catch { toast("Проверьте разрешения браузера."); }
  } else alerts = false;
  slowdown([]);
  if (state) network();
};

function render() {
  if (!state) return;
  renderSpeeds();
  const up = state.interfaces.every(item => item.up);
  const problems = [];
  if (!verified) problems.push("Нет связи с панелью. На экране последние полученные данные.");
  else {
    if (!up) problems.push("Один из интерфейсов остановлен. Проверьте раздел «Сервер».");
    const issue = checkRoute(state);
    if (issue) problems.push(issue);
    if (state.storage_ok === false) problems.push("Не удалось записать историю трафика. Проверьте место на сервере.");
    if (!state.ok) problems.push("Не удалось прочитать счётчики. Трафик может отображаться с задержкой.");
  }
  message($("problem"),problems.join(" "));
  $("mode").textContent = state.next ? "Вход в каскад" : "Сервер";
  $("count").textContent = state.clients.length;
  $("connection").className = problems.length ? "off" : "ok";
  $("health").textContent = problems.length ? "Есть проблемы" : "Сервер доступен";
  $("invite-node").hidden = page !== "path" || pendingLink(state) === null;
  $("invite-node").disabled = !verified;
  if (sheet.dataset.nodeCode && Number(sheet.dataset.nodeCode) !== pendingLink(state,sheet.dataset.nodeCode === "9")) {
    sheet.close();
    toast("Приглашение больше не действует");
  }
  $("add").disabled = !verified;
  $("export").disabled = !state.clients.length || !verified || !state.ok;
  if (page === "clients") list();
  if (page === "path") network();
  if (page === "usage") usage();
  if (page === "host") host();
  checkReleaseView();
  checkPackage();
  updateComparison();
  const stats = $("client-stats");
  if (stats) {
    const current = state.clients.find(c => c.id === selected?.id);
    stats.innerHTML = clientStats(current);
    const route = $("show-client-path");
    if (route) {
      const path = clientPath(current,state,verified);
      route.hidden = !path;
      if (path) route.querySelector("span").innerHTML = path.summary;
    }
  }
}
function graph(points) {
  const chart = $("chart");
  const width = Math.max(290, Math.round(chart.getBoundingClientRect().width));
  const height = width < 520 ? 165 : 197;
  const right = width - (width < 520 ? 76 : 96);
  const top = 8, bottom = height - 28;
  const max = Math.max(1,...points.map(p => Math.max(p.tx,p.rx)));
  const grid = max < 10 ? 10 : Math.pow(10,Math.floor(Math.log10(max)));
  const ceiling = Math.ceil(max / grid * 2) * grid / 2;
  const y = value => bottom - value / ceiling * (bottom - top);
  const x = seconds => right * (1 - seconds / 300);
  chart.setAttribute("viewBox",`0 0 ${width} ${height}`);
  let svg = "";
  for (const share of [0,.5,1]) {
    const value = ceiling * share;
    const v = y(value);
    svg += `<line x1="0" x2="${right}" y1="${v}" y2="${v}"/><text x="${right+9}" y="${v+4}">${size(value,true)}</text>`;
  }
  for (const minutes of (width < 540 ? [5,3,0] : [5,4,3,2,1,0])) {
    const anchor = minutes === 5 ? "start" : minutes ? "middle" : "end";
    svg += `<text x="${x(minutes * 60)}" y="${height-1}" text-anchor="${anchor}">${minutes ? "−" + minutes + " мин" : "Сейчас"}</text>`;
  }
  for (const kind of ["rx","tx"]) {
    const coords = points.map(p => [x(Math.max(0,state.at-p.at)),y(p[kind])]);
    if (!coords.length) continue;
    const line = coords.map(point => point.join(",")).join(" ");
    const first = coords[0][0], [last, end] = coords[coords.length-1];
    svg += `<g class="${kind}"><path fill="currentColor" opacity=".10" d="M${first} ${bottom} L${line} L${last} ${bottom} Z"/>
      <polyline class="trace" points="${line}"/><circle cx="${last}" cy="${end}" r="3" fill="currentColor"/></g>`;
  }
  chart.innerHTML = svg;
}

function usage() {
  const points = state.history.filter(p => state.at - p.at <= 300);
  const rate = points[points.length-1];
  const speed = tag => state.ok && verified && rate ? size(rate[tag],true) : "—";
  $("rates").innerHTML = `<div class="rate"><span class="rx">${icon("down")}Получают</span><strong>${speed("rx")}</strong></div>
    <div class="rate"><span class="tx">${icon("up")}Отправляют</span><strong>${speed("tx")}</strong></div>`;
  graph(points);
  $("chart-note").textContent = !state.ok ? "Нет свежих данных." :
    "Скорость всех клиентов за последние пять минут. Обновление каждые 3 секунды.";
  const sorted = state.clients.slice().sort((a,b) => total(b)-total(a));
  const focusId = $("breakdown").contains(document.activeElement) && document.activeElement.dataset.view;
  const cell = ({name,kind,volume,rate}) => `<span class="bytes ${kind}">${icon(kind === "rx" ? "down" : "up")}
    <span><span class="sr">${name} </span>${volume}${rate ? `<small>${rate}</small>` : ""}</span></span>`;
  $("breakdown").innerHTML = sorted.map(c => `<button class="line" data-view="${c.id}">
    ${person(c)}${transfer(c,state.ok && verified).map(cell).join("")}</button>`).join("") ||
      '<p class="empty">Здесь появится трафик клиентов.</p>';
  if (focusId) $("breakdown").querySelector('[data-view="'+focusId+'"]')?.focus({preventScroll:true});
  $("period").textContent = "Данные с " + date(state.since) + ". График показывает последние 100 замеров.";
}

function openSheet(title,html) {
  reviewedPackage = null;
  releaseRequest = null;
  clearProfile();
  $("sheet-title").textContent = title;
  $("sheet-inner").innerHTML = html;
  message($("sheet-error"),"");
  if (!sheet.open) sheet.showModal();
  sheet.scrollTo(0,0);
  const input = $("sheet-inner").querySelector("input");
  (input || $("client-platform") || $("close-sheet")).focus({preventScroll:true});
  if (input) input.select();
}

function button(action,label,symbol,danger = false) {
  return `<button class="line${danger ? " red" : ""}" data-edit="${action}">${icon(symbol)}${label}${icon("right","chev")}</button>`;
}

function clientStats(c) {
  if (!c) return '<div class="line">Профиль удалён.</div>';
  const rates = transfer(c,state.ok && verified);
  return values([["Активность",c.traffic?.last ? date(c.traffic.last) : "Нет данных"],
    ...rates.map(({name,volume,rate}) => [name,rate ? volume+" · "+rate : volume])]);
}

function showClientPath() {
  const path = clientPath(state.clients.find(c => c.id === selected?.id),state,verified);
  if (!path) return;
  sheet.close();
  navigate("path");
  if (path.hop !== null) $("stations").querySelector(`[data-hop="${path.hop}"]`)?.focus();
}

function showComparison(client) {
  openSheet("Сверить внешний IP",`
    <p id="exit-guide">${esc(exitGuide(client))}</p>
    ${client ? '<div class="group" id="assigned-exit"></div>' : ""}
    <form id="compare-address" autocomplete="off">
      <label for="observed-ip">Внешний IP устройства</label>
      <div class="field"><input id="observed-ip" aria-describedby="exit-guide" placeholder="2001:db8::1" autocapitalize="none" spellcheck="false" dir="ltr" required></div>
      <button class="wide primary">Сверить с узлами</button>
    </form>
    <p id="comparison-result" class="foot" role="status"></p>
    <p class="foot">Введённый IP остаётся в этой вкладке. Сравнение относится только к проверенному адресу. Для разных сайтов маршруты могут отличаться.</p>
    ${client ? '<button class="wide plain" id="back-client">К профилю</button>' : ""}`);
  $("observed-ip").oninput = () => { $("comparison-result").textContent = ""; };
  updateComparison();
}

function updateComparison(submitted = false) {
  const field = $("observed-ip");
  if (!field) return;
  const assigned = $("assigned-exit");
  if (assigned) {
    const client = state.clients.find(c => c.id === selected?.id);
    const guide = $("exit-guide"), text = exitGuide(client);
    if (guide.textContent !== text) guide.textContent = text;
    const path = clientPath(client,state,verified);
    assigned.innerHTML = client ? `<div class="line setting"><span>${esc(client.name)}<small>${path?.summary || "Отдельный сервер"}</small></span></div>`
      : '<div class="line">Профиль удалён.</div>';
  }
  const result = $("comparison-result");
  if (submitted || result.textContent) {
    const text = exitComparison(verified ? state : null,field.value);
    if (text !== result.textContent) result.textContent = text;
  }
}

function details(c) {
  selected = {...c, revision:state.revision};
  const rows = [
    ["Доступ",c.expired ? "Срок истёк" : !c.enabled ? "На паузе" : exhausted(c) ? "Лимит исчерпан" : "Разрешён",c.enabled && !exhausted(c)],
    ["Срок",c.expires_at ? date(c.expires_at) : "Бессрочно"],
    ["Группа",c.group || "Без группы"],
    ["IPv4",c.ip], ["IPv6",c.ipv6],
    ["Профиль выдан",date(c.issued)]
  ];
  const path = clientPath(c,state,verified);
  const route = path ? `<div class="group"><button class="line setting" id="show-client-path">
    ${icon("network")}<span>${path.summary}</span><span class="sr">Показать на схеме</span>${icon("right","chev")}</button></div>` : "";
  openSheet(c.name,values(rows) + route + `<h2>Трафик</h2><div id="client-stats">${clientStats(c)}</div><div class="group">` +
    `<button class="line setting" data-edit="client_platform">${icon("devices")}<span>Платформа роутера<small>${platforms[platformOf(c)]}</small></span>${icon("right","chev")}</button>` +
    button("limits",state.role === "entry" ? "Маршрут и лимиты" : "Лимиты","network") +
    button("compare","Сверить внешний IP","network") +
    button("history","История трафика","traffic") +
    (state.domain && c.enabled ? button("offer",c.offered_until ? "Управлять ссылкой" : "Пригласить по ссылке","key") : "") +
    button("rename","Переименовать","edit") +
    button("terms",c.expired ? "Продлить доступ" : "Группа и срок доступа","clock") +
    (c.expired ? "" : button("access",c.enabled ? "Приостановить доступ" : "Возобновить доступ",c.enabled ? "pause" : "check")) +
    button("reissue","Выдать новый профиль","key") +
    button("delete","Удалить клиента","trash",true) + "</div>");
}

let dailyReport = null;
function showPeriod(period) {
  if (!dailyReport || !selected || !$("daily-report")) return;
  for (const item of sheet.querySelectorAll("[data-period]")) {
    item.setAttribute("aria-pressed",String(Number(item.dataset.period) === period));
  }
  const current = selected;
  $("daily-report").innerHTML = historyView(dailyReport,period,current.created);
  if ($("daily-export")) $("daily-export").onclick = () => {
    save("alpha-"+current.id+"-"+period+"d.csv",dailyCsv(summarize(dailyReport,period,current.created).rows),"text/csv;charset=utf-8");
  };
}

async function historyPage(c) {
  dailyReport = null;
  openSheet(c.name,'<p class="foot" role="status">Загружаю историю…</p>');
  try {
    const result = await request("/api",{action:"history",id:c.id});
    if (!result || !sheet.open || selected !== c) return;
    dailyReport = result;
    openSheet(c.name,`<div class="segments" role="group" aria-label="Период">
      <button data-period="1">Сегодня</button><button data-period="7">7 дней</button>
      <button data-period="30">30 дней</button></div>
      <div id="daily-report"></div>`);
    showPeriod(7);
  } catch (error) {
    if (sheet.open && selected === c) {
      $("sheet-inner").replaceChildren();
      message($("sheet-error"),error.message);
    }
  }
}

function termFields(c,create) {
  const options = groups(state.clients).map(group => `<option value="${esc(group)}"></option>`).join("");
  return `<div class="term-fields">
    <label for="client-group">Группа</label>
    <div class="field"><input id="client-group" list="group-names" maxlength="32" placeholder="Без группы" value="${esc(c.group || "")}" autocomplete="off"></div>
    <datalist id="group-names">${options}</datalist>
    <label for="client-term">Срок доступа</label>
    <select id="client-term">
      ${create ? "" : `<option value="keep">${c.expired ? "Оставить без доступа" : c.expires_at ? "До " + date(c.expires_at) : "Оставить бессрочно"}</option>`}
      ${create || c.expires_at ? '<option value="unlimited">Бессрочно</option>' : ""}
      <option value="day">${!create && !c.expired && c.expires_at ? "Продлить на сутки" : "На сутки"}</option>
      <option value="month">${!create && !c.expired && c.expires_at ? "Продлить на 30 дней" : "На 30 дней"}</option>
    </select></div>`;
}

const reconnect = "Соединения других клиентов сохранятся.";
function offer(c) {
  const note = c.offered_until ? `Приглашение выдано до ${esc(date(c.offered_until))}. Новая ссылка отменит прежнюю.` :
    "Ссылка на одно устройство действует 10 минут.";
  openSheet("Приглашение",`<p>${esc(c.name)}</p><p>${note}</p>
    <p class="foot">Когда получатель заберёт настройки, прежний профиль отключится. До этого им можно пользоваться.</p>
    <form data-action="offer" data-enable="yes">
      <button class="wide primary">${c.offered_until ? "Заменить ссылку" : "Создать ссылку"}</button>
    </form>${c.offered_until ? withdraw() : ""}`);
}
function withdraw() {
  return '<form data-action="offer" data-enable="no"><button class="wide red">Отозвать ссылку</button></form>';
}
function offered(reply) {
  const address=clientLink(state.domain,reply.code);
  selected.revision=reply.revision;
  openSheet("Одноразовая ссылка",`<p>Передайте её владельцу устройства «${esc(selected.name)}» в личном сообщении.</p>
    <label for="client-url">Ссылка для получения профиля</label>
    <textarea rows="4" id="client-url" class="client-code" readonly spellcheck="false">${esc(address)}</textarea>
    <p class="foot">Действует 10 минут. После закрытия окна скопировать ссылку повторно не получится.</p>
    <button class="wide primary" id="copy-url">${icon("copy")}Скопировать ссылку</button>${withdraw()}`);
  clearTimeout(codeTimer);
  codeTimer=setTimeout(()=>{
    if ($("client-url")) {sheet.close();toast("Срок действия ссылки истёк");}
  },reply.ttl*1000);
}

const policy = {rate:"Скорость",quota:"Лимит трафика",client_path:"Маршрут",client_platform:"Метка профиля"};
function edit(action) {
  const c = selected;
  if (action === "offer") { offer(c); return; }
  if (action === "limits") { openSheet(c.name, limitSummary(c,state)); return; }
  if (Object.hasOwn(policy,action)) { openSheet(policy[action],limitView(action,c,state)); return; }
  if (action === "compare") { showComparison(c); return; }
  if (action === "history") { historyPage(c); return; }
  const name = esc(c?.name || "");
  if (action === "terms") {
    const note = c.suspended ? "Профиль останется на паузе. После продления разрешите доступ отдельно." :
      c.expired ? "Чтобы вернуть доступ по прежнему профилю, выберите новый срок." :
      c.expires_at ? "Дополнительные дни отсчитываются от конца срока." : "Срок начнётся после сохранения.";
    openSheet(c.name,`<form data-action="terms">${termFields(c,false)}
      <p class="foot">${note}</p>
      <button class="wide primary">Сохранить</button></form>`);
    return;
  }
  if (action === "create" || action === "rename") {
    const create = action === "create";
    const label = create ? "Выдать профиль" : "Сохранить";
    const hint = create ? "Получите файл и QR-код. " + reconnect : "Действующий профиль останется прежним.";
    openSheet(create ? "Новый клиент" : "Переименовать",
      `<form data-action="${action}">
        <label for="client-name">Имя клиента</label>
        <div class="field"><input id="client-name" required maxlength="48" value="${name}" placeholder="Например, телефон Анны" autocomplete="off"></div>
        ${create ? termFields(c,true) : ""}
        <p class="foot">${hint}</p>
        <button class="wide primary">${label}</button>
      </form>`);
    return;
  }
  const what = {
    reissue:["Выдать новый профиль?","Старый профиль «"+name+"» перестанет работать. " +
      (c.enabled ? "Передайте клиенту новый файл или QR-код." : "Доступ останется на паузе."),"Перевыпустить"],
    delete:["Удалить клиента?","Профиль «"+name+"» перестанет работать. Его адрес освободится, статистика исчезнет из панели.","Удалить"],
    access:c.enabled ? ["Приостановить доступ?","Клиент «"+name+"» отключится. Позже можно вернуть доступ с тем же профилем.","Приостановить"] :
      ["Возобновить доступ?","Клиент «"+name+"» снова сможет подключаться по своему профилю.","Возобновить"]
  };
  const [title,description,submit] = what[action];
  openSheet(title,`<form data-action="${action}"><p>${description}</p>
    ${c.enabled || action === "access" ? '<p class="foot">'+reconnect+'</p>' : ""}
    <button class="wide primary${action === "delete" ? " destroy" : ""}">${submit}</button>
    <button class="plain wide" type="button" id="cancel">Отмена</button></form>`);
}

function newProfile(reply, name) {
  const files = profileFiles(name,reply);
  const image = files.png ? `<img class="qr" width="340" height="340" alt="QR-код профиля" src="data:image/png;base64,${esc(reply.qr)}">` : "";
  const text = files.png ? "Отсканируйте код в Alpha или сохраните файл." : "QR-код недоступен. Сохраните файл.";
  openSheet("Профиль готов",`<div class="profile"><p>${esc(name)}</p>${image}
    <p class="foot">${text} Передавайте ключ только владельцу устройства. После закрытия окна восстановить ключ нельзя.</p>
    <div class="profile-downloads">
      <button class="primary" id="download">${icon("save")}Скачать TOML</button>
      ${files.png ? `<button class="soft" id="download-qr" aria-label="Скачать QR-код в PNG">${icon("save")}QR-код (PNG)</button>` : ""}
    </div>
    ${files.file ? `<button class="wide plain" id="share-profile">${icon("share")}Поделиться файлом</button>` : ""}
    <button class="wide plain" id="copy-profile">${icon("copy")}Скопировать настройки</button>
    ${state.domain && selected?.enabled !== false ? '<button class="wide plain" data-edit="offer">Пригласить по ссылке</button>' : ""}</div>`);
  issued = files;
  selected={id:reply.id,revision:reply.revision,name};
}

async function submit(form) {
  if (pending) return;
  const action = form.dataset.action;
  const data = {action,revision:selected.revision};
  if (action !== "create") data.id = selected.id;
  if (action === "offer") data.enable = form.dataset.enable === "yes";
  if (Object.hasOwn(policy,action)) {
    try {
      Object.assign(data,fieldsFor(action,Object.fromEntries(new FormData(form)),state));
    } catch (e) { message($("sheet-error"),e.message); return; }
  }
  if (action === "terms" || action === "create") {
    data.group = $("client-group").value.trim();
    data.term = $("client-term").value;
  }
  if (action === "access") data.enabled = !selected.enabled;
  if (action === "create" || action === "rename") {
    data.name = $("client-name").value.trim();
    if (!data.name) { message($("sheet-error"),"Введите имя клиента."); $("client-name").focus(); return; }
  }
  message($("sheet-error"),"");
  pending = true;
  generation++;
  for (const control of sheet.querySelectorAll("input,button,select")) control.disabled = true;
  try {
    const result = await request("/api",data);
    if (!result || !sheet.open || !form.isConnected) return;
    if (action === "offer") {
      if (data.enable) offered(result);
      else {sheet.close();toast("Ссылка отозвана");}
      return;
    }
    if (result.profile) {
      if (action === "create") resetFilters();
      newProfile(result,data.name || selected.name);
    } else {
      sheet.close();
      toast(Object.hasOwn(policy,action) ? "Настройки профиля сохранены" : action === "terms" ? "Условия доступа сохранены" : action === "delete" ? "Клиент удалён" : action === "access" ?
        (data.enabled ? "Доступ разрешён" : "Доступ на паузе") : "Имя сохранено");
    }
  } catch (e) {
    const note = ["create","reissue"].includes(action) && (e.message === messages.network || e.message === messages.unavailable) ?
      " Проверьте список клиентов. Если файл не сохранился, перевыпустите профиль." : "";
    message($("sheet-error"),e.message+note);
  } finally {
    pending = false;
    for (const control of sheet.querySelectorAll("input,button,select")) control.disabled = false;
    if (state) await refresh();
  }
}
function invitation(reserve = false) {
  const hop = pendingLink(state,reserve);
  if (hop === null || !verified) return;
  const tunnel = state.domain ? "" :
    '<p>На новом сервере откройте SSH-туннель к панели. Подставьте логин и адрес входного сервера.</p><code>ssh -N -L 127.0.0.1:8787:127.0.0.1:8787 user@server</code>';
  openSheet(reserve ? "Подключить резерв" : "Добавить узел "+(hop+2),`<div class="join-steps">
    <div id="join-settings" class="group" ${reserve ? "hidden" : ""}>
      <label class="line">Роль<select id="join-role"><option value="exit">Выход</option>
        ${hop<7 ? '<option value="relay">Промежуточный</option>' : ""}</select></label>
      <label class="line" id="relay-transport" hidden>Дальше по<select id="join-link">
        <option value="https">TCP · HTTP/2</option><option value="udp">UDP</option></select></label>
      <label id="relay-endpoint" hidden>Адрес нового сервера для следующего узла
        <input type="text" id="next-address" maxlength="60" autocomplete="off" spellcheck="false"
          placeholder="[2001:db8:21::2]:9443"></label>
    </div>
    <p>${reserve ? "Установите резервный выход на отдельном сервере." : "Панель сможет управлять этим участком через предыдущий сервер."}</p>${tunnel}
    <p>Запустите установку и дождитесь запроса кода.</p>
    <code id="join-command"></code>
    <button class="soft" id="copy-join">${icon("copy")}Скопировать команду</button>
    <p>Код действует 10 минут. Новый код отменит предыдущий.</p>
    <div id="delivery"><button class="primary wide" id="issue-code">Получить код</button></div></div>`);
  const update = () => {
    const relay = $("join-role").value === "relay";
    $("relay-transport").hidden = $("relay-endpoint").hidden = !relay;
    const command = commandFor(state,$("join-role").value,$("next-address").value.trim(),$("join-link").value,reserve);
    $("join-command").textContent = command || "Введите IP и порт от 1024 до 65535.";
    $("copy-join").disabled = $("issue-code").disabled = !command;
    $("copy-join").dataset.copy = command;
  };
  $("join-settings").oninput = update;
  update();
  $(reserve ? "copy-join" : "join-role").focus();
  $("issue-code").onclick = async () => {
    if (pendingLink(state,reserve) !== hop || !verified) {
      message($("sheet-error"),"Состояние каскада изменилось. Проверьте маршрут.");
      return;
    }
    const box = $("delivery");
    $("issue-code").disabled = true;
    try {
      const answer = await request("/issue",hop);
      if (!answer || !box.isConnected) return;
      sheet.dataset.nodeCode = String(hop);
      $("join-settings").oninput = null;
      for (const control of $("join-settings").querySelectorAll("select,input")) control.disabled=true;
      box.innerHTML = `<code>${esc(answer.code)}</code>
        <button class="primary wide" data-copy="${esc(answer.code)}">${icon("copy")}Скопировать код</button>
        <button class="plain red wide" id="cancel-code">Отозвать код</button>`;
      box.querySelector("button").focus();
      codeTimer = setTimeout(() => {
        if (box.isConnected) box.textContent = "Срок действия кода истёк. Получите новый.";
      },answer.ttl * 1000);
      $("cancel-code").onclick = async () => {
        try {
          const result = await request("/cancel",{});
          if (result && box.isConnected) {sheet.close();toast("Код отозван");}
        } catch (error) { if (box.isConnected) message($("sheet-error"),error.message); }
      };
    } catch (error) {
      if (box.isConnected) {
        $("issue-code").disabled = false;
        message($("sheet-error"),error.message);
      }
    }
  };
}
$("invite-node").onclick = () => invitation();
$("add-reserve").onclick = () => invitation(true);

function create() {
  if (!state || !verified) return;
  selected = {revision:state.revision};
  edit("create");
}

let currentKeys = null;
let devicePrompt = null;
let needsCode = false;

async function discoverKeys(open) {
  const scope = generation;
  $("device-keys").hidden = $("device-login").hidden = true;
  if (open ? !state?.domain : !supported()) return;
  try {
    const methods = await request("/methods");
    if (!methods || scope !== generation || open !== Boolean(state)) return;
    if (open) {
      $("device-keys").hidden = false;
    } else if (methods.registered) {
      needsCode = methods.code;
      if (needsCode && $("login-code").disabled) showLoginCode(true);
      $("device-login").hidden = false;
    }
  } catch {
    // Older packages still accept the administrator key.
  }
}

function showKeys(result) {
  currentKeys = result;
  openSheet("Ключи доступа",keysView(result,supported()));
}

async function manageKeys(form) {
  if (!state || pending) return;
  if (!form) openSheet("Ключи доступа",'<p class="foot" role="status">Загружаю ключи…</p>');
  const submit = form?.querySelector("button");
  const op = form?.dataset.passkey;
  if (submit) submit.disabled = true;
  const controller = new AbortController();
  pending = true;
  message($("sheet-error"),"");
  try {
    const data = form && keyRequest({op,id:form.dataset.id,name:$("device-name")?.value,
      key:$("factor-key").value,code:$("factor-code")?.value});
    const confirm = async (options,signal) => {
      devicePrompt = controller;
      submit.textContent = "Подтвердите на устройстве";
      try { return await register(options,signal); }
      finally { devicePrompt = null; }
    };
    const result = op === "add" ? await deviceFlow(request,confirm,controller.signal,data) :
      await request("/passkeys",data);
    if (!result || !sheet.open) return;
    showKeys(result);
    if (op) toast(op === "add" ? "Ключ добавлен" : "Ключ отозван");
  } catch (error) {
    if (!sheet.open) return;
    if (!form) $("sheet-inner").replaceChildren();
    message($("sheet-error"),error.message);
    const code = $("factor-code");
    if (code) code.value = "";
    const field = error.code === "verify" ? $("factor-key") :
      (["code","code_required","attempts"].includes(error.code) ? code : $("device-name"));
    if (field) { field.focus(); field.select(); }
  } finally {
    if (submit) {
      if (op === "add") submit.textContent = "Продолжить";
      submit.disabled = false;
    }
    pending = false;
  }
}

let ownMistakes = 0;

async function signedIn(result) {
  const notice = codeNotice(result.wrong_codes,ownMistakes);
  ownMistakes = 0;
  showLoginCode(false);
  await refresh();
  if (notice && state) openSheet("Проверьте, кто входил",notice);
}

async function loginWithDevice() {
  if (state || $("signin-btn").disabled) return;
  const code = $("login-code");
  if (needsCode && !/^[0-9]{6}$/.test(code.value)) {
    if (code.disabled) showLoginCode(true);
    message($("login-error"),messages.code_required);
    code.focus();
    return;
  }
  const controller = new AbortController();
  const button = $("device-login");
  const label = button.textContent;
  $("signin-btn").disabled = button.disabled = true;
  $("token").value = "";
  if ($("token").type === "text") $("reveal").click();
  message($("login-error"),"");
  try {
    const confirm = async (options, signal) => {
      devicePrompt = controller;
      button.textContent = "Подтвердите на устройстве";
      try { return await authenticate(options,signal); }
      finally { devicePrompt = null; }
    };
    const result = await deviceFlow(request,confirm,controller.signal,undefined,needsCode ? code.value : undefined);
    if (!result || controller.signal.aborted) return;
    await signedIn(result);
  } catch (error) {
    if (controller.signal.aborted) return;
    if (error.code === "code") ownMistakes++;
    if (["code","code_required","attempts"].includes(error.code)) needsCode = true;
    showLoginCode(needsCode);
    message($("login-error"),error.message);
    if (needsCode) code.focus();
  } finally {
    button.textContent = label;
    $("signin-btn").disabled = button.disabled = false;
  }
}

async function manageCodes(form) {
  if (!state || pending) return;
  const op = form?.dataset.security;
  if (!form) openSheet("Двухфакторный вход",'<p class="foot" role="status">Проверяю настройки…</p>');
  const submit = form?.querySelector("button");
  if (submit) submit.disabled = true;
  pending = true;
  message($("sheet-error"),"");
  try {
    const data = form && factorRequest(op,$("factor-key")?.value,$("factor-code")?.value);
    const result = await request("/security",data);
    if (!result || !sheet.open) return;
    if (op === "begin") {
      openSheet("Настройка кодов",enrollmentView(result));
      clearTimeout(enrollmentTimer);
      enrollmentTimer = setTimeout(() => {
        if (sheet.open && sheet.querySelector('[data-security="confirm"]')) {
          openSheet("Время вышло",'<p>Запросите новый QR-код. Старый больше не подходит.</p><button class="wide primary" id="again-code">Начать заново</button>');
        }
      },300000);
    } else if (op) {
      sheet.close();
      clearSheet();
      toast(result.totp ? "Проверка по коду включена" : "Проверка по коду отключена");
    } else {
      openSheet("Двухфакторный вход",securityView(result));
    }
  } catch (error) {
    if (!sheet.open) return;
    if (!form) $("sheet-inner").replaceChildren();
    if (error.code === "enrollment" || error.code === "already_enabled") {
      openSheet("Двухфакторный вход",'<button class="wide soft" id="again-code">Открыть настройки</button>');
    }
    message($("sheet-error"),error.message);
    const input = error.code === "verify" ? $("factor-key") : $("factor-code");
    if (input) { input.value = ""; input.focus(); }
  } finally {
    if (submit) submit.disabled = false;
    pending = false;
  }
}

let auditReport = null;
let auditCategory = "all";
let auditLimit = 20;

function displayAudit(filter = "all", more = false) {
  if (!auditReport || !sheet.open) return;
  const oldLimit = auditLimit;
  auditCategory = filter;
  auditLimit = more ? oldLimit + 20 : 20;
  const html = auditView(auditReport,filter,auditLimit);
  if (!more) {
    openSheet("Журнал действий",html);
    sheet.querySelector('.audit-filters [aria-pressed="true"]').focus({preventScroll:true});
  } else {
    $("sheet-inner").innerHTML = html;
    const first = sheet.querySelectorAll('[role="listitem"]')[oldLimit];
    if (first) { first.tabIndex = -1; first.focus(); }
  }
}

async function loadAudit(filter = "all") {
  if (!state || pending) return;
  pending = true;
  openSheet("Журнал действий",'<p class="foot" role="status">Загружаю записи…</p>');
  try {
    const report = await request("/audit");
    if (report && sheet.open) {
      auditReport = report;
      displayAudit(filter);
    }
  } catch (error) {
    if (sheet.open) {
      auditCategory = filter;
      openSheet("Журнал действий",'<button class="wide soft" id="update-audit">Загрузить ещё раз</button>');
      message($("sheet-error"),error.message);
    }
  } finally { pending = false; }
}

async function sessions(target) {
  if (!state || pending) return;
  pending = true;
  if (!target) openSheet("Сеансы панели",'<p class="foot" role="status">Загружаю сеансы…</p>');
  try {
    const list = await request("/sessions",target);
    if (list && sheet.open) openSheet("Сеансы панели",sessionsView(list));
  } catch (error) {
    if (!target) $("sheet-inner").replaceChildren();
    message($("sheet-error"),error.message);
  } finally { pending = false; }
}

async function signOut() {
  if (pending) return;
  generation++;
  try {
    await request("/logout",{});
    locked();
  } catch {
    locked("Не удалось завершить сеанс на сервере. Закройте браузер и очистите данные сайта.");
  }
}

$("signin").addEventListener("submit",async event => {
  event.preventDefault();
  const btn = $("signin-btn");
  if (btn.disabled) return;
  btn.disabled = true;
  message($("login-error"),"");
  try {
    const result = await request("/login",loginBody($("token").value,$("login-code").value));
    $("token").value = "";
    if (result) await signedIn(result);
  } catch (error) {
    if (error.code === "code") ownMistakes++;
    message($("login-error"),error.message);
    const second = ["code_required","code","attempts"].includes(error.code);
    showLoginCode(second || needsCode);
    if (second && $("token").type === "text") $("reveal").click();
    const input = $(second ? "login-code" : "token");
    input.focus();
    input.select();
  } finally { btn.disabled = false; }
});
$("token").oninput = () => { if (!needsCode) showLoginCode(false); };
$("device-login").onclick = loginWithDevice;
$("reveal").onclick = () => {
  const hidden = $("token").type === "password";
  $("token").type = hidden ? "text" : "password";
  $("reveal").setAttribute("aria-label",hidden ? "Скрыть ключ" : "Показать ключ");
  $("reveal").setAttribute("aria-pressed",String(hidden));
};
$("add").onclick = create;
$("empty-action").onclick = () => {
  if (!state.clients.length) { create(); return; }
  resetFilters();
  list();
};
$("clear-node").onclick = () => {
  nodeFilter = null;
  list();
  $("query").focus();
};
$("groups").onchange = list;
$("platform-filter").replaceChildren(new Option("Все платформы",""),
  ...Object.entries(platforms).map(([key,text]) => new Option(text,key)));
$("platform-filter").onchange = list;
$("query").oninput = list;
installPanel(window,$("install-panel"),() => {
  if (state && page === "host" && !sheet.open) openSheet("Установить панель",instructions(!state.domain));
});
$("logout").onclick = $("logout-mobile").onclick = signOut;
$("close-sheet").onclick = () => {
  if (devicePrompt) devicePrompt.abort();
  if (!pending || devicePrompt) sheet.close();
};
sheet.addEventListener("cancel",event => {
  if (devicePrompt) devicePrompt.abort();
  else if (pending) event.preventDefault();
});
sheet.addEventListener("close",clearSheet);
sheet.addEventListener("submit",event => {
  event.preventDefault();
  if (event.target.id === "compare-address") updateComparison(true);
  else if (event.target.dataset.security) manageCodes(event.target);
  else if (event.target.dataset.passkey) manageKeys(event.target);
  else submit(event.target);
});
$("export").onclick = () => save("alpha-traffic.csv",csv(state),"text/csv;charset=utf-8");
document.addEventListener("click",event => {
  const button = event.target.closest("button");
  if (!button || pending) return;
  const key = button.dataset;
  if (button.id === "activity") { loadAudit(); return; }
  if (button.id === "update-audit") { loadAudit(auditCategory); return; }
  if (button.id === "more-audit") { displayAudit(auditCategory,true); return; }
  if (key.auditFilter) { displayAudit(key.auditFilter); return; }
  if (button.id === "device-keys" || button.id === "back-keys") { manageKeys(); return; }
  if (currentKeys && (button.id === "add-passkey" || key.unlink)) {
    try { openSheet(...keyForm(currentKeys,key.unlink)); }
    catch (error) { message($("sheet-error"),error.message); }
    return;
  }
  if (button.id === "codes" || button.id === "again-code") { manageCodes(); return; }
  if (button.id === "sessions" || button.id === "keep-session") { sessions(); return; }
  if (key.revoke) { openSheet(...confirmRevoke(key.revoke)); return; }
  if (key.end) { sessions(key.end); return; }
  if (key.copy) { copy(key.copy,button); return; }
  if (!state) return;
  if (button.id === "review-package") { reviewPackage(); return; }
  if (button.id === "install-package") { installPackage(); return; }
  if (button.id === "compare-exit") { showComparison(); return; }
  if (button.id === "show-client-path") { showClientPath(); return; }
  if (button.id === "chain-test") { testLink("chain"); return; }
  if (button.id === "speed-test") { testLink(Number(sheet.dataset.hop)); return; }
  if (button.id === "inspect-release") { inspectRelease(Number(sheet.dataset.hop)); return; }
  if (button.id === "link-readings") {
    const index = Number(sheet.dataset.hop);
    delete sheet.dataset.hop;
    openSheet("Замеры на участке",linkReadings(linkHistory[index],index));
    return;
  }
  if (button.id === "node-clients") {
    const index = Number(sheet.dataset.hop);
    if (!Number.isInteger(index)) return;
    sheet.close();
    resetFilters(index);
    navigate("clients");
    return;
  }
  if (button.id === "name-node") { editNode(); return; }
  if (button.id === "daily-back" || button.id === "back-client") {
    const latest = state.clients.find(item => item.id === selected?.id);
    if (latest) details(latest);
    else sheet.close();
    return;
  }
  if (key.period) { showPeriod(Number(key.period)); return; }
  if (key.route) { chooseExit(key.route); return; }
  if (key.transport) { chooseLink(key.transport); return; }
  if (key.hop != null) {
    const info = hopDetails(state,Number(key.hop),values,linkHistory,verified);
    if (info) {
      sheet.dataset.hop = key.hop;
      openSheet(...info);
      refreshLinkButtons();
    } else if (sheet.open) sheet.close();
    return;
  }
  if (key.page) navigate(key.page);
  if (key.filter) {filter = key.filter;list();}
  if (key.view || key.switch) {
    const client = state.clients.find(c => c.id === Number(key.view || key.switch));
    if (!client) return;
    if (key.view) details(client);
    else {
      selected = {...client, revision:state.revision};
      edit("access");
    }
  }
  if (key.edit) edit(key.edit);
  if (button.id === "cancel") sheet.close();
  if (button.id === "copy-url") copy($("client-url").value,button);
  if (!issued || !sheet.open || button.disabled) return;
  if (button.id === "copy-profile") copy(issued.toml.data,button);
  if (button.id === "share-profile" && issued.file) {
    button.disabled = true;
    message($("sheet-error"),"");
    shareProfile(issued.file,event).then(problem => {
      if (!button.isConnected) return;
      button.disabled = false;
      if (problem) message($("sheet-error"),problem);
    });
  }
  const file = button.id === "download" ? issued.toml : button.id === "download-qr" ? issued.png : null;
  if (file) {
    message($("sheet-error"),"");
    try {
      profileDownloads.add(save(file.name,file.data,file.type));
    } catch {
      message($("sheet-error"),"Не удалось скачать файл. Скопируйте настройки или повторите попытку.");
    }
  }
});

window.addEventListener("resize",() => {
  if (state && page === "usage") graph(state.history.filter(p => state.at - p.at <= 300));
});
window.addEventListener("pagehide",() => {
  devicePrompt?.abort();
  const issuing = pending && sheet.querySelector('form[data-action="create"],form[data-action="reissue"]');
  if (issued || issuing || auditReport || currentKeys || $("observed-ip") || sheet.dataset.nodeCode || sheet.querySelector("[data-security]")) {
    sheet.close();
    clearSheet();
  }
  showLoginCode(needsCode);
  $("token").value = "";
});
document.addEventListener("visibilitychange",() => {
  if (!document.hidden && state) refresh();
});
// Allow two observer intervals while staying inside the 12-second comparison window.
setInterval(() => { if (document.hidden && state && alerts) refresh(); },8000);
setInterval(() => { if (!document.hidden && state) refresh(); },3000);
refresh();
