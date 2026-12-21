import {date, escape as esc} from "./model.mjs";
import {admin, otp} from "./security.mjs";

const handle = /^[\w-]{43}$/;
const expired = "Откройте список ключей заново.";

export function keysView({entries}, available) {
  const list = entries.map(item => {
    const label = esc(item.name);
    const added = date(item.created);
    return `<div class="line session device-key">
      <div><strong>${label}</strong><small>Добавлен ${added}</small></div>
      <button class="plain red" data-unlink="${esc(item.id)}" aria-label="Отозвать ключ «${label}» от ${added}">Отозвать</button>
    </div>`;
  }).join("");
  const start = '<p>Вместо ключа администратора можно подтвердить вход на устройстве. Подойдёт и аппаратный ключ безопасности.</p>';
  const group = list ? `<div class="group">${list}</div>` : '<p class="foot">Здесь появятся ваши ключи доступа.</p>';
  const tip = entries.length >= 8 ? "Уже добавлено восемь ключей. Чтобы добавить новый, отзовите один из них." :
    !available ? "Для добавления ключа откройте панель в браузере с поддержкой WebAuthn." : "";
  const action = tip ? `<p class="foot">${tip}</p>` : '<button class="primary wide" id="add-passkey">Добавить ключ доступа</button>';
  return start + group + action + '<p class="foot">Сохраните ключ администратора. Он нужен для изменения настроек и входа с другого устройства.</p>';
}

export function keyForm({entries, totp}, id) {
  const entry = id && entries.find(item => item.id === id);
  if (id !== undefined && (!entry || !handle.test(id))) throw new Error(expired);
  const detail = entry ?
    `<p>Ключ «${esc(entry.name)}» больше не подойдёт для входа. При необходимости удалите его и на устройстве.</p>` :
    '<p>Введите название, по которому узнаете ключ. Затем подтвердите добавление на устройстве.</p>' +
    '<label for="device-name">Название ключа</label>' +
    '<div class="field"><input id="device-name" type="text" maxlength="48" placeholder="Например, личный телефон" autocomplete="off" required></div>';
  const submit = entry ? '<button class="wide primary destroy">Отозвать ключ</button>' : '<button class="wide primary">Продолжить</button>';
  const html = `<form class="factor" data-passkey="${entry ? "remove" : "add"}" data-id="${id || ""}">
    ${detail}${admin}${totp ? otp : ""}
    ${submit}<button type="button" class="wide plain" id="back-keys">Назад к ключам</button>
    <p class="foot">Остальные сеансы панели завершатся. Подключения клиентов сохранятся.</p></form>`;
  return [entry ? "Отозвать ключ?" : "Новый ключ доступа",html];
}

export function keyRequest({op,id,name,key,code}) {
  if (!key?.trim()) throw new Error("Введите ключ администратора.");
  const data = {op, key:key.trim()};
  if (code !== undefined) {
    if (!/^[0-9]{6}$/.test(code)) throw new Error("Введите шесть цифр из приложения.");
    data.code = code;
  }
  if (op === "add") {
    data.name = name?.trim();
    if (!data.name || !/^[\p{L}\p{N} ._-]{1,48}$/u.test(data.name)) {
      throw new Error("Для названия подойдут буквы, цифры, пробелы, точки, дефисы и подчёркивания.");
    }
  } else if (op === "remove" && typeof id === "string" && handle.test(id)) {
    data.id = id;
  } else throw new Error(expired);
  return data;
}

// A login challenge contains no administrator credential. Only the
// verified device's response carries the code to the final request.
export async function deviceFlow(send, prompt, signal, command, code) {
  const mode = command ? "add" : "login";
  if (command && command.op !== mode) throw new Error(expired);
  if (code !== undefined && (command || !/^[0-9]{6}$/.test(code))) {
    throw new Error("Введите шесть цифр из приложения.");
  }
  if (signal.aborted) return null;
  const challenge = await send("/passkeys",command || {op:mode});
  if (!challenge || signal.aborted) return null;
  const proof = await prompt(challenge,signal);
  if (signal.aborted) return null;
  if (code !== undefined) proof.code = code;
  return send(command ? "/passkeys/finish" : "/passkeys/signin",proof);
}
