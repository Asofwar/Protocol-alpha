// Authentication data is kept out of URLs, navigation state and web storage.
export const otp = '<label for="factor-code">Код из приложения</label>' +
  '<div class="field"><input id="factor-code" class="digits" type="text" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" minlength="6" maxlength="6" placeholder="000000" required></div>';

export const admin = '<label for="factor-key">Ключ администратора</label>' +
  '<div class="field"><input id="factor-key" type="password" autocapitalize="off" autocomplete="off" maxlength="128" spellcheck="false" required></div>';

export function securityView({totp}) {
  const note = totp
    ? "Для входа нужны ключ и шестизначный код. Чтобы отключить эту проверку, введите ключ и новый код."
    : "При входе панель будет запрашивать ключ и код из приложения для двухфакторной аутентификации.";
  return '<form class="factor" data-security="' + (totp ? "disable" : "begin") + '">' +
    '<div class="factor-status"><strong>Проверка по коду</strong>' +
    (totp ? '<span class="live">Включена</span>' : '<span>Выключена</span>') + '</div>' +
    '<p>' + note + '</p>' + admin + (totp ? otp : "") +
    (totp ? '<button class="wide primary destroy">Отключить проверку</button>' :
      '<button class="wide primary">Получить QR-код</button>') +
    '<p class="foot">После изменения другие сеансы панели завершатся. Подключения клиентов сохранятся.</p></form>';
}

export function enrollmentView({uri, qr}) {
  // Only display the generated base32 value. Never navigate to provisioning URLs.
  const seed = /^otpauth:\/\/totp\/Protocol%20Alpha:admin\?secret=([A-Z2-7]{32})&issuer=Protocol%20Alpha&algorithm=SHA1&digits=6&period=30$/.exec(uri)?.[1];
  if (!seed) throw new Error("Запросите новый ключ для настройки.");
  const graphic = typeof qr === "string" && /^iVBOR[A-Za-z0-9+/]+={0,2}$/.test(qr);
  const steps = graphic
    ? 'Отсканируйте QR-код в приложении для кодов входа. На этом же устройстве можно ввести ключ вручную.'
    : 'Добавьте ключ в приложение для кодов входа. Выберите код по времени, 6 цифр и интервал 30 секунд.';
  return '<form data-security="confirm" class="factor"><p>' + steps + '</p>' +
    (graphic ? '<img class="qr" src="data:image/png;base64,' + qr + '" alt="QR-код для настройки двухфакторного входа">' : "") +
    '<details' + (graphic ? "" : " open") + '><summary>Ключ для ручного ввода</summary>' +
    '<code dir="ltr">' + seed + '</code></details>' + otp +
    '<button class="wide primary">Включить проверку</button>' +
    '<p class="foot">На настройку есть 5 минут. Сохраните ключ только в приложении для кодов входа.</p></form>';
}

export function factorRequest(op, key, code) {
  if (!["begin","confirm","disable"].includes(op)) throw new Error("Откройте настройку заново.");
  if (op !== "begin" && !/^[0-9]{6}$/.test(code)) throw new Error("Введите шесть цифр из приложения.");
  if (op !== "confirm" && !key?.trim()) throw new Error("Введите ключ администратора.");
  if (op === "confirm") return {op, code};
  const data = {op, key:key.trim()};
  if (op === "disable") data.code = code;
  return data;
}

export function loginBody(key, code) {
  return code ? key.trim() + "\n" + code : key.trim();
}

// The server tells the seconds until it accepts another code.
export function pauseText(wait) {
  if (!Number.isSafeInteger(wait) || wait < 1 || wait > 3600)
    return "Слишком много неверных кодов. Подождите минуту и введите новый код.";
  const left = wait < 60 ? wait + " с" : Math.ceil(wait/60) + " мин";
  return "Слишком много неверных кодов. Повторите с новым кодом через " + left + ".";
}

// Wrong codes since the last login, except those entered on this page.
export function codeNotice(total, own) {
  const others = Number.isSafeInteger(total) ? total - own : 0;
  if (others < 1) return "";
  return '<p>После прошлого входа кто-то подтвердил ключ и ввёл неверных одноразовых кодов: ' + others + '.</p>' +
    '<p>Если это были не вы, ваш ключ знает посторонний. Выполните на сервере <code dir="ltr">sudo alphactl reset-access</code> и заново настройте вход.</p>';
}
