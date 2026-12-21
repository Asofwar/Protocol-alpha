// Browser install events are single-use and not available in Safari.
export function installPanel(win, button, guide) {
  const mode = win.matchMedia("(display-mode: standalone)");
  let prompt = null;
  let installed = false;
  function refresh() {
    button.hidden = installed || mode.matches || win.navigator.standalone === true;
  }
  win.addEventListener("beforeinstallprompt",event => {
    if (button.hidden) return;
    event.preventDefault();
    prompt = event;
  });
  win.addEventListener("appinstalled",() => {
    installed = true;
    prompt = null;
    refresh();
  });
  mode.addEventListener?.("change",refresh);
  refresh();
  button.onclick = async () => {
    if (!prompt) return guide();
    const request = prompt;
    prompt = null;
    button.disabled = true;
    try {
      await request.prompt();
    } catch {
      if (!button.hidden) guide();
    } finally {
      button.disabled = false;
    }
  };
}

export function instructions(local) {
  return '<div class="install-help">' +
    '<h3>iPhone и iPad</h3><p>Откройте панель в Safari. Нажмите «Поделиться», затем «На экран „Домой“». Включите «Открывать как веб‑приложение» и нажмите «Добавить».</p>' +
    '<h3>Android и компьютер</h3><p>В меню браузера выберите «Установить приложение» или «Добавить на главный экран». Если такого пункта нет, сохраните закладку.</p>' +
    '<p class="foot">' + (local ? "Сначала открывайте SSH-туннель на том же порту. " : "") +
    'Панели нужна связь с сервером. При первом запуске с иконки может понадобиться ключ администратора.</p></div>';
}
