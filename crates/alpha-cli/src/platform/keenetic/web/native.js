'use strict';
Object.assign(errors,{
  ndm:'Проверьте поддержку OpkgTun, свободный номер и доступ к ndmc. Сверьте текущую конфигурацию KeeneticOS.',
  policy:'Для выхода в интернет клиенту нужны IPv4 и сеть 0.0.0.0/0. Проверьте адреса профиля.'
});

function keenetic(link) {
  const group = el('div','actions group');
  const name = 'OpkgTun' + link.slot;
  const locked = link.enabled || link.stats;
  const register = button('register','Добавить ' + name + ' в KeeneticOS',() => preview(link,false,true));
  register.disabled = !!(locked || link.present || !data.ndmc);
  const existing = button('mode',link.registered ? 'Создавать TUN при запуске' : 'Использовать постоянный TUN',
    () => mode(link));
  existing.disabled = !!locked;
  group.append(register,existing,button('preview','Показать команды для интерфейса',() => preview(link)));
  if (link.role === 'client') group.append(button('policy','Показать команды для выхода в интернет',
    () => preview(link,true)));
  const modeLabel = link.registered ? 'Alpha ждёт готовый интерфейс от прошивки.' : 'Alpha создаёт интерфейс при запуске.';
  const tip = locked ? 'Для изменения режима выключите подключение.' : link.present ?
    'Устройство уже существует. Проверьте его адреса и MTU.' : data.ndmc ?
    'Для регистрации нужен свободный номер и поддержка OpkgTun.' : 'Утилита ndmc не найдена. Доступен просмотр команд.';
  return [el('h2','','KeeneticOS'),group,el('p','hint',modeLabel + ' ' + tip)];
}
function mode(link) {
  const changeMode = {kind:'persistent', registered:!link.registered};
  show('Интерфейс OpkgTun' + link.slot,'Изменить режим',() => change(link,changeMode,closeSheet));
  note(link.registered ?
    'Alpha будет создавать устройство при запуске. Если его уже создала прошивка, подключение останется в ожидании.' :
    'Выберите этот режим, если прошивка создала постоянный TUN. Для запуска нужны совпадающие адреса, маски и MTU.');
  note('Этот выбор влияет только на запуск Alpha. Конфигурация KeeneticOS сохранится.');
}
async function preview(link, policy = false, register = false) {
  if (writing) return;
  show('OpkgTun' + link.slot);
  note('Готовим команды…');
  $('close').disabled = true;
  try {
    await change(link,{kind:'plan',policy},result => {
      if (!sheet.open) return;
      show('OpkgTun' + link.slot,register ? 'Добавить в KeeneticOS' : null,() => change(link,{kind:'register'},() => {
        show('Интерфейс добавлен');
        note('Проверьте текущие настройки в KeeneticOS. Сохраните их в роутере, если хотите оставить интерфейс после перезагрузки.');
        note('Закройте это окно и включите подключение в списке.');
      }));
      if (register) {
        note('Alpha добавит интерфейс в текущую конфигурацию роутера. Порты, правила доступа и маршруты в интернет останутся прежними.');
      } else if (policy) {
        note('Только просмотр. Последние две команды могут поменять маршрут по умолчанию для всей сети.');
        note('Сначала закрепите внешний адрес сервера за вашим провайдером. Затем создайте в «Приоритетах подключений» отдельную политику для нужных устройств. Проверьте DNS и IPv6 отдельно.');
      } else {
        note('Для командной строки KeeneticOS. Перед применением убедитесь, что номер свободен.');
      }
      const commands = el('pre','commands',result.commands.join('\n'));
      commands.tabIndex = 0;
      fields.append(commands);
      fields.append(button('copy','Скопировать команды',async event => {
        const copy = event.currentTarget;
        try { await navigator.clipboard.writeText(commands.textContent); copy.textContent = 'Скопировано'; }
        catch { problem('Выделите команды и скопируйте вручную.'); }
      }));
    });
  } finally {
    $('close').disabled = false;
    if (sheet.open) $('close').focus();
  }
}
