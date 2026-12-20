# Как помочь проекту

Спасибо, что хотите помочь. Здесь коротко, что и как присылать. Подробные правила для людей и ИИ-агентов лежат в [CLAUDE.md](CLAUDE.md), а порядок работы с кодом, тесты и CI описаны в [docs/development.md](docs/development.md).

## Чем можно помочь

- **Сообщить об ошибке.** Откройте issue: что делали, что ожидали, что получилось, ОС и коммит. Журнал `RUST_LOG=debug` и вывод `alpha diagnose` очень помогают; ключи и PSK в журнал не попадают, но адреса серверов перед публикацией лучше заменить. Как собрать журналы: [docs/troubleshooting.md](docs/troubleshooting.md).
- **Сообщить об уязвимости.** Только закрыто, по [SECURITY.md](SECURITY.md).
- **Проверить на реальных устройствах.** Особенно нужны Windows (Wintun, IPv6), macOS и сети, где блокируют протоколы туннелирования. Расскажите в issue, что сработало и что нет.
- **Ревью криптографии и спецификации.** Замечания к [SPEC.md](SPEC.md) приветствуются больше всего.
- **Код и документация.** Задачи и их состояние ведутся в [ROADMAP.md](ROADMAP.md).

## Как прислать изменение

1. Прочитайте [CLAUDE.md](CLAUDE.md) и [SPEC.md](SPEC.md). Спецификация это источник истины: изменение протокола сначала вносится в SPEC.md, в том же PR, что и код.
2. Одна задача, одна ветка от свежей `main`, один небольшой PR. Заголовок `[T-xx] <название>` для задачи из плана, `[infra]` для CI и инструментов.
3. Перед каждым push запустите три проверки:

   ```bash
   cargo fmt --all -- --check
   cargo clippy --workspace --all-targets -- -D warnings
   cargo test --workspace
   ```

4. Каждое изменение поведения приходит с тестом, исправление ошибки с тестом, который без исправления падает. Для разборщиков данных из сети нужна fuzz-цель.
5. Заполните шаблон PR: какой раздел SPEC.md затронут, как проверено, какие файлы меняются.

После этого PR проверяет CI и автоматическое ревью. Замечания `BLOCKING` нужно исправить, с `SUGGESTION` можно не согласиться, объяснив почему. Изменения SPEC.md, правил и `.github/`, криптографические зависимости вне списка SPEC.md и изменения, ломающие совместимость на проводе, сливает только владелец.

Правила безопасности кода (CLAUDE.md, раздел 6) обязательны: никакой самописной криптографии, никакого `unsafe` в `alpha-core`, секреты в типах с обнулением, сравнение секретов за постоянное время, вход из сети считается враждебным, сервер молчит на неверные пакеты.

## Язык

Код, комментарии, имена и сообщения коммитов на английском. Документация (SPEC.md, README, `docs/`) на русском. Issue и обсуждения можно вести на русском или английском.

## Лицензия вклада

Если вы явно не указали иное, любой вклад, который вы намеренно отправляете в этот проект, лицензируется на условиях MIT или Apache-2.0 на выбор, как и весь проект, без дополнительных условий ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)).

## In English

Bug reports, testing on real devices, crypto review and PRs are welcome. Read [CLAUDE.md](CLAUDE.md) (repository rules) and [SPEC.md](SPEC.md) (the source of truth) first, keep one task per small PR, run the three checks above before pushing, and add tests with every behaviour change. Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md). Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in the work by you shall be dual licensed as MIT OR Apache-2.0, without any additional terms or conditions.
