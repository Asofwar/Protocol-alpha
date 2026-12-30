package io.github.asofwar.protocolalpha.desktop

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import java.nio.file.Path

/**
 * The app's two connections to `alpha service`: [control] for `up`, `down` and
 * the state events, [data] for everything quick (store, keys, profiles,
 * counters). The service answers the requests of one connection in order, and
 * `up` may wait up to 15 s for the previous tunnel to stop; on a connection of
 * their own, the calls the screens make on the UI thread never wait for it.
 */
class ServiceClient(connector: Connector, scope: CoroutineScope, backoff: () -> Backoff = { Backoff() }) : AutoCloseable {
    /** `up`, `down` and state events. */
    val control = ServiceConnection(connector, scope, subscribe = true, backoff = backoff())

    /** Store, codec and status calls. */
    val data = ServiceConnection(connector, scope, backoff = backoff())

    /** Connected when both connections are; otherwise why not. */
    val status: StateFlow<ServiceStatus> = combine(control.status, data.status) { a, b ->
        when {
            a is ServiceStatus.Connected && b is ServiceStatus.Connected -> a
            a is ServiceStatus.Unavailable -> a
            b is ServiceStatus.Unavailable -> b
            else -> ServiceStatus.Connecting
        }
    }.stateIn(scope, SharingStarted.Eagerly, ServiceStatus.Connecting)

    override fun close() {
        control.close()
        data.close()
    }

    /** Helpers. */
    companion object {
        /** The connector of the service on this OS (docs/desktop-service.md). */
        fun connectorForThisOs(os: String = System.getProperty("os.name").orEmpty()): Connector {
            val lower = os.lowercase()
            return when {
                lower.startsWith("windows") -> WindowsPipeConnector()
                lower.startsWith("mac") -> UnixSocketConnector(Path.of(ServiceProtocol.MACOS_SOCKET)) {
                    InstallMarkers.any(InstallMarkers.MACOS)
                }
                else -> UnixSocketConnector(Path.of(ServiceProtocol.LINUX_SOCKET)) {
                    InstallMarkers.any(InstallMarkers.LINUX)
                }
            }
        }
    }
}

/** Texts of the desktop app; in Russian, like the shared screens (`Strings` in `:ui`). */
object DesktopStrings {
    const val FAILED = "Не получилось"
    const val CONNECTING = "Подключение к службе Protocol Alpha…"
    const val SERVICE_TITLE = "Служба Protocol Alpha"
    const val OLD_SERVICE = "Служба Protocol Alpha старой версии и не ведёт журнал. Обновите её вместе с приложением."
    const val AUTO_UNSUPPORTED =
        "Эта служба не поддерживает автовключение по сети. В Windows и Linux обновите приложение и службу."
    const val AUTO_FOREIGN =
        "Автовключение на этом компьютере уже работает по правилам из других настроек, например другого " +
            "пользователя. Чтобы заменить их своими, включите его здесь. Чтобы отключить, включите и выключите."
    const val AUTO_HELD = "Вы переключили туннель вручную. Правила снова сработают в другой сети."
    const val AUTO_TOO_LARGE = "слишком много профилей и сетей"
    const val QR_HINT = "Отсканируйте код в приложении на телефоне. В нём приватный ключ: не показывайте его посторонним."
    const val RETRYING = "Приложение подключится само, как только служба станет доступна."

    /** The rules did not reach the service, because of [reason] if it is known. */
    fun autoFailed(reason: String?): String =
        "Служба не приняла настройки автовключения" + (reason?.let { ": $it" } ?: "") + ". Действуют прежние."

    /** How to install or repair the service on this OS. */
    fun installHint(os: String = System.getProperty("os.name").orEmpty()): String = when {
        os.startsWith("windows", ignoreCase = true) ->
            "Запустите установщик Protocol Alpha ещё раз и нажмите Repair: он поставит службу."
        os.startsWith("mac", ignoreCase = true) ->
            "Откройте установщик Protocol Alpha (.pkg) и подтвердите установку службы паролем администратора Mac."
        else -> "Установка службы описана в docs/desktop-service.md."
    }

    /** What [reason] means for the user. */
    fun unavailable(reason: Unavailability): String = when (reason) {
        Unavailability.NOT_INSTALLED -> "Служба Protocol Alpha не установлена"
        Unavailability.NOT_RUNNING -> "Служба Protocol Alpha не запущена"
        Unavailability.NO_ACCESS ->
            "Нет доступа к службе Protocol Alpha: попросите администратора добавить вас в группу службы " +
                "(на Windows: --allow-sid) и войдите в систему заново"
        Unavailability.UNTRUSTED ->
            "Канал службы создала чужая программа, приложение ничего ей не отправляет. Перезапустите службу"
        Unavailability.INCOMPATIBLE -> "Версия службы Protocol Alpha не подходит к приложению: обновите оба"
        Unavailability.FAILED -> "Служба Protocol Alpha недоступна"
    }
}
