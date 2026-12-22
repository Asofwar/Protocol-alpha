import SwiftUI

func localized(_ russian: String, _ english: String) -> String {
    Locale.preferredLanguages.first?.split(separator: "-").first == "ru" ? russian : english
}

extension Transport {
    var title: String {
        switch self {
        case .udp: "UDP"
        case .https: "HTTPS (TCP)"
        case .auto: localized("Автоматически", "Automatic")
        }
    }
}

extension AlphaError: Identifiable {
    var id: Self { self }

    var message: String {
        switch self {
        case .input:
            localized("Проверьте формат профиля, адреса и MTU.", "Check the profile format, addresses and MTU.")
        case .apps:
            localized("В этом профиле выбраны приложения Android. Попросите отдельный профиль для iPhone.",
                      "This profile selects Android apps. Ask for a separate iPhone profile.")
        case .route:
            localized("Для каждого маршрута нужен адрес того же семейства в профиле.",
                      "Each route needs a profile address of the same IP family.")
        case .mtu:
            localized("Для IPv6 нужен MTU не меньше 1280.", "IPv6 requires an MTU of at least 1280.")
        case .startup:
            localized("Не удалось подключиться. Проверьте сеть и разрешение на подключение в настройках iPhone.",
                      "Could not connect. Check your network and connection permission in Settings.")
        case .exit:
            localized("Не удалось проверить выход. Проверьте маршруты и повторите попытку.",
                      "Could not check the exit. Check your routes and try again.")
        case .storage:
            localized("Связка ключей недоступна. Разблокируйте iPhone и повторите попытку.",
                      "Keychain is unavailable. Unlock your iPhone and try again.")
        case .file:
            localized("Выберите непустой файл профиля размером до 64 КиБ.", "Choose a nonempty profile file up to 64 KiB.")
        case .unavailable:
            localized("На этом устройстве сканирование недоступно. Выберите файл или ссылку.",
                      "Scanning is unavailable on this device. Choose a file or a link.")
        case .invitation:
            localized("Проверьте ссылку и соединение. Если ссылка уже использована, попросите новую.",
                      "Check the link and your connection. If the link was already used, ask for a new one.")
        case .camera:
            localized("Разрешите доступ к камере в настройках iPhone или выберите файл.",
                      "Allow camera access in Settings or choose a file.")
        case .name:
            localized("Введите имя от 1 до 64 символов без переносов строк. Максимум 256 байт.",
                      "Enter a name of 1 to 64 characters without line breaks. Maximum 256 bytes.")
        case .duplicateName:
            localized("Профиль с таким именем уже есть. Выберите другое имя.",
                      "A profile with this name already exists. Choose a different name.")
        case .inUse:
            localized("Дождитесь завершения операции и отключите профиль перед изменением.",
                      "Wait for the current action to finish and disconnect the profile before editing.")
        }
    }

    var alert: Alert {
        Alert(title: Text(message), dismissButton: .default(Text(localized("Закрыть", "Close"))))
    }
}
