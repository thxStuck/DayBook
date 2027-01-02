import AppKit
import SwiftUI

enum AppLinks {
    static var docs: URL {
        let language = Bundle.main.preferredLocalizations.first == "ru" ? "ru" : "en"
        return Bundle.main.bundleURL.appendingPathComponent("Contents/Resources/DayBookEvtxMacOS.help/Contents/Resources/\(language).lproj")
    }
}

enum AboutPanel {
    static func show() {
        NSApp.orderFrontStandardAboutPanel(options: [.credits: credits()])
        NSApp.activate()
    }

    private static func credits() -> NSAttributedString {
        let body = NSFont.systemFont(ofSize: NSFont.smallSystemFontSize)
        let bold = NSFont.boldSystemFont(ofSize: NSFont.smallSystemFontSize)
        let centered = NSMutableParagraphStyle()
        centered.alignment = .center
        let text = NSMutableAttributedString()
        func add(_ s: String, font: NSFont = body, link: URL? = nil) {
            var attributes: [NSAttributedString.Key: Any] = [.font: font, .paragraphStyle: centered,
                                                             .foregroundColor: NSColor.labelColor]
            if let link { attributes[.link] = link }
            text.append(NSAttributedString(string: s, attributes: attributes))
        }
        add(String(localized: "Анализ журналов Windows (.evtx) и сборов Linux (UAC) на macOS: поиск на языке DQL, таймлайн, хосты и пользователи, сеансы входа, деревья процессов и Sigma-детекты.") + "\n\n")
        add(String(localized: "Документация"), link: AppLinks.docs.appendingPathComponent("index.html"))
        add("\n")
        add("MIT + NO CLAUDE (MITNC-1.0)", link: Bundle.main.url(forResource: "LICENSE", withExtension: nil))
        add("\n\n")
        add(String(localized: "Сторонние компоненты") + "\n", font: bold,
            link: Bundle.main.url(forResource: "THIRD-PARTY-NOTICES", withExtension: "txt"))
        add(String(localized: "Правила Sigma: SigmaHQ и Hayabusa — Detection Rule License 1.1. Автор каждого правила показывается рядом с каждым срабатыванием.") + "\n")
        add(String(localized: "Yams — лицензия MIT.") + "\n\n")
        add(String(localized: "Исходные журналы открываются только на чтение и никогда не изменяются."))
        return text
    }
}

enum AppLanguage: String, CaseIterable, Identifiable {
    case system, russian, english

    var id: String { rawValue }

    private var code: String? {
        switch self {
        case .system: nil
        case .russian: "ru"
        case .english: "en"
        }
    }

    static var current: AppLanguage {
        let domain = UserDefaults.standard.persistentDomain(forName: Bundle.main.bundleIdentifier ?? "") ?? [:]
        switch (domain["AppleLanguages"] as? [String])?.first?.prefix(2) {
        case "ru"?: return .russian
        case "en"?: return .english
        default: return .system
        }
    }

    static func choose(_ language: AppLanguage, app: AppModel) {
        guard language != current else { return }
        if let code = language.code {
            UserDefaults.standard.set([code], forKey: "AppleLanguages")
        } else {
            UserDefaults.standard.removeObject(forKey: "AppleLanguages")
        }
        offerRestart(app: app)
    }

    private static func offerRestart(app: AppModel) {
        let alert = NSAlert()
        alert.messageText = String(localized: "Язык интерфейса изменится после перезапуска")
        if app.importState != nil {
            alert.informativeText = String(localized: "Сейчас идёт импорт. Перезапустите приложение, когда он закончится.")
            alert.addButton(withTitle: "OK")
            alert.runModal()
            return
        }
        var info = String(localized: "Перезапустить DayBookEvtxMacOS сейчас? Открытый кейс откроется снова.")
        if app.caseModel?.detectionProgress != nil {
            info += " " + String(localized: "Идущий прогон детектов будет прерван, прежние результаты сохранятся.")
        }
        alert.informativeText = info
        alert.addButton(withTitle: String(localized: "Перезапустить сейчас"))
        alert.addButton(withTitle: String(localized: "Позже"))
        if alert.runModal() == .alertFirstButtonReturn {
            relaunch(openCase: app.caseModel?.url)
        }
    }

    private static func relaunch(openCase: URL?) {
        let configuration = NSWorkspace.OpenConfiguration()
        configuration.createsNewApplicationInstance = true
        if let openCase { configuration.arguments = ["-openCase", openCase.path] }
        NSWorkspace.shared.openApplication(at: Bundle.main.bundleURL, configuration: configuration) { _, error in
            Task { @MainActor in
                if let error { NSAlert(error: error).runModal() } else { NSApp.terminate(nil) }
            }
        }
    }
}

struct LanguageMenu: View {
    let app: AppModel

    var body: some View {
        Picker("Язык интерфейса", selection: Binding(get: { AppLanguage.current },
                                                     set: { AppLanguage.choose($0, app: app) })) {
            Text("Как в системе").tag(AppLanguage.system)
            Text(verbatim: "Русский").tag(AppLanguage.russian)
            Text(verbatim: "English").tag(AppLanguage.english)
        }
    }
}

struct HelpMenuItems: View {
    var body: some View {
        Button("Документация") { NSWorkspace.shared.open(AppLinks.docs.appendingPathComponent("index.html")) }
        Button("DQL") { NSWorkspace.shared.open(AppLinks.docs.appendingPathComponent("dql.html")) }
    }
}
