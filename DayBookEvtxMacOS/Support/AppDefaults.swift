import Foundation

enum AppDefaults {
    static let store: UserDefaults = {
        guard ProcessInfo.processInfo.arguments.contains("-snapshot") else { return .standard }
        let suite = "app.daybook.evtx.snapshot"
        UserDefaults.standard.removePersistentDomain(forName: suite)
        return UserDefaults(suiteName: suite) ?? .standard
    }()
}
