import SwiftUI

@main
struct DayBookApp: App {
    @State private var app = AppModel()

    var body: some Scene {
        Window("DayBookEvtxMacOS", id: "main") {
            ContentView(app: app)
                .frame(minWidth: 1100, minHeight: 640)
                .defaultAppStorage(AppDefaults.store)
        }
        .commands {
            CommandGroup(replacing: .appInfo) {
                Button("О программе DayBookEvtxMacOS") { AboutPanel.show() }
                LanguageMenu(app: app)
            }
            CommandGroup(after: .help) { HelpMenuItems() }
            CommandGroup(replacing: .newItem) {
                Button("Новый кейс из журналов…") { app.newCaseFromLogs() }
                    .keyboardShortcut("n")
                Button("Открыть кейс…") { app.openCasePanel() }
                    .keyboardShortcut("o")
                Divider()
                Button("Закрыть кейс") { app.closeCase() }
                    .keyboardShortcut("w", modifiers: [.command, .shift])
                    .disabled(app.caseModel == nil)
            }
            CommandMenu("AI Agents") {
                Button("Доступ к текущему кейсу…") { app.caseModel?.agent.presented = true }
                    .keyboardShortcut("a", modifiers: [.command, .option])
                    .disabled(app.caseModel == nil)
                Button("Отключить доступ") { app.caseModel?.agent.stop() }
                    .disabled(app.caseModel?.agent.enabled != true)
            }
            CommandMenu("Событие") {
                Button("Закладка") { app.caseModel?.toggleBookmarkOnSelection() }
                    .keyboardShortcut("b")
                    .disabled(app.caseModel?.selectedId == nil)
            }
        }
    }
}
