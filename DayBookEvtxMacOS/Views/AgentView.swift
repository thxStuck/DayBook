import AppKit
import SwiftUI

struct AgentButton: View {
    @Bindable var agent: AgentSession

    var body: some View {
        Button {
            agent.presented = true
        } label: {
            Label("AI Agents", systemImage: agent.enabled ? "bolt.horizontal.circle.fill" : "bolt.horizontal.circle")
                .foregroundStyle(agent.enabled ? Color.green : Color.primary)
        }
        .help(agent.enabled ? "AI Agents · ON" : "AI Agents · OFF")
    }
}

struct AgentView: View {
    let model: CaseModel
    @Bindable var agent: AgentSession
    @Environment(\.dismiss) private var dismiss
    @State private var showLog = false
    @State private var copied = false

    private var cli: String {
        Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/daybook").path
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(spacing: 12) {
                Image(systemName: "bolt.horizontal.circle.fill")
                    .font(.system(size: 36)).foregroundStyle(agent.enabled ? Color.green : Color.secondary)
                VStack(alignment: .leading, spacing: 3) {
                    Text("AI Agents").font(.title2.bold())
                    Text(model.title).foregroundStyle(.secondary).lineLimit(1)
                }
                Spacer()
                Toggle(
                    "Локальный доступ",
                    isOn: Binding(
                        get: { agent.enabled }, set: { if $0 { agent.start(model) } else { agent.stop() } }
                    )
                ).toggleStyle(.switch)
            }
            if let error = agent.error { Text(error).foregroundStyle(.red).textSelection(.enabled) }
            Text(
                "При включении любой процесс вашей учётной записи Mac сможет читать этот кейс. Облачный агент может передавать данные провайдеру. При смене кейса доступ отключится."
            )
            .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            Picker("", selection: $showLog) {
                Text("Разрешения").tag(false)
                Text("Журнал действий").tag(true)
            }.pickerStyle(.segmented).labelsHidden()
            Group {
                if showLog {
                    if agent.history.isEmpty {
                        ContentUnavailableView("Действий пока нет", systemImage: "clock")
                    } else {
                        List(agent.history) { entry in
                            HStack(alignment: .firstTextBaseline, spacing: 12) {
                                Text(entry.date, style: .time).foregroundStyle(.secondary)
                                Text(entry.text).font(.system(.callout, design: .monospaced)).textSelection(.enabled)
                            }
                        }.listStyle(.inset).clipShape(RoundedRectangle(cornerRadius: 8))
                    }
                } else {
                    Form {
                        Section {
                            Toggle("Управлять окном и выборкой", isOn: $agent.allowUI)
                            Toggle("Изменять закладки и заметки", isOn: $agent.allowNotes)
                            Toggle("Читать исходные записи и файлы UAC", isOn: $agent.allowSource)
                            Toggle("Экспортировать в «Загрузки / DayBook Exports»", isOn: $agent.allowExport)
                            Toggle("Перезапускать Sigma с заменой результатов", isOn: $agent.allowSigma)
                        }
                        Section {
                            Toggle("Скрывать текстовые поля в строках событий", isOn: $agent.maskRows)
                                .help("Не скрывает значения в группировках, сводках и экспорте.")
                        }
                    }.formStyle(.grouped).disabled(!agent.enabled)
                }
            }.frame(maxWidth: .infinity, minHeight: 300, maxHeight: 300)
            HStack {
                Text("CLI").font(.caption.bold()).foregroundStyle(.secondary)
                Text(cli).lineLimit(1).truncationMode(.middle).font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                Spacer()
                Button {
                    let board = NSPasteboard.general
                    board.clearContents()
                    board.setString(
                        "'" + cli.replacingOccurrences(of: "'", with: "'\\''") + "' status", forType: .string)
                    copied = true
                } label: {
                    Image(systemName: copied ? "checkmark" : "doc.on.doc")
                }
                .help("Скопировать команду проверки подключения")
            }
            Divider()
            HStack {
                Text("Запросов").foregroundStyle(.secondary)
                Text(agent.requests.formatted()).monospacedDigit()
                if agent.running {
                    ProgressView().controlSize(.small)
                    Button("Остановить") { agent.cancelAll() }
                }
                Spacer()
                Button("Готово") { dismiss() }.keyboardShortcut(.defaultAction)
            }
        }.padding(22).frame(width: 560)
    }
}
