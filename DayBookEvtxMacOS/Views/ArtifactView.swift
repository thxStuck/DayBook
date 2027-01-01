import DaybookStore
import SwiftUI

struct ArtifactSetup: View {
    @State private var busy = false
    @State private var installed = false
    @State private var message = ""
    var body: some View {
        HStack {
            if busy { ProgressView().controlSize(.small) }
            Text(message).font(.caption).foregroundStyle(.secondary).lineLimit(3).help(message)
            if !installed && !busy {
                Button("Установить парсеры") { Task { await check(true) } }
            }
        }.task { await check(false) }
    }

    private func check(_ install: Bool) async {
        struct Status: Decodable { let dotnet10, RegRipper, ese, etl: Bool; let tools: [String:Bool] }
        busy = true
        defer { busy = false }
        do {
            let data = try await Task.detached { try WindowsTools.status(install: install) }.value
            let status = try JSONDecoder().decode(Status.self, from: data)
            installed = status.etl && status.RegRipper && status.tools.values.allSatisfy { $0 }
            message = installed ? "15 утилит Zimmerman · RegRipper 3 · ETL" : "Пакет парсеров не установлен."
            if !status.ese || !status.etl { message += " Для ETL и ESE нужен Python 3.10+." }
            if !status.dotnet10 { message += " Требуется .NET 10." }
        } catch { message = error.localizedDescription }
    }
}

struct ArtifactView: View {
    let model: CaseModel
    @State private var filter = ""
    @State private var reportText: String?
    private var sources: [SourceInfo] { model.store.sources.filter { $0.format == "windows-artifact" } }
    var body: some View {
        let items = sources
        let matches = items.filter { filter.isEmpty || $0.path.localizedCaseInsensitiveContains(filter)
            || ($0.note ?? "").localizedCaseInsensitiveContains(filter) || ($0.channel ?? "").localizedCaseInsensitiveContains(filter) }
        let groups = Dictionary(grouping: matches, by: { $0.channel ?? "Windows" })
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Артефакты Windows").font(.title2.bold())
                Spacer()
                Button("Все записи") { model.showQuery("ArtifactType exists") }
                    .disabled(items.isEmpty)
            }
            ArtifactSetup()
            if items.isEmpty {
                ContentUnavailableView("В этом кейсе нет артефактов", systemImage: "archivebox",
                    description: Text("Создайте кейс из распакованной папки Windows. Выберите импорт артефактов вместе с EVTX."))
            } else {
                TextField("Фильтр источников по пути, типу или парсеру", text: $filter).textFieldStyle(.roundedBorder)
                Text("≈ означает время изменения файла. Время самого события неизвестно. См. ArtifactTimeBasis.")
                    .font(.caption).foregroundStyle(.secondary)
                List {
                    ForEach(groups.keys.sorted(), id: \.self) { channel in
                        Section {
                            ForEach(groups[channel] ?? []) { s in sourceRow(s) }
                        } header: {
                            Button(channel) { model.showChannelInEvents(channel, query: "") }.buttonStyle(.link)
                        }
                    }
                }.listStyle(.inset)
            }
        }
        .padding(16)
        .sheet(isPresented: Binding(get: { reportText != nil }, set: { if !$0 { reportText = nil } })) {
            VStack {
                MonoTextView(text: reportText ?? "")
                Button("Закрыть") { reportText = nil }.keyboardShortcut(.cancelAction)
            }.frame(width: 780, height: 520).padding()
        }
    }

    private func sourceRow(_ s: SourceInfo) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: 4) {
                Text(s.name).fontWeight(.medium).lineLimit(1).truncationMode(.middle).help(s.path)
                Text(s.note ?? "").font(.caption).foregroundStyle(.secondary).lineLimit(3)
                    .help(s.note ?? "").textSelection(.enabled)
            }
            Spacer()
            if s.channel == "Windows / Registry", let i = sources.firstIndex(where: { $0.id == s.id }) {
                let url = model.store.url.appendingPathComponent(String(format: "RegistryReports/%06d.txt", i))
                if (try? url.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true,
                   (try? url.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) == false,
                   (try? url.deletingLastPathComponent().resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) == false {
                    Button("RegRipper") {
                        reportText = (try? Data(contentsOf: url)).map { String(decoding: $0, as: UTF8.self) }
                    }
                }
            }
            if s.records > 0 {
                Button("Записей · \(s.records.formatted())") { model.showArtifact(s.path) }
            } else if s.note?.hasPrefix("Пустой источник") == true {
                Label("Пусто", systemImage: "tray").foregroundStyle(.secondary)
            } else {
                Label("Ошибка чтения", systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
            }
        }.padding(.vertical, 4)
    }
}
