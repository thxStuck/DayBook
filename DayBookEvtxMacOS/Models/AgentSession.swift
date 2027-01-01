import DaybookAgent
import DaybookStore
import EvtxCore
import Foundation
import Observation

@MainActor @Observable final class AgentSession {
    struct Entry: Identifiable {
        let id = UUID()
        let date = Date()
        let text: String
    }
    private var listener: AgentListener?
    private var token = UUID().uuidString
    private var selections: [String: Set<UInt32>] = [:]
    private var sigmaJob: UUID? { model?.agentScanID }
    private weak var model: CaseModel?
    var enabled: Bool { listener != nil }
    var presented = false
    var allowUI = false
    var allowNotes = false
    var allowExport = false
    var allowSigma = false
    var allowSource = false
    var maskRows = false
    var error: String?
    private(set) var history: [Entry] = []
    private(set) var active: [String: CancelFlag] = [:]
    private(set) var requests = 0
    var running: Bool { !active.isEmpty || (sigmaJob != nil && model?.detectionProgress != nil) }

    func start(_ model: CaseModel) {
        guard !enabled else { return }
        let session = UUID().uuidString
        token = session
        self.model = model
        do {
            listener = try AgentListener { [weak self] args in
                guard let self else { return Reply.failure(AgentError("Case closed")) }
                return await self.handle(args, session: session)
            }
            error = nil
            record("ON")
        } catch { self.error = String(describing: error) }
    }

    func cancelAll() {
        for flag in active.values { flag.set() }
        if sigmaJob != nil { model?.cancelDetections() }
    }
    func stop() {
        guard enabled else { return }
        token = UUID().uuidString
        listener?.stop()
        listener = nil
        cancelAll()
        selections.removeAll()
        allowUI = false
        allowNotes = false
        allowExport = false
        allowSource = false
        allowSigma = false
        record("OFF")
    }

    private func record(_ message: String) {
        history.insert(Entry(text: message), at: 0)
        if history.count > 100 { history.removeLast() }
    }

    private func status(_ m: CaseModel, _ v: CaseModel) -> JSONObject {
        var obj: JSONObject = [
            "api": 1, "connected": true, "session": token, "case": m.title, "platform": m.store.platform.rawValue,
            "events": m.store.eventCount, "view": m.mode.rawValue, "timezone": v.timeZone.label,
            "query": v.appliedQuery,
            "querying": v.querying, "result_count": v.rows.count, "ascending": v.rows.ascending,
            "generation": v.generation,
            "permissions": [
                "ui": allowUI, "annotations": allowNotes, "export": allowExport, "sigma": allowSigma,
                "raw": allowSource,
            ],
            "mask_rows": maskRows, "jobs": Array(active.keys).sorted(),
        ]
        obj["selected_event"] = v.selectedId
        obj["selection"] = v.agentSelection
        obj["selected_group"] = v.selectedGroup?.values
        obj["log"] = v.viewerLog
        obj["time_from"] = v.timeFrom.map(FileTime.iso8601)
        obj["time_to"] = v.timeTo.map(FileTime.iso8601)
        obj["filters"] = (v.scopeFilters + v.filters).map { f -> JSONObject in
            ["key": f.key, "value": f.value, "negated": f.negated, "enabled": f.enabled]
        }
        obj["query_error"] = v.queryError
        obj["sigma_error"] = m.detectionError
        if let p = m.detectionProgress {
            obj["sigma"] = ["done": p.done, "total": p.total]
            obj["sigma_job"] = sigmaJob?.uuidString
        }
        return obj
    }

    private func handle(_ args: [String], session: String) async -> Data {
        guard enabled, session == token, let model else { return Reply.failure(AgentError("Sharing ended")) }
        let v = model.mode == .logs ? model.logViewer : model
        do {
            var c = try AgentCommand(args)
            if maskRows && ["search", "query", "timeline", "event"].contains(c.name) && c.options["mask"] == nil {
                c = try AgentCommand(args + ["--mask"])
            }
            guard c.options["case"] == nil, c.options["pack"] == nil, c.name != "import" else {
                throw AgentError("Headless only")
            }
            let reading = AgentCommand.reads.contains(c.name) || (c.name == "jobs" && c.args.isEmpty)
            if c.options["session"] != nil || !reading {
                guard c.options["session"] == session else {
                    throw AgentError("Supply --session ID from current status")
                }
            }
            requests += 1
            if c.name != "status" {
                let desc =
                    c.name == "query"
                    ? String(c.dql.prefix(250)) : String(c.args.prefix(2).joined(separator: " ").prefix(120))
                record(c.name + " " + desc)
            }
            if c.name == "status" { return Reply.encode(status(model, v)) }
            if c.name == "jobs" {
                if !c.args.isEmpty {
                    guard c.args.count == 2, c.args.first == "cancel" else { throw AgentError("Use jobs cancel ID") }
                    if let job = active[c.args[1]] {
                        job.set()
                    } else if c.args[1] == sigmaJob?.uuidString && model.detectionProgress != nil {
                        model.cancelDetections()
                    } else {
                        throw AgentError("Unknown agent job")
                    }
                }
                return Reply.encode(status(model, v))
            }
            if c.name == "selection" { return try selection(c, model, v.selectedId) }
            if c.name == "ui" {
                guard allowUI else { throw AgentError("UI permission disabled") }
                try ui(c, model, v.selectedId)
                return Reply.encode(status(model, model.mode == .logs ? model.logViewer : model))
            }
            if c.name == "sigma" {
                guard allowSigma, c.args == ["run"], model.detectionProgress == nil else {
                    throw AgentError("Requires sigma run, permission and no running scan")
                }
                model.runDetections(agentID: UUID())
                return Reply.encode(status(model, v))
            }
            if c.name == "note" || c.name == "bookmark" {
                guard allowNotes else { throw AgentError("Annotation permission disabled") }
                let result = try AgentEngine(url: model.url, command: c, selected: v.selectedId).annotate()
                model.refreshAgentNotes()
                return Reply.encode(result)
            }
            if c.options["raw"] != nil || c.name == "system" {
                guard allowSource else { throw AgentError("Source access disabled") }
            }
            let destination = try exportTarget(c)
            guard reading || destination != nil else { throw AgentError("Command not available") }
            guard active.count < 3 else { throw AgentError("Busy. Wait or cancel an agent job.") }
            var base: ResultSet?
            if c.current {
                guard !v.querying, !v.groupPending else { throw AgentError("View is updating. Retry shortly.") }
                base = v.rows.result
            }
            if let name = c.options["selection"] {
                guard let set = selections[name] else { throw AgentError("Unknown selection") }
                base = ResultSet(list: set.sorted())
            }
            let job = UUID().uuidString
            let flag = CancelFlag()
            active[job] = flag
            defer { active[job] = nil }
            let snapshot = status(model, v)
            let zone = v.timeZone
            let url = model.url
            let selected = v.selectedId
            let reverse = c.current && !v.rows.ascending
            let reply: Result<Data, Error> = await runOffPool { [c, base] in
                Result {
                    let format = TimeFormatter(zone: zone)
                    let engine = try AgentEngine(
                        url: url, command: c, selected: selected, scope: base, descending: reverse,
                        parse: { format.parse($0) }, cancelled: { flag.isSet })
                    if flag.isSet { throw CancellationError() }
                    let result = try destination.map { try engine.export(to: $0) } ?? engine.read()
                    return Reply.encode(result)
                }
            }
            guard session == token, !flag.isSet else { throw CancellationError() }
            if (c.options["raw"] != nil || c.name == "system") && !allowSource {
                throw AgentError("Source permission revoked")
            }
            let data = try reply.get()
            if c.name == "context", var obj = try JSONSerialization.jsonObject(with: data) as? JSONObject {
                obj.merge(snapshot) { _, live in live }
                return Reply.encode(obj)
            }
            return data
        } catch {
            record("× " + String(String(describing: error).prefix(160)))
            return Reply.failure(error)
        }
    }

    private func exportTarget(_ c: AgentCommand) throws -> URL? {
        guard c.name == "export" else { return nil }
        guard allowExport, c.args.count == 1, let file = c.args.first, !file.hasPrefix("."), !file.contains("/"),
            !file.contains("\0"), ["csv", "jsonl", "xlsx"].contains((file as NSString).pathExtension),
            c.options["format"] == nil || (c.options["format"] == "csvExcel" && file.hasSuffix(".csv"))
        else {
            throw AgentError("Enable export and specify a new filename ending in .csv, .jsonl or .xlsx")
        }
        let dir = try FileManager.default.url(
            for: .downloadsDirectory, in: .userDomainMask, appropriateFor: nil, create: true
        )
        .appendingPathComponent("DayBook Exports")
        try FileManager.default.createDirectory(
            at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        return dir.appendingPathComponent(file)
    }

    private func selection(_ c: AgentCommand, _ m: CaseModel, _ selected: UInt32?) throws -> Data {
        if c.args == ["list"] { return Reply.encode(["selections": selections.mapValues(\.count)]) }
        guard c.args.count >= 2, c.args[1].count <= 80 else { throw AgentError("Use selection create|add|remove NAME") }
        let name = c.args[1]
        switch c.args[0] {
        case "create":
            guard selections.count < 32, selections[name] == nil else {
                throw AgentError("Selection exists or limit reached")
            }
            selections[name] = []
        case "remove": selections[name] = nil
        case "add":
            guard var set = selections[name], c.args.count > 2 else {
                throw AgentError("Create selection first and pass event IDs")
            }
            for a in c.args.dropFirst(2) { set.insert(try c.eventID(a, selected: selected, count: m.store.eventCount)) }
            guard set.count <= 50000 else { throw AgentError("Selection exceeds 50000 events") }
            selections[name] = set
        default: throw AgentError("Unknown selection action")
        }
        return Reply.encode(["selections": selections.mapValues(\.count)])
    }

    private func ui(_ c: AgentCommand, _ m: CaseModel, _ selected: UInt32?) throws {
        let value = c.args.dropFirst().first
        switch c.args.first {
        case "view":
            guard let value, let view = m.modes.first(where: { $0.rawValue == value }) else {
                throw AgentError("Unknown view")
            }
            m.mode = view
        case "focus":
            let id = try c.eventID(c.options["event"] ?? value, selected: selected, count: m.store.eventCount)
            m.agentFocus(id)
        case "query":
            guard let query = value ?? c.options["query"] else { throw AgentError("Expected DQL") }
            _ = try DQLParser.parse(query)
            m.showQuery(query)
        case "show":
            guard let name = c.options["selection"], let set = selections[name] else {
                throw AgentError("Unknown selection")
            }
            m.showAgentSelection(name, ids: set.sorted())
        default: throw AgentError("Use ui view|focus|query|show")
        }
    }
}
