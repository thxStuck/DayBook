import DaybookSigma
import DaybookStore
import EvtxCore
import Foundation

public struct AgentEngine {
    let store: CaseStore
    let cmd: AgentCommand
    let selected: UInt32?
    let scope: ResultSet?
    let descending: Bool
    let parse: @Sendable (String) -> Int64?
    let cancelled: @Sendable () -> Bool
    public init(
        url: URL, command: AgentCommand, selected: UInt32? = nil,
        scope: ResultSet? = nil, descending: Bool = false,
        parse: @escaping @Sendable (String) -> Int64? = AgentEngine.utc,
        cancelled: @escaping @Sendable () -> Bool = { false }
    ) throws {
        store = try CaseStore(url: url)
        cmd = command
        self.selected = selected
        self.scope = scope
        self.descending = descending
        self.parse = parse
        self.cancelled = cancelled
    }

    public static func utc(_ input: String) -> Int64? {
        let s = input.replacingOccurrences(of: " ", with: "T")
        if s.count == 10 { return utc(s + "T00:00:00Z") }
        if s.count == 16 { return utc(s + ":00Z") }
        let zoned = s.hasSuffix("Z") || s.dropFirst(10).contains(where: { $0 == "+" || $0 == "-" })
        let text = zoned ? s : s + "Z"
        let fmt = ISO8601DateFormatter()
        if s.contains(".") { fmt.formatOptions.insert(.withFractionalSeconds) }
        guard let date = fmt.date(from: text) else { return nil }
        return Int64((date.timeIntervalSince1970 * 1e7).rounded()) + FileTime.unixEpochTicks
    }

    func json<T: Encodable>(_ item: T) throws -> Any {
        try JSONSerialization.jsonObject(with: JSONEncoder().encode(item), options: .fragmentsAllowed)
    }
    func page<T: Encodable>(_ list: [T]) throws -> JSONObject {
        try cmd.page(list.count) { try json(list[$0]) }
    }
    func id(_ arg: String? = nil) throws -> UInt32 {
        try cmd.eventID(arg ?? cmd.options["event"] ?? cmd.args.first, selected: selected, count: store.eventCount)
    }

    func row(_ r: EventRow, fields: [String]) throws -> JSONObject {
        var obj: JSONObject = [
            "id": r.id, "time": FileTime.iso8601(r.ts), "EventID": r.eventId,
            "RecordID": String(r.recordId), "Computer": r.computer, "Channel": r.channel,
            "Provider": r.provider, "flags": CaseExporter.flagNames(r.flags), "source_id": r.source,
        ]
        obj["Level"] = r.level
        obj["UserSID"] = r.user
        obj["ProcessID"] = r.processId
        obj["ThreadID"] = r.threadId
        obj["Task"] = r.task
        obj["Opcode"] = r.opcode
        obj["Keywords"] = r.keywords.map(String.init)
        let keys = Set(fields.map { $0.lowercased() })
        if !keys.isEmpty {
            obj = obj.filter {
                $0.key == "id" || keys.contains($0.key.lowercased()) || keys.contains("@" + $0.key.lowercased())
            }
        }
        if cmd.options["summary"] == nil {
            var data: [String: [String]] = [:]
            let pairs = r.pairs.filter { keys.isEmpty || keys.contains(store.keyName($0.key).lowercased()) }
            let values = try store.strings(pairs.map(\.value))
            for (p, v) in zip(pairs, values) { data[store.keyName(p.key), default: []].append(v) }
            obj["data"] = data
        }
        if cmd.options["mask"] != nil {
            return obj.filter { ["id", "time", "EventID", "Level", "flags", "source_id"].contains($0.key) }
        }
        return obj
    }

    func events(_ result: ResultSet, reverse: Bool = false, fields: [String] = []) throws -> JSONObject {
        let n = result.count
        let lo = min(cmd.cursor, n)
        let hi = min(n, lo + cmd.limit)
        if cmd.options["count"] != nil { return ["total": n] }
        var ids = result.ids(reverse ? (n - hi)..<(n - lo) : lo..<hi)
        if reverse { ids.reverse() }
        let rows = try store.rows(ids)
        guard rows.count == ids.count else { throw AgentError("Case changed, repeat query") }
        return try cmd.page(n) { try row(rows[$0 - lo], fields: fields) }
    }

    func query() throws -> (DQLResult, Bool, [String]) {
        let engine = DQLEngine(store: store, parseTime: parse)
        engine.isCancelled = cancelled
        let text = cmd.name == "search" ? DQLExpr.text(cmd.args[0]).dql : cmd.name == "export" ? cmd.options["query"] ?? "" : cmd.dql
        if text.isEmpty {
            if cmd.name == "histogram", case .list(let list) = scope?.storage {
                return (DQLResult(events: ResultSet(list: list.sorted())), false, [])
            }
            return (DQLResult(events: scope ?? ResultSet(range: 0..<UInt32(store.eventCount))), descending, [])
        }
        var base = scope
        if case .list(let ids) = scope?.storage { base = ResultSet(list: ids.sorted()) }
        let r = try engine.run(text, base: base)
        return (r, r.descending, engine.takeWarnings())
    }

    func search() throws -> JSONObject {
        let (r, reverse, warnings) = try query()
        if cmd.options["mask"] != nil && r.groupKeys != nil { throw AgentError("Masking only applies to event rows") }
        var out: JSONObject
        if cmd.name == "histogram" {
            guard let bins = Int(cmd.options["bins"] ?? "60"), (1...500).contains(bins) else {
                throw AgentError("Expected --bins 1…500")
            }
            let a = r.filtered
            guard a.count > 0 else { return ["items": [], "total": 0, "warnings": warnings] }
            let first = store.timestamp(a.id(at: 0))
            let last = store.timestamp(a.id(at: a.count - 1))
            let width = max(1, (last - first) / Int64(bins) + 1)
            var values = [Int](repeating: 0, count: bins)
            for i in 0..<a.count {
                if i % 4096 == 0 && cancelled() { throw CancellationError() }
                values[Int((store.timestamp(a.id(at: i)) - first) / width)] += 1
            }
            out = ["start": FileTime.iso8601(first), "width_ticks": width, "items": values, "total": a.count]
        } else if let keys = r.groupKeys {
            out = cmd.page(r.groups.count) {
                ["values": r.groups[$0].values, "count": r.groups[$0].count] as JSONObject
            }
            out["keys"] = keys
            out["truncated"] = r.groupsTruncated
        } else {
            out = try events(r.events, reverse: reverse, fields: cmd.fields.isEmpty ? r.select ?? [] : cmd.fields)
        }
        out["matched"] = r.filtered.count
        out["warnings"] = warnings
        return out
    }

    func details() throws -> JSONObject {
        let eid = try id()
        guard var d = try store.caseDetail(eid) else { throw AgentError("Missing event") }
        var obj = try row(d.row, fields: cmd.fields)
        if cmd.options["mask"] != nil { return obj }
        if cmd.options["raw"] != nil {
            d = store.readSourceRecord(d)
            obj["raw_hex"] = d.raw.map { $0.map { String(format: "%02x", $0) }.joined() }
            obj["text"] = d.text
            obj["xml"] = d.xml
            obj["source_state"] = String(describing: d.sourceState)
        }
        if store.sources.indices.contains(d.row.source) {
            let s = store.sources[d.row.source]
            obj["source"] = s.name
            obj["sha256"] = s.sha256
        }
        obj["duplicates"] = d.duplicates.map { ["source": $0.source, "chunk": $0.chunk, "offset": $0.offset] }
        obj["detections"] = try store.detections(forEvent: eid).map(\.title)
        return obj
    }

    func related() throws -> JSONObject {
        let eid = try id()
        let span = cmd.options["window"] ?? "30m"
        guard let unit = ["s": 1, "m": 60, "h": 3600, "d": 86400][String(span.suffix(1))],
            let n = Int(span.dropLast()), (1...604800 / unit).contains(n),
            let d = try store.caseDetail(eid)
        else { throw AgentError("Use --window 30m, 2h or 1d (max 7d)") }
        let delta = Int64(n * unit) * FileTime.ticksPerSecond
        let lo = store.lowerBound(time: d.row.ts - delta)
        let hi = store.lowerBound(time: d.row.ts + delta + 1)
        let window = ResultSet(range: lo..<hi)
        let host = window.intersect(try store.matching(key: "@Computer", value: d.row.computer))
        let groups = [
            ["ProcessGuid", "ParentProcessGuid", "SourceProcessGuid", "TargetProcessGuid"],
            ["TargetLogonId", "SubjectLogonId", "LogonId"],
            ["ProcessId", "NewProcessId", "ParentProcessId", "pid", "ppid"],
            ["RequestId"], ["TargetUserName", "SubjectUserName", "User", "UserName", "Requester"],
            ["IpAddress", "SourceIp", "DestinationIp", "SrcIp", "DstIp"],
        ]
        var matches: [(String, ResultSet)] = []
        var ids = Set<UInt32>()
        for f in d.fields {
            guard !["", "-", "0", "0x0", "::1", "127.0.0.1"].contains(f.value),
                let group = groups.first(where: { $0.contains(f.key) })
            else { continue }
            for key in group {
                if cancelled() { throw CancellationError() }
                let set = host.intersect(try store.matching(key: key, value: f.value))
                if !set.isEmpty {
                    matches.append(("\(f.key)=\(key)", set))
                    ids.formUnion(set.list)
                }
            }
        }
        ids.remove(eid)
        let sorted = ids.sorted()
        var out = cmd.page(sorted.count) { i -> JSONObject in
            let event = sorted[i]
            let reasons = matches.compactMap { key, set -> String? in
                let j = set.lowerBound(event)
                return j < set.count && set.id(at: j) == event ? key : nil
            }
            return ["id": event, "time": FileTime.iso8601(store.timestamp(event)), "shared_fields": reasons]
        }
        out["heuristic"] = "Same computer and shared field value within ±\(span). Not proof of causation."
        return out
    }
}
