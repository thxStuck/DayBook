import DaybookSigma
import DaybookStore
import EvtxCore
import Foundation

extension AgentEngine {
    public func read() throws -> JSONObject {
        let opts = cmd.options
        switch cmd.name {
        case "case", "status", "context":
            var info: JSONObject = [
                "case": store.url.lastPathComponent, "platform": store.platform.rawValue,
                "events": store.eventCount, "sources": store.sources.count, "timezone": "UTC",
            ]
            if store.eventCount > 0 {
                info["first"] = FileTime.iso8601(store.timestamp(0))
                info["last"] = FileTime.iso8601(store.timestamp(UInt32(store.eventCount - 1)))
            }
            if cmd.name == "context" {
                info["hosts"] = try json(Array(store.entities(.host).prefix(10)))
                info["top_events"] = try json(store.facet("@EventID", limit: 10))
                info["bookmarks"] = try store.taggedEvents().count
                info["hits_by_level"] = try Dictionary(
                    grouping: store.detectionRules().filter { $0.hits > 0 },
                    by: { $0.level ?? "unknown" }
                ).mapValues(\.count)
                info["sigma_run"] = store.hasDetections()
            }
            if cmd.name == "case" { info["metadata"] = store.meta }
            return info
        case "artifacts":
            let artifacts = store.sources.filter { $0.format == "windows-artifact" }
            if opts["raw"] == nil { return try page(artifacts) }
            guard let sid = opts["source"].flatMap(Int.init), let i = artifacts.firstIndex(where: { $0.id == sid }),
                  artifacts[i].channel == "Windows / Registry" else {
                throw AgentError("Use artifacts --source ID --raw with a registry source id")
            }
            let dir = store.url.appendingPathComponent("RegistryReports")
            let file = dir.appendingPathComponent(String(format: "%06d.txt", i))
            guard (try? dir.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) == false,
                  (try? file.resourceValues(forKeys: [.isRegularFileKey]).isRegularFile) == true,
                  (try? file.resourceValues(forKeys: [.isSymbolicLinkKey]).isSymbolicLink) == false else {
                throw AgentError("No RegRipper report for this source")
            }
            let lines = String(decoding: try Data(contentsOf: file), as: UTF8.self).components(separatedBy: .newlines)
            var result = cmd.page(lines.count) { lines[$0] }
            result["source_id"] = sid
            result["tool"] = "RegRipper"
            return result
        case "sources": return try page(store.sources)
        case "fields":
            if let key = cmd.args.first {
                let values = try store.facet(key, limit: min(10000, cmd.cursor + cmd.limit))
                let total = try store.distinctValues(key)
                var out = try cmd.page(min(total, 10000)) { try json(values[$0]) }
                out["total"] = total
                out["truncated"] = total > 10000
                return out
            }
            return try page(store.fieldNames)
        case "search", "query", "timeline", "histogram": return try search()
        case "event": return try details()
        case "related": return try related()
        case "bookmarks": return try page(store.bookmarks())
        case "hosts", "users", "ips":
            return try page(store.entities(cmd.name == "hosts" ? .host : cmd.name == "users" ? .user : .ip))
        case "links":
            guard let n = cmd.args.first.flatMap(Int.init) else { throw AgentError("Expected entity id") }
            return try page(store.entityLinks(n))
        case "sessions":
            if opts["rdp"] != nil { return try page(RDPSessionBuilder.build(store)) }
            let a = try store.platform == .linux ? LinuxSessionBuilder.build(store) : SessionBuilder.build(store)
            var out = try page(a.sessions)
            out["unmatched_ends"] = a.unmatchedEnds
            out["hosts_without_boot_info"] = a.hostsWithoutBootInfo
            return out
        case "processes": return try processes()
        case "detections":
            if let r = opts["rule"] {
                guard let rule = try store.detectionRules().first(where: { $0.ruleId == r || String($0.id) == r })
                else { throw AgentError("Unknown rule") }
                var out = try page(store.detectionHits([rule.id]))
                out["rule"] = try json(rule)
                if opts["raw"] != nil { out["yaml"] = try store.detectionYAML(rule.id) }
                return out
            }
            let rules = try opts["event"] == nil ? store.detectionRules() : store.detections(forEvent: id())
            let visible = rules.filter { opts["all"] != nil || $0.hits > 0 }
            var out = try page(visible.sorted { ($0.levelRank, $0.hits, $0.id) > ($1.levelRank, $1.hits, $1.id) })
            out["run"] = store.hasDetections()
            return out
        case "system":
            let list = store.uacCollections.compactMap { UacCollection(info: $0) }.flatMap { $0.artifacts() }
            if let s = opts["artifact"] {
                guard let i = Int(s), list.indices.contains(i),
                    let value = UacCollection.text(of: list[i], limit: 512 * 1024)
                else { throw AgentError("Unknown or unreadable artifact") }
                return ["name": list[i].name, "text": value.text, "truncated": value.truncated]
            }
            return cmd.page(list.count) { i -> JSONObject in
                ["id": i, "name": list[i].name, "group": list[i].group, "bytes": list[i].size]
            }
        default: throw AgentError("Expected a read command")
        }
    }

    private func processes() throws -> JSONObject {
        let focus = try cmd.options["event"].map { try id($0) }
        var sources: [ProcessSource] = store.platform == .linux ? [.audit] : [.sysmon, .security]
        if let name = cmd.options["source"] {
            guard let s = ProcessSource(rawValue: name), sources.contains(s) else {
                throw AgentError("Invalid process source")
            }
            sources = [s]
        }
        var rows: [(ProcessSource, ProcessNode, Int?)] = []
        for source in sources {
            let forest = try ProcessTreeBuilder.build(store, source: source)
            var stack = forest.roots.reversed().map { ($0, Optional<Int>.none) }
            var seen = Set<Int>()
            while let (node, parent) = stack.popLast() {
                if cancelled() { throw CancellationError() }
                guard seen.insert(node.id).inserted else { continue }
                if focus == nil || node.event == focus { rows.append((source, node, parent)) }
                for c in (node.children ?? []).reversed() { stack.append((c, node.id)) }
            }
        }
        return cmd.page(rows.count) { i -> JSONObject in
            let (source, n, parent) = rows[i]
            var r: JSONObject = [
                "id": n.id, "source": source.rawValue, "image": n.image, "host": n.host,
                "synthetic": n.synthetic, "pid_link": n.linkedByPID, "children": (n.children ?? []).map(\.id),
            ]
            r["parent"] = parent
            r["event"] = n.event
            r["command"] = n.commandLine
            r["pid"] = n.pid
            r["user"] = n.user
            r["guid"] = n.guid
            r["start"] = n.start.map(FileTime.iso8601)
            r["end"] = n.end.map(FileTime.iso8601)
            return r
        }
    }

    public func annotate() throws -> JSONObject {
        let note = cmd.name == "note"
        let verb = note ? "add" : cmd.args.first
        guard let verb, ["add", "remove"].contains(verb), cmd.args.count == (note ? 1 : 2) else {
            throw AgentError("Use bookmark add|remove ID or note ID --note TEXT")
        }
        let event = try id(cmd.args.last)
        let annotations = try CaseAnnotations(store: store)
        if verb == "remove" {
            try annotations.remove(event: event)
            return ["removed": event]
        }
        let old = try store.bookmarks().first { $0.event == event }
        let color = cmd.options["color"] ?? old?.color ?? "yellow"
        guard CaseAnnotations.colors.contains(color) else { throw AgentError("Invalid bookmark color") }
        var text = old?.note ?? ""
        if note && cmd.options["note"] == nil { throw AgentError("Expected --note TEXT") }
        if let extra = cmd.options["note"] {
            text += (text.isEmpty ? "" : "\n") + "[AI] " + extra
        } else if old == nil {
            text = "[AI]"
        }
        let tag = try annotations.set(event: event, color: color, note: text)
        return ["bookmark": try json(tag)]
    }

    public func export(to target: URL) throws -> JSONObject {
        let fm = FileManager.default
        let format = cmd.options["format"] ?? target.pathExtension
        guard let kind = ExportFormat(rawValue: format) else { throw AgentError("Choose csv, csvExcel, xlsx or jsonl") }
        guard !fm.fileExists(atPath: target.path) else { throw AgentError("Output exists") }
        let (r, reverse, warnings) = try query()
        guard r.groupKeys == nil else { throw AgentError("Export requires events, not groups") }
        let temp = target.deletingLastPathComponent().appendingPathComponent(UUID().uuidString)
        try fm.createDirectory(at: temp, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? fm.removeItem(at: temp) }
        let file = temp.appendingPathComponent("result")
        let exporter = CaseExporter(
            store: store, format: kind, fields: cmd.fields, zoneLabel: "UTC", formatLocal: FileTime.iso8601)
        let rows = try exporter.export(
            reverse ? ResultSet(list: r.events.list.reversed()) : r.events, to: file,
            info: [("Query", cmd.options["query"] ?? "")], cancelled: cancelled)
        if cancelled() { throw CancellationError() }
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
        try fm.moveItem(at: file, to: target)
        return ["output": target.path, "events": rows, "warnings": warnings]
    }

    public static func headless(_ cmd: AgentCommand, url: URL, pack: URL?) throws -> JSONObject {
        if cmd.current || cmd.options["selection"] != nil || cmd.options["session"] != nil {
            throw AgentError("Live option in headless mode")
        }
        if cmd.name == "import" {
            let input = cmd.args.map { URL(fileURLWithPath: $0) }
            guard !input.isEmpty else { throw AgentError("Expected input path") }
            let linux =
                cmd.options["linux"] != nil
                || (cmd.options["windows"] == nil && cmd.options["evtx-only"] == nil && findEvtxFiles(input).isEmpty
                    && !UacCollection.find(in: input).isEmpty)
            var options = ImportOptions()
            options.windowsArtifacts = cmd.options["evtx-only"] == nil
            let summary =
                try linux
                ? UacImporter(sources: input, caseURL: url).run(progress: { _ in })
                : CaseImporter(sources: input, caseURL: url, options: options).run(progress: { _ in })
            return ["case": url.path, "summary": try JSONSerialization.jsonObject(with: JSONEncoder().encode(summary))]
        }
        let engine = try AgentEngine(url: url, command: cmd)
        if AgentCommand.reads.contains(cmd.name) { return try engine.read() }
        guard cmd.options["write"] != nil else { throw AgentError("Headless writes require --write") }
        switch cmd.name {
        case "note", "bookmark": return try engine.annotate()
        case "export":
            guard let path = cmd.args.first else { throw AgentError("Expected output path") }
            return try engine.export(to: URL(fileURLWithPath: path))
        case "sigma":
            guard cmd.args == ["run"], let pack else {
                throw AgentError("Use sigma run with bundled rules or --pack PATH")
            }
            var set = try SigmaRuleSet.pack(Data(contentsOf: pack))
            set.merge(BuiltinRules.ruleSet())
            let summary = try SigmaRunner.run(store: engine.store, rules: set)
            return [
                "total": summary.total, "evaluated": summary.evaluated, "unsupported": summary.unsupported,
                "load_errors": summary.failedToParse, "errors": summary.errors, "hit_events": summary.hitEvents,
            ]
        default: throw AgentError("Command requires a live connection")
        }
    }
}
