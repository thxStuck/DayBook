import EvtxCore
import Foundation

public struct WindowsArtifact: Codable, Sendable {
    public let path: String
    public let kind: String

    public static func find(_ roots: [URL]) -> [WindowsArtifact] {
        let fm = FileManager.default
        var files = [String: WindowsArtifact]()
        let keys: Set<URLResourceKey> = [.isRegularFileKey, .isSymbolicLinkKey, .isDirectoryKey]
        func visit(_ url: URL) {
            guard let info = try? url.resourceValues(forKeys: keys), info.isRegularFile == true,
                  info.isSymbolicLink != true, let kind = classify(url) else { return }
            let path = url.standardizedFileURL.path
            files[path] = WindowsArtifact(path: path, kind: kind)
        }
        for root in roots {
            guard let info = try? root.resourceValues(forKeys: keys), info.isSymbolicLink != true else { continue }
            if info.isRegularFile == true { visit(root); continue }
            guard root.pathExtension.lowercased() != "daybook",
                  let e = fm.enumerator(at: root, includingPropertiesForKeys: Array(keys)) else { continue }
            for case let url as URL in e {
                if ["daybook", "app"].contains(url.pathExtension.lowercased()) { e.skipDescendants(); continue }
                visit(url)
            }
        }
        return files.values.sorted { $0.path < $1.path }
    }

    static func classify(_ url: URL) -> String? {
        let n = url.lastPathComponent.lowercased()
        let ext = url.pathExtension.lowercased()
        switch n {
        case "system","software","sam","security","default","components","drivers","bcd","ntuser.dat",
             "usrclass.dat","amcache.hve","syscache.hve","userdiff","bbi","elam": return "Registry"
        case "recentfilecache.bcf": return "RecentFileCache"
        case "srudb.dat": return "SRUM"
        case "activitiescache.db": return "Timeline"
        case "$mft","$boot","$j","$usnjrnl:$j","$usnjrnl_$j","$sds","$secure:$sds","$logfile","$i30": return "NTFS"
        case "info2": return "Recycle Bin"
        default: break
        }
        if n.hasPrefix("$i"), n.count >= 8, n.count == 8 || n.dropFirst(8).first == "." { return "Recycle Bin" }
        switch ext {
        case "etl": return "ETL"
        case "pf": return "Prefetch"
        case "lnk": return "LNK"
        case "automaticdestinations-ms","customdestinations-ms": return "Jump Lists"
        case "hve","hiv": return "Registry"
        case "mdb" where n == "current.mdb" || n == "systemidentity.mdb" ||
             url.deletingLastPathComponent().lastPathComponent.lowercased() == "sum" ||
             UUID(uuidString: String(n.dropLast(4)).trimmingCharacters(in: CharacterSet(charactersIn: "{}"))) != nil:
            return "UAL"
        default: break
        }
        guard ["", "db", "db3", "dat", "sqlite", "sqlite3", "bak", "old", "regf"].contains(ext),
              let f = try? FileHandle(forReadingFrom: url) else { return nil }
        defer { try? f.close() }
        guard let header = try? f.read(upToCount: 16) else { return nil }
        if header.starts(with: "regf".utf8) { return "Registry" }
        if header.starts(with: "SQLite format 3\0".utf8) { return "SQLite" }
        return nil
    }
}

struct ArtifactError: LocalizedError, CustomStringConvertible {
    let description: String
    init(_ message: String) { description = message }
    var errorDescription: String? { description }
}

public enum WindowsTools {
    static func run(_ script: String, _ args: [String], work: URL,
                    cancelled: () -> Bool = { false }, update: () -> Void = {}) throws -> Data {
        let fm = FileManager.default
        var file = Bundle.main.executableURL!.deletingLastPathComponent()
            .appendingPathComponent("../Resources/WindowsTools/").appendingPathComponent(script).standardizedFileURL
        #if DEBUG
        if !fm.fileExists(atPath: file.path) {
            var root = URL(fileURLWithPath: #filePath)
            for _ in 0..<5 { root.deleteLastPathComponent() }
            file = root.appendingPathComponent("WindowsTools").appendingPathComponent(script)
        }
        #endif
        guard fm.fileExists(atPath: file.path) else { throw ArtifactError("WindowsTools missing. Build with scripts/build.sh.") }
        let log = work.appendingPathComponent("worker.log")
        fm.createFile(atPath: log.path, contents: nil)
        let output = try FileHandle(forWritingTo: log)
        defer { try? output.close() }
        let p = Process()
        let python = ["/opt/homebrew/bin/python3.11", "/opt/homebrew/bin/python3", "/usr/local/bin/python3"]
            .first(where: fm.isExecutableFile(atPath:)) ?? "/usr/bin/python3"
        p.executableURL = URL(fileURLWithPath: python)
        p.arguments = ["-I", "-B", file.path] + args
        p.currentDirectoryURL = work
        p.standardOutput = output
        p.standardError = output
        try p.run()
        while p.isRunning {
            if cancelled() { p.terminate(); p.waitUntilExit(); throw CancellationError() }
            Thread.sleep(forTimeInterval: 0.15)
            update()
        }
        let data = try Data(contentsOf: log)
        guard p.terminationStatus == 0 else { throw ArtifactError(String(decoding: data.suffix(1600), as: UTF8.self)) }
        return data
    }

    static func workspace() throws -> URL {
        let fm = FileManager.default
        let temp = fm.temporaryDirectory.appendingPathComponent("DayBook-" + UUID().uuidString)
        try fm.createDirectory(at: temp, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        return temp
    }

    public static func status(install: Bool = false) throws -> Data {
        let work = try workspace()
        defer { try? FileManager.default.removeItem(at: work) }
        return try run("install.py", install ? ["install"] : [], work: work)
    }
}

struct ArtifactBatch: Sendable {
    struct Request: Encodable { let items: [WindowsArtifact]; let hash: Bool }
    struct Report: Decodable {
        struct Run: Decodable { let tool: String; let rows: Int; let note: String }
        let path, kind, sha256: String
        let size, records, sourceTimeRows: Int
        let status: String
        let runs: [Run]
    }
    struct Payload: Decodable { let tool, basis: String; let fields: [String:String] }
    static let stride = 64
    var keys = [[RecordKey]]()
    var sources = [CaseSource]()
    var errors = [String]()
    var emptyFiles = 0
    var sourceTimeRows = 0
    private var rows = Data()
    private var index = Data()
    private var base = 0

    init(items: [WindowsArtifact], base: Int, hash: Bool, caseURL: URL,
         cancelled: () -> Bool, progress: (ImportProgress) -> Void) throws {
        guard !items.isEmpty else { return }
        self.base = base
        let fm = FileManager.default
        let tmp = try WindowsTools.workspace()
        defer { try? fm.removeItem(at: tmp) }
        let request = Request(items: items, hash: hash)
        try JSONEncoder().encode(request).write(to: tmp.appendingPathComponent("input.json"))
        var completed = -1
        func update() {
            let n = (try? String(contentsOf: tmp.appendingPathComponent("progress"), encoding: .utf8)).flatMap(Int.init) ?? 0
            if n > completed {
                completed = n
                progress(ImportProgress(phase: .artifacts, fraction: Double(n)/Double(items.count), events: 0))
            }
        }
        update()
        _ = try WindowsTools.run("worker.py", [tmp.path], work: tmp, cancelled: cancelled, update: update)
        let report = tmp.appendingPathComponent("artifacts.json")
        let list = try JSONDecoder().decode([Report].self, from: Data(contentsOf: report))
        for entry in list {
            var s = CaseSource(url: URL(fileURLWithPath: entry.path), size: entry.size, sha256: entry.sha256, format: "windows-artifact")
            s.channel = "Windows / " + entry.kind
            s.parsed = entry.records
            s.note = entry.runs.map { "\($0.tool) · \($0.rows)" + ($0.note.isEmpty ? "" : " (\($0.note))") }.joined(separator: " · ")
            sourceTimeRows += entry.sourceTimeRows
            if entry.sourceTimeRows > 0 { s.note = (s.note ?? "") + " · timeFromFile × \(entry.sourceTimeRows)" }
            if entry.status == "empty" {
                emptyFiles += 1
                s.note = "Пустой источник · " + (s.note ?? "")
            }
            sources.append(s)
            if entry.status == "failed" { errors.append(entry.path + " — " + (s.note ?? "")) }
        }
        try fm.moveItem(at: report, to: caseURL.appendingPathComponent("artifacts.json"))
        try fm.moveItem(at: tmp.appendingPathComponent("reports"), to: caseURL.appendingPathComponent("RegistryReports"))
        rows = try Data(contentsOf: tmp.appendingPathComponent("rows"), options: .alwaysMapped)
        index = try Data(contentsOf: tmp.appendingPathComponent("index"), options: .alwaysMapped)
        let invalid = ArtifactError("Invalid Windows artifact index")
        guard index.count % 24 == 0, list.count == items.count,
              index.count/24 == list.reduce(0, { $0 + $1.records }) else { throw invalid }
        var batch = [RecordKey]()
        for i in 0..<(index.count/24) {
            let (ts, src, range) = entry(i)
            guard sources.indices.contains(src), range.upperBound <= rows.count else { throw invalid }
            batch.append(RecordKey(ts: ts, computer: "Artifact", channel: sources[src].channel!,
                                   rid: UInt64(i+1), eid: 0, src: src+base, chunk: 0, off: i, flags: []))
            if batch.count == Self.stride { keys.append(batch); batch = [] }
            if i % 8192 == 0 && cancelled() { throw CancellationError() }
        }
        if !batch.isEmpty { keys.append(batch) }
    }

    private func entry(_ i: Int) -> (Int64, Int, Range<Int>) {
        index.withUnsafeBytes { p in
            let n = 24*i
            let start = Int(p.loadUnaligned(fromByteOffset: n+12, as: UInt64.self).littleEndian)
            let len = Int(p.loadUnaligned(fromByteOffset: n+20, as: UInt32.self).littleEndian)
            return (p.loadUnaligned(fromByteOffset: n, as: Int64.self).littleEndian,
                    Int(p.loadUnaligned(fromByteOffset: n+8, as: UInt32.self).littleEndian), start..<(start+len))
        }
    }

    func records(_ job: Int) -> [CaseRecord?] {
        let decoder = JSONDecoder()
        return keys[job].map { key -> CaseRecord? in
            let source = sources[Int(key.src)-base]
            let data = rows.subdata(in: entry(Int(key.off)).2)
            guard let row = try? decoder.decode(Payload.self, from: data) else { return nil }
            let channel = source.channel!
            var fields = [CaseField("ArtifactType", String(channel.dropFirst(10))), CaseField("ArtifactTool", row.tool),
                          CaseField("ArtifactSource", source.url.path), CaseField("ArtifactTimeBasis", row.basis)]
            let trace = row.tool == "DissectETL"
            for name in row.fields.keys.sorted() {
                fields.append(CaseField(name, row.fields[name]!, binary: trace && name == "TracePayloadHex"))
            }
            let fallback = row.basis.hasPrefix("SourceMTime")
            var record = CaseRecord(timestamp: key.ts, writtenTime: key.ts, recordId: key.rid,
                                    provider: trace ? (row.fields["TraceProvider"] ?? row.tool) : row.tool,
                                    channel: channel, computer: row.fields["Computer"] ?? "",
                                    flags: fallback ? [.timeFromFile] : [], fields: fields)
            if trace {
                record.eventId = UInt16(row.fields["TraceId"] ?? "") ?? 0
                record.version = UInt8(row.fields["TraceVersion"] ?? "")
                record.level = UInt8(row.fields["TraceLevel"] ?? "")
                record.task = UInt16(row.fields["TraceTask"] ?? "")
                record.opcode = UInt8(row.fields["TraceOpCode"] ?? "")
                record.keywords = UInt64(row.fields["TraceKeywords"] ?? "")
                record.processId = UInt32(row.fields["TraceProcessId"] ?? "")
                record.threadId = UInt32(row.fields["TraceThreadId"] ?? "")
            }
            return record
        }
    }
}
