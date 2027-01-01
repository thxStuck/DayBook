import DaybookStore
import Foundation

public typealias JSONObject = [String: Any]
public struct AgentError: Error, CustomStringConvertible {
    public let description: String
    public init(_ message: String) { description = message }
}

public enum Reply {
    public static func encode(_ object: JSONObject) -> Data {
        guard
            let data = try? JSONSerialization.data(
                withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
        else { return Data(#"{"error":"Invalid response"}"#.utf8) }
        if data.count > 8 << 20 {
            return Data(#"{"error":"Result exceeds 8 MiB. Reduce --limit or select --fields."}"#.utf8)
        }
        return data
    }
    public static func failure(_ error: Error) -> Data {
        if let e = error as? DQLError { return encode(["error": e.message, "position": e.position]) }
        return encode(["error": error is CancellationError ? "Cancelled" : String(describing: error)])
    }
}

public struct AgentCommand: Sendable {
    public static let reads = [
        "status", "context", "case", "sources", "artifacts", "search", "fields", "query", "timeline", "histogram", "event",
        "related", "hosts", "users", "ips", "links", "sessions", "processes", "detections", "system", "bookmarks",
    ]
    public static let live = ["ui", "jobs", "selection"]
    public static let writes = ["bookmark", "note", "sigma", "export"]
    public static let commands = reads + live + writes + ["import"]
    public let name: String
    public let args: [String]
    public let options: [String: String]
    public let limit: Int
    public let cursor: Int
    public var fields: [String] { (options["fields"] ?? "").split(separator: ",").map(String.init) }
    public var dql: String { options["query"] ?? args.first ?? "" }
    public var current: Bool { options["scope"] == "current" }

    public init(_ input: [String]) throws {
        let switches: Set = [
            "json", "jsonl", "summary", "count", "raw", "rdp", "all", "write", "mask", "linux", "windows", "evtx-only",
        ]
        let parameters: Set = [
            "limit", "cursor", "case", "fields", "event", "window", "source", "scope", "session", "color",
            "note", "query", "selection", "rule", "format", "pack", "bins", "artifact",
        ]
        var words: [String] = []
        var flags: [String: String] = [:]
        var it = input.makeIterator()
        while let word = it.next() {
            guard word.hasPrefix("--") else {
                words.append(word)
                continue
            }
            let key = String(word.dropFirst(2))
            guard flags[key] == nil else { throw AgentError("Duplicate option \(word)") }
            if switches.contains(key) {
                flags[key] = "yes"
            } else if parameters.contains(key), let v = it.next(), !v.isEmpty {
                flags[key] = v
            } else {
                throw AgentError("Unknown option or missing value: \(word)")
            }
        }
        guard let verb = words.first, Self.commands.contains(verb) else {
            throw AgentError("Unknown command. Run daybook help.")
        }
        guard let limit = Int(flags["limit"] ?? "50"), (1...500).contains(limit),
            let offset = Int(flags["cursor"] ?? "0"), (0...Int(Int32.max)).contains(offset)
        else { throw AgentError("Expected limit 1…500 and nonnegative cursor") }
        if let scope = flags["scope"], !["current", "all"].contains(scope) {
            throw AgentError("Use --scope current or all")
        }
        if flags["scope"] != nil || (flags["selection"] != nil && verb != "ui") {
            guard ["query", "timeline", "histogram", "export"].contains(verb),
                flags["scope"] == nil || flags["selection"] == nil
            else { throw AgentError("Invalid scope for command") }
        }
        let count = words.count - 1
        if verb == "search" && (count != 1 || words[1].isEmpty) { throw AgentError("Use search \"TEXT\"") }
        if flags["evtx-only"] != nil && (verb != "import" || flags["linux"] != nil) { throw AgentError("Use import --windows --evtx-only") }
        if ["query", "histogram", "timeline"].contains(verb) && count + (flags["query"] == nil ? 0 : 1) > 1 {
            throw AgentError("Quote the complete DQL query as one argument")
        }
        if verb == "export" {
            guard (1...2).contains(count), count == 1 || flags["query"] == nil,
                flags["limit"] == nil, flags["cursor"] == nil, flags["mask"] == nil,
                flags["count"] == nil, flags["summary"] == nil
            else {
                throw AgentError("Use export FILE [--query DQL]. Exports contain full events. Put limit in DQL.")
            }
            if count == 2 { flags["query"] = words.removeLast() }
        }
        if flags["query"] != nil && !["query", "timeline", "histogram", "ui", "export"].contains(verb) {
            throw AgentError("Command does not support --query")
        }
        if flags["linux"] != nil && flags["windows"] != nil { throw AgentError("Pick one platform") }
        if flags["mask"] != nil && !["query", "search", "timeline", "event"].contains(verb) {
            throw AgentError("Masking only applies to event rows")
        }
        name = verb
        args = Array(words.dropFirst())
        options = flags
        self.limit = limit
        cursor = offset
    }

    public func eventID(_ text: String?, selected: UInt32?, count: Int) throws -> UInt32 {
        let id = text == "selected" ? selected : text.flatMap(UInt32.init)
        guard let id, Int(id) < count else { throw AgentError("No such event or no selected event") }
        return id
    }

    func page(_ count: Int, _ item: (Int) throws -> Any) rethrows -> JSONObject {
        let start = min(cursor, count)
        let end = min(count, start + limit)
        var result: JSONObject = ["total": count]
        if options["count"] == nil {
            result["items"] = try (start..<end).map(item)
            if end < count { result["next_cursor"] = end }
        }
        return result
    }
}
