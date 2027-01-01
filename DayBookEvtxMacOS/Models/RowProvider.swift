import DaybookStore
import EvtxCore
import Foundation

struct DisplayRow {
    let row: EventRow
    let summary: String

    let description: String?

    let actor: String?

    let values: [UInt32: String]

    var text: String { description ?? summary }
}

@MainActor
final class RowProvider {
    let store: CaseStore
    private(set) var result: ResultSet = .empty
    private(set) var ascending = true

    private(set) var ordered = true
    var literal: String?
    private var pages: [Int: [DisplayRow]] = [:]
    private var lru: [Int] = []
    private let pageSize = 256
    private let maxPages = 64

    init(store: CaseStore) { self.store = store }

    var count: Int { result.count }

    func reset(result: ResultSet, ascending: Bool, ordered: Bool = true) {
        self.result = result
        self.ascending = ascending
        self.ordered = ordered
        pages.removeAll()
        lru.removeAll()
    }

    func eventId(at index: Int) -> UInt32? {
        guard index >= 0, index < result.count else { return nil }
        return result.id(at: ascending ? index : result.count - 1 - index)
    }

    func index(of id: UInt32) -> Int? {
        if !ordered {
            guard let i = (0..<result.count).first(where: { result.id(at: $0) == id }) else { return nil }
            return ascending ? i : result.count - 1 - i
        }
        let i = result.lowerBound(id)
        guard i < result.count, result.id(at: i) == id else { return nil }
        return ascending ? i : result.count - 1 - i
    }

    func row(at index: Int) -> DisplayRow? {
        guard index >= 0, index < result.count else { return nil }
        let p = index / pageSize
        if let page = pages[p] {
            touch(p)
            let k = index - p * pageSize
            return k < page.count ? page[k] : nil
        }
        let page = load(page: p)
        pages[p] = page
        touch(p)
        if lru.count > maxPages, let old = lru.first {
            lru.removeFirst()
            pages[old] = nil
        }
        let k = index - p * pageSize
        return k < page.count ? page[k] : nil
    }

    static func actor(_ f: [String: String]) -> String? {
        func v(_ k: String) -> String? {
            guard let x = f[k]?.trimmingCharacters(in: .whitespaces), !x.isEmpty, x != "-" else { return nil }
            return x
        }
        if let u = v("User") { return u }
        for (n, d) in [("TargetUserName", "TargetDomainName"), ("SubjectUserName", "SubjectDomainName"), ("AccountName", "AccountDomain")] {
            if let name = v(n) { return v(d).map { $0 + "\\" + name } ?? name }
        }
        return v("Param1")
    }

    private func touch(_ p: Int) {
        if let i = lru.firstIndex(of: p) { lru.remove(at: i) }
        lru.append(p)
    }

    private func load(page p: Int) -> [DisplayRow] {
        let lo = p * pageSize, hi = min(lo + pageSize, result.count)
        guard lo < hi else { return [] }
        let ids = (lo..<hi).compactMap { eventId(at: $0) }
        guard let rows = try? store.rows(ids) else { return [] }
        let linux = store.platform == .linux
        var need = Set<UInt32>()
        for r in rows { for pair in r.pairs { need.insert(pair.key); need.insert(pair.value) } }
        let needList = Array(need)
        let strings = (try? store.strings(needList)) ?? []
        let dict = Dictionary(uniqueKeysWithValues: zip(needList, strings))
        let literal = self.literal
        return rows.map { r in
            var values: [UInt32: String] = [:]
            var byName: [String: String] = [:]
            var summary = ""
            var hit: String?
            func match(_ name: String, _ value: String) {
                guard hit == nil, let literal, !literal.isEmpty,
                      let found = value.range(of: literal, options: .caseInsensitive) else { return }
                let start = value.index(found.lowerBound, offsetBy: -30, limitedBy: value.startIndex) ?? value.startIndex
                let end = value.index(found.upperBound, offsetBy: 80, limitedBy: value.endIndex) ?? value.endIndex
                hit = name + " · " + (start == value.startIndex ? "" : "…")
                    + value[start..<end].replacingOccurrences(of: "\n", with: " ⏎ ") + (end == value.endIndex ? "" : "…")
            }
            for pair in r.pairs {
                let v = dict[pair.value] ?? ""
                let name = dict[pair.key] ?? ""
                if values[pair.key] == nil { values[pair.key] = v }
                if byName[name] == nil { byName[name] = v }
                if literal != nil { match(name, v) }
                if summary.utf8.count < 320, !name.hasPrefix("Artifact"), !v.isEmpty, v != "-" {
                    let short = v.count > 90 ? String(v.prefix(90)) + "…" : v
                    summary += (summary.isEmpty ? "" : "  ·  ") + name + ": " + short.replacingOccurrences(of: "\n", with: " ⏎ ")
                }
            }
            if literal != nil && hit == nil {
                match("Provider", r.provider)
                match("Channel", r.channel)
                match("Computer", r.computer)
                if let user = r.user { match("User", user) }
                if store.sources.indices.contains(r.source) { match("Source",store.sources[r.source].name) }
                match("EventID",String(r.eventId))
            }
            if hit == nil, let tool = byName["ArtifactTool"] {
                let preferred = ["ApplicationPath","FileName","Filename","RelativePath","LocalPath","ExecutableName",
                                 "ValueData","KeyName","KeyPath","Description","title","url","ArtifactTable"]
                if let text = preferred.compactMap({ byName[$0] }).first(where: { !$0.isEmpty }) {
                    hit = tool + " · " + text.prefix(300).replacingOccurrences(of: "\n", with: " ⏎ ")
                }
            }

            let description = linux ? byName["Message"].map { $0.replacingOccurrences(of: "\n", with: " ⏎ ") }
                : EventDescriber.describe(provider: r.provider, channel: r.channel, eventId: r.eventId) { byName[$0] }
            return DisplayRow(row: r, summary: EventDescriber.param(summary), description: hit ?? description,
                              actor: Self.actor(byName) ?? r.user, values: values)
        }
    }
}
