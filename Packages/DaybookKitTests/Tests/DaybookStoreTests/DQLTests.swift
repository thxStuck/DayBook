import EvtxCore
import Foundation
import Testing
@testable import DaybookStore

@Suite struct DQLParserTests {
    @Test func precedenceAndImplicitAnd() throws {
        let q = try DQLParser.parse(#"EventID = 4624 LogonType = 3 or EventID = 4625"#)
        #expect(q.filter == .or([
            .and([.compare(field: "EventID", op: .eq, value: "4624"), .compare(field: "LogonType", op: .eq, value: "3")]),
            .compare(field: "EventID", op: .eq, value: "4625"),
        ]))
    }

    @Test func operatorsAndLists() throws {
        let q = try DQLParser.parse(#"not TargetUserName endswith "$" and LogonType in (3, 10) and IpAddress != "-" and Image like "*\powershell.exe" and x not in (a,b) and y exists and n between 1 and 5"#)
        guard case let .and(parts)? = q.filter else { Issue.record("expected AND"); return }
        #expect(parts[0] == .not(.compare(field: "TargetUserName", op: .endswith, value: "$")))
        #expect(parts[1] == .inList(field: "LogonType", values: ["3", "10"]))
        #expect(parts[2] == .compare(field: "IpAddress", op: .ne, value: "-"))
        #expect(parts[3] == .compare(field: "Image", op: .like, value: #"*\powershell.exe"#))
        #expect(parts[4] == .not(.inList(field: "x", values: ["a", "b"])))
        #expect(parts[5] == .exists(field: "y"))
        #expect(parts[6] == .between(field: "n", low: "1", high: "5"))
    }

    @Test func pipeline() throws {
        let q = try DQLParser.parse(#"EventID = 4625 | where IpAddress != "-" | group by TargetUserName, IpAddress | sort count desc | limit 20"#)
        #expect(q.groupBy == ["TargetUserName", "IpAddress"])
        #expect(q.sort == [DQLSort(field: "count", descending: true)])
        #expect(q.limit == 20)
        #expect(q.filter == .and([.compare(field: "EventID", op: .eq, value: "4625"),
                                  .compare(field: "IpAddress", op: .ne, value: "-")]))
    }

    @Test func barewordsQuotedFieldsAndSearch() throws {
        let q = try DQLParser.parse(#"`Threat Name` contains Trojan and IpAddress = 198.51.100.40 and user = S-1-5-18 | search "mimikatz" | select time, host"#)
        guard case let .and(parts)? = q.filter else { Issue.record("expected AND"); return }
        #expect(parts.contains(.compare(field: "Threat Name", op: .contains, value: "Trojan")))
        #expect(parts.contains(.text("mimikatz")))
        #expect(parts.contains(.compare(field: "IpAddress", op: .eq, value: "198.51.100.40")))
        #expect(parts.contains(.compare(field: "user", op: .eq, value: "S-1-5-18")))
        #expect(q.select == ["time", "host"])
    }

    @Test func windowsPathsNeedNoEscaping() throws {
        let q = try DQLParser.parse(#"Image = "C:\Windows\System32\cmd.exe" and CommandLine contains "say \"hi\"""#)
        guard case let .and(parts)? = q.filter else { Issue.record("expected AND"); return }
        #expect(parts[0] == .compare(field: "Image", op: .eq, value: #"C:\Windows\System32\cmd.exe"#))
        #expect(parts[1] == .compare(field: "CommandLine", op: .contains, value: #"say "hi""#))
    }

    @Test func errorsCarryPositions() {
        #expect(throws: DQLError.self) { try DQLParser.parse("EventID = ") }
        do { _ = try DQLParser.parse(#"EventID = "4624"#); Issue.record("expected error") } catch let e as DQLError {
            #expect(e.position == 10)
        } catch { Issue.record("wrong error") }
        do { _ = try DQLParser.parse("(EventID = 1"); Issue.record("expected error") } catch let e as DQLError {
            #expect(e.position == 12)
        } catch { Issue.record("wrong error") }
        #expect(throws: DQLError.self) { try DQLParser.parse("EventID === 1") }
        #expect(throws: DQLError.self) { try DQLParser.parse(String(repeating: "(", count: 100) + "a = 1" + String(repeating: ")", count: 100)) }
    }
}


@Suite(.enabled(if: ProcessInfo.processInfo.environment["DAYBOOK_SAMPLES"] != nil, "DAYBOOK_SAMPLES not set"))
struct DQLEngineTests {
    static let store: CaseStore? = {
        guard let dir = ProcessInfo.processInfo.environment["DAYBOOK_SAMPLES"] else { return nil }
        let caseURL = FileManager.default.temporaryDirectory.appendingPathComponent("dql-tests-\(UUID().uuidString).daybook")
        let importer = CaseImporter(sources: [URL(fileURLWithPath: dir).appendingPathComponent("security.evtx")], caseURL: caseURL)
        guard (try? importer.run(progress: { _ in })) != nil else { return nil }
        return try? CaseStore(url: caseURL)
    }()

    func engine() throws -> DQLEngine {
        DQLEngine(store: try #require(Self.store)) { EventExtractorTime.parse($0) }
    }

    @Test func importAndCounts() throws {
        let store = try #require(Self.store)
        #expect(store.eventCount == 2261)
        let all = try engine().run("")
        #expect(all.events.count == 2261)
    }

    @Test func equalityMatchesPostings() throws {
        let e = try engine()
        let r = try e.run("EventID = 4624")
        #expect(r.events.count > 0)

        #expect(try e.run("eventid = 4624").events.count == r.events.count)
        #expect(try e.run("@EventID = 4624").events.count == r.events.count)

        let ne = try e.run("EventID != 4624").events.count
        #expect(ne + r.events.count == 2261)
    }

    @Test func injectionIsJustAValue() throws {
        let e = try engine()
        #expect(try e.run(#"TargetUserName = "x' OR 1=1 --""#).events.count == 0)
        #expect(try e.run(#"TargetUserName = "'; DROP TABLE ev; --""#).events.count == 0)

        #expect(try e.run("").events.count == 2261)
    }

    @Test func containsIsCaseInsensitiveAndPrecise() throws {
        let e = try engine()
        let a = try e.run(#"TargetUserName contains "admin""#).events.count
        let b = try e.run(#"TargetUserName contains "ADMIN""#).events.count
        #expect(a == b)

        let underscore = try e.run(#"SubjectUserName contains "_""#).events.count
        let dollar = try e.run(#"SubjectUserName contains "$""#).events.count
        #expect(underscore <= 2261 && dollar > 0)
    }

    @Test func groupByCountsSumToTotal() throws {
        let e = try engine()
        let r = try e.run("EventID = 4624 | group by LogonType")
        #expect(r.groups.reduce(0) { $0 + $1.count } == r.events.count)
        #expect(r.groups.map(\.count) == r.groups.map(\.count).sorted(by: >))
    }

    @Test func timeRangesAreIdRanges() throws {
        let e = try engine()
        let store = try #require(Self.store)
        let mid = store.timestamp(UInt32(store.eventCount / 2))
        let iso = FileTime.format(mid, fractionDigits: 7, separator: 32, zulu: false)
        let before = try e.run(#"time < "\#(iso)""#).events.count
        let after = try e.run(#"time >= "\#(iso)""#).events.count
        #expect(before + after == 2261)
    }
}


enum EventExtractorTime {
    static func parse(_ s: String) -> Int64? {
        let parts = s.split(whereSeparator: { $0 == " " || $0 == "T" })
        let d = parts.first?.split(separator: "-").compactMap { Int64($0) } ?? []
        guard d.count == 3 else { return nil }
        var secs: Int64 = 0, frac: Int64 = 0
        if parts.count > 1 {
            let t = parts[1].split(separator: ":")
            secs = (Int64(t[0]) ?? 0) * 3600 + (t.count > 1 ? (Int64(t[1]) ?? 0) * 60 : 0)
            if t.count > 2 {
                let sp = t[2].split(separator: ".")
                secs += Int64(sp[0]) ?? 0
                if sp.count > 1 { frac = Int64(String(sp[1].prefix(7)).padding(toLength: 7, withPad: "0", startingAt: 0)) ?? 0 }
            }
        }
        return FileTime.fromUnixSeconds(FileTime.days(fromCivil: d[0], Int(d[1]), Int(d[2])) * 86_400 + secs) + frac
    }
}
