import EvtxCore
import Foundation
import Testing
@testable import DaybookStore

@Suite struct EngineInternalsTests {
    @Test func cidrAcceptsLoopbackMappedAndZones() throws {
        #expect(try #require(CIDR("127.0.0.0/8")).contains("127.0.0.1"))
        #expect(try #require(CIDR("::1/128")).contains("::1"))
        #expect(try #require(CIDR("10.0.0.0/8")).contains("::ffff:10.1.2.3"))
        #expect(try #require(CIDR("fe80::/10")).contains("fe80::1%12"))
        #expect(try #require(CIDR("192.168.0.0/16")).contains("[192.168.1.1]"))
        #expect(!(try #require(CIDR("10.0.0.0/8")).contains("11.0.0.1")))
        #expect(!(try #require(CIDR("10.0.0.0/8")).contains("-")))
        #expect(CIDR("10.0.0.0/abc") == nil)
        #expect(CIDR("10.0.0.0/33") == nil)
        #expect(CIDR("10.0.0.0/8/1") == nil)
    }

    @Test func likeTreatsBackslashesLiterally() throws {
        let m = try DQLEngine.Matcher(#"C:\Users\*\AppData\*"#, .wildcard)
        #expect(m.test(#"c:\users\bob\appdata\local\x.exe"#))
        #expect(!m.test(#"C:\Users\bob\Desktop"#))
        #expect(DQLEngine.likeSuperset(#"C:\Users\*\a?c"#) == #"C:\Users\%\a_c"#)
    }

    @Test func ahoCorasickFindsEveryOccurrence() {
        let ac = AhoCorasick(["he", "she", "his", "hers"].map { Array($0.utf8) })
        var found: [String] = []
        Array("ushers".utf8).withUnsafeBufferPointer { text in
            ac.scan(text) { n, end in found.append("\(["he", "she", "his", "hers"][n])@\(end)") }
        }
        #expect(Set(found) == ["she@3", "he@3", "hers@5"])
    }

    @Test func byteGlob() {
        func m(_ p: String, _ s: String) -> Bool {
            Array(s.utf8).withUnsafeBufferPointer { ByteGlob(pattern: Array(p.utf8)).matches($0) }
        }
        #expect(m("*\\cmd.exe", "c:\\windows\\system32\\cmd.exe"))
        #expect(m("a*b*c", "axxbyyc"))
        #expect(!m("a*b*c", "axxbyy"))
        #expect(m("a?c", "abc") && m("a?c", "aжc"))
        #expect(!m("a?c", "ac"))
        #expect(m("*", ""))
    }
}

@Suite(.enabled(if: ProcessInfo.processInfo.environment["DAYBOOK_SAMPLES"] != nil, "DAYBOOK_SAMPLES not set"))
struct PrefetchEquivalenceTests {
    @Test func prefetchMatchesDirectEvaluation() throws {
        let store = try #require(DQLEngineTests.store)
        let fields = ["TargetUserName", "SubjectUserName", "ProcessName", "WorkstationName", "IpAddress", "LogonProcessName"]
            .filter { store.exactKeyId($0) != nil }
        let needles = ["a", "adm", "SYSTEM", "$", "\\", "exe", "-", "ж", "Ad*n", "*$", "?ystem", "1"]
        var requests: [(field: String, op: DQLOp, value: String)] = []
        for f in fields {
            for n in needles {
                for op in [DQLOp.contains, .startswith, .endswith, .like] { requests.append((f, op, n)) }
            }
        }
        let direct = DQLEngine(store: store) { _ in nil }
        let bulk = DQLEngine(store: store) { _ in nil }
        try bulk.prefetch(requests)
        for r in requests {
            let e = DQLExpr.compare(field: r.field, op: r.op, value: r.value)
            #expect(try bulk.evaluate(e).list == direct.evaluate(e).list, "\(r.field) \(r.op) \(r.value)")
        }
    }
}
