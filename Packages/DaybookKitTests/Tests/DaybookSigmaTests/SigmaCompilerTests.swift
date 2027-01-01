import DaybookStore
import Foundation
import Testing
@testable import DaybookSigma

private func rule(_ yaml: String, source: String = "SigmaHQ") throws -> SigmaRule {
    try SigmaParser.parse(yaml: yaml, source: source, path: "test.yml")
}

private var everyField: SigmaFieldCatalog { SigmaFieldCatalog(has: { _ in true }, aliases: [:]) }

private func compile(_ yaml: String, source: String = "SigmaHQ", catalog: SigmaFieldCatalog = everyField) throws -> CompiledSigmaRule {
    SigmaCompiler.compile(try rule(yaml, source: source), catalog: catalog)
}

@Suite struct SigmaValueTests {
    @Test func escaping() {

        #expect(SigmaCompiler.pieces(#"C:\Windows\System32"#) == [.lit(#"C:\Windows\System32"#)])
        #expect(SigmaCompiler.pieces(#"a\*b"#) == [.lit("a*b")])
        #expect(SigmaCompiler.pieces(#"a\\*"#) == [.lit(#"a\"#), .any])
        #expect(SigmaCompiler.pieces(#"\\\\server"#) == [.lit(#"\\server"#)])
        #expect(SigmaCompiler.pieces("*\\cmd.exe") == [.any, .lit("\\cmd.exe")])
        #expect(SigmaCompiler.pieces("a?c") == [.lit("a"), .one, .lit("c")])
    }

    @Test func windash() throws {
        let v = try SigmaCompiler.expand(" -enc ", mode: "contains", transforms: ["windash"]).map { SigmaCompiler.plain($0)! }
        #expect(v == [" -enc ", " /enc ", " \u{2013}enc ", " \u{2014}enc ", " \u{2015}enc "])

        #expect(try SigmaCompiler.expand("Invoke-Expression", mode: "contains", transforms: ["windash"]).count == 1)

        #expect(try SigmaCompiler.expand("-a -b", mode: "contains", transforms: ["windash"]).count == 25)
    }

    @Test func base64AndOffsets() throws {

        #expect(SigmaCompiler.base64Offsets(Array("IEX".utf8)) == ["SUVY", "lFW", "JRV"])
        #expect(SigmaCompiler.base64Offsets(Array("http://".utf8)) == ["aHR0cDovL", "h0dHA6Ly", "odHRwOi8v"])
        #expect(SigmaCompiler.base64Offsets(Array("Invoke-Mimikatz".utf8)) == ["SW52b2tlLU1pbWlrYXR6", "ludm9rZS1NaW1pa2F0e", "JbnZva2UtTWltaWthdH"])
        let wide = try SigmaCompiler.expand("IEX", mode: "contains", transforms: ["wide", "base64offset"]).map { SigmaCompiler.plain($0)! }
        #expect(wide == ["SQBFAFgA", "kARQBYA", "JAEUAWA"])
        let plain = try SigmaCompiler.expand("Invoke-Mimikatz", mode: "contains", transforms: ["base64"]).map { SigmaCompiler.plain($0)! }
        #expect(plain == ["SW52b2tlLU1pbWlrYXR6"])
    }
}

@Suite struct SigmaCompileTests {
    @Test func processCreationHasSysmonAnd4688Variants() throws {
        let c = try compile("""
        title: t
        logsource: { category: process_creation, product: windows }
        detection:
            selection:
                Image|endswith: '\\whoami.exe'
                IntegrityLevel: High
            condition: selection
        """)
        #expect(c.unsupported == nil)
        #expect(c.query.contains(#"Image endswith "\\whoami.exe""#))
        #expect(c.query.contains(#"NewProcessName endswith "\\whoami.exe""#))

        #expect(c.query.contains("MandatoryLabel = S-1-16-12288"))
        #expect(c.query.contains("IntegrityLevel = High"))
        #expect(c.variants.contains { $0.hasPrefix("Security 4688") && $0.contains("Image→NewProcessName") })
    }

    @Test func conditions() throws {
        let c = try compile("""
        title: t
        logsource: { service: security, product: windows }
        detection:
            sel_a: { EventID: 1 }
            sel_b: { EventID: 2 }
            _helper: { EventID: 3 }
            filter_x: { User: bob }
            condition: 1 of sel_* and not 1 of filter_* or all of them
        """)
        guard case let .and(top)? = c.expr, case let .or(branches)? = top.last else {
            Issue.record("unexpected shape: \(c.query)"); return
        }
        #expect(branches.count == 2)

        #expect(!c.query.contains("@EventID = 3 and"))
    }

    @Test func absentFieldsAndNull() throws {
        let catalog = SigmaFieldCatalog(has: { $0 != "Missing" }, aliases: [:])
        let c = try compile("""
        title: t
        logsource: { service: security, product: windows }
        detection:
            selection: { EventID: 4624, Missing: x }
            condition: selection
        """, catalog: catalog)
        #expect(c.expr == .constant(false))
        #expect(c.absentFields == ["Missing"])
        let n = try compile("""
        title: t
        logsource: { service: security, product: windows }
        detection:
            selection:
                EventID: 4624
                Missing: null
            condition: selection
        """, catalog: catalog)
        #expect(n.query == "@Channel = Security and @EventID = 4624")
        let present = try compile("""
        title: t
        logsource: { service: security, product: windows }
        detection:
            selection:
                Present: null
                Other|exists: false
            condition: selection
        """)
        #expect(present.query.contains("not Present exists") && present.query.contains("not Other exists"))
    }

    @Test func modifiers() throws {
        let c = try compile("""
        title: t
        logsource: { service: security, product: windows }
        detection:
            selection:
                A|re: '^x.*y$'
                B|re|i: 'abc'
                C|cased: 'MiXed'
                D|contains|all: [one, two]
                E|cidr: 10.0.0.0/8
                F|gte: 5
                G: 'lit\\*eral'
                H|fieldref: I
            condition: selection
        """)
        #expect(c.unsupported == nil, "\(c.unsupported ?? "")")
        let q = c.query
        #expect(q.contains(#"A matches "(?-i)^x.*y$""#))
        #expect(q.contains(#"B matches abc"#))
        #expect(q.contains(#"C matches "(?-i)(?s)^MiXed$""#))
        #expect(q.contains("D contains one and D contains two"))
        #expect(q.contains("E cidr 10.0.0.0/8"))
        #expect(q.contains("F >= 5"))

        #expect(q.contains(#"G matches "(?s)^lit\\*eral$""#))
        #expect(try DQLParser.parse(q).filter == c.expr)
        #expect(q.contains("H = `I`"))
    }

    @Test func unsupportedIsExplained() throws {
        let agg = try compile("""
        title: t
        logsource: { service: security, product: windows }
        detection:
            selection: { EventID: 4625 }
            condition: selection | count() by IpAddress > 5
        """)
        #expect(agg.unsupported?.contains("агрегация") == true)
        let linux = try compile("""
        title: t
        logsource: { product: linux, service: auditd }
        detection:
            selection: { type: EXECVE }
            condition: selection
        """)
        #expect(linux.unsupported != nil)
        #expect(throws: SigmaParseError.self) {
            _ = try rule("title: a\ndetection: {s: {EventID: 1}, condition: s}\n---\ntitle: b\n")
        }
    }

    @Test func hayabusaAliasesOnlyForHayabusaRules() throws {
        let catalog = SigmaFieldCatalog(has: { _ in true }, aliases: ["SearchFilter": "Event.System.SearchFilter",
                                                                    "LogFileClearedChannel": "Event.UserData.LogFileCleared.Channel"])
        let yaml = """
        title: t
        logsource: { product: windows, service: security }
        detection:
            selection: { SearchFilter: x, LogFileClearedChannel: Security }
            condition: selection
        """
        let sigma = try compile(yaml, catalog: catalog)
        #expect(sigma.unsupported == nil)
        #expect(sigma.query.contains("SearchFilter = x"))
        let hayabusa = try compile(yaml, source: "Hayabusa", catalog: catalog)
        #expect(hayabusa.unsupported?.contains("SearchFilter") == true)
        let leaf = try compile("""
        title: t
        logsource: { product: windows }
        detection:
            selection: { Channel: Security, LogFileClearedChannel: System }
            condition: selection
        """, source: "Hayabusa", catalog: catalog)

        #expect(leaf.query == "@Channel = Security and Channel = System")
    }
}

@Suite struct SigmaPackTests {
    static let packURL = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent()
        .appendingPathComponent("DayBookEvtxMacOS/Resources/Rules/rules.json")

    @Test(.enabled(if: FileManager.default.fileExists(atPath: packURL.path)))
    func queriesRoundTrip() throws {
        let set = try SigmaRuleSet.pack(Data(contentsOf: Self.packURL))
        #expect(set.rules.count > 2000)
        var checked = 0
        for r in set.rules {
            let c = SigmaCompiler.compile(r, catalog: everyField)
            guard let e = c.expr, e != .constant(false), e != .constant(true) else { continue }
            let parsed = try DQLParser.parse(c.query).filter
            #expect(parsed == e, "\(r.path): \(c.query)")
            checked += 1
        }
        #expect(checked > 2000)
    }
}
