import DaybookStore
import Foundation
import Testing
@testable import DaybookSigma
@testable import DaybookStore

private var linux: SigmaFieldCatalog { SigmaFieldCatalog(has: { _ in true }, aliases: [:], platform: .linux) }

private func compileLinux(_ yaml: String, source: String = "SigmaHQ", catalog: SigmaFieldCatalog = linux) throws -> CompiledSigmaRule {
    SigmaCompiler.compile(try SigmaParser.parse(yaml: yaml, source: source, path: "test.yml"), catalog: catalog)
}

@Suite struct LinuxRuleTests {
    @Test func processCreationUsesAuditExec() throws {
        let c = try compileLinux("""
        title: t
        logsource: {product: linux, category: process_creation}
        detection:
          sel: {Image|endswith: '/wget', CommandLine|contains: 'http'}
          condition: sel
        """)
        #expect(c.unsupported == nil)
        #expect(c.query.contains("Action = process_exec"))
        #expect(c.query.contains("exe endswith") && c.query.contains("/wget"))
        #expect(c.variants.first?.contains("Image→exe") == true)
    }

    @Test func auditdRenamesTypeAndSyscall() throws {
        let c = try compileLinux("""
        title: t
        logsource: {product: linux, service: auditd}
        detection:
          sel: {type: 'SYSCALL', SYSCALL: 'init_module'}
          condition: sel
        """)
        #expect(c.unsupported == nil)
        #expect(c.query.contains("audit/audit.log"))
        #expect(c.query.contains("Type = SYSCALL"))
        #expect(c.query.contains("SyscallName = init_module"))
    }

    @Test func sysmonForLinuxCategoriesAreUnsupported() throws {
        let c = try compileLinux("""
        title: t
        logsource: {product: linux, category: file_event}
        detection:
          sel: {TargetFilename|startswith: '/etc/cron'}
          condition: sel
        """)
        #expect(c.unsupported?.contains("Sysmon for Linux") == true)
    }

    @Test func otherSystemIsUnsupported() throws {
        let windowsRule = """
        title: t
        logsource: {product: windows, category: process_creation}
        detection:
          sel: {Image|endswith: '\\\\cmd.exe'}
          condition: sel
        """
        #expect(try compileLinux(windowsRule).unsupported?.contains("Linux") == true)
        let linuxRule = """
        title: t
        logsource: {product: linux, service: sshd}
        detection:
          keywords: ['error: PAM']
          condition: keywords
        """
        let onWindows = SigmaCompiler.compile(try SigmaParser.parse(yaml: linuxRule, source: "SigmaHQ", path: "x.yml"),
                                              catalog: SigmaFieldCatalog(has: { _ in true }, aliases: [:]))
        #expect(onWindows.unsupported != nil)
        let onLinux = try compileLinux(linuxRule)
        #expect(onLinux.unsupported == nil && onLinux.query.contains("@Provider"))
    }

    @Test func rulePlatform() throws {
        #expect(try SigmaParser.parse(yaml: "title: a\nlogsource: {product: linux}\ndetection: {k: [x], condition: k}", source: "SigmaHQ", path: "a").platform == .linux)
        #expect(try SigmaParser.parse(yaml: "title: a\nlogsource: {category: process_creation}\ndetection: {k: [x], condition: k}", source: "Hayabusa", path: "a").platform == .windows)
    }
}

@Suite struct RulePackTests {
    @Test func zipRoundTrip() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("zip-\(UUID().uuidString).zip")
        defer { try? FileManager.default.removeItem(at: url) }
        let w = try ZipWriter(url: url)
        try w.entry("a/b.txt") { try $0(Data(String(repeating: "hello ", count: 1000).utf8)) }
        try w.entry("c.yml") { try $0(Data("title: x\n".utf8)) }
        try w.finish()
        let z = try ZipReader(Data(contentsOf: url))
        #expect(z.entries.map(\.name) == ["a/b.txt", "c.yml"])
        #expect(String(decoding: try z.read(z.entries[0]), as: UTF8.self) == String(repeating: "hello ", count: 1000))
        #expect(String(decoding: try z.read(z.entries[1]), as: UTF8.self) == "title: x\n")
        #expect(throws: ZipReader.ZipError.self) { try ZipReader(Data("not a zip at all, really not".utf8)) }
    }

    @Test func buildsPackFromReleaseArchives() throws {
        guard let dir = ProcessInfo.processInfo.environment["DAYBOOK_RULES_DL"] else { return }
        let sigma = SigmaPackBuilder.Archive(data: try Data(contentsOf: URL(fileURLWithPath: dir + "/sigma_all_rules.zip")),
                                             version: "r2026-07-01", published: nil, url: "test")
        let hayabusa = SigmaPackBuilder.Archive(data: try Data(contentsOf: URL(fileURLWithPath: dir + "/hayabusa-rules-main.zip")),
                                                version: "test", published: nil, url: "test")
        let (json, s) = try SigmaPackBuilder.build(sigma: sigma, hayabusa: hayabusa)
        #expect(s.sigmaWindows == 2554 && s.sigmaLinux == 183 && s.hayabusa == 196)
        #expect(s.aliases > 50)
        let set = try SigmaRuleSet.pack(json)
        #expect(set.rules.count + set.failures.count == 2554 + 183 + 196)
        #expect(set.rules.filter { $0.platform == .linux }.count == 183)
        #expect(set.sources.map(\.name) == ["SigmaHQ", "Hayabusa"])
    }
}
