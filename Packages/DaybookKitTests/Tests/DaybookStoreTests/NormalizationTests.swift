import Foundation
import Testing
@testable import DaybookStore

@Suite struct EntityNormalizationTests {
    @Test func hostKeys() {
        #expect(EntityNames.hostKey("LABDC.example.test") == "LABDC")
        #expect(EntityNames.hostKey("labdc$") == "LABDC")
        #expect(EntityNames.hostKey("\\\\LABFS") == "LABFS")
        #expect(EntityNames.hostKey("-") == nil)
        #expect(EntityNames.hostKey("localhost") == nil)
        #expect(EntityNames.hostKey("192.0.2.5") == nil)
    }

    @Test func ipKeys() {
        #expect(EntityNames.ipKey("::ffff:198.51.100.40") == "198.51.100.40")
        #expect(EntityNames.ipKey("198.51.100.40") == "198.51.100.40")
        #expect(EntityNames.ipKey("0:0:0:0:0:0:0:1") == nil)
        #expect(EntityNames.ipKey("::1") == nil)
        #expect(EntityNames.ipKey("127.0.0.1") == nil)
        #expect(EntityNames.ipKey("FE80:0:0:0:0:0:0:1") == "fe80::1")
        #expect(EntityNames.ipKey("-") == nil)
        #expect(EntityNames.ipKey("LOCAL") == nil)
    }

    @Test func userForms() {
        #expect(EntityNames.splitUser("EXAMPLE\\example.user", domain: nil)! == ("example.user", "EXAMPLE"))
        #expect(EntityNames.splitUser("example.user@EXAMPLE.TEST", domain: nil)! == ("example.user", "EXAMPLE"))
        #expect(EntityNames.splitUser("example.user", domain: "example.test")! == ("example.user", "EXAMPLE"))
        #expect(EntityNames.splitUser("SYSTEM", domain: "NT AUTHORITY")! == ("SYSTEM", "NT AUTHORITY"))
        #expect(EntityNames.splitUser("-", domain: "X") == nil)
        #expect(EntityNames.isBuiltin(name: "SYSTEM", domain: "NT AUTHORITY", sid: "S-1-5-18"))
        #expect(EntityNames.isBuiltin(name: "DWM-1", domain: "Window Manager", sid: nil))
        #expect(!EntityNames.isBuiltin(name: "example.user", domain: "EXAMPLE", sid: "S-1-5-21-1-2-3-1001"))
    }

    @Test func sourceLabelsAreUnique() {
        let urls = [
            "/cases/labdc/C/Windows/System32/winevt/logs/Security.evtx",
            "/cases/labfs/C/Windows/System32/winevt/logs/Security.evtx",
            "/cases/labdc/C/Windows/System32/winevt/logs/System.evtx",
        ].map { URL(fileURLWithPath: $0) }
        let labels = CaseImporter.uniqueLabels(urls)
        #expect(Set(labels).count == 3)
        #expect(labels[2] == "System.evtx")
        #expect(labels[0].hasSuffix("Security.evtx") && labels[0].contains("labdc"))
        #expect(labels[1].contains("labfs"))
    }
}

@Suite struct DescriberTests {
    @Test func codes() {
        #expect(EventDescriber.logonTypeName("10") == "RDP")
        #expect(EventDescriber.ntStatus("0xC000006A") == "неверный пароль")
        #expect(EventDescriber.kerberosError("0x18") == "неверный пароль")
        #expect(EventDescriber.encryptionType("0x17") == "RC4-HMAC")
        #expect(EventDescriber.param("%%1843") == "No")
        #expect(EventDescriber.param("%%9999") == "%%9999")
    }

    @Test func logonDescription() {
        let f: [String: String] = ["TargetUserName": "admin", "TargetDomainName": "CORP", "LogonType": "3",
                                   "WorkstationName": "WS01", "IpAddress": "::ffff:192.0.2.5", "AuthenticationPackageName": "NTLM"]
        let d = EventDescriber.describe(provider: "Microsoft-Windows-Security-Auditing", channel: "Security", eventId: 4624) { f[$0] }
        #expect(d == "Успешный вход CORP\\admin (тип 3, сетевой) с WS01 (192.0.2.5) · NTLM")
    }

    @Test func unknownEventHasNoDescription() {
        #expect(EventDescriber.describe(provider: "X", channel: "Y", eventId: 1) { _ in nil } == nil)
    }
}

@Suite struct ExportEscapingTests {
    @Test func csv() {
        #expect(CaseExporter.csv("plain", ",") == "plain")
        #expect(CaseExporter.csv("a,b", ",") == "\"a,b\"")
        #expect(CaseExporter.csv("say \"hi\"", ";") == "\"say \"\"hi\"\"\"")
        #expect(CaseExporter.csv("line1\nline2", ";") == "\"line1\nline2\"")
        #expect(CaseExporter.csv("a,b", ";") == "a,b")
    }

    @Test func json() {
        #expect(CaseExporter.json("C:\\temp\n\"x\"\u{01}") == "\"C:\\\\temp\\n\\\"x\\\"\\u0001\"")
    }
}
