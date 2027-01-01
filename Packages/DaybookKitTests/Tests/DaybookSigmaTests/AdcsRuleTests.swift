import DaybookStore
import Foundation
import Testing
@testable import DaybookSigma
@testable import DaybookStore

private let security = ("Security", "Microsoft-Windows-Security-Auditing")
private let sysmon = ("Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-Sysmon")
private let kdc = ("System", "Microsoft-Windows-Kerberos-Key-Distribution-Center")

private struct Sample {
    let tag: String
    let eid: UInt16
    let log: (String, String)
    let fields: [(String, String)]
    let expect: Set<String>
}

private func template(nameValue: String = "0xa6000000 (2785017856)",
                      nameFlags: [String] = ["CT_FLAG_SUBJECT_ALT_REQUIRE_UPN ==== 0x2000000 (33554432)",
                                             "CT_FLAG_SUBJECT_REQUIRE_DIRECTORY_PATH ==== 0x80000000 (2147483648)"],
                      enrollValue: String = "0x29 (41)",
                      enrollFlags: [String] = ["CT_FLAG_INCLUDE_SYMMETRIC_ALGORITHMS ==== 0x1",
                                               "CT_FLAG_PUBLISH_TO_DS ==== 0x8", "CT_FLAG_AUTO_ENROLLMENT ==== 0x20 (32)"],
                      ekus: [String] = ["1.3.6.1.4.1.311.10.3.4 Encrypting File System", "1.3.6.1.5.5.7.3.4 Secure Email",
                                        "1.3.6.1.5.5.7.3.2 Client Authentication"],
                      raPolicies: [String] = []) -> String {
    var lines = ["", "flags = 0x1023a (66106)", "   CT_FLAG_ADD_EMAIL ==== 0x2", "   CT_FLAG_PUBLISH_TO_DS ==== 0x8",
                 "msPKI-Private-Key-Flag = 0x10 (16)", "   CT_FLAG_EXPORTABLE_KEY ==== 0x10 (16)",
                 "msPKI-Certificate-Name-Flag = " + nameValue]
    lines += nameFlags.map { "   " + $0 }
    lines.append("msPKI-Enrollment-Flag = " + enrollValue)
    lines += enrollFlags.map { "   " + $0 }
    lines += ["msPKI-Template-Schema-Version = 1", "revision = 3", "pKIDefaultKeySpec = 1", "pKIExpirationPeriod = 1 Years",
              "cn = User", "distinguishedName = User", "pKIKeyUsage = a0", "displayName = User", "pKIExtendedKeyUsage ="]
    lines += ekus.map { "   " + $0 }
    lines += ["pKIDefaultCSPs =", "   Microsoft Enhanced Cryptographic Provider v1.0", "msPKI-Supersede-Templates =",
              "msPKI-RA-Policies =", "msPKI-RA-Application-Policies ="]
    lines += raPolicies.map { "   " + $0 }
    lines += ["msPKI-Certificate-Policy =", "msPKI-Certificate-Application-Policy =", "pKICriticalExtensions =",
              "   2.5.29.15 Key Usage"]
    return lines.joined(separator: "\r\n")
}

private let pks = "CN=Public Key Services,CN=Services,CN=Configuration,DC=corp,DC=test"
private let certSvc = #"HKLM\System\CurrentControlSet\Services\CertSvc\Configuration\CORP-CA"#
private let policy = certSvc + #"\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy"#

private func request(_ tag: String, _ eid: UInt16 = 4886, requester: String = #"CORP\user1"#, attributes: String,
                     extra: [(String, String)] = [], _ expect: Set<String>) -> Sample {
    Sample(tag: tag, eid: eid, log: security,
           fields: [("RequestId", "7"), ("Requester", requester), ("Attributes", attributes)] + extra, expect: expect)
}

private func ds(_ tag: String, _ eid: UInt16 = 5136, dn: String, cls: String, attr: String = "", value: String = "",
                op: String = "%%14674", _ expect: Set<String>) -> Sample {
    Sample(tag: tag, eid: eid, log: security,
           fields: [("ObjectDN", dn), ("ObjectClass", cls), ("AttributeLDAPDisplayName", attr), ("AttributeValue", value),
                    ("OperationType", op)], expect: expect)
}

private func reg(_ tag: String, _ key: String, _ details: String, _ expect: Set<String>) -> Sample {
    Sample(tag: tag, eid: 13, log: sysmon, fields: [("EventType", "SetValue"), ("TargetObject", key), ("Details", details)],
           expect: expect)
}

private func proc(_ tag: String, _ cmd: String, security4688: Bool = false, _ expect: Set<String>) -> Sample {
    security4688
        ? Sample(tag: tag, eid: 4688, log: security, fields: [("NewProcessName", #"C:\Windows\System32\reg.exe"#), ("CommandLine", cmd)], expect: expect)
        : Sample(tag: tag, eid: 1, log: sysmon, fields: [("Image", #"C:\Windows\System32\certutil.exe"#), ("CommandLine", cmd)], expect: expect)
}

private let full = [("CertificateTemplate", "User"), ("SubjectAlternativeName", ""), ("AuthenticationService", "Kerberos"),
                    ("AuthenticationLevel", "Privacy"), ("DCOMorRPC", "DCOM")]

private let samples: [Sample] = [

    request("r01", attributes: "CertificateTemplate:ESC1\r\nSAN:upn=administrator@corp.test", ["adcs_request_san_attribute_identity"]),
    request("r02", 4887, attributes: "CertificateTemplate:User\r\nSAN:upn=administrator@corp.test&url=tag:microsoft.com,2022-09-14:sid:S-1-5-21-1-2-3-500",
            ["adcs_request_san_attribute_identity"]),
    request("r03", attributes: "CertificateTemplate:WebServer\r\nSAN:dns=labdc.corp.test", ["adcs_request_san_attribute_dns"]),
    request("r04", attributes: "ccm:ws01.corp.test",
            extra: [("SubjectAlternativeName", "Other Name:\r\n     Principal Name=administrator@corp.test")], ["adcs_request_csr_san_upn"]),
    request("r05", attributes: "CertificateTemplate:User\r\nRequesterName:CORP\\administrator", ["adcs_request_on_behalf_of"]),
    request("r06", attributes: "CertificateTemplate:WebServer\r\nApplicationPolicies:1.3.6.1.5.5.7.3.2", ["adcs_request_application_policies"]),
    request("r07", requester: #"CORP\LABDC$"#, attributes: "CertificateTemplate:DomainController",
            extra: [("AuthenticationService", "NTLM"), ("AuthenticationLevel", "Privacy"), ("DCOMorRPC", "DCOM")], ["adcs_request_machine_ntlm"]),
    request("r08", 4887, attributes: "ccm:ws01.corp.test",
            extra: [("AuthenticationService", "Kerberos"), ("AuthenticationLevel", "Connect"), ("DCOMorRPC", "RPC")], ["adcs_request_rpc_without_privacy"]),
    request("r09", 4888, attributes: "CertificateTemplate:SubCA", ["adcs_request_subca_template"]),
    request("r10", 4887, attributes: "ccm:ws01.corp.test", extra: [("CertificateTemplate", "SubCA")], ["adcs_request_subca_template"]),
    Sample(tag: "r11", eid: 4869, log: security, fields: [("RequestId", "42")], expect: ["adcs_request_resubmitted"]),

    request("r20", attributes: "ccm:ws01.corp.test", extra: full, []),
    request("r21", 4887, requester: #"CORP\WS01$"#, attributes: "ccm:ws01.corp.test",
            extra: [("AuthenticationService", "Kerberos"), ("AuthenticationLevel", "Privacy"), ("DCOMorRPC", "RPC")], []),
    request("r22", attributes: "CertificateTemplate:SubCAWeb", []),

    Sample(tag: "c01", eid: 4882, log: security, fields: [("Permissions", "Allow CORP\\user1 Manage CA")], expect: ["adcs_ca_security_changed"]),
    Sample(tag: "c02", eid: 4890, log: security, fields: [("Enable", "0")], expect: ["adcs_ca_officer_rights_changed"]),
    Sample(tag: "c03", eid: 4885, log: security, fields: [("Filter", "0")], expect: ["adcs_ca_audit_filter_changed"]),
    Sample(tag: "c04", eid: 4891, log: security,
           fields: [("Node", #"PolicyModules\CertificateAuthority_MicrosoftDefault.Policy"#), ("Entry", "EditFlags"), ("Value", "1376590")],
           expect: ["adcs_ca_config_editflags"]),
    Sample(tag: "c05", eid: 4891, log: security, fields: [("Node", ""), ("Entry", "InterfaceFlags"), ("Value", "1089")],
           expect: ["adcs_ca_config_interfaceflags"]),
    Sample(tag: "c06", eid: 4891, log: security,
           fields: [("Node", #"PolicyModules\CertificateAuthority_MicrosoftDefault.Policy"#), ("Entry", "DisableExtensionList"),
                    ("Value", "1.3.6.1.4.1.311.25.2")], expect: ["adcs_ca_config_disableextensionlist"]),
    Sample(tag: "c07", eid: 4891, log: security, fields: [("Node", ""), ("Entry", "CRLPeriodUnits"), ("Value", "2")],
           expect: ["adcs_ca_config_changed"]),
    Sample(tag: "c08", eid: 4892, log: security, fields: [("Property", "CR_PROP_TEMPLATES"), ("Value", "SubCA")],
           expect: ["adcs_ca_property_changed"]),
    Sample(tag: "c09", eid: 4896, log: security, fields: [("TableId", "1"), ("RowsDeleted", "5")], expect: ["adcs_ca_database_rows_deleted"]),
    Sample(tag: "c10", eid: 4876, log: security, fields: [("BackupType", "1")], expect: ["adcs_ca_backup_started"]),

    Sample(tag: "t01", eid: 4898, log: security, fields: [("TemplateContent", template(ekus: ["2.5.29.37.0 Any Purpose"]))],
           expect: ["adcs_template_any_purpose_or_no_eku"]),
    Sample(tag: "t02", eid: 4898, log: security, fields: [("TemplateContent", template(ekus: []))], expect: ["adcs_template_any_purpose_or_no_eku"]),
    Sample(tag: "t03", eid: 4898, log: security,
           fields: [("TemplateContent", template(enrollFlags: ["CT_FLAG_PEND_ALL_REQUESTS ==== 0x2"], ekus: ["2.5.29.37.0 Any Purpose"]))], expect: []),
    Sample(tag: "t04", eid: 4898, log: security,
           fields: [("TemplateContent", template(ekus: ["1.3.6.1.4.1.311.20.2.1 Certificate Request Agent"]))],
           expect: ["adcs_template_certificate_request_agent"]),
    Sample(tag: "t05", eid: 4898, log: security,
           fields: [("TemplateContent", template(raPolicies: ["1.3.6.1.4.1.311.20.2.1 Certificate Request Agent"]))],
           expect: ["adcs_template_certificate_request_agent"]),
    Sample(tag: "t06", eid: 4898, log: security, fields: [("TemplateContent", template(enrollValue: "0x80029 (524329)"))],
           expect: ["adcs_template_no_security_extension"]),
    Sample(tag: "t07", eid: 4898, log: security,
           fields: [("TemplateContent", template(enrollValue: "0x100029 (1048617)"))], expect: []),
    Sample(tag: "t08", eid: 4898, log: security, fields: [("TemplateContent", template())], expect: []),
    Sample(tag: "t09", eid: 4899, log: security,
           fields: [("OldTemplateContent", template()),
                    ("NewTemplateContent", template(nameValue: "0x1 (1)", nameFlags: ["CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT ==== 0x1"]))],
           expect: ["adcs_template_enrollee_supplies_subject_enabled", "adcs_template_updated"]),
    Sample(tag: "t10", eid: 4899, log: security,
           fields: [("OldTemplateContent", template(enrollFlags: ["CT_FLAG_PEND_ALL_REQUESTS ==== 0x2"])), ("NewTemplateContent", template())],
           expect: ["adcs_template_weakened", "adcs_template_updated"]),
    Sample(tag: "t11", eid: 4899, log: security,
           fields: [("OldTemplateContent", template(ekus: ["1.3.6.1.4.1.311.10.3.4 Encrypting File System"])),
                    ("NewTemplateContent", template())],
           expect: ["adcs_template_weakened", "adcs_template_updated"]),
    Sample(tag: "t12", eid: 4899, log: security, fields: [("OldTemplateContent", template()), ("NewTemplateContent", template())],
           expect: ["adcs_template_updated"]),
    Sample(tag: "t13", eid: 4900, log: security, fields: [("NewSecurityDescriptor", "O:EAG:EAD:PAI")], expect: ["adcs_template_security_updated"]),

    ds("d01", dn: "CN=ESC4,CN=Certificate Templates," + pks, cls: "pKICertificateTemplate", attr: "msPKI-Certificate-Name-Flag", value: "1",
       ["adcs_ad_template_object_modified", "adcs_ad_template_enrollee_supplies_subject"]),
    ds("d02", dn: "CN=ESC4,CN=Certificate Templates," + pks, cls: "pKICertificateTemplate", attr: "msPKI-Certificate-Name-Flag",
       value: "-2113929215", ["adcs_ad_template_object_modified", "adcs_ad_template_enrollee_supplies_subject"]),
    ds("d03", dn: "CN=ESC4,CN=Certificate Templates," + pks, cls: "pKICertificateTemplate", attr: "msPKI-Certificate-Name-Flag",
       value: "-2113929216", ["adcs_ad_template_object_modified"]),
    ds("d04", dn: "CN=ESC4,CN=Certificate Templates," + pks, cls: "pKICertificateTemplate", attr: "nTSecurityDescriptor", value: "O:DAG:DAD:PAI",
       ["adcs_ad_template_object_modified", "adcs_ad_pki_object_permissions_changed"]),
    ds("d05", dn: "CN=NTAuthCertificates," + pks, cls: "certificationAuthority", attr: "cACertificate", value: "30 82",
       ["adcs_ad_ntauthcertificates_modified"]),
    ds("d06", dn: "CN=CORP-CA,CN=Enrollment Services," + pks, cls: "pKIEnrollmentService", attr: "certificateTemplates", value: "SubCA",
       ["adcs_ad_ca_published_templates_changed"]),
    ds("d07", 5137, dn: "CN=Evil,CN=Certificate Templates," + pks, cls: "pKICertificateTemplate", ["adcs_ad_pki_object_created_or_deleted"]),
    ds("d08", dn: "CN=1.3.6.1.4.1.311.21.8.1.2,CN=OID," + pks, cls: "msPKI-Enterprise-Oid", attr: "msDS-OIDToGroupLink",
       value: "CN=Domain Admins,CN=Users,DC=corp,DC=test", ["adcs_ad_oid_group_link"]),
    ds("d09", dn: "CN=Administrator,CN=Users,DC=corp,DC=test", cls: "user", attr: "altSecurityIdentities",
       value: "X509:<I>DC=test,DC=corp,CN=CORP-CA<S>CN=attacker", ["adcs_ad_alt_security_identities_weak"]),
    ds("d10", dn: "CN=Administrator,CN=Users,DC=corp,DC=test", cls: "user", attr: "altSecurityIdentities",
       value: "X509:<I>DC=test,DC=corp,CN=CORP-CA<SR>1200000000AC11000000002B", ["adcs_ad_alt_security_identities_changed"]),
    ds("d11", dn: "CN=victim,CN=Users,DC=corp,DC=test", cls: "user", attr: "userPrincipalName", value: "Administrator",
       ["adcs_upn_set_to_another_identity"]),
    ds("d12", dn: "CN=victim,CN=Users,DC=corp,DC=test", cls: "user", attr: "userPrincipalName", value: "victim@corp.test", []),
    ds("d13", dn: "CN=victim,CN=Users,DC=corp,DC=test", cls: "user", attr: "description", value: "Admin", []),
    Sample(tag: "d14", eid: 4738, log: security, fields: [("TargetUserName", "victim"), ("UserPrincipalName", "Administrator")],
           expect: ["adcs_upn_set_to_another_identity"]),
    Sample(tag: "d15", eid: 4738, log: security, fields: [("TargetUserName", "victim"), ("UserPrincipalName", "LABDC$@corp.test")],
           expect: ["adcs_upn_set_to_another_identity"]),
    Sample(tag: "d16", eid: 4738, log: security, fields: [("TargetUserName", "victim"), ("UserPrincipalName", "-")], expect: []),
    Sample(tag: "d17", eid: 4738, log: security, fields: [("TargetUserName", "victim"), ("UserPrincipalName", "victim@corp.test")], expect: []),

    Sample(tag: "k01", eid: 4768, log: security,
           fields: [("TargetUserName", "Administrator"), ("TargetSid", "S-1-5-21-1-2-3-500"), ("PreAuthType", "16"), ("CertThumbprint", "AB")],
           expect: ["adcs_pkinit_builtin_administrator"]),
    Sample(tag: "k02", eid: 4768, log: security,
           fields: [("TargetUserName", "user1"), ("TargetSid", "S-1-5-21-1-2-3-1105"), ("PreAuthType", "16"), ("CertThumbprint", "AB")],
           expect: ["adcs_pkinit_user_account"]),
    Sample(tag: "k03", eid: 4768, log: security,
           fields: [("TargetUserName", "LABDC$"), ("TargetSid", "S-1-5-21-1-2-3-1000"), ("PreAuthType", "16"), ("CertThumbprint", "AB")],
           expect: []),
    Sample(tag: "k04", eid: 4768, log: security,
           fields: [("TargetUserName", "Administrator"), ("TargetSid", "S-1-5-21-1-2-3-500"), ("PreAuthType", "2"), ("CertThumbprint", "")],
           expect: []),
    Sample(tag: "k05", eid: 40, log: kdc, fields: [("AccountName", "Administrator")], expect: ["adcs_kdc_certificate_rejected"]),
    Sample(tag: "k06", eid: 39, log: kdc, fields: [("AccountName", "Administrator")], expect: []),

    reg("g01", policy + #"\EditFlags"#, "DWORD (0x0015014e)", ["adcs_registry_editflags_san"]),
    reg("g02", policy + #"\EditFlags"#, "DWORD (0x0011014e)", []),
    reg("g03", certSvc + #"\InterfaceFlags"#, "DWORD (0x00000441)", ["adcs_registry_interfaceflags_encryption"]),
    reg("g04", certSvc + #"\InterfaceFlags"#, "DWORD (0x00000641)", []),
    reg("g05", policy + #"\DisableExtensionList"#, "Binary Data", ["adcs_registry_disableextensionlist"]),
    reg("g06", #"HKLM\System\CurrentControlSet\Services\Kdc\StrongCertificateBindingEnforcement"#, "DWORD (0x00000001)",
        ["adcs_registry_weak_certificate_mapping"]),
    reg("g07", #"HKLM\System\CurrentControlSet\Services\Kdc\StrongCertificateBindingEnforcement"#, "DWORD (0x00000002)", []),
    reg("g08", #"HKLM\System\CurrentControlSet\Control\SecurityProviders\Schannel\CertificateMappingMethods"#, "DWORD (0x0000001f)",
        ["adcs_registry_weak_certificate_mapping"]),
    reg("g09", #"HKLM\System\CurrentControlSet\Control\SecurityProviders\Schannel\CertificateMappingMethods"#, "DWORD (0x00000018)", []),

    Sample(tag: "g10", eid: 4657, log: security,
           fields: [("ObjectName", #"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\CertSvc\Configuration\CORP-CA\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy"#),
                    ("ObjectValueName", "EditFlags"), ("NewValue", "1376590")], expect: ["adcs_registry_audit_ca_flags"]),
    Sample(tag: "g11", eid: 4657, log: security,
           fields: [("ObjectName", #"\REGISTRY\MACHINE\SYSTEM\ControlSet001\Services\Kdc"#),
                    ("ObjectValueName", "StrongCertificateBindingEnforcement"), ("NewValue", "0")], expect: ["adcs_registry_audit_certificate_mapping"]),
    Sample(tag: "g12", eid: 4663, log: security,
           fields: [("ObjectType", "Key"), ("ObjectName", #"\REGISTRY\MACHINE\SOFTWARE\Yubico\YubiHSM"#),
                    ("ProcessName", #"C:\Windows\System32\reg.exe"#)], expect: ["adcs_registry_yubihsm_secret_access"]),
    Sample(tag: "g13", eid: 4663, log: security,
           fields: [("ObjectType", "Key"), ("ObjectName", #"\REGISTRY\MACHINE\SOFTWARE\Yubico\YubiHSM"#),
                    ("ProcessName", #"C:\Windows\System32\certsrv.exe"#)], expect: []),

    proc("p01", #"certutil -setreg policy\EditFlags +EDITF_ATTRIBUTESUBJECTALTNAME2"#, ["adcs_proc_certutil_ca_weakened"]),
    proc("p02", #"certutil -setreg CA\InterfaceFlags -IF_ENFORCEENCRYPTICERTREQUEST"#, ["adcs_proc_certutil_ca_weakened"]),
    proc("p03", #"certutil -setreg policy\DisableExtensionList +1.3.6.1.4.1.311.25.2"#, ["adcs_proc_certutil_ca_weakened"]),
    proc("p04", #"certutil -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2"#, []),
    proc("p05", #"reg add HKLM\SYSTEM\CurrentControlSet\Services\Kdc /v StrongCertificateBindingEnforcement /t REG_DWORD /d 0 /f"#,
         security4688: true, ["adcs_proc_certificate_mapping_changed"]),
    proc("p06", #"reg query HKLM\SYSTEM\CurrentControlSet\Services\Kdc /v StrongCertificateBindingEnforcement"#, security4688: true, []),
    proc("p07", #"reg query HKLM\SOFTWARE\Yubico\YubiHSM /v AuthKeysetPassword"#, ["adcs_proc_yubihsm_secret"]),
]

private func makeCase(at target: URL? = nil) throws -> CaseStore {
    let url = target ?? FileManager.default.temporaryDirectory.appendingPathComponent("adcs-rules-\(UUID().uuidString).daybook")
    try? FileManager.default.removeItem(at: url)
    try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
    let base: Int64 = 134_000_000_000_000_000
    let records: [CaseRecord] = samples.enumerated().map { i, s in
        var r = CaseRecord(timestamp: base + Int64(i) * 10_000_000, writtenTime: base + Int64(i) * 10_000_000, recordId: UInt64(i + 1),
                           provider: s.log.1, channel: s.log.0, computer: "CA01.corp.test", flags: [],
                           fields: [CaseField("T", s.tag)] + s.fields.map { CaseField($0.0, $0.1) })
        r.eventId = s.eid
        return r
    }
    let keys = [records.enumerated().map { i, r in
        RecordKey(ts: r.timestamp, computer: r.computer, channel: r.channel, rid: r.recordId, eid: r.eventId,
                  src: 0, chunk: 0, off: i, flags: [])
    }]
    let assignment = CaseWriter.assign(keys, merge: false)
    let source = CaseSource(url: URL(fileURLWithPath: "/synthetic/adcs.evtx"), size: 0, sha256: "", format: "evtx")
    _ = try CaseWriter(caseURL: url).write(assignment: assignment, jobKeys: keys, sources: [source], groupSize: 1,
                                           meta: [("platform", "windows")], failedFiles: [], requestedSources: [],
                                           produce: { range in range.map { _ in records } }, progress: { _ in }, cancelled: { false })
    return try CaseStore(url: url)
}

@Suite struct AdcsRuleTests {
    @Test func builtinRulesLoadAndCompile() throws {
        let set = BuiltinRules.ruleSet()
        #expect(set.failures.isEmpty, "\(set.failures.map(\.description))")
        #expect(set.rules.count == BuiltinRules.files.count)
        #expect(Set(set.rules.map(\.id)).count == set.rules.count)
        #expect(Set(set.rules.map(\.path)).count == set.rules.count)
        let catalog = SigmaFieldCatalog(has: { _ in true }, aliases: [:])
        for r in set.rules {
            #expect(r.platform == .windows, "\(r.path)")
            #expect(["low", "medium", "high", "critical"].contains(r.level ?? ""), "\(r.path)")
            #expect(UUID(uuidString: r.id) != nil, "\(r.path)")
            let c = SigmaCompiler.compile(r, catalog: catalog)
            #expect(c.unsupported == nil, "\(r.path): \(c.unsupported ?? "")")
        }

        let stems = Set(set.rules.map { ($0.path as NSString).lastPathComponent.replacingOccurrences(of: ".yml", with: "") })
        for s in samples { for e in s.expect { #expect(stems.contains(e), "\(s.tag): \(e)") } }

        for stem in stems { #expect(samples.contains { $0.expect.contains(stem) }, "no sample for \(stem)") }
    }

    @Test func eachSampleHitsExactlyItsRules() throws {
        let store = try makeCase()
        defer { try? FileManager.default.removeItem(at: store.url) }
        let set = BuiltinRules.ruleSet()
        let catalog = SigmaFieldCatalog(has: { store.exactKeyId($0) != nil }, aliases: [:], platform: store.platform)
        let engine = DQLEngine(store: store, parseTime: { _ in nil })
        var tagOf: [UInt32: String] = [:]
        for s in samples {
            let ids = try engine.evaluate(.compare(field: "T", op: .eq, value: s.tag)).list
            #expect(ids.count == 1, "\(s.tag)")
            if let id = ids.first { tagOf[id] = s.tag }
        }
        var hits: [String: Set<String>] = [:]
        for r in set.rules {
            let c = SigmaCompiler.compile(r, catalog: catalog)
            guard let expr = c.expr else { Issue.record("\(r.path) not compiled: \(c.unsupported ?? "")"); continue }
            let stem = (r.path as NSString).lastPathComponent.replacingOccurrences(of: ".yml", with: "")
            for id in try engine.evaluate(expr).list { hits[tagOf[id] ?? "?", default: []].insert(stem) }
        }
        for s in samples {
            #expect(hits[s.tag, default: []] == s.expect, "\(s.tag): got \(hits[s.tag, default: []].sorted()), expected \(s.expect.sorted())")
        }
        #expect(hits["?"] == nil)
    }

    @Test func verifierAgrees() throws {
        let store = try makeCase()
        defer { try? FileManager.default.removeItem(at: store.url) }
        try SigmaRunner.run(store: store, rules: BuiltinRules.ruleSet())
        let r = try SigmaVerifier.run(store: store, rules: BuiltinRules.ruleSet())
        #expect(r.mismatches.isEmpty, "\(r.mismatches.map { "\($0.rule.path): +\($0.extra) -\($0.missing)" })")
        #expect(r.skipped.isEmpty, "\(r.skipped)")
        #expect(r.rulesChecked == BuiltinRules.files.count)
    }

    @Test func presetQueries() throws {
        let store = try makeCase()
        defer { try? FileManager.default.removeItem(at: store.url) }
        let engine = DQLEngine(store: store, parseTime: { _ in nil })
        let presets: [(String, Int)] = [
            (#"EventID in (4886, 4887, 4888, 4889) and (Attributes contains "SAN:" or Attributes contains "RequesterName" or Attributes contains "ApplicationPolicies") | group by EventID, Requester, Attributes"#, 5),
            ("EventID = 4887 | group by Requester, Subject", 4),
            ("EventID in (4868, 4869, 4888, 4889)", 2),
            ("EventID in (4876, 4882, 4885, 4890, 4891, 4892, 4896, 4897)", 10),
            ("EventID in (4898, 4899, 4900)", 13),
            (#"EventID in (5136, 5137, 5141) and ObjectDN contains "CN=Public Key Services" | group by EventID, ObjectDN, AttributeLDAPDisplayName"#, 8),
            (#"(EventID = 4738 and UserPrincipalName != "-") or (EventID = 5136 and AttributeLDAPDisplayName in (userPrincipalName, altSecurityIdentities))"#, 7),
            ("EventID = 4768 and PreAuthType in (15, 16, 17) | group by TargetUserName, IpAddress, CertIssuerName", 3),
            (#"provider contains "Kerberos-Key-Distribution-Center" and EventID in (39, 40, 41, 48, 49)"#, 2),
            (#"EventID = 4624 and LogonType = 3 and AuthenticationPackageName = NTLM and TargetUserName endswith "$" | group by Computer, TargetUserName, IpAddress"#, 0),
            (#"(provider = "Microsoft-Windows-Sysmon" and EventID = 13 and (TargetObject contains "\CertSvc\Configuration" or TargetObject endswith "\StrongCertificateBindingEnforcement" or TargetObject endswith "\CertificateMappingMethods")) or (EventID = 4657 and ObjectValueName in (EditFlags, InterfaceFlags, DisableExtensionList, StrongCertificateBindingEnforcement, CertificateMappingMethods))"#, 11),
        ]
        for (q, n) in presets {
            do {
                let r = try engine.run(q)
                #expect(r.events.count == n, "\(q): \(r.events.count) events, expected \(n)")
            } catch {
                Issue.record("\(q): \(error)")
            }
        }

        #expect(try engine.run("LogonType = 3").events.count == 0)
        #expect(throws: DQLError.self) { try engine.run("Atributes contains SAN") }
    }

    @Test(.enabled(if: ProcessInfo.processInfo.environment["DAYBOOK_ADCS_CASE"] != nil))
    func writeCaseForUI() throws {
        let path = ProcessInfo.processInfo.environment["DAYBOOK_ADCS_CASE"]!
        let store = try makeCase(at: URL(fileURLWithPath: path))
        #expect(store.eventCount == samples.count)
    }

    @Test func runnerStoresBuiltinSource() throws {
        let store = try makeCase()
        defer { try? FileManager.default.removeItem(at: store.url) }
        let summary = try SigmaRunner.run(store: store, rules: BuiltinRules.ruleSet())
        #expect(summary.unsupported == 0 && summary.errors == 0 && summary.failedToParse == 0)
        #expect(summary.withHits == BuiltinRules.files.count)
        let meta = try store.detectionMeta()
        #expect(meta["sources"]?.contains("DayBook") == true)
    }
}
