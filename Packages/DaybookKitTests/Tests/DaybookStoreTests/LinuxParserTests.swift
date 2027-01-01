import EvtxCore
import Foundation
import Testing
@testable import DaybookStore

private func ticks(_ y: Int, _ mo: Int, _ d: Int, _ h: Int, _ mi: Int, _ s: Int, frac: Int64 = 0) -> Int64 {
    LinuxTime.ticks(year: y, month: mo, day: d, hour: h, minute: mi, second: s, fraction: frac)
}

private func scan(_ s: String) -> SyslogLine.Stamp? {
    var c = s
    return c.withUTF8 { StampScanner.scan($0, 0)?.stamp }
}

private func wall(_ st: SyslogLine.Stamp?) -> (Int64, Int?)? {
    if case let .iso(w, o)? = st { return (w, o) }
    return nil
}

private func plan(_ path: String, channel: String, zone: String? = "Etc/UTC", reference: Date = Date()) -> LinuxSourcePlan {
    LinuxSourcePlan(url: URL(fileURLWithPath: "/dev/null"), originalPath: path, collection: 0, host: "labhost", channel: channel,
                    kind: .text, size: 0, reference: reference, referenceFromBodyfile: true,
                    zone: zone.flatMap(TimeZone.init(identifier:)), zoneName: zone ?? "UTC")
}

private func records(_ text: String, _ p: LinuxSourcePlan) -> [CaseRecord] {
    let data = Data(text.utf8)
    guard let planned = LinuxText.plan(p, data: data, src: 0) else { return [] }
    return planned.jobs.flatMap { LinuxText.records(p, data: data, job: $0) }
}

private func field(_ r: CaseRecord, _ name: String) -> String? { r.fields.first { $0.name == name }?.value }

@Suite struct LinuxTimeTests {
    @Test func isoWithOffset() {
        let w = wall(scan("2001-09-27T01:31:03.541699+03:00 host x: y"))
        #expect(w?.0 == ticks(2001, 9, 27, 1, 31, 3, frac: 5_416_990))
        #expect(w?.1 == 10_800)
    }

    @Test func otherLayouts() {
        #expect(wall(scan("[01/Oct/2001:00:02:15 +0300] x"))! == (ticks(2001, 10, 1, 0, 2, 15), 10_800))
        #expect(wall(scan("[27-Sep-2001 01:32:40] NOTICE"))! == (ticks(2001, 9, 27, 1, 32, 40), nil))
        #expect(wall(scan("2001/10/01 01:21:10 [error]"))! == (ticks(2001, 10, 1, 1, 21, 10), nil))
        #expect(wall(scan("[Wed Oct 01 00:02:15.123456 2001] [core:error]"))! == (ticks(2001, 10, 1, 0, 2, 15, frac: 1_234_560), nil))
        #expect(wall(scan("010926 22:45:37\t 4 Connect"))! == (ticks(2001, 9, 26, 22, 45, 37), nil))
        #expect(wall(scan("1000000000.761 5 x"))! == (FileTime.fromUnixSeconds(1_000_000_000) + 7_610_000, 0))
        #expect(wall(scan("2001-10-01 06:00:26,844 INFO x"))! == (ticks(2001, 10, 1, 6, 0, 26, frac: 8_440_000), nil))
        #expect(scan("hello 2001") == nil)
        #expect(scan("12345") == nil)
    }

    @Test func zoneConversionFollowsDST() {
        let berlin = ZoneConverter(zone: TimeZone(identifier: "Europe/Berlin")!)
        #expect(berlin.utc(wall: ticks(2001, 1, 15, 12, 0, 0)) == ticks(2001, 1, 15, 11, 0, 0))
        #expect(berlin.utc(wall: ticks(2001, 7, 15, 12, 0, 0)) == ticks(2001, 7, 15, 10, 0, 0))
    }
}

@Suite struct SyslogParsingTests {
    @Test func rfc3339Line() {
        let s = Syslog.parse("2001-09-27T01:31:04.851018+03:00 labhost sudo[1217]: alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id")
        #expect(s?.host == "labhost")
        #expect(s?.program == "sudo")
        #expect(s?.pid == 1217)
        #expect(s?.message.hasPrefix("alice : TTY") == true)
    }

    @Test func bsdLineWithPriority() {
        let s = Syslog.parse("<38>Sep  7 01:31:03 labhost sshd[99]: Accepted password for bob from 192.0.2.5 port 50000 ssh2")
        #expect(s?.priority == 38)
        if case let .bsd(month, day, hour, _, _, _)? = s?.stamp { #expect(month == 9 && day == 7 && hour == 1) } else { Issue.record("no bsd stamp") }
    }

    @Test func notSyslog() {
        #expect(Syslog.parse("2001-09-30T21:03:43Z [INFO] document.access rid=1") == nil)
        #expect(Syslog.detect(LogLines.split(Data("2001-09-27 01:30:48 startup archives unpack\n2001-09-27 01:30:49 install a:amd64 <none> 1\n".utf8))) == nil)
    }

    @Test func yearInferenceAcrossNewYear() {

        let p = plan("/var/log/auth.log", channel: "auth.log", zone: "UTC",
                     reference: ISO8601DateFormatter().date(from: "2001-01-02T00:00:00Z")!)
        let text = "Dec 31 23:59:58 labhost cron[1]: (root) CMD (true)\nJan  1 00:00:01 labhost cron[2]: (root) CMD (date)\n"
        let r = records(text, p)
        #expect(r.count == 2)
        #expect(r[0].timestamp == ticks(2000, 12, 31, 23, 59, 58))
        #expect(r[1].timestamp == ticks(2001, 1, 1, 0, 0, 1))
        #expect(r[0].flags.contains(.yearInferred) && r[0].flags.contains(.zoneAssumed))
        #expect(field(r[1], "Action") == "cron_command" && field(r[1], "CommandLine") == "date")
    }

    @Test func sshdFields() {
        var f = LinuxFields(host: "labhost")
        _ = SshdMessages.extract("Failed password for invalid user admin from 203.0.113.9 port 4242 ssh2", into: &f)
        #expect(f.list.first { $0.name == "Action" }?.value == "auth_failure")
        #expect(f.list.first { $0.name == "TargetUserName" }?.value == "admin")
        #expect(f.list.first { $0.name == "UserStatus" }?.value == "invalid")
        #expect(f.list.first { $0.name == "IpAddress" }?.value == "203.0.113.9")
        #expect(f.list.first { $0.name == "IpPort" }?.value == "4242")
        var g = LinuxFields(host: "labhost")
        _ = SshdMessages.extract("Accepted publickey for alice from 198.51.100.7 port 51515 ssh2: ED25519 SHA256:abc", into: &g)
        #expect(g.list.first { $0.name == "KeyFingerprint" }?.value == "SHA256:abc")
        #expect(g.list.first { $0.name == "AuthMethod" }?.value == "publickey")
    }
}

@Suite struct AuditParsingTests {
    let lines = """
    type=SYSCALL msg=audit(1000000000.761:101): arch=c000003e syscall=59 success=yes exit=0 a0=abcd12 a1=abcd13 a2=0 a3=0 items=2 ppid=10 pid=11 auid=1000 uid=0 comm="awk" exe="/usr/bin/gawk" key="exec"\u{1D}ARCH=x86_64 SYSCALL=execve AUID="alice" UID="root"
    type=EXECVE msg=audit(1000000000.761:101): argc=3 a0="awk" a1=2D762078 a2_len=4 a2[0]=6869 a2[1]="!!"
    type=PROCTITLE msg=audit(1000000000.761:101): proctitle=61776B002D76
    type=USER_LOGIN msg=audit(1000000006.413:102): pid=222 uid=0 auid=4294967295 ses=4294967295 msg='op=login acct=28696E76616C6964207573657229 exe="/usr/sbin/sshd" hostname=? addr=203.0.113.5 terminal=sshd res=failed'\u{1D}UID="root" AUID="unset"

    """

    @Test func eventsAreGroupedAndDecoded() {
        let r = records(lines, plan("/var/log/audit/audit.log", channel: "audit/audit.log"))
        #expect(r.count == 2)
        let exec = r[0]
        #expect(exec.timestamp == FileTime.fromUnixSeconds(1_000_000_000) + 7_610_000)
        #expect(exec.eventId == 1300)
        #expect(exec.provider == "awk")
        #expect(field(exec, "Action") == "process_exec")
        #expect(field(exec, "CommandLine") == "awk '-v x' 'hi!!'")
        #expect(field(exec, "a1") == "-v x")
        #expect(field(exec, "a2") == "hi!!")
        #expect(field(exec, "syscall_a0") == "abcd12")
        #expect(field(exec, "proctitle") == "awk -v")
        #expect(field(exec, "SubjectUserName") == "alice")
        #expect(field(exec, "AuidName") == "alice")
        #expect(exec.fields.filter { $0.name == "Type" }.map(\.value) == ["SYSCALL", "EXECVE", "PROCTITLE"])
        let login = r[1]
        #expect(field(login, "Action") == "login_failed")
        #expect(field(login, "acct") == "(invalid user)")
        #expect(field(login, "TargetUserName") == nil)
        #expect(field(login, "IpAddress") == "203.0.113.5")
        #expect(field(login, "res") == "failed")
    }
}

@Suite struct OtherFormatTests {
    @Test func accessLog() {
        let p = plan("/var/log/nginx/access.log", channel: "nginx/access.log")
        let r = records(#"203.0.113.1 - bob [01/Oct/2001:00:04:08 +0000] "POST /a/b.php?x=1 HTTP/1.1" 200 455 "-" "curl/7.88.1" rt=0.061 urt="0.061""# + "\n", p)
        #expect(r.count == 1)
        #expect(r[0].timestamp == ticks(2001, 10, 1, 0, 4, 8))
        #expect(field(r[0], "HttpMethod") == "POST" && field(r[0], "Uri") == "/a/b.php?x=1" && field(r[0], "HttpStatus") == "200")
        #expect(field(r[0], "IpAddress") == "203.0.113.1" && field(r[0], "RemoteUser") == "bob" && field(r[0], "UserAgent") == "curl/7.88.1")
        #expect(field(r[0], "rt") == "0.061" && field(r[0], "urt") == "0.061")
        #expect(r[0].provider == "nginx")
    }

    @Test func genericTextWithContinuation() {
        let p = plan("/var/log/nginx/error.log", channel: "nginx/error.log", zone: "UTC")
        let text = """
        2001/10/01 05:54:17 [error] 429#429: *791 FastCGI sent in stderr: "PHP message: boom
        Stack trace:
        #0 {main}" while reading response header from upstream, client: 192.0.2.4, server: _, request: "GET /x HTTP/1.1", host: "site"
        2001/10/01 05:55:00 [notice] 429#429: signal process started

        """
        let r = records(text, p)
        #expect(r.count == 2)
        #expect(r[0].level == 2 && field(r[0], "Severity") == "error" && r[0].processId == 429)
        #expect(field(r[0], "ConnectionId") == "791")
        #expect(field(r[0], "Message")?.contains("Stack trace:\n#0 {main}") == true)
        #expect(field(r[0], "IpAddress") == "192.0.2.4" && field(r[0], "Host") == "site")
        #expect(r[0].flags.contains(.zoneAssumed))
        #expect(r[1].level == 4)
    }

    @Test func jsonLines() {
        let p = plan("/var/log/app/app.jsonl", channel: "app/app.jsonl")
        let r = records(#"{"ts":"2001-09-30T21:03:43Z","level":"WARN","event":"login","user":"e.x","ip":"192.0.2.7","meta":{"a":1}}"# + "\n", p)
        #expect(r.count == 1)
        #expect(r[0].timestamp == ticks(2001, 9, 30, 21, 3, 43))
        #expect(r[0].level == 3)
        #expect(field(r[0], "Message") == "login")
        #expect(field(r[0], "UserName") == "e.x")
        #expect(field(r[0], "meta.a") == "1")
        #expect(field(r[0], "IpAddress") == "192.0.2.7")
    }

    @Test func bashHistoryWithAndWithoutTimes() {
        let timed = plan("/home/alice/.bash_history", channel: "bash_history")
        let r = records("ls\n#1000000000\nid\n#1000000100\ncat <<EOF\nx\n", timed)
        #expect(r.map { field($0, "CommandLine") } == ["ls", "id", "cat <<EOF\nx"])
        #expect(r[0].flags.contains(.timeCarried) && r[0].timestamp == FileTime.fromUnixSeconds(1_000_000_000))
        #expect(r[2].timestamp == FileTime.fromUnixSeconds(1_000_000_100))
        #expect(field(r[1], "SubjectUserName") == "alice")
        let ref = Date(timeIntervalSince1970: 1_000_500_000)
        let plain = records("whoami\nuname -a\n", plan("/root/.bash_history", channel: "bash_history", reference: ref))
        #expect(plain.allSatisfy { $0.flags.contains(.timeFromFile) && $0.timestamp == FileTime.fromUnixSeconds(1_000_500_000) })
        #expect(field(plain[0], "SubjectUserName") == "root")
    }

    @Test func utmpRecord() {
        var rec = [UInt8](repeating: 0, count: UtmpRecord.size)
        func put<T>(_ v: T, _ at: Int) { withUnsafeBytes(of: v) { for (i, b) in $0.enumerated() { rec[at + i] = b } } }
        func text(_ s: String, _ at: Int) { for (i, b) in s.utf8.enumerated() { rec[at + i] = b } }
        put(Int16(7).littleEndian, 0)
        put(Int32(524).littleEndian, 4)
        text("pts/0", 8)
        text("alice", 44)
        text("192.0.2.9", 76)
        put(Int32(1_000_000_000).littleEndian, 340)
        put(Int32(250_000).littleEndian, 344)
        rec[348] = 192; rec[349] = 0; rec[350] = 2; rec[351] = 9
        let parsed = UtmpRecord.parse(Data(rec))
        #expect(parsed.records.count == 1 && parsed.bad.isEmpty && parsed.trailing == 0)
        let r = parsed.records[0]
        #expect(r.typeName == "USER_PROCESS" && r.user == "alice" && r.line == "pts/0" && r.address == "192.0.2.9")
        #expect(r.timestamp == FileTime.fromUnixSeconds(1_000_000_000) + 2_500_000)
        let f = r.fields(host: "labhost", failed: false)
        #expect(f.first { $0.name == "Action" }?.value == "login")
        #expect(f.first { $0.name == "TargetDomainName" }?.value == "labhost")
    }

    @Test func safeFieldNames() {
        #expect(TextFormats.safeName("host") == "Host")
        #expect(TextFormats.safeName("id") == "Id")
        #expect(TextFormats.safeName("time") == "TimeRaw")
        #expect(TextFormats.safeName("user") == "UserName")
        #expect(TextFormats.safeName("rid") == "rid")
    }
}

@Suite struct UacImportTests {

    @Test func importsSyntheticCollection() throws {
        let fm = FileManager.default
        let dir = fm.temporaryDirectory.appendingPathComponent("uac-test-\(UUID().uuidString)")
        defer { try? fm.removeItem(at: dir) }
        let root = dir.appendingPathComponent("[root]")
        try fm.createDirectory(at: root.appendingPathComponent("var/log"), withIntermediateDirectories: true)
        try fm.createDirectory(at: root.appendingPathComponent("home/alice"), withIntermediateDirectories: true)
        try """
        2001-10-01 12:00:00 +0000 INF Unix-like Artifacts Collector 3.4.0
        2001-10-01 12:00:00 +0000 INF Hostname: labhost
        2001-10-01 12:00:00 +0000 INF Time zone: Etc/UTC
        2001-10-01 12:00:01 +0000 INF Artifacts collection completed in 1 seconds

        """.write(to: dir.appendingPathComponent("uac.log"), atomically: true, encoding: .utf8)
        try """
        2001-09-27T01:00:00.000000+03:00 labhost sshd[5]: Invalid user test from 203.0.113.8 port 1
        2001-09-27T01:00:01.000000+03:00 labhost sshd[5]: Accepted password for alice from 203.0.113.8 port 2 ssh2

        """.write(to: root.appendingPathComponent("var/log/auth.log"), atomically: true, encoding: .utf8)
        try "#1000000000\nwhoami\n".write(to: root.appendingPathComponent("home/alice/.bash_history"), atomically: true, encoding: .utf8)
        try Data([0x00, 0x01, 0x02]).write(to: root.appendingPathComponent("var/log/blob.bin"))
        let caseURL = dir.appendingPathComponent("t.daybook")
        let summary = try UacImporter(sources: [dir], caseURL: caseURL).run(progress: { _ in })
        #expect(summary.events == 3)
        let store = try CaseStore(url: caseURL)
        #expect(store.platform == .linux)
        let auth = try #require(store.sources.first { $0.name == "auth.log" })
        #expect(auth.format == "syslog" && auth.records == 2 && auth.parsed == 2 && auth.host == "labhost")
        let blob = try #require(store.sources.first { $0.name == "blob.bin" })
        #expect(blob.records == 0 && blob.format == "binary" && blob.note != nil)
        let engine = DQLEngine(store: store) { _ in nil }
        #expect(try engine.run("Action = auth_success").events.count == 1)
        #expect(try engine.run("anyuser = \"labhost\\alice\"").events.count == 2)
        #expect(try engine.run("flag = timeCarried").events.count == 0)
        let invalid = try engine.run("Action = invalid_user").events
        let d = try #require(try store.detail(invalid.id(at: 0)))
        #expect(d.sourceState == .loaded && d.text?.contains("Invalid user test") == true)
        let history = try engine.run("Action = shell_command").events
        let h = try #require(try store.detail(history.id(at: 0)))
        #expect(h.text == "#1000000000\nwhoami")
    }
}
