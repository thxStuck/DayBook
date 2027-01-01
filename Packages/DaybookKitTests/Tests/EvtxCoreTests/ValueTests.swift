import Foundation
import Testing
@testable import EvtxCore

@Suite struct FileTimeTests {
    @Test func epochs() {
        #expect(FileTime.format(0) == "1601-01-01T00:00:00.0000000Z")
        #expect(FileTime.format(FileTime.unixEpochTicks) == "1970-01-01T00:00:00.0000000Z")
        #expect(FileTime.format(FileTime.unixEpochTicks + 1) == "1970-01-01T00:00:00.0000001Z")
        #expect(FileTime.format(FileTime.unixEpochTicks - 1) == "1969-12-31T23:59:59.9999999Z")
    }

    @Test func matchesFoundation() {
        let iso = ISO8601DateFormatter()
        iso.timeZone = TimeZone(secondsFromGMT: 0)
        var rng = SystemRandomNumberGenerator()
        for _ in 0..<2000 {
            let secs = Int64.random(in: -5_000_000_000...5_000_000_000, using: &rng)
            let ours = FileTime.format(FileTime.fromUnixSeconds(secs), fractionDigits: 0)
            #expect(ours == iso.string(from: Date(timeIntervalSince1970: TimeInterval(secs))))
        }
    }

    @Test func offsets() {
        let ft = FileTime.fromUnixSeconds(1_744_281_660)
        #expect(FileTime.format(ft, offsetSeconds: 3 * 3600, fractionDigits: 0, separator: 32, zulu: false) == "2025-04-10 13:41:00")
        #expect(FileTime.format(ft, offsetSeconds: -5 * 3600, fractionDigits: 0, separator: 32, zulu: false) == "2025-04-10 05:41:00")
        #expect(FileTime.format(ft, offsetSeconds: 5 * 3600 + 45 * 60, fractionDigits: 3, separator: 32, zulu: false) == "2025-04-10 16:26:00.000")
    }

    @Test func civilRoundTrip() {
        for d in stride(from: Int64(-200_000), to: 200_000, by: 37) {
            let c = FileTime.civil(fromDays: d)
            #expect(FileTime.days(fromCivil: c.year, c.month, c.day) == d)
        }
    }

    @Test func parseISO() {
        let ft = FileTime.fromUnixSeconds(1_744_281_660) + 1_234_567
        #expect(EventExtractor.parseISO(FileTime.iso8601(ft)) == ft)
        #expect(EventExtractor.parseISO("2025-04-10T10:41:00Z") == FileTime.fromUnixSeconds(1_744_281_660))
    }
}

@Suite struct ValueRenderTests {
    func withBytes(_ bytes: [UInt8], _ body: (UnsafeRawBufferPointer) -> Void) {
        bytes.withUnsafeBytes(body)
    }

    @Test func sid() {

        var b: [UInt8] = [1, 4, 0, 0, 0, 0, 0, 5]
        for v: UInt32 in [21, 3_000_000_001, 1_234_567_890, 4_294_967_295] { withUnsafeBytes(of: v.littleEndian) { b += $0 } }
        b[1] = 5
        withUnsafeBytes(of: UInt32(500).littleEndian) { b += $0 }
        withBytes(b) { #expect(ValueRender.sid($0, 0, $0.count) == "S-1-5-21-3000000001-1234567890-4294967295-500") }
        withBytes([1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]) { #expect(ValueRender.sid($0, 0, 12) == "S-1-5-18") }
    }

    @Test func guid() {

        let b: [UInt8] = [0x3B, 0x85, 0xC1, 0xA0, 0x40, 0x5C, 0x15, 0x4B, 0x87, 0x66, 0x3C, 0xF1, 0xC5, 0x8F, 0x98, 0x5A]
        withBytes(b) { #expect(ValueRender.guid($0, 0) == "{A0C1853B-5C40-4B15-8766-3CF1C58F985A}") }
    }

    @Test func scalars() {
        var invalid = false
        withBytes([0x6d, 0, 0, 0xc0]) {
            #expect(ValueRender.scalar(ValueType.hexInt32, $0, 0, 4, invalidText: &invalid) == "0xc000006d")
            #expect(ValueRender.scalar(ValueType.int32, $0, 0, 4, invalidText: &invalid) == "-1073741715")
            #expect(ValueRender.scalar(ValueType.bool, $0, 0, 4, invalidText: &invalid) == "true")
        }
        withBytes([0, 0, 0, 0]) { #expect(ValueRender.scalar(ValueType.bool, $0, 0, 4, invalidText: &invalid) == "false") }
        withBytes(Array("A\u{0}b\u{0}\u{0}\u{0}".utf8)) {
            #expect(ValueRender.scalar(ValueType.string, $0, 0, 6, invalidText: &invalid) == "Ab")
        }

        let st: [UInt16] = [2025, 4, 4, 10, 10, 41, 5, 123]
        withBytes(st.flatMap { [UInt8($0 & 0xFF), UInt8($0 >> 8)] }) {
            #expect(ValueRender.systemTime($0, 0) == "2025-04-10T10:41:05.123Z")
        }
        #expect(invalid == false)
    }

    @Test func loneSurrogateFlagged() {
        var invalid = false
        withBytes([0x41, 0, 0x00, 0xD8, 0x42, 0]) { _ = UTF16Text.decode($0, 0, 6, invalid: &invalid) }
        #expect(invalid)
    }

    @Test func stringArray() {
        var invalid = false
        let b: [UInt8] = [0x61, 0, 0, 0, 0x62, 0, 0x63, 0, 0, 0]
        b.withUnsafeBytes { buf in
            let v = EvtxValue(type: 0x81, buf: buf, offset: 0, size: b.count)
            #expect(v.items(invalidText: &invalid) == ["a", "bc"])
        }
        let withEmpty: [UInt8] = [0x61, 0, 0, 0, 0, 0, 0x62, 0, 0, 0]
        withEmpty.withUnsafeBytes { buf in
            let v = EvtxValue(type: 0x81, buf: buf, offset: 0, size: withEmpty.count)
            #expect(v.items(invalidText: &invalid) == ["a", "", "b"])
        }
    }
}

@Test func carvedPrefixStopsAtRecordBoundary() throws {
    var bytes = [UInt8](repeating: 0, count: 48)
    bytes[0] = 0x0c
    bytes[10] = 2
    bytes[14] = 4
    bytes[16] = 8
    bytes[18] = 8
    bytes[20] = 8
    try bytes.withUnsafeBytes { buf in
        let ctx = ChunkContext(buf: buf, library: nil)
        #expect(throws: EvtxError.self) { try ctx.readInstance(at: 0, limit: 28) }
        let recovered = try ctx.readInstance(at: 0, limit: 28, salvage: true)
        #expect(recovered.truncated)
        #expect(recovered.substitutions.count == 1)
        #expect(recovered.end == 26)
        let full = try ctx.readInstance(at: 0, limit: 34)
        #expect(!full.truncated)
        #expect(full.substitutions.count == 2)
    }
}
