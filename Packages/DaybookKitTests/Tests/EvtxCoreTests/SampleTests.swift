import Foundation
import Testing
@testable import EvtxCore

enum Samples {
    static let reference: URL? = {
        guard let path = ProcessInfo.processInfo.environment["DAYBOOK_SAMPLES"],
              FileManager.default.fileExists(atPath: path) else { return nil }
        return URL(fileURLWithPath: path)
    }()

    struct Totals {
        var records = 0, parseErrors = 0, missing = 0, beyondNew = 0, beyondStale = 0
    }

    static func totals(_ files: [EvtxFile]) -> Totals {
        let jobs = files.indices.flatMap { f in (0..<files[f].physicalChunkCount).map { (f, $0) } }
        let summaries = parallelMap(files.count) { files[$0].summarizeChunks() }
        let per = parallelMap(jobs.count) { j -> Totals in
            let (fi, ci) = jobs[j]
            let chunk = EvtxChunk(file: files[fi], index: ci)
            var t = Totals()
            let recs = chunk.records()
            if !recs.isEmpty {
                let pos = files[fi].positionFlags(chunk: ci, summaries: summaries[fi])
                if pos.contains(.staleChunk) { t.beyondStale = 1 } else if pos.contains(.beyondHeader) { t.beyondNew = 1 }
            }
            for r in recs {
                let e = chunk.event(r)
                t.records += 1
                if e.flags.contains(.parseError) { t.parseErrors += 1 }
                if e.flags.contains(.missingTemplate) { t.missing += 1 }
            }
            return t
        }
        return per.reduce(into: Totals()) {
            $0.records += $1.records; $0.parseErrors += $1.parseErrors; $0.missing += $1.missing
            $0.beyondNew += $1.beyondNew; $0.beyondStale += $1.beyondStale
        }
    }

}

@Suite(.enabled(if: Samples.reference != nil, "DAYBOOK_SAMPLES not set"))
struct ReferenceSampleTests {

    @Test(arguments: [
        ("2-system-Security-dirty.evtx", 14_621),
        ("sample-with-irregular-bool-values.evtx", 3028),
        ("2-vss_7-System.evtx", 1160),
        ("Microsoft-Windows-HelloForBusiness%4Operational.evtx", 6),
        ("Microsoft-Windows-LanguagePackSetup%4Operational.evtx", 17),
        ("E_Windows_system32_winevt_logs_Microsoft-Windows-Shell-Core%4Operational.evtx", 1146),
        ("E_ShadowCopy6_windows_system32_winevt_logs_Microsoft-Windows-CAPI2%4Operational.evtx", 459),
        ("E_Windows_system32_winevt_logs_Microsoft-Windows-CAPI2%4Operational.evtx", 340),
        ("Archive-ForwardedEvents-test.evtx", 653),
        ("Application_no_crc32.evtx", 17),
        ("post-Security.evtx", 126),
    ])
    func recordCounts(file: String, expected: Int) throws {
        let f = try EvtxFile(url: Samples.reference!.appendingPathComponent(file))
        let t = Samples.totals([f])
        #expect(t.records == expected)
        #expect(t.parseErrors == 0)
    }

    @Test func recoversRecordsAfterCorruption() throws {
        let f = try EvtxFile(url: Samples.reference!.appendingPathComponent("sample_with_a_bad_chunk_magic.evtx"))
        var afterGap = 0, total = 0
        for ci in 0..<f.physicalChunkCount {
            for r in EvtxChunk(file: f, index: ci).records() {
                total += 1
                if r.flags.contains(.afterGap) { afterGap += 1 }
            }
        }
        #expect(total == 301)
        #expect(afterGap == 31)
    }

    @Test func forwardedEventsKeepRenderingInfo() throws {
        let f = try EvtxFile(url: Samples.reference!.appendingPathComponent("Archive-ForwardedEvents-test.evtx"))
        let c = EvtxChunk(file: f, index: 0)
        let e = c.event(try #require(c.records().first))
        #expect(e.fields.contains { $0.name == "RenderingInfo.Message" && !$0.value.isEmpty })
    }
}
