import EvtxCore
import Foundation
import Testing
@testable import DaybookStore

private func folder(_ files: [(String, Int)]) throws -> URL {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent("empty-src-\(UUID().uuidString)")
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    for (name, size) in files {
        try Data(repeating: 0x41, count: size).write(to: dir.appendingPathComponent(name))
    }
    return dir
}

private func importError(_ dir: URL) -> String? {
    let caseURL = FileManager.default.temporaryDirectory.appendingPathComponent("empty-case-\(UUID().uuidString).daybook")
    defer { try? FileManager.default.removeItem(at: caseURL) }
    do {
        _ = try CaseImporter(sources: [dir], caseURL: caseURL).run(progress: { _ in })
        return nil
    } catch {
        return error.localizedDescription
    }
}

@Suite struct EmptySourceTests {
    @Test func emptyAndShortFilesHaveTheirOwnReason() throws {
        let dir = try folder([("Empty.evtx", 0), ("Short.evtx", 50), ("Text.evtx", 200)])
        defer { try? FileManager.default.removeItem(at: dir) }
        #expect(throws: EvtxError.empty) { try EvtxFile(url: dir.appendingPathComponent("Empty.evtx")) }
        #expect(throws: EvtxError.tooShort(size: 50)) { try EvtxFile(url: dir.appendingPathComponent("Short.evtx")) }
        #expect(throws: EvtxError.notEvtx) { try EvtxFile(url: dir.appendingPathComponent("Text.evtx")) }
    }

    @Test func allEmptyNamesTheLikelyCause() throws {
        let dir = try folder((1...7).map { ("Log\($0).evtx", 0) })
        defer { try? FileManager.default.removeItem(at: dir) }
        let message = try #require(importError(dir))
        #expect(message.contains("(7)"))
        #expect(message.contains("0 байт): 7"))
        #expect(message.contains("AES"))

        #expect(message.components(separatedBy: "empty file (0 bytes)").count - 1 == 5)
        #expect(message.contains("… и ещё 2"))
        #expect(!message.contains(dir.path))
    }

    @Test func mixedFailuresDoNotBlameExtraction() throws {
        let dir = try folder([("A.evtx", 0), ("B.evtx", 300)])
        defer { try? FileManager.default.removeItem(at: dir) }
        let message = try #require(importError(dir))
        #expect(message.contains("0 байт): 1"))
        #expect(!message.contains("AES"))
        #expect(message.contains("B.evtx: not an EVTX file"))
    }

    @Test func noEvtxAtAll() throws {
        let dir = try folder([("notes.txt", 10)])
        defer { try? FileManager.default.removeItem(at: dir) }
        let message = try #require(importError(dir))
        #expect(message.hasPrefix("В выбранных источниках не найдено ни одного файла EVTX"))
    }
}
