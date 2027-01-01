import Foundation

public struct EvtxGUID: Hashable, Sendable {
    public let lo: UInt64
    public let hi: UInt64

    init(_ b: UnsafeRawBufferPointer, _ o: Int) {
        lo = b.u64u(o)
        hi = b.u64u(o + 8)
    }

    public var prefix: UInt32 { UInt32(truncatingIfNeeded: lo) }

    public var string: String {
        withUnsafeBytes(of: (lo, hi)) { ValueRender.guid(UnsafeRawBufferPointer($0), 0) }
    }
}

enum NodeKind: UInt8 {
    case element, text, substitution, charRef, entityRef, cdata, pi
}

struct TemplateNode {
    var kind: NodeKind
    var str: Int32 = -1
    var str2: Int32 = -1
    var end: Int32 = 0
    var attrStart: Int32 = 0
    var attrCount: Int32 = 0
    var sub: UInt16 = 0
    var optional = false
    var declaredType: UInt8 = 0
    var charRef: UInt16 = 0
}

struct TemplateAttribute {
    var name: Int32
    var partStart: Int32
    var partCount: Int32
}

public final class CompiledTemplate: @unchecked Sendable {
    let nodes: [TemplateNode]
    let attributes: [TemplateAttribute]
    let parts: [TemplateNode]
    let strings: [String]
    public let guid: EvtxGUID?

    public let substitutionCount: Int

    let declaredTypes: [UInt8]
    let fingerprint: Int

    init(nodes: [TemplateNode], attributes: [TemplateAttribute], parts: [TemplateNode],
         strings: [String], guid: EvtxGUID?) {
        self.nodes = nodes
        self.attributes = attributes
        self.parts = parts
        self.strings = strings
        self.guid = guid
        var types = [UInt8]()
        for n in nodes + parts where n.kind == .substitution {
            let i = Int(n.sub)
            if i >= types.count { types += Array(repeating: 0, count: i - types.count + 1) }
            types[i] = n.declaredType
        }
        declaredTypes = types
        substitutionCount = types.count

        var h = Hasher()
        h.combine(guid)
        for n in nodes { h.combine(n.kind); h.combine(n.str); h.combine(n.end); h.combine(n.sub); h.combine(n.attrCount) }
        for a in attributes { h.combine(a.name); h.combine(a.partCount) }
        for p in parts { h.combine(p.kind); h.combine(p.str); h.combine(p.sub) }
        for s in strings { h.combine(s) }
        fingerprint = h.finalize()
    }
}

final class NameTable {
    private var cache: [UInt32: String] = [:]
    let chunk: UnsafeRawBufferPointer
    var invalidText = false

    init(chunk: UnsafeRawBufferPointer) { self.chunk = chunk }

    func name(at offset: Int) throws -> (String, Int) {
        let count = Int(try chunk.u16(offset + 6))
        let size = 8 + count * 2 + 2
        guard offset >= 0, offset + size <= chunk.count, count < 2048 else {
            throw EvtxError.invalidName(offset: offset)
        }
        if let s = cache[UInt32(offset)] { return (s, size) }
        let s = UTF16Text.decode(chunk, offset + 8, count * 2, invalid: &invalidText)
        cache[UInt32(offset)] = s
        return (s, size)
    }

    func resolve(_ nameOffset: Int, pos: inout Int) throws -> String {
        let (s, size) = try name(at: nameOffset)
        if nameOffset == pos { pos += size }
        return s
    }
}

struct TemplateCompiler {
    let chunk: UnsafeRawBufferPointer
    let names: NameTable

    private var nodes: [TemplateNode] = []
    private var attributes: [TemplateAttribute] = []
    private var parts: [TemplateNode] = []
    private var strings: [String] = []
    private var stringIndex: [String: Int32] = [:]

    init(chunk: UnsafeRawBufferPointer, names: NameTable) {
        self.chunk = chunk
        self.names = names
    }

    static func compileDefinition(at offset: Int, chunk: UnsafeRawBufferPointer, names: NameTable) throws -> CompiledTemplate {
        guard offset >= 0, offset + 24 <= chunk.count else {
            throw EvtxError.invalidTemplate(offset: offset, reason: "header out of bounds")
        }
        let guid = EvtxGUID(chunk, offset + 4)
        let size = Int(chunk.u32u(offset + 20))
        let start = offset + 24
        guard size > 0, start + size <= chunk.count else {
            throw EvtxError.invalidTemplate(offset: offset, reason: "bad data size \(size)")
        }
        var c = TemplateCompiler(chunk: chunk, names: names)
        do {
            try c.compile(start, start + size, dependencyIds: true)
        } catch {

            c = TemplateCompiler(chunk: chunk, names: names)
            try c.compile(start, start + size, dependencyIds: false)
        }
        return c.finish(guid: guid)
    }

    static func compileFragment(_ start: Int, _ end: Int, chunk: UnsafeRawBufferPointer, names: NameTable) throws -> CompiledTemplate {
        var c = TemplateCompiler(chunk: chunk, names: names)
        do {
            try c.compile(start, end, dependencyIds: false)
        } catch {
            c = TemplateCompiler(chunk: chunk, names: names)
            try c.compile(start, end, dependencyIds: true)
        }
        return c.finish(guid: nil)
    }

    private mutating func intern(_ s: String) -> Int32 {
        if let i = stringIndex[s] { return i }
        let i = Int32(strings.count)
        strings.append(s)
        stringIndex[s] = i
        return i
    }

    private func finish(guid: EvtxGUID?) -> CompiledTemplate {
        CompiledTemplate(nodes: nodes, attributes: attributes, parts: parts, strings: strings, guid: guid)
    }

    private func text(_ offset: Int, _ chars: Int) throws -> String {
        try chunk.checkRange(offset, chars * 2)
        return UTF16Text.decode(chunk, offset, chars * 2, invalid: &names.invalidText)
    }

    private mutating func compile(_ start: Int, _ end: Int, dependencyIds: Bool) throws {
        var pos = start
        var open: [Int] = []
        loop: while pos < end {
            let tok = try chunk.u8(pos)
            switch tok & 0xBF {
            case 0x00:
                break loop
            case 0x0F:
                pos += 4
            case 0x01:
                pos = try openElement(pos, end: end, dependencyIds: dependencyIds, open: &open)
            case 0x04:
                pos += 1
                guard let idx = open.popLast() else { throw EvtxError.invalidToken(tok, offset: pos - 1) }
                nodes[idx].end = Int32(nodes.count)
            case 0x05, 0x07, 0x08, 0x09, 0x0A, 0x0D, 0x0E:
                var node = TemplateNode(kind: .text)
                pos = try valueToken(pos, into: &node)
                nodes.append(node)
            default:
                throw EvtxError.invalidToken(tok, offset: pos)
            }
        }
        while let idx = open.popLast() { nodes[idx].end = Int32(nodes.count) }
    }

    private mutating func openElement(_ p: Int, end: Int, dependencyIds: Bool, open: inout [Int]) throws -> Int {
        let tok = try chunk.u8(p)
        var pos = p + 1 + (dependencyIds ? 2 : 0) + 4
        let nameOffset = Int(try chunk.u32(pos))
        pos += 4
        guard nameOffset >= 128, nameOffset <= pos, nameOffset + 10 <= chunk.count else {
            throw EvtxError.invalidName(offset: nameOffset)
        }
        let name = try names.resolve(nameOffset, pos: &pos)
        if tok & 0x40 != 0 { pos += 4 }

        let idx = nodes.count
        nodes.append(TemplateNode(kind: .element, str: intern(name)))
        let attrStart = attributes.count
        while pos < end, try chunk.u8(pos) & 0xBF == 0x06 {
            pos = try attribute(pos, end: end)
        }
        nodes[idx].attrStart = Int32(attrStart)
        nodes[idx].attrCount = Int32(attributes.count - attrStart)

        let close = try chunk.u8(pos)
        switch close {
        case 0x02:
            open.append(idx)
        case 0x03:
            nodes[idx].end = Int32(nodes.count)
        default:
            throw EvtxError.invalidToken(close, offset: pos)
        }
        return pos + 1
    }

    private mutating func attribute(_ p: Int, end: Int) throws -> Int {
        var pos = p + 1
        let nameOffset = Int(try chunk.u32(pos))
        pos += 4
        let name = try names.resolve(nameOffset, pos: &pos)
        let partStart = parts.count
        while pos < end {
            let t = try chunk.u8(pos) & 0xBF
            guard t == 0x05 || t == 0x08 || t == 0x09 || t == 0x0D || t == 0x0E else { break }
            var part = TemplateNode(kind: .text)
            pos = try valueToken(pos, into: &part)
            parts.append(part)
        }
        attributes.append(TemplateAttribute(name: intern(name), partStart: Int32(partStart),
                                            partCount: Int32(parts.count - partStart)))
        return pos
    }

    private mutating func valueToken(_ p: Int, into node: inout TemplateNode) throws -> Int {
        let tok = try chunk.u8(p)
        switch tok & 0xBF {
        case 0x05:
            let count = Int(try chunk.u16(p + 2))
            node.kind = .text
            node.str = intern(try text(p + 4, count))
            return p + 4 + count * 2
        case 0x07:
            let count = Int(try chunk.u16(p + 1))
            node.kind = .cdata
            node.str = intern(try text(p + 3, count))
            return p + 3 + count * 2
        case 0x08:
            node.kind = .charRef
            node.charRef = try chunk.u16(p + 1)
            return p + 3
        case 0x09:
            var pos = p + 5
            let name = try names.resolve(Int(try chunk.u32(p + 1)), pos: &pos)
            node.kind = .entityRef
            node.str = intern(name)
            return pos
        case 0x0A:
            var pos = p + 5
            let target = try names.resolve(Int(try chunk.u32(p + 1)), pos: &pos)
            node.kind = .pi
            node.str = intern(target)
            if try chunk.u8(pos) == 0x0B {
                let count = Int(try chunk.u16(pos + 1))
                node.str2 = intern(try text(pos + 3, count))
                pos += 3 + count * 2
            }
            return pos
        case 0x0D, 0x0E:
            node.kind = .substitution
            node.sub = try chunk.u16(p + 1)
            node.declaredType = try chunk.u8(p + 3)
            node.optional = (tok & 0xBF) == 0x0E
            return p + 4
        default:
            throw EvtxError.invalidToken(tok, offset: p)
        }
    }
}
