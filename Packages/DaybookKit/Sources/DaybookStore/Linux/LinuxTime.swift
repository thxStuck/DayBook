import EvtxCore
import Foundation

enum LinuxTime {
    static let monthNames: [String: Int] = ["jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6,
                                            "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12]

    static func ticks(year: Int, month: Int, day: Int, hour: Int, minute: Int, second: Int, fraction: Int64) -> Int64 {
        let days = FileTime.days(fromCivil: Int64(year), month, day)
        let secs = days * 86_400 + Int64(hour * 3600 + minute * 60 + second)
        return FileTime.fromUnixSeconds(secs) + fraction
    }

    static func iso(_ b: UnsafeBufferPointer<UInt8>, _ start: Int = 0, requireT: Bool = false) -> (wall: Int64, offset: Int?, end: Int)? {
        var i = start
        func num(_ n: Int) -> Int? {
            guard i + n <= b.count else { return nil }
            var v = 0
            for k in 0..<n {
                let c = b[i + k]
                guard c >= 48 && c <= 57 else { return nil }
                v = v * 10 + Int(c - 48)
            }
            i += n
            return v
        }
        func take(_ c: UInt8) -> Bool {
            guard i < b.count, b[i] == c else { return false }
            i += 1
            return true
        }
        guard let y = num(4), take(45), let mo = num(2), take(45), let d = num(2) else { return nil }
        guard i < b.count, b[i] == 84 || (b[i] == 32 && !requireT) else { return nil }
        i += 1
        guard let h = num(2), take(58), let mi = num(2), take(58), let s = num(2) else { return nil }
        guard (1...12).contains(mo), (1...31).contains(d), h < 24, mi < 60, s < 61 else { return nil }
        var frac: Int64 = 0
        if i < b.count, b[i] == 46 || b[i] == 44 {
            i += 1
            var digits = 0
            while i < b.count, b[i] >= 48, b[i] <= 57 {
                if digits < 7 { frac = frac * 10 + Int64(b[i] - 48) }
                digits += 1
                i += 1
            }
            guard digits > 0 else { return nil }
            if digits < 7 { for _ in digits..<7 { frac *= 10 } }
        }
        var offset: Int?
        if i < b.count {
            if b[i] == 90 {
                offset = 0
                i += 1
            } else if b[i] == 43 || b[i] == 45 {
                let sign = b[i] == 45 ? -1 : 1
                let save = i
                i += 1
                if let oh = num(2) {
                    _ = take(58)
                    if let om = num(2), oh < 24, om < 60 { offset = sign * (oh * 3600 + om * 60) } else { i = save }
                } else {
                    i = save
                }
            }
        }
        return (ticks(year: y, month: mo, day: d, hour: h, minute: mi, second: min(s, 59), fraction: frac), offset, i)
    }

    static func bsd(_ b: UnsafeBufferPointer<UInt8>, _ start: Int = 0)
        -> (month: Int, day: Int, hour: Int, minute: Int, second: Int, fraction: Int64, end: Int)? {
        var i = start
        guard i + 15 <= b.count else { return nil }
        let name = String(decoding: UnsafeBufferPointer(rebasing: b[i..<(i + 3)]), as: UTF8.self).lowercased()
        guard let month = monthNames[name], b[i + 3] == 32 else { return nil }
        i += 4
        if b[i] == 32 { i += 1 }
        var day = 0, digits = 0
        while i < b.count, b[i] >= 48, b[i] <= 57, digits < 2 { day = day * 10 + Int(b[i] - 48); i += 1; digits += 1 }
        guard digits > 0, (1...31).contains(day), i < b.count, b[i] == 32 else { return nil }
        i += 1
        func two() -> Int? {
            guard i + 2 <= b.count, b[i] >= 48, b[i] <= 57, b[i + 1] >= 48, b[i + 1] <= 57 else { return nil }
            defer { i += 2 }
            return Int(b[i] - 48) * 10 + Int(b[i + 1] - 48)
        }
        guard let h = two(), i < b.count, b[i] == 58 else { return nil }
        i += 1
        guard let m = two(), i < b.count, b[i] == 58 else { return nil }
        i += 1
        guard let s = two(), h < 24, m < 60, s < 61 else { return nil }
        var frac: Int64 = 0
        if i < b.count, b[i] == 46 {
            i += 1
            var n = 0
            while i < b.count, b[i] >= 48, b[i] <= 57 {
                if n < 7 { frac = frac * 10 + Int64(b[i] - 48) }
                n += 1
                i += 1
            }
            if n < 7 { for _ in n..<7 { frac *= 10 } }
        }
        return (month, day, h, m, min(s, 59), frac, i)
    }
}

final class ZoneConverter {
    let zone: TimeZone
    private var cache: [Int64: Int] = [:]

    init(zone: TimeZone) { self.zone = zone }

    func offset(wall: Int64) -> Int {
        let hour = (wall - FileTime.unixEpochTicks) / (3600 * FileTime.ticksPerSecond)
        if let o = cache[hour] { return o }
        let localSeconds = Double(hour * 3600)
        let guess = Date(timeIntervalSince1970: localSeconds - Double(zone.secondsFromGMT(for: Date(timeIntervalSince1970: localSeconds))))
        let o = zone.secondsFromGMT(for: guess)
        cache[hour] = o
        return o
    }

    func utc(wall: Int64) -> Int64 { wall - Int64(offset(wall: wall)) * FileTime.ticksPerSecond }
}

enum YearInference {
    static func lastYear(month: Int, day: Int, reference: Date, zone: TimeZone) -> Int {
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = zone
        let ref = cal.dateComponents([.year, .month, .day], from: reference)
        let year = ref.year ?? 1970
        return (month, day) > (ref.month ?? 12, ref.day ?? 31) ? year - 1 : year
    }
}

enum StampScanner {

    static func scan(_ b: UnsafeBufferPointer<UInt8>, _ start: Int = 0) -> (stamp: SyslogLine.Stamp, end: Int)? {
        var i = start
        var bracket = false
        if i < b.count, b[i] == 91 { bracket = true; i += 1 }
        func close(_ end: Int) -> Int? {
            guard bracket else { return end }
            var e = end
            while e < b.count, b[e] == 32 { e += 1 }
            guard e < b.count, b[e] == 93 else { return nil }
            return e + 1
        }
        if let t = LinuxTime.iso(b, i), let e = close(t.end) { return (.iso(wall: t.wall, offset: t.offset), e) }
        if let t = slashDate(b, i), let e = close(t.end) { return (.iso(wall: t.wall, offset: t.offset), e) }
        if let t = monthNameDate(b, i), let e = close(t.end) { return (.iso(wall: t.wall, offset: t.offset), e) }
        if let t = dayNameDate(b, i), let e = close(t.end) { return (.iso(wall: t.wall, offset: nil), e) }
        if let t = shortDate(b, i), let e = close(t.end) { return (.iso(wall: t.wall, offset: nil), e) }
        if let t = LinuxTime.bsd(b, i), let e = close(t.end) {
            return (.bsd(month: t.month, day: t.day, hour: t.hour, minute: t.minute, second: t.second, fraction: t.fraction), e)
        }
        if !bracket, let t = epoch(b, i) { return (.iso(wall: t.ticks, offset: 0), t.end) }
        return nil
    }

    private static func digits(_ b: UnsafeBufferPointer<UInt8>, _ i: inout Int, _ n: Int) -> Int? {
        guard i + n <= b.count else { return nil }
        var v = 0
        for k in 0..<n {
            let c = b[i + k]
            guard c >= 48, c <= 57 else { return nil }
            v = v * 10 + Int(c - 48)
        }
        i += n
        return v
    }

    private static func time(_ b: UnsafeBufferPointer<UInt8>, _ i: inout Int) -> (h: Int, m: Int, s: Int, frac: Int64)? {
        guard let h = digits(b, &i, 2), i < b.count, b[i] == 58 else { return nil }
        i += 1
        guard let m = digits(b, &i, 2), i < b.count, b[i] == 58 else { return nil }
        i += 1
        guard let s = digits(b, &i, 2), h < 24, m < 60, s < 61 else { return nil }
        var frac: Int64 = 0
        if i + 1 < b.count, b[i] == 46 || b[i] == 44, b[i + 1] >= 48, b[i + 1] <= 57 {
            i += 1
            var n = 0
            while i < b.count, b[i] >= 48, b[i] <= 57 {
                if n < 7 { frac = frac * 10 + Int64(b[i] - 48) }
                n += 1
                i += 1
            }
            if n < 7 { for _ in n..<7 { frac *= 10 } }
        }
        return (h, m, min(s, 59), frac)
    }

    private static func zone(_ b: UnsafeBufferPointer<UInt8>, _ i: inout Int) -> Int? {
        var j = i
        if j < b.count, b[j] == 32 { j += 1 }
        guard j < b.count else { return nil }
        if b[j] == 43 || b[j] == 45 {
            let sign = b[j] == 45 ? -1 : 1
            j += 1
            guard let hh = digits(b, &j, 2) else { return nil }
            if j < b.count, b[j] == 58 { j += 1 }
            guard let mm = digits(b, &j, 2), hh < 24, mm < 60 else { return nil }
            i = j
            return sign * (hh * 3600 + mm * 60)
        }
        if j + 3 <= b.count, (b[j] == 85 && b[j + 1] == 84 && b[j + 2] == 67) || (b[j] == 71 && b[j + 1] == 77 && b[j + 2] == 84) {
            if j + 3 == b.count || !(b[j + 3] >= 65 && b[j + 3] <= 122) { i = j + 3; return 0 }
        }
        return nil
    }

    private static func month(_ b: UnsafeBufferPointer<UInt8>, _ i: inout Int) -> Int? {
        guard i + 3 <= b.count else { return nil }
        let name = String(decoding: UnsafeBufferPointer(rebasing: b[i..<(i + 3)]), as: UTF8.self).lowercased()
        guard let m = LinuxTime.monthNames[name] else { return nil }
        i += 3
        return m
    }

    private static func slashDate(_ b: UnsafeBufferPointer<UInt8>, _ start: Int) -> (wall: Int64, offset: Int?, end: Int)? {
        var i = start
        guard let y = digits(b, &i, 4), i < b.count, b[i] == 47 else { return nil }
        i += 1
        guard let mo = digits(b, &i, 2), i < b.count, b[i] == 47 else { return nil }
        i += 1
        guard let d = digits(b, &i, 2), i < b.count, b[i] == 32 || b[i] == 84 else { return nil }
        i += 1
        guard let t = time(b, &i), (1...12).contains(mo), (1...31).contains(d) else { return nil }
        let off = zone(b, &i)
        return (LinuxTime.ticks(year: y, month: mo, day: d, hour: t.h, minute: t.m, second: t.s, fraction: t.frac), off, i)
    }

    private static func monthNameDate(_ b: UnsafeBufferPointer<UInt8>, _ start: Int) -> (wall: Int64, offset: Int?, end: Int)? {
        var i = start
        guard let d = digits(b, &i, 2), i < b.count, b[i] == 47 || b[i] == 45 else { return nil }
        let sep = b[i]
        i += 1
        guard let mo = month(b, &i), i < b.count, b[i] == sep else { return nil }
        i += 1
        guard let y = digits(b, &i, 4), i < b.count, b[i] == 58 || b[i] == 32 else { return nil }
        i += 1
        guard let t = time(b, &i), (1...31).contains(d) else { return nil }
        let off = zone(b, &i)
        return (LinuxTime.ticks(year: y, month: mo, day: d, hour: t.h, minute: t.m, second: t.s, fraction: t.frac), off, i)
    }

    private static func dayNameDate(_ b: UnsafeBufferPointer<UInt8>, _ start: Int) -> (wall: Int64, end: Int)? {
        var i = start
        guard i + 4 <= b.count, b[i + 3] == 32 else { return nil }
        let dow = String(decoding: UnsafeBufferPointer(rebasing: b[i..<(i + 3)]), as: UTF8.self).lowercased()
        guard ["mon", "tue", "wed", "thu", "fri", "sat", "sun"].contains(dow) else { return nil }
        i += 4
        guard let mo = month(b, &i), i < b.count, b[i] == 32 else { return nil }
        i += 1
        if i < b.count, b[i] == 32 { i += 1 }
        var d = 0, n = 0
        while i < b.count, b[i] >= 48, b[i] <= 57, n < 2 { d = d * 10 + Int(b[i] - 48); i += 1; n += 1 }
        guard n > 0, i < b.count, b[i] == 32 else { return nil }
        i += 1
        guard let t = time(b, &i), i < b.count, b[i] == 32 else { return nil }
        i += 1
        guard let y = digits(b, &i, 4), (1...31).contains(d) else { return nil }
        return (LinuxTime.ticks(year: y, month: mo, day: d, hour: t.h, minute: t.m, second: t.s, fraction: t.frac), i)
    }

    private static func shortDate(_ b: UnsafeBufferPointer<UInt8>, _ start: Int) -> (wall: Int64, end: Int)? {
        var i = start
        guard let yy = digits(b, &i, 2), let mo = digits(b, &i, 2), let d = digits(b, &i, 2), i < b.count, b[i] == 32 else { return nil }
        i += 1
        if i < b.count, b[i] == 32 { i += 1 }
        guard let t = time(b, &i), (1...12).contains(mo), (1...31).contains(d) else { return nil }
        return (LinuxTime.ticks(year: 2000 + yy, month: mo, day: d, hour: t.h, minute: t.m, second: t.s, fraction: t.frac), i)
    }

    private static func epoch(_ b: UnsafeBufferPointer<UInt8>, _ start: Int) -> (ticks: Int64, end: Int)? {
        var i = start
        guard let s = digits(b, &i, 10), (978_307_200...4_102_444_800).contains(s) else { return nil }
        var frac: Int64 = 0
        if i + 1 < b.count, b[i] == 46 {
            i += 1
            var n = 0
            while i < b.count, b[i] >= 48, b[i] <= 57 { if n < 7 { frac = frac * 10 + Int64(b[i] - 48) }; n += 1; i += 1 }
            if n < 7 { for _ in n..<7 { frac *= 10 } }
        }
        guard i < b.count, b[i] == 32 || b[i] == 9 else { return nil }
        return (FileTime.fromUnixSeconds(Int64(s)) + frac, i)
    }
}
