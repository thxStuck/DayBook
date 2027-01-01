import Darwin
import Foundation

public enum LocalBridge {
    static func directory() throws -> String {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("db-agent").path
        var info = stat()
        if mkdir(dir, 0o700) != 0 && errno != EEXIST { throw AgentError("Cannot create agent directory") }
        guard lstat(dir, &info) == 0, info.st_uid == geteuid(), info.st_mode & S_IFMT == S_IFDIR,
            info.st_mode & 0o077 == 0
        else { throw AgentError("Expected private agent directory (0700)") }
        return dir
    }
    static func endpoint(_ path: String, _ call: (UnsafePointer<sockaddr>, socklen_t) -> Int32) throws -> Int32 {
        var a = sockaddr_un()
        a.sun_family = sa_family_t(AF_UNIX)
        let bytes = path.utf8CString
        guard bytes.count <= MemoryLayout.size(ofValue: a.sun_path) else { throw AgentError("Socket path too long") }
        withUnsafeMutableBytes(of: &a.sun_path) { $0.copyBytes(from: bytes.map { UInt8(bitPattern: $0) }) }
        a.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        return withUnsafePointer(to: &a) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { call($0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
    }
    static func configure(_ fd: Int32, seconds: Int) throws {
        var uid: uid_t = 0
        var gid: gid_t = 0
        var yes: Int32 = 1
        guard getpeereid(fd, &uid, &gid) == 0, uid == geteuid() else { throw AgentError("Unexpected peer") }
        var timeout = timeval(tv_sec: seconds, tv_usec: 0)
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, socklen_t(MemoryLayout<Int32>.size))
        for key in [SO_RCVTIMEO, SO_SNDTIMEO] {
            _ = setsockopt(fd, SOL_SOCKET, key, &timeout, socklen_t(MemoryLayout<timeval>.size))
        }
    }
    static func send(_ data: Data, to fd: Int32) throws {
        try data.withUnsafeBytes { b in
            var n = 0
            while n < b.count {
                let w = Darwin.write(fd, b.baseAddress!.advanced(by: n), b.count - n)
                if w < 0 && errno == EINTR { continue }
                guard w > 0 else { throw AgentError("Connection closed") }
                n += w
            }
        }
        shutdown(fd, SHUT_WR)
    }
    static func receive(_ fd: Int32, max: Int) throws -> Data {
        var data = Data()
        var buf = [UInt8](repeating: 0, count: 8192)
        while true {
            let n = Darwin.read(fd, &buf, buf.count)
            if n < 0 && errno == EINTR { continue }
            if n == 0 && !data.isEmpty { return data }
            guard n > 0, data.count + n <= max else { throw AgentError("Empty, timed out or oversized message") }
            data.append(buf, count: n)
        }
    }
    public static func call(_ args: [String]) throws -> Data {
        let path = try directory() + "/live"
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw AgentError("Cannot create socket") }
        defer { close(fd) }
        guard try endpoint(path, { connect(fd, $0, $1) }) == 0 else {
            throw AgentError("Open a case and enable AI Agents in DayBook, or supply --case PATH")
        }
        try configure(fd, seconds: 300)
        try send(JSONEncoder().encode(args), to: fd)
        return try receive(fd, max: 8 << 20)
    }
}

@MainActor public final class AgentListener {
    private let source: DispatchSourceRead
    private let path: String
    private let lockFD: Int32
    private var stopped = false
    public init(handle: @escaping @Sendable ([String]) async -> Data) throws {
        let dir = try LocalBridge.directory()
        let path = dir + "/live"
        let lockFD = open(dir + "/lock", O_RDWR | O_CREAT | O_NOFOLLOW, 0o600)
        guard lockFD >= 0 else { throw AgentError("Cannot lock agent directory") }
        guard flock(lockFD, LOCK_EX | LOCK_NB) == 0 else {
            close(lockFD)
            throw AgentError("Another DayBook is sharing a case")
        }
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        do {
            unlink(path)
            guard fd >= 0, try LocalBridge.endpoint(path, { Darwin.bind(fd, $0, $1) }) == 0,
                chmod(path, 0o600) == 0, listen(fd, 8) == 0, fcntl(fd, F_SETFL, O_NONBLOCK) == 0
            else { throw AgentError("Cannot open DayBook socket") }
        } catch {
            close(fd)
            close(lockFD)
            throw error
        }
        self.path = path
        self.lockFD = lockFD
        let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: .global(qos: .utility))
        source = src
        let slots = DispatchSemaphore(value: 8)
        src.setEventHandler { @Sendable in
            let peer = accept(fd, nil, nil)
            guard peer >= 0 else { return }
            guard slots.wait(timeout: .now()) == .success else {
                close(peer)
                return
            }
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    _ = fcntl(peer, F_SETFL, 0)
                    try LocalBridge.configure(peer, seconds: 5)
                    let data = try LocalBridge.receive(peer, max: 65536)
                    let args = try JSONDecoder().decode([String].self, from: data)
                    Task {
                        let reply = await handle(args)
                        DispatchQueue.global().async {
                            try? LocalBridge.send(reply, to: peer)
                            close(peer)
                            slots.signal()
                        }
                    }
                } catch {
                    close(peer)
                    slots.signal()
                }
            }
        }
        src.setCancelHandler { @Sendable in close(fd) }
        src.resume()
    }

    public func stop() {
        guard !stopped else { return }
        stopped = true
        source.cancel()
        unlink(path)
        close(lockFD)
    }
}
