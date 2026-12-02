import Foundation
import Darwin

/// Reliable POSIX AF_UNIX NDJSON bidirectional client for `/var/run/flowtapd.sock`
/// with automatic background reconnection and zero `lo0` packet noise.
final class DaemonClient: @unchecked Sendable {
    enum ConnectionState: Equatable, Sendable {
        case disconnected
        case connected
    }

    let socketPath: String
    private let ioQueue = DispatchQueue(label: "com.flowtap.ipc.reader", qos: .utility)
    private let writeLock = NSLock()
    private var fd: Int32 = -1
    private var stopped = false

    private var onStateChange: (@MainActor @Sendable (ConnectionState) -> Void)?
    private var onEvent: (@MainActor @Sendable (IPCEvent) -> Void)?

    init(socketPath: String = "/var/run/flowtapd.sock") {
        self.socketPath = socketPath
    }

    func start(
        onStateChange: @escaping @MainActor @Sendable (ConnectionState) -> Void,
        onEvent: @escaping @MainActor @Sendable (IPCEvent) -> Void
    ) {
        self.onStateChange = onStateChange
        self.onEvent = onEvent
        self.stopped = false
        ioQueue.async { [weak self] in
            self?.runLoop()
        }
    }

    func stop() {
        writeLock.lock()
        stopped = true
        let cur = fd
        fd = -1
        writeLock.unlock()
        if cur >= 0 {
            Darwin.shutdown(cur, SHUT_RDWR)
            Darwin.close(cur)
        }
    }

    func send(_ req: IPCRequest) {
        let encoder = IPCJSONCodec.makeEncoder()
        guard var data = try? encoder.encode(req) else { return }
        data.append(0x0A) // newline delimiter

        writeLock.lock()
        let cur = fd
        writeLock.unlock()
        guard cur >= 0 else { return }

        data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else { return }
            var remaining = rawBuf.count
            var offset = 0
            while remaining > 0 {
                let written = Darwin.send(cur, base.advanced(by: offset), remaining, 0)
                if written <= 0 {
                    break
                }
                offset += written
                remaining -= written
            }
        }
    }

    /// Sends a single IPC request over a dedicated short-lived Unix socket and waits
    /// synchronously for its matching `ack` (used on App quit so macOS PAC & Guard state
    /// finish cleaning up before the process exits).
    @discardableResult
    func sendSync(_ req: IPCRequest, timeoutMs: Int32 = 1500) -> Bool {
        let encoder = IPCJSONCodec.makeEncoder()
        guard var data = try? encoder.encode(req) else { return false }
        data.append(0x0A)

        let sock = connectUnixSocket(path: socketPath)
        guard sock >= 0 else { return false }
        defer { Darwin.close(sock) }

        var sentOK = true
        data.withUnsafeBytes { rawBuf in
            guard let base = rawBuf.baseAddress else {
                sentOK = false
                return
            }
            var remaining = rawBuf.count
            var offset = 0
            while remaining > 0 {
                let written = Darwin.send(sock, base.advanced(by: offset), remaining, 0)
                if written <= 0 {
                    sentOK = false
                    break
                }
                offset += written
                remaining -= written
            }
        }
        guard sentOK else { return false }

        let decoder = IPCJSONCodec.makeDecoder()
        let deadline = Date().addingTimeInterval(Double(timeoutMs) / 1000.0)
        var buffer = Data()
        var chunk = [UInt8](repeating: 0, count: 8192)
        while Date() < deadline {
            let remMs = Int32(max(10, deadline.timeIntervalSinceNow * 1000.0))
            var pfd = pollfd(fd: sock, events: Int16(POLLIN), revents: 0)
            let pr = Darwin.poll(&pfd, 1, remMs)
            if pr <= 0 { break }
            let n = Darwin.read(sock, &chunk, chunk.count)
            if n <= 0 { break }
            buffer.append(chunk, count: n)
            while let nl = buffer.firstIndex(of: 0x0A) {
                let line = buffer.subdata(in: 0..<nl)
                buffer.removeSubrange(0...nl)
                if let ev = try? decoder.decode(IPCEvent.self, from: line),
                   ev.type == "ack",
                   ev.id == req.id {
                    return ev.ok ?? true
                }
            }
        }
        return false
    }

    private func runLoop() {
        let decoder = IPCJSONCodec.makeDecoder()
        while !isStopped() {
            let sock = connectUnixSocket(path: socketPath)
            if sock < 0 {
                notifyState(.disconnected)
                Thread.sleep(forTimeInterval: 1.5)
                continue
            }

            writeLock.lock()
            fd = sock
            writeLock.unlock()
            notifyState(.connected)

            var buffer = Data()
            var chunk = [UInt8](repeating: 0, count: 16384)
            while !isStopped() {
                let n = Darwin.read(sock, &chunk, chunk.count)
                if n <= 0 {
                    break
                }
                buffer.append(chunk, count: n)
                while let nlIndex = buffer.firstIndex(of: 0x0A) {
                    let lineData = buffer.subdata(in: 0..<nlIndex)
                    buffer.removeSubrange(0...nlIndex)
                    if lineData.isEmpty { continue }
                    if let ev = try? decoder.decode(IPCEvent.self, from: lineData) {
                        notifyEvent(ev)
                    }
                }
            }

            writeLock.lock()
            if fd == sock { fd = -1 }
            writeLock.unlock()
            Darwin.close(sock)
            notifyState(.disconnected)

            if !isStopped() {
                Thread.sleep(forTimeInterval: 1.5)
            }
        }
    }

    private func isStopped() -> Bool {
        writeLock.lock()
        defer { writeLock.unlock() }
        return stopped
    }

    private func notifyState(_ state: ConnectionState) {
        guard let cb = onStateChange else { return }
        Task { @MainActor in cb(state) }
    }

    private func notifyEvent(_ event: IPCEvent) {
        guard let cb = onEvent else { return }
        Task { @MainActor in cb(event) }
    }

    private func connectUnixSocket(path: String) -> Int32 {
        guard FileManager.default.fileExists(atPath: path) else { return -1 }

        let sock = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard sock >= 0 else { return -1 }

        // Prevent SIGPIPE when daemon closes abruptly
        var one: Int32 = 1
        Darwin.setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path)
        guard path.utf8.count < maxLen else {
            Darwin.close(sock)
            return -1
        }
        _ = withUnsafeMutablePointer(to: &addr.sun_path.0) { ptr in
            path.withCString { cstr in
                strncpy(ptr, cstr, maxLen - 1)
            }
        }

        let res = withUnsafePointer(to: &addr) { ptr -> Int32 in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { saPtr in
                Darwin.connect(sock, saPtr, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        if res != 0 {
            Darwin.close(sock)
            return -1
        }
        return sock
    }
}
