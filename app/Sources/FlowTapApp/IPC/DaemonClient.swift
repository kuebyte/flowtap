import Foundation
import Network

/// Unix Domain Socket client for `/var/run/flowtapd.sock`.
/// In UI-only preview mode (before `flowtapd` is running), reports `.disconnected`
/// cleanly without errors or retry spam.
@MainActor
final class DaemonClient {
    enum ConnectionState: Equatable {
        case disconnected
        case connecting
        case connected
    }

    let socketPath: String
    private(set) var state: ConnectionState = .disconnected
    private var connection: NWConnection?

    var onStateChange: ((ConnectionState) -> Void)?
    var onFlowEvent: ((FlowRecord) -> Void)?

    init(socketPath: String = "/var/run/flowtapd.sock") {
        self.socketPath = socketPath
    }

    func connectIfAvailable() {
        guard FileManager.default.fileExists(atPath: socketPath) else {
            updateState(.disconnected)
            return
        }
        updateState(.connecting)
        let endpoint = NWEndpoint.unix(path: socketPath)
        let conn = NWConnection(to: endpoint, using: .tcp)
        self.connection = conn

        conn.stateUpdateHandler = { [weak self] newState in
            Task { @MainActor [weak self] in
                guard let self else { return }
                switch newState {
                case .ready:
                    self.updateState(.connected)
                    self.receiveNextLine()
                case .failed, .cancelled:
                    self.updateState(.disconnected)
                default:
                    break
                }
            }
        }
        conn.start(queue: DispatchQueue(label: "com.flowtap.ipc"))
    }

    func disconnect() {
        connection?.cancel()
        connection = nil
        updateState(.disconnected)
    }

    private func receiveNextLine() {
        connection?.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, error in
            Task { @MainActor [weak self] in
                guard let self else { return }
                if let data, !data.isEmpty {
                    self.handleChunk(data)
                }
                if isComplete || error != nil {
                    self.updateState(.disconnected)
                    return
                }
                self.receiveNextLine()
            }
        }
    }

    private func handleChunk(_ data: Data) {
        guard let text = String(data: data, encoding: .utf8) else { return }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        for line in text.split(separator: "\n") where !line.isEmpty {
            if let lineData = line.data(using: .utf8),
               let event = try? decoder.decode(IPCEvent.self, from: lineData),
               let flow = event.flow {
                onFlowEvent?(flow)
            }
        }
    }

    private func updateState(_ newState: ConnectionState) {
        guard state != newState else { return }
        state = newState
        onStateChange?(newState)
    }
}
