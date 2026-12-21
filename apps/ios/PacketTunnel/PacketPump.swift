import Darwin
import NetworkExtension

/// Only the public packetFlow API touches the virtual interface. The local
/// SOCK_DGRAM socket carries one bare IP packet per datagram, in both directions.
final class PacketPump {
    private let link: CoreLink
    private let mtu: Int
    private let flow: NEPacketTunnelFlow
    private let queue: DispatchQueue
    private let failed: () -> Void
    private var reader: DispatchSourceRead?

    init(link: CoreLink, mtu: UInt16, flow: NEPacketTunnelFlow, queue: DispatchQueue,
         failed: @escaping () -> Void) {
        self.link = link
        self.mtu = Int(mtu)
        self.flow = flow
        self.queue = queue
        self.failed = failed
    }

    func start() {
        let source = DispatchSource.makeReadSource(fileDescriptor: link.packet, queue: queue)
        source.setEventHandler { [weak self] in self?.receive() }
        // The source can outlive stop(). Retain the descriptor until libdispatch
        // guarantees no queued handler can observe a recycled descriptor number.
        source.setCancelHandler { [link] in withExtendedLifetime(link) {} }
        reader = source
        source.activate()
        read()
    }

    func stop() {
        reader?.cancel()
        reader = nil
    }

    private func read() {
        flow.readPackets { [weak self] packets, _ in
            self?.queue.async { [weak self] in
                guard let self, self.reader != nil else { return }
                for packet in packets where !packet.isEmpty && packet.count <= self.mtu {
                    if !self.send(packet) { self.failed(); return }
                }
                self.read()
            }
        }
    }

    private func send(_ data: Data) -> Bool {
        data.withUnsafeBytes { bytes in
            guard let start = bytes.baseAddress else { return false }
            while true {
                let n = Darwin.send(link.packet, start, bytes.count, MSG_DONTWAIT)
                if n < 0 && errno == EINTR { continue }
                // A full local queue drops one datagram. Never block its own reader.
                return n == bytes.count || (n < 0 && (errno == EAGAIN || errno == ENOBUFS))
            }
        }
    }

    private func receive() {
        guard reader != nil else { return }
        var packets = [Data]()
        var families = [NSNumber]()
        // Limit work per wakeup to leave room for outgoing traffic and cancellation.
        for _ in 0..<32 {
            var packet = Data(count: mtu + 1)
            let count = packet.withUnsafeMutableBytes { bytes in
                Darwin.recv(link.packet, bytes.baseAddress, bytes.count, MSG_DONTWAIT)
            }
            if count < 0 && errno == EINTR { continue }
            if count < 0 && errno == EAGAIN { break }
            guard count > 0 else { failed(); return }
            guard count <= mtu, let byte = packet.first else { continue }
            let family: Int32
            switch byte >> 4 {
            case 4: family = AF_INET
            case 6: family = AF_INET6
            default: continue
            }
            packet.count = count
            packets.append(packet)
            families.append(NSNumber(value: family))
        }
        if !packets.isEmpty && !flow.writePackets(packets, withProtocols: families) { failed() }
    }
}
