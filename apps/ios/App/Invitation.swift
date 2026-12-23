import Foundation

/// A single-use invitation from the panel. Never pass this capability
/// through a third-party URL handler, query string, analytics, or logs.
final class Invitation: Identifiable {
    let id = UUID()
    /// Ends with a port if the panel does not use 443.
    let domain: String
    var host: String { domain.components(separatedBy: ":")[0] }
    private var token: Data

    init(_ input: String) throws {
        let prefix = "https://"
        guard input.utf8.count <= 320, input.hasPrefix(prefix) else { throw AlphaError.invitation }
        let parts = input.dropFirst(prefix.count).components(separatedBy: "/invite#")
        guard parts.count == 2, let address = parts.first, let code = parts.last,
              Self.validAddress(address), code.utf8.count == 43,
              code.utf8.allSatisfy({ Self.lowerOrDigit($0) || (65...90).contains($0) || $0 == 45 || $0 == 95 })
        else { throw AlphaError.invitation }
        domain = address
        token = Data(code.utf8)
    }

    deinit { token.resetBytes(in: token.indices) }

    private static func lowerOrDigit(_ byte: UInt8) -> Bool {
        (97...122).contains(byte) || (48...57).contains(byte)
    }

    /// A domain, or a domain with a port from 1024 in its only canonical form.
    private static func validAddress(_ address: String) -> Bool {
        let parts = address.components(separatedBy: ":")
        if parts.count == 2 {
            guard let port = UInt16(parts[1]), port >= 1024, String(port) == parts[1] else { return false }
        }
        return parts.count <= 2 && validDomain(parts[0])
    }

    private static func validDomain(_ host: String) -> Bool {
        guard host.utf8.count <= 253 else { return false }
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2, let last = labels.last, last.utf8.contains(where: { (97...122).contains($0) })
        else { return false }
        return labels.allSatisfy { label in
            (1...63).contains(label.utf8.count) && !label.hasPrefix("-") && !label.hasSuffix("-")
                && label.utf8.allSatisfy { lowerOrDigit($0) || $0 == 45 }
        }
    }

    enum Failure: Error { case expired, response }
    typealias Download = @MainActor (URLRequest) async throws -> ProfileBytes

    // Move the token into the request before suspension. A second tap cannot claim it.
    @MainActor
    func request() throws -> URLRequest {
        let origin = "https://" + domain
        guard !token.isEmpty, let url = URL(string: origin + "/claim") else { throw AlphaError.invitation }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.httpShouldHandleCookies = false
        request.setValue(origin, forHTTPHeaderField: "Origin")
        request.setValue("text/plain", forHTTPHeaderField: "Content-Type")
        request.setValue("application/toml", forHTTPHeaderField: "Accept")
        request.httpBody = token
        discard()
        return request
    }

    @MainActor
    func discard() {
        token.resetBytes(in: token.indices)
        token.removeAll(keepingCapacity: false)
    }

    static func accepts(_ response: HTTPURLResponse, for url: URL?) -> Bool {
        response.statusCode == 200 && response.url == url && response.mimeType?.lowercased() == "application/toml"
            && response.expectedContentLength <= Int64(ProfileBytes.limit)
    }

    /// Call only after the user has confirmed this exact domain.
    @MainActor
    func receive(using download: Download = Invitation.download) async throws -> ProfileBytes {
        var request = try request()
        defer {
            let length = request.httpBody?.count ?? 0
            request.httpBody?.resetBytes(in: 0..<length)
            request.httpBody = nil
        }
        do {
            return try await download(request)
        } catch let error as URLError {
            // No HTTP response yet. Retry is explicit: a lost response does
            // not guarantee that the server has not redeemed the ticket.
            switch error.code {
            case .notConnectedToInternet, .cannotFindHost, .cannotConnectToHost,
                 .dnsLookupFailed, .timedOut, .networkConnectionLost, .dataNotAllowed:
                token = request.httpBody ?? Data()
                throw error
            default:
                throw Failure.response
            }
        }
    }

    static func download(_ request: URLRequest) async throws -> ProfileBytes {
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.urlCredentialStorage = nil
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.timeoutIntervalForRequest = 10
        config.timeoutIntervalForResource = 25
        let session = URLSession(configuration: config, delegate: NoRedirect(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        let (bytes, response) = try await session.bytes(for: request)
        return try await read(response, for: request, bytes: bytes)
    }

    static func read<Bytes: AsyncSequence>(_ response: URLResponse, for request: URLRequest,
                                           bytes: Bytes) async throws -> ProfileBytes where Bytes.Element == UInt8 {
        guard let http = response as? HTTPURLResponse, http.url == request.url else { throw Failure.response }
        if http.statusCode == 410 { throw Failure.expired }
        guard accepts(http, for: request.url) else { throw Failure.response }
        // A 200 response consumes the invitation even if the stream is
        // interrupted or the profile is malformed. Never retry this claim.
        var body = Data()
        do {
            for try await byte in bytes {
                guard body.count < ProfileBytes.limit else { throw AlphaError.invitation }
                body.append(byte)
            }
            return try ProfileBytes(body)
        } catch {
            body.resetBytes(in: body.indices)
            throw Failure.response
        }
    }
}

private final class NoRedirect: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}
