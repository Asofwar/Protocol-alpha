import Foundation

/// A single-use invitation from the panel. Never pass this capability
/// through a third-party URL handler, query string, analytics, or logs.
final class Invitation: Identifiable {
    let id = UUID()
    let domain: String
    private var token: Data

    init(_ input: String) throws {
        let prefix = "https://"
        guard input.utf8.count <= 320, input.hasPrefix(prefix) else { throw AlphaError.invitation }
        let parts = input.dropFirst(prefix.count).components(separatedBy: "/invite#")
        guard parts.count == 2, let host = parts.first, let code = parts.last,
              Self.validDomain(host), code.utf8.count == 43,
              code.utf8.allSatisfy({ Self.lowerOrDigit($0) || (65...90).contains($0) || $0 == 45 || $0 == 95 })
        else { throw AlphaError.invitation }
        domain = host
        token = Data(code.utf8)
    }

    deinit { token.resetBytes(in: token.indices) }

    private static func lowerOrDigit(_ byte: UInt8) -> Bool {
        (97...122).contains(byte) || (48...57).contains(byte)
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

    // Consume before awaiting the network. A second tap must not issue a second claim.
    @MainActor
    func request() throws -> URLRequest {
        let origin = "https://" + domain
        guard !token.isEmpty, let url = URL(string: origin + "/claim") else { throw AlphaError.invitation }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.httpShouldHandleCookies = false
        request.setValue(origin, forHTTPHeaderField: "Origin")
        request.setValue("text/plain", forHTTPHeaderField: "Content-Type")
        request.httpBody = token
        token.resetBytes(in: token.indices)
        token.removeAll(keepingCapacity: false)
        return request
    }

    static func accepts(_ response: HTTPURLResponse, for url: URL?) -> Bool {
        response.statusCode == 200 && response.url == url && response.mimeType?.lowercased() == "application/toml"
            && response.expectedContentLength <= Int64(ProfileBytes.limit)
    }

    /// Call only after the user has confirmed this exact domain.
    func receive() async throws -> ProfileBytes {
        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.urlCredentialStorage = nil
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.timeoutIntervalForRequest = 10
        config.timeoutIntervalForResource = 25
        let session = URLSession(configuration: config, delegate: NoRedirect(), delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        var body = Data()
        do {
            var request = try await request()
            defer {
                let length = request.httpBody?.count ?? 0
                request.httpBody?.resetBytes(in: 0..<length)
                request.httpBody = nil
            }
            let (bytes, response) = try await session.bytes(for: request)
            guard let http = response as? HTTPURLResponse, Self.accepts(http, for: request.url)
            else { throw AlphaError.invitation }
            for try await byte in bytes {
                guard body.count < ProfileBytes.limit else { throw AlphaError.invitation }
                body.append(byte)
            }
            return try ProfileBytes(body)
        } catch {
            body.resetBytes(in: body.indices)
            throw AlphaError.invitation
        }
    }
}

private final class NoRedirect: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}
