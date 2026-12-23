import XCTest
@testable import Alpha

final class InvitationTests: XCTestCase {
    private let code = String(repeating: "a", count: 40) + "0-_"

    func testTokenIsNeverSentInURLAndCanOnlyBeClaimedOnce() async throws {
        let invitation = try Invitation("https://alpha.example/invite#" + code)
        XCTAssertEqual(invitation.domain, "alpha.example")
        try await MainActor.run {
            let request = try invitation.request()
            XCTAssertEqual(request.httpMethod, "POST")
            XCTAssertEqual(request.url?.absoluteString, "https://alpha.example/claim")
            XCTAssertEqual(request.value(forHTTPHeaderField: "Origin"), "https://alpha.example")
            XCTAssertEqual(request.value(forHTTPHeaderField: "Content-Type"), "text/plain")
            XCTAssertFalse(request.httpShouldHandleCookies)
            XCTAssertEqual(request.httpBody?.count, 43)
            XCTAssertThrowsError(try invitation.request())
        }
    }

    func testPanelMayHaveItsOwnPort() async throws {
        let invitation = try Invitation("https://alpha.example:8443/invite#" + code)
        XCTAssertEqual(invitation.domain, "alpha.example:8443")
        XCTAssertEqual(invitation.host, "alpha.example")
        try await MainActor.run {
            let request = try invitation.request()
            XCTAssertEqual(request.url?.absoluteString, "https://alpha.example:8443/claim")
            XCTAssertEqual(request.value(forHTTPHeaderField: "Origin"), "https://alpha.example:8443")
        }
    }

    func testRejectForgedLinksAndNoncanonicalURLs() {
        let base = "https://alpha.example/invite#"
        for prefix in [
            "http://alpha.example/invite#", "https://x@alpha.example/invite#",
            "https://alpha.example:443/invite#", "https://alpha.example:/invite#",
            "https://alpha.example:08443/invite#", "https://alpha.example:+8443/invite#",
            "https://alpha.example:65536/invite#", "https://alpha.example:8443:1/invite#",
            "https://:8443/invite#", "https://127.0.0.1/invite#",
            "https://example/invite#", "https://example.app./invite#",
            "https://alpha..example/invite#", "https://-alpha.example/invite#",
            "https://alpha-.example/invite#", "https://ALPHA.example/invite#",
            "https://%61lpha.example/invite#", "https://аlpha.example/invite#",
            "https://alpha.example/other#", "https://alpha.example/invite?code=",
            "https://alpha.example/invite/#", "protocolalpha://profile/alpha.example#"
        ] {
            XCTAssertThrowsError(try Invitation(prefix + code))
        }
        for value in [code + "#", code + "\n", String(code.dropLast()), String(repeating: " ", count: 43)] {
            XCTAssertThrowsError(try Invitation(base + value))
        }
    }

    func testOnlySuccessfulMatchingTOMLWithinBoundsIsAccepted() throws {
        let url = try XCTUnwrap(URL(string: "https://alpha.example/claim"))
        func accepted(_ status: Int, _ type: String = "application/toml", _ length: Int = 1024) throws -> Bool {
            let headers = ["Content-Type": type, "Content-Length": String(length)]
            let response = try XCTUnwrap(HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1",
                                                        headerFields: headers))
            return Invitation.accepts(response, for: url)
        }
        XCTAssertTrue(try accepted(200, "application/toml; charset=utf-8"))
        XCTAssertFalse(try accepted(307))
        XCTAssertFalse(try accepted(410))
        XCTAssertFalse(try accepted(200, "text/html"))
        XCTAssertFalse(try accepted(200, "application/toml", ProfileBytes.limit + 1))
    }
}
