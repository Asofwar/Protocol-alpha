import XCTest
@testable import Alpha

final class ImportTests: XCTestCase {
    private let link = "https://alpha.example/invite#" + String(repeating: "a", count: 43)

    private func preview(_ bytes: ProfileBytes) async throws -> ProfileInfo {
        ProfileInfo(addresses: ["10.0.0.2/32"], dns: [], mtu: 1380, allowedIPs: ["0.0.0.0/0"],
                    endpoint: "192.0.2.1:51820", httpsEndpoint: nil, transport: .udp, pq: false)
    }

    @MainActor
    func testOfflineThenSuccessfulClaimAndLocalSaveRetry() async throws {
        let state = ImportState()
        state.offer(link)
        guard case .confirm(let ticket, false) = state.phase else { return XCTFail("Missing confirmation") }
        let bytes = try ProfileBytes(Data([1]))
        var attempts = 0
        let download: Invitation.Download = { request in
            attempts += 1
            XCTAssertThrowsError(try ticket.request())
            XCTAssertTrue(request.httpBody == Data(repeating: 97, count: 43))
            XCTAssertEqual(request.value(forHTTPHeaderField: "Accept"), "application/toml")
            if attempts == 1 { throw URLError(.notConnectedToInternet) }
            return bytes
        }
        await state.claim(ticket, using: download, preview: preview)
        guard case .confirm(let retry, true) = state.phase else { return XCTFail("Lost invitation") }
        XCTAssertTrue(retry === ticket)
        await state.claim(retry, using: download, preview: preview)
        do {
            _ = try await state.save { _ in throw AlphaError.storage }
            XCTFail("Write failure was hidden")
        } catch AlphaError.storage {}
        XCTAssertTrue(state.claimed)
        XCTAssertFalse(bytes.data.isEmpty)
        await state.claim(ticket, using: download, preview: preview)
        XCTAssertEqual(attempts, 2)
        XCTAssertThrowsError(try ticket.request())
        let saved = try await state.save { XCTAssertTrue($0 === bytes) }
        XCTAssertTrue(saved)
        XCTAssertTrue(bytes.data.isEmpty)
        _ = try await state.save { _ in XCTFail("Double save") }
    }

    @MainActor
    func testInvalidProfileDoesNotRestartCameraOrReuseTicket() async throws {
        let state = ImportState()
        state.offer(link)
        guard case .confirm(let ticket, _) = state.phase else { return XCTFail("Missing confirmation") }
        let bytes = try ProfileBytes(Data("invalid".utf8))
        await state.claim(ticket, using: { _ in bytes }) { try CoreLink.inspect($0) }
        XCTAssertTrue(bytes.data.isEmpty)
        XCTAssertThrowsError(try ticket.request())
        state.offer(link)
        await state.claim(ticket, using: { _ in XCTFail("Repeated claim"); return bytes }, preview: preview)
        guard case .unreadable(.input) = state.phase else { return XCTFail("Lost parse error") }
    }

    @MainActor
    func testExpiredLinkOrInterruptedBodyAfterHeadersIsTerminal() async {
        for status in [410, 200] {
            let state = ImportState()
            state.offer(link)
            guard case .confirm(let ticket, _) = state.phase else { return XCTFail("Missing confirmation") }
            await state.claim(ticket, using: { request in
                let url = try XCTUnwrap(request.url)
                let response = try XCTUnwrap(HTTPURLResponse(url: url, statusCode: status, httpVersion: "HTTP/1.1",
                                                            headerFields: ["Content-Type": "application/toml"]))
                let body = AsyncThrowingStream<UInt8, Error> { stream in
                    stream.yield(1)
                    stream.finish(throwing: URLError(.networkConnectionLost))
                }
                return try await Invitation.read(response, for: request, bytes: body)
            }, preview: preview)
            guard case .rejected(let reason) = state.phase else { return XCTFail("Claim was retried") }
            XCTAssertEqual(reason, status == 410 ? .expired : .response)
            XCTAssertThrowsError(try ticket.request())
        }
    }

    @MainActor
    func testCloseRevokesRetryAndFinishesTheActiveWriteBeforeErasing() async throws {
        let state = ImportState()
        state.offer(link)
        guard case .confirm(let ticket, _) = state.phase else { return XCTFail("Missing confirmation") }
        await state.claim(ticket, using: { _ in
            state.close()
            throw URLError(.timedOut)
        }, preview: preview)
        XCTAssertThrowsError(try ticket.request())

        let received = ImportState()
        received.offer(link)
        guard case .confirm(let other, _) = received.phase else { return XCTFail("Missing confirmation") }
        let bytes = try ProfileBytes(Data([1]))
        await received.claim(other, using: { _ in bytes }) { _ in throw AlphaError.startup }
        XCTAssertTrue(received.claimed)
        await received.retryPreview(preview)
        XCTAssertThrowsError(try other.request())
        let saved = try await received.save { buffer in
            received.close()
            XCTAssertFalse(buffer.data.isEmpty)
            throw AlphaError.storage
        }
        XCTAssertFalse(saved)
        XCTAssertTrue(bytes.data.isEmpty)
        guard case .closed = received.phase else { return XCTFail("Reopened closed import") }
    }

    @MainActor
    func testSecondQRAndLateResultCannotReplaceTheFirstImport() async throws {
        let state = ImportState()
        let bytes = try ProfileBytes(Data([1]))
        await state.load({
            state.offer(self.link)
            await state.load({ XCTFail("Second QR"); return bytes }, preview: self.preview)
            return bytes
        }, preview: preview)
        state.offer(link)
        guard case .ready = state.phase else { return XCTFail("Lost first profile") }
        state.close()
        XCTAssertTrue(bytes.data.isEmpty)

        let late = ImportState()
        let result = try ProfileBytes(Data([2]))
        await late.load({ late.close(); return result }, preview: preview)
        guard case .closed = late.phase else { return XCTFail("Reopened closed import") }
        XCTAssertTrue(result.data.isEmpty)
    }
}
