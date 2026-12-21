import Foundation
import XCTest
@testable import Alpha

final class StatusRequestTests: XCTestCase {
    private func message(received: UInt64) throws -> Data {
        let stats = TunnelStats(received: received, sent: 0, lastHandshake: nil, transport: .udp, endpoint: nil)
        return try JSONEncoder().encode(LiveStatus(profileID: UUID(), sessionID: UUID(), stats: stats, exit: nil))
    }

    func testImmediateReplyWinsOnceAndCancelsDeadline() async throws {
        let (wait, expiry) = AsyncStream<Void>.makeStream()
        let (stops, stopped) = AsyncStream<Bool>.makeStream()
        let first = try message(received: 7), second = try message(received: 42)
        let value = await StatusRequest().send(.stats, waitForTimeout: {
            var iterator = wait.makeAsyncIterator()
            _ = await iterator.next()
            stopped.yield(Task.isCancelled)
        }) { bytes, reply in
            XCTAssertEqual(bytes, Data([84]))
            reply(first)
            reply(second)
        }
        XCTAssertEqual(value?.stats.received, 7)
        // A missing cancel would now let the dummy deadline finish normally.
        expiry.finish()
        var iterator = stops.makeAsyncIterator()
        let cancelled = await iterator.next()
        XCTAssertEqual(cancelled, true)
    }

    @MainActor
    func testSendFailureAndUnavailableProvider() async {
        let request = StatusRequest()
        let failed = await request.send(.stats) { _, _ in throw AlphaError.unavailable }
        let missing = await request.send(.stats) { _, reply in reply(nil) }
        let damaged = await request.send(.stats) { _, reply in reply(Data([123])) }
        XCTAssertNil(failed)
        XCTAssertNil(missing)
        XCTAssertNil(damaged)
    }

    @MainActor
    func testTimeoutThenLateReplyCannotCompleteNextOperation() async throws {
        let request = StatusRequest()
        var late: (@Sendable (Data?) -> Void)?
        let missing = await request.send(.ipv4, waitForTimeout: {}) { _, reply in late = reply }
        XCTAssertNil(missing)
        let previous = try XCTUnwrap(late)
        let first = try message(received: 1), second = try message(received: 2)
        let current = await request.send(.ipv6) { bytes, reply in
            XCTAssertEqual(bytes, Data([54]))
            previous(first)
            reply(second)
        }
        XCTAssertEqual(current?.stats.received, 2)
    }

    func testCancellationWhileWaitingDoesNotNeedAReply() async {
        let (started, start) = AsyncStream<Void>.makeStream()
        let (wait, expiry) = AsyncStream<Void>.makeStream()
        let stopped = expectation(description: "Cancelling the owner stops its deadline")
        let task = Task { @MainActor in
            await StatusRequest().send(.stats, waitForTimeout: {
                start.finish()
                var iterator = wait.makeAsyncIterator()
                _ = await iterator.next()
                if Task.isCancelled { stopped.fulfill() }
            }) { _, _ in }
        }
        var iterator = started.makeAsyncIterator()
        _ = await iterator.next()
        task.cancel()
        await fulfillment(of: [stopped], timeout: 10)
        expiry.finish()
        let cancelled = await task.value
        XCTAssertNil(cancelled)
    }

    func testCancelledOwnerSkipsSend() async {
        let task = await MainActor.run {
            let pending = Task { @MainActor in
                await StatusRequest().send(.stats) { _, reply in
                    XCTFail("Cancelled task sent a message")
                    reply(nil)
                }
            }
            pending.cancel()
            return pending
        }
        let result = await task.value
        XCTAssertNil(result)
    }
}
