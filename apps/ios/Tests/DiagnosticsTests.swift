import XCTest
@testable import Alpha

final class DiagnosticsTests: XCTestCase {
    private func event(_ n: Int, count: Int = 1) throws -> Diagnostic {
        let line = """
        {"seq":\(n),"time_ms":\(1000 + n),"last_ms":\(1000 + n + count),"count":\(count),
         "level":"warn","code":"https_lost","reason":"read_failed","framing":"h2","retry_ms":750,
         "server":"private.example","error":"private message","path":"/secret"}
        """
        return try JSONDecoder().decode(Diagnostic.self, from: Data(line.utf8))
    }

    func testRepeatedEventsUpdateOneRowAndDropPrivateFields() throws {
        var history = DiagnosticHistory()
        try history.append([event(1), event(2)])
        try history.append([event(1, count: 5)])
        XCTAssertEqual(history.rows.map(\.seq), [1, 2])
        XCTAssertEqual(history.rows[0].count, 5)
        XCTAssertEqual(history.rows[0].reason, .read_failed)
        XCTAssertEqual(history.rows[0].retry_ms, 750)
        let data = try history.encoded()
        let restored = try DiagnosticHistory(data)
        XCTAssertEqual(restored.rows, history.rows)
        let text = String(decoding: try JSONEncoder().encode(restored.rows), as: UTF8.self)
        XCTAssertFalse(text.contains("private"))
        XCTAssertFalse(text.contains("secret"))
    }

    func testLargePageKeepsNewestEventsWithinBudget() throws {
        var history = DiagnosticHistory()
        try history.append((1...500).map { try event($0) })
        let data = try history.encoded()
        XCTAssertLessThanOrEqual(data.count, 4000)
        let restored = try DiagnosticHistory(data)
        XCTAssertLessThanOrEqual(restored.rows.count, 32)
        XCTAssertGreaterThanOrEqual(restored.rows.count, 10)
        XCTAssertEqual(restored.rows.last?.seq, 500)
        XCTAssertThrowsError(try DiagnosticHistory(Data("bad".utf8)))
    }

    func testOneNewCodeDoesNotHideTheRestOfTheSavedHistory() throws {
        let original = try [event(1), event(2), event(3)]
        let data = try PropertyListEncoder().encode(original)
        var items = try XCTUnwrap(PropertyListSerialization.propertyList(from: data, format: nil) as? [[String: Any]])
        items[1]["code"] = "future"
        let mixed = try PropertyListSerialization.data(fromPropertyList: items, format: .binary, options: 0)
        XCTAssertEqual(try DiagnosticHistory(mixed).rows.map(\.seq), [1, 3])
    }

    func testUnknownReasonDoesNotDiscardOtherEventsFromTheSameReply() throws {
        let original = try [event(1), event(2), event(3)]
        let data = try JSONEncoder().encode(original)
        var items = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [[String: Any]])
        items[1]["reason"] = "private.example"
        let mixed = try JSONSerialization.data(withJSONObject: items)
        XCTAssertEqual(Diagnostic.batch(mixed).map(\.seq), [1, 3])
        XCTAssertTrue(Diagnostic.batch(Data("malformed".utf8)).isEmpty)
    }

    func testArbitraryStringsCannotBecomeCodes() {
        let data = Data(#"{"seq":1,"time_ms":1,"last_ms":1,"count":1,"level":"warn","code":"https_lost","reason":"private/path"}"#.utf8)
        XCTAssertThrowsError(try JSONDecoder().decode(Diagnostic.self, from: data))
    }
}
