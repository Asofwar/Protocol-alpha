import XCTest
@testable import Alpha

final class DiagnosticTextTests: XCTestCase {
    private func event(_ code: Diagnostic.Code, _ seconds: Double) -> Diagnostic {
        Diagnostic(code, code == .lost || code == .https_lost ? .warn : .info,
                   at: Date(timeIntervalSince1970: seconds))
    }

    func testSeparateDowntimeAndNoRecoveryAcrossRestarts() {
        let rows = DiagnosticLine.timeline([
            event(.https_lost, 1), event(.lost, 3), event(.https_connected, 4), event(.connected, 8),
            event(.lost, 12), event(.start, 13), event(.connected, 14)
        ])
        XCTAssertEqual(rows.map(\.elapsed), [nil, nil, 3000, 5000, nil, nil, nil])
        XCTAssertEqual(rows[2].title, localized("Канал HTTPS снова доступен", "HTTPS channel restored"))
    }

    func testSearchAndCopyUseOnlyMatchingLines() throws {
        let json = """
        {"time_ms":1234,"last_ms":5000,"seq":2,"count":3,"level":"warn","code":"https_lost",
         "framing":"h2","reason":"invalid_record","retry_ms":2500,"server":"secret"}
        """
        let loss = try JSONDecoder().decode(Diagnostic.self, from: Data(json.utf8))
        let rows = DiagnosticLine.timeline([event(.start, 1), loss, event(.connected, 8)])
        let filtered = DiagnosticLine.filter(rows, query: "  INVALID_RECORD ", problems: true)
        XCTAssertEqual(filtered.count, 1)
        let copy = DiagnosticLine.report(filtered)
        XCTAssertTrue(copy.contains("https_lost.invalid_record"))
        XCTAssertTrue(copy.contains("HTTP/2"))
        XCTAssertTrue(copy.contains("2500"))
        XCTAssertTrue(copy.contains(".234"))
        XCTAssertFalse(copy.contains("secret") || copy.contains("connected"))
        XCTAssertEqual(DiagnosticLine.filter(rows, query: "connected", problems: true).count, 0)
        XCTAssertEqual(DiagnosticLine.filter(rows, query: "", problems: true).count, 1)
        XCTAssertEqual(DiagnosticLine.filter(rows, query: "", problems: false).count, 3)
    }
}
