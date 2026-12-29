import XCTest
@testable import Alpha

final class DiagnosticTextTests: XCTestCase {
    private func event(_ code: Diagnostic.Code, _ seconds: Double) -> Diagnostic {
        Diagnostic(code, code == .lost || code == .https_lost ? .warn : .info,
                   at: Date(timeIntervalSince1970: seconds))
    }

    func testWarningAndExpiredSessionHaveDifferentStartTimes() throws {
        let json = """
        {"time_ms":1000,"last_ms":104000,"seq":1,"count":2,"level":"warn","code":"no_answer","transport":"udp"}
        """
        let warning = try JSONDecoder().decode(Diagnostic.self, from: Data(json.utf8))
        let up = event(.connected, 165)
        let rows = DiagnosticLine.timeline([warning, event(.lost, 158), up])
        XCTAssertEqual(rows[2].elapsed, 7000)
        XCTAssertTrue(rows[2].details.contains(localized("Без активной сессии — 7 с", "Without an active session — 7 s")))
        let first = localized("С первого сообщения «Сервер не отвечает» — 2 мин 44 с",
                              "Since the first “Server not responding” warning — 2 min 44 s")
        XCTAssertTrue(rows[2].details.contains(first))
        let channel = DiagnosticLine.timeline([warning, event(.https_lost, 3), event(.https_connected, 4.125), up])
        XCTAssertTrue(channel[2].details.contains(localized("Без канала HTTPS — 1,125 с", "Without HTTPS — 1.125 s")))
        XCTAssertFalse(channel[2].details.contains(first))
        XCTAssertTrue(channel[3].details.contains(first))
        XCTAssertNil(channel[3].elapsed)
        for boundary in [Diagnostic.Code.start, .stopped, .moved, .failed, .connected, .service_started, .service_stopped] {
            XCTAssertFalse(DiagnosticLine.timeline([warning, event(boundary, 130), up])[2].details.contains(first))
        }
    }

    func testSeparateDowntimeAndNoRecoveryAcrossRestarts() {
        let rows = DiagnosticLine.timeline([
            event(.https_lost, 1), event(.lost, 3), event(.https_connected, 4), event(.connected, 8),
            event(.lost, 12), event(.start, 13), event(.connected, 14)
        ])
        XCTAssertEqual(rows.map(\.elapsed), [nil, nil, 3000, 5000, nil, nil, nil])
        XCTAssertEqual(rows[2].title, localized("Канал HTTPS снова доступен", "HTTPS channel restored"))
    }

    func testCertificateIssueIsSearchableWithoutTheServerName() throws {
        let json = """
        {"time_ms":1234,"last_ms":1234,"seq":2,"count":1,"level":"warn","code":"https_failed",
         "reason":"certificate","certificate_issue":"unknown_issuer","detail":"private.example"}
        """
        let failure = try JSONDecoder().decode(Diagnostic.self, from: Data(json.utf8))
        let rows = DiagnosticLine.filter(DiagnosticLine.timeline([failure]), query: "unknown_issuer", problems: true)
        XCTAssertEqual(rows.first?.tag, "https_failed.certificate.unknown_issuer")
        let report = DiagnosticLine.report(rows)
        XCTAssertTrue(report.contains(localized("Издатель сертификата неизвестен", "Unknown certificate issuer")))
        XCTAssertFalse(report.contains("private.example"))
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
