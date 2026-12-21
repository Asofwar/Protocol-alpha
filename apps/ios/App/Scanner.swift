import AVFoundation
import SwiftUI
import Vision
import VisionKit

struct Scanner: View {
    let receive: (String) -> Void
    @State private var ready = false
    @State private var failure: AlphaError?

    var body: some View {
        Group {
            if let failure {
                ContentUnavailableView {
                    Label(localized("Камера недоступна", "Camera unavailable"), systemImage: "camera")
                } description: {
                    Text(failure.message)
                }
            } else if ready {
                Camera(receive: receive) { failure = .unavailable }
            } else {
                ProgressView()
            }
        }
        .task {
            guard DataScannerViewController.isSupported else { failure = .unavailable; return }
            guard await AVCaptureDevice.requestAccess(for: .video) else { failure = .camera; return }
            guard DataScannerViewController.isAvailable else { failure = .unavailable; return }
            ready = true
        }
    }
}

private struct Camera: UIViewControllerRepresentable {
    let receive: (String) -> Void
    let failed: () -> Void

    @MainActor final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        var camera: Camera?

        init(_ camera: Camera) { self.camera = camera }

        func dataScanner(_ scanner: DataScannerViewController, didAdd addedItems: [RecognizedItem],
                         allItems: [RecognizedItem]) {
            for case .barcode(let barcode) in addedItems {
                guard let text = barcode.payloadStringValue, let current = camera else { continue }
                camera = nil
                scanner.stopScanning()
                current.receive(text)
                return
            }
        }

        func dataScanner(_ scanner: DataScannerViewController,
                         becameUnavailableWithError error: DataScannerViewController.ScanningUnavailable) {
            camera?.failed()
            camera = nil
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeUIViewController(context: Context) -> DataScannerViewController {
        let scanner = DataScannerViewController(
            recognizedDataTypes: [.barcode(symbologies: [.qr])],
            qualityLevel: .accurate, recognizesMultipleItems: false,
            isHighFrameRateTrackingEnabled: false, isHighlightingEnabled: true
        )
        scanner.delegate = context.coordinator
        Task { @MainActor [weak scanner] in
            guard let scanner, scanner.delegate != nil else { return }
            do { try scanner.startScanning() }
            catch { failed() }
        }
        return scanner
    }

    func updateUIViewController(_ controller: DataScannerViewController, context: Context) {}

    static func dismantleUIViewController(_ controller: DataScannerViewController, coordinator: Coordinator) {
        controller.delegate = nil
        coordinator.camera = nil
        controller.stopScanning()
    }
}
