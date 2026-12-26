#if os(iOS)
import AVFoundation
import SwiftUI
import Vision
import VisionKit

struct KitScannerSheet: View {
    let read: (Data) -> Void
    let close: () -> Void
    @Environment(\.palette) private var palette
    @Environment(\.scenePhase) private var scenePhase

    static func allowed() async -> Bool {
        guard DataScannerViewController.isSupported else { return false }
        return await AVCaptureDevice.requestAccess(for: .video)
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 0) {
                BackLink(title: "Cancel", label: "Cancel", identifier: "cancel-scan", action: close)
                Spacer(minLength: 0)
            }
            .padding(.horizontal, Space.x20)
            .padding(.vertical, Space.x8)
            KitScanner { payload in
                read(payload)
                close()
            }
            .ignoresSafeArea(edges: .bottom)
            .accessibilityLabel("Scan your recovery kit")
        }
        .background(palette.surface)
        .overlay {
            if scenePhase != .active { PrivacyCover() }
        }
    }
}

private struct KitScanner: UIViewControllerRepresentable {
    let found: (Data) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(found: found)
    }

    func makeUIViewController(context: Context) -> DataScannerViewController {
        let scanner = DataScannerViewController(
            recognizedDataTypes: [.barcode(symbologies: [.qr])],
            isHighFrameRateTrackingEnabled: false,
            isGuidanceEnabled: false
        )
        scanner.delegate = context.coordinator
        return scanner
    }

    func updateUIViewController(_ scanner: DataScannerViewController, context: Context) {
        if !scanner.isScanning { try? scanner.startScanning() }
    }

    static func dismantleUIViewController(_ scanner: DataScannerViewController, coordinator: Coordinator) {
        scanner.stopScanning()
    }

    @MainActor
    final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        private let found: (Data) -> Void

        init(found: @escaping (Data) -> Void) {
            self.found = found
        }

        func dataScanner(
            _ dataScanner: DataScannerViewController,
            didAdd addedItems: [RecognizedItem],
            allItems: [RecognizedItem]
        ) {
            for case .barcode(let code) in addedItems {
                guard let payload = code.payloadStringValue else { continue }
                found(Data(payload.utf8))
                return
            }
        }
    }
}
#endif
