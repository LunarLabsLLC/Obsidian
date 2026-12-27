#if os(iOS)
import SwiftUI
import UIKit
import Vision
import XCTest

@MainActor
extension XCTestCase {
    func hostedWindow(_ view: some View, size: CGSize? = nil) async throws -> UIWindow {
        let active = {
            UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
                .first { $0.activationState == .foregroundActive }
        }
        for _ in 0..<100 where active() == nil {
            try await Task.sleep(for: .milliseconds(100))
        }
        let scene = try XCTUnwrap(
            active(),
            "Hosted iOS tests need a foreground window scene"
        )
        let previous = scene.keyWindow
        let window = UIWindow(windowScene: scene)
        window.frame = size.map { CGRect(origin: .zero, size: $0) } ?? scene.coordinateSpace.bounds
        window.overrideUserInterfaceStyle = .light
        window.rootViewController = UIHostingController(rootView: view.environment(\.scenePhase, .active))
        addTeardownBlock { @MainActor in
            window.isHidden = true
            window.rootViewController = nil
            previous?.makeKey()
        }
        return window
    }

    func snapshot(of window: UIWindow, named name: String) throws -> UIImage {
        window.layoutIfNeeded()
        var complete = false
        let image = UIGraphicsImageRenderer(bounds: window.bounds).image { _ in
            complete = window.drawHierarchy(in: window.bounds, afterScreenUpdates: true)
        }
        let attachment = XCTAttachment(image: image)
        attachment.name = name
        attachment.lifetime = .keepAlways
        add(attachment)
        return try XCTUnwrap(complete ? image : nil, "Incomplete UIKit snapshot for \(name)")
    }

    func recognizedText(in image: UIImage) throws -> [String] {
        let request = VNRecognizeTextRequest()
        request.recognitionLanguages = ["en-US"]
        let handler = VNImageRequestHandler(cgImage: try XCTUnwrap(image.cgImage))
        try handler.perform([request])
        return request.results?.compactMap { $0.topCandidates(1).first?.string } ?? []
    }

    func shows(_ text: String, in image: UIImage) throws -> Bool {
        try recognizedText(in: image).contains { $0.localizedCaseInsensitiveContains(text) }
    }
}
#endif
