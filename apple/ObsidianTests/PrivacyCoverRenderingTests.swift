#if os(iOS)
import SwiftUI
import UIKit
import Vision
import XCTest

@testable import Obsidian

@MainActor
final class PrivacyCoverRenderingTests: XCTestCase {
    func testRenderedPrivacyCoverClearsWhenSceneBecomesActive() async throws {
        let title = "Example Mail"
        let vault = FakeVault(created: true)
        vault.seed([title])
        let model = AppModel(session: vault, watchDeviceLock: false, biometry: nil)
        await model.unlock(password: "long master password")

        let windowScene = try XCTUnwrap(
            UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
                .first { $0.activationState == .foregroundActive },
            "Hosted iOS tests need a foreground window scene"
        )
        let previousKeyWindow = windowScene.keyWindow
        let window = UIWindow(windowScene: windowScene)
        window.frame = windowScene.coordinateSpace.bounds
        let scene = InjectedScene()
        window.overrideUserInterfaceStyle = .light
        window.rootViewController = UIHostingController(rootView: HostedVault(model: model, scene: scene))
        defer {
            window.isHidden = true
            window.rootViewController = nil
            previousKeyWindow?.makeKey()
        }

        let stages: [(name: String, phase: ScenePhase)] = [
            ("active-before", .active),
            ("inactive", .inactive),
            ("active-after", .active)
        ]
        for stage in stages {
            let updated = XCTestExpectation(description: "SwiftUI received \(stage.name)")
            scene.didUpdate = { phase in
                if phase == stage.phase { updated.fulfill() }
            }
            if window.isHidden {
                window.makeKeyAndVisible()
            } else {
                scene.phase = stage.phase
            }
            guard await XCTWaiter.fulfillment(of: [updated], timeout: 5) == .completed else {
                XCTFail("SwiftUI did not update for \(stage.name)")
                return
            }

            let image = try snapshot(of: window, named: stage.name)
            let covered = stage.phase == .inactive
            XCTAssertEqual(try showsCenteredPadlock(in: image), covered, stage.name)
            XCTAssertEqual(try showsTitle(title, in: image), !covered, stage.name)
        }
    }

    private func snapshot(of window: UIWindow, named name: String) throws -> UIImage {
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

    private func showsTitle(_ title: String, in image: UIImage) throws -> Bool {
        let request = VNRecognizeTextRequest()
        request.recognitionLanguages = ["en-US"]
        let handler = VNImageRequestHandler(cgImage: try XCTUnwrap(image.cgImage))
        try handler.perform([request])
        return request.results?.contains { observation in
            observation.topCandidates(1).first?.string.localizedCaseInsensitiveContains(title) == true
        } ?? false
    }

    private func showsCenteredPadlock(in image: UIImage) throws -> Bool {
        let bitmap = try XCTUnwrap(image.cgImage)
        let side = 80 * image.scale
        let center = CGRect(
            x: (CGFloat(bitmap.width) - side) / 2,
            y: (CGFloat(bitmap.height) - side) / 2,
            width: side,
            height: side
        ).integral
        let crop = try XCTUnwrap(bitmap.cropping(to: center))
        let sampleSize = 24
        let colorSpace = try XCTUnwrap(CGColorSpace(name: CGColorSpace.sRGB))
        var rgba = [UInt8](repeating: 0, count: sampleSize * sampleSize * 4)
        try rgba.withUnsafeMutableBytes { bytes in
            let context = try XCTUnwrap(CGContext(
                data: bytes.baseAddress, width: sampleSize, height: sampleSize,
                bitsPerComponent: 8, bytesPerRow: sampleSize * 4, space: colorSpace,
                bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue | CGBitmapInfo.byteOrder32Big.rawValue
            ))
            let size = CGFloat(sampleSize)
            context.draw(crop, in: CGRect(x: 0, y: 0, width: size, height: size))
        }
        let purplePixels = stride(from: 0, to: rgba.count, by: 4).filter { index in
            let green = Int(rgba[index + 1])
            return Int(rgba[index]) > green + 16 && Int(rgba[index + 2]) > green + 32
        }
        return purplePixels.count > sampleSize * sampleSize / 20
    }

    private final class InjectedScene: ObservableObject {
        @Published var phase: ScenePhase = .active
        var didUpdate: ((ScenePhase) -> Void)?
    }

    private struct HostedVault: View {
        let model: AppModel
        @ObservedObject var scene: InjectedScene

        var body: some View {
            RootView()
                .environmentObject(model)
                .environment(\.scenePhase, scene.phase)
                .environment(\.dynamicTypeSize, .large)
                .onChange(of: scene.phase, initial: true) { _, phase in
                    scene.didUpdate?(phase)
                }
        }
    }
}
#endif
