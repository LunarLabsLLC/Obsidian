import Foundation

struct Website: Equatable {
    let host: String
    let rest: String
    let url: URL

    init?(_ value: String) {
        guard !value.contains(where: \.isWhitespace),
              let url = URL(string: value.contains("://") ? value : "https://\(value)"),
              let scheme = url.scheme?.lowercased(), ["http", "https"].contains(scheme),
              let host = url.host(), !host.isEmpty else { return nil }
        self.url = url
        let shown = value.range(of: "https://", options: [.anchored, .caseInsensitive])
            .map { String(value[$0.upperBound...]) } ?? value
        let end = shown.range(of: host, options: .caseInsensitive)?.upperBound ?? shown.endIndex
        self.host = String(shown[..<end])
        let tail = String(shown[end...])
        rest = tail == "/" ? "" : tail
    }
}
