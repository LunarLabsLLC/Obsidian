import ObsidianVault

struct ItemArrangement: Equatable {
    enum Order: CaseIterable {
        case recent, title

        var name: String {
            switch self {
            case .recent: "Recently modified"
            case .title: "Title"
            }
        }

        var heading: String {
            switch self {
            case .recent: "Recent"
            case .title: "Title"
            }
        }
    }

    var order = Order.recent
    var kind: String?

    func callAsFunction(_ items: [ItemSummary]) -> [ItemSummary] {
        let shown = kind.map { kind in items.filter { $0.kind == kind } } ?? items
        guard order == .title else { return shown }
        return shown.sorted { $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending }
    }

    static func kinds(in items: [ItemSummary]) -> [String] {
        Set(items.map(\.kind)).sorted { Messages.kind($0) < Messages.kind($1) }
    }
}
