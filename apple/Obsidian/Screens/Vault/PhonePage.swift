#if os(iOS)
enum PhonePage: Hashable {
    case item, editor, generator, settings
}

extension AppModel {
    func openPages(settings: Bool) -> [PhonePage] {
        var pages: [PhonePage] = []
        if selected != nil { pages.append(.item) }
        if editing != nil { pages.append(.editor) }
        if generator != nil { pages.append(.generator) }
        if settings { pages.append(.settings) }
        return pages
    }

    func closePages(missingFrom shown: [PhonePage]) {
        let closed = openPages(settings: false).filter { !shown.contains($0) }
        if closed.contains(.generator) { generator = nil }
        if closed.contains(.editor), !draftChanged { leaveEditor() }
        if closed.contains(.item) { selected = nil }
    }
}
#endif
