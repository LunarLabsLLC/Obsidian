import ObsidianVault
import SwiftUI

struct VaultScreen: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.scenePhase) private var scenePhase
    @State private var showingSettings = false
    @State private var arrangement = ItemArrangement()
    @FocusState private var searchFocused: Bool
    #if os(iOS)
    @Environment(\.horizontalSizeClass) private var sizeClass
    @Environment(\.palette) private var palette

    private var wide: Bool { sizeClass == .regular }

    private var path: Binding<[PhonePage]> {
        Binding(
            get: { model.openPages(settings: showingSettings) },
            set: { shown in
                if showingSettings, !shown.contains(.settings) { showingSettings = false }
                model.closePages(missingFrom: shown)
            }
        )
    }
    #endif

    var body: some View {
        let era = model.generation
        layout
            .onChange(of: model.selectedVaultId) { arrangement.kind = nil }
            .task(id: model.query) {
                await model.refresh()
            }
            .onChange(of: scenePhase == .active && model.syncState?.isMaintenance == true, initial: true) { _, visible in
                guard visible, model.takeMaintenanceAnnouncement(era: era) else { return }
                postAnnouncement("\(Messages.maintenanceTitle). \(Messages.maintenanceDetail)", politely: true)
            }
    }

    #if os(macOS)
    private var layout: some View {
        VaultColumns(showingSettings: $showingSettings, arrangement: $arrangement, searchFocused: $searchFocused)
    }
    #else
    private var layout: some View {
        Group {
            if wide {
                tablet
            } else {
                phone
            }
        }
        .modifier(NameLayer(wide: wide))
        .onChange(of: wide) {
            if searchFocused && (wide || model.selected == nil) {
                Task { @MainActor in
                    await Task.yield()
                    searchFocused = true
                }
            }
        }
    }

    private var list: some View {
        ItemListView(
            pushes: !wide, showingSettings: $showingSettings, arrangement: $arrangement, searchFocused: $searchFocused
        ) { id in
            guard id != model.selectedVaultId else { return }
            model.leaveEditor(switchingTo: model.scope(for: id).name) { Task { await model.selectVault(id) } }
        }
    }

    private var gapAboveKey: CGFloat {
        guard model.editing != nil || model.detail?.password != nil else { return Space.x32 }
        return Size.actionBar + (wide ? Space.x16 : Space.x8)
    }

    @ViewBuilder
    private var tablet: some View {
        if showingSettings {
            NavigationStack {
                VaultSettingsScreen { showingSettings = false }
            }
            .modifier(ToastLayer(active: true))
        } else {
            GeometryReader { proxy in
                HStack(spacing: 0) {
                    list
                        .frame(width: Size.listColumn(in: proxy.size.width))
                    Rectangle()
                        .fill(palette.borderDefault)
                        .frame(width: 1)
                        .ignoresSafeArea(edges: .bottom)
                    DetailPane(pushed: false)
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            }
            .modifier(ToastLayer(active: true, gap: gapAboveKey))
        }
    }

    private var phone: some View {
        NavigationStack(path: path) {
            list
                .toolbar(.hidden, for: .navigationBar)
                .navigationDestination(for: PhonePage.self) { page in
                    destination(page)
                        .background { SwipeBack() }
                }
        }
    }

    @ViewBuilder
    private func destination(_ page: PhonePage) -> some View {
        switch page {
        case .item:
            DetailPane(pushed: true)
                .toolbar(.hidden, for: .navigationBar)
                .modifier(ToastLayer(active: model.editing == nil, gap: gapAboveKey))
        case .editor:
            LoginEditorScreen(pushed: true)
                .modifier(ToastLayer(active: true, gap: gapAboveKey))
        case .generator:
            GeneratorScreen(pushed: true)
                .toolbar(.hidden, for: .navigationBar)
        case .settings:
            VaultSettingsScreen { showingSettings = false }
                .modifier(ToastLayer(active: true))
        }
    }
    #endif
}

enum Recency {
    static func day(_ unixSeconds: UInt64) -> String {
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyy-MM-dd"
        return formatter.string(from: Date(timeIntervalSince1970: TimeInterval(unixSeconds)))
    }
}
