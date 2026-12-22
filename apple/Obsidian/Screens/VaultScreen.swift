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

    private var showingDetail: Binding<Bool> {
        Binding(
            get: { model.selected != nil },
            set: { shown in
                if !shown {
                    model.selected = nil
                }
            }
        )
    }
    #endif

    var body: some View {
        let era = model.generation
        layout
            .onChange(of: model.selectedVaultId) { arrangement.kind = nil }
            .sheet(item: $model.editing) { draft in
                LoginEditorScreen(draft: draft)
                    .modifier(ToastLayer(active: true))
                    .overlay {
                        if PrivacyCoverRule.covers(phase: model.phase, scene: scenePhase) {
                            PrivacyCover()
                        }
                    }
            }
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
            Task { await model.selectVault(id) }
        }
    }

    private var gapAboveCopy: CGFloat {
        guard model.detail?.password != nil else { return Space.x32 }
        return Size.actionBar + (wide ? Space.x16 : Space.x8)
    }

    @ViewBuilder
    private var tablet: some View {
        if showingSettings {
            NavigationStack {
                VaultSettingsScreen { showingSettings = false }
            }
            .modifier(ToastLayer(active: model.editing == nil))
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
            .modifier(ToastLayer(active: model.editing == nil, gap: gapAboveCopy))
        }
    }

    private var phone: some View {
        NavigationStack {
            list
                .toolbar(.hidden, for: .navigationBar)
                .navigationDestination(isPresented: $showingSettings) {
                    VaultSettingsScreen { showingSettings = false }
                        .modifier(ToastLayer(active: model.editing == nil))
                        .background { SwipeBack() }
                }
                .navigationDestination(isPresented: showingDetail) {
                    DetailPane(pushed: true)
                        .toolbar(.hidden, for: .navigationBar)
                        .modifier(ToastLayer(active: model.editing == nil, gap: gapAboveCopy))
                        .background { SwipeBack() }
                }
        }
    }
    #endif
}

enum Recency {
    static func changed(_ unixSeconds: UInt64) -> String {
        formatted(unixSeconds, as: "d MMM yyyy, HH:mm")
    }

    static func day(_ unixSeconds: UInt64) -> String {
        formatted(unixSeconds, as: "yyyy-MM-dd")
    }

    private static func formatted(_ unixSeconds: UInt64, as format: String) -> String {
        let formatter = DateFormatter()
        formatter.dateFormat = format
        return formatter.string(from: Date(timeIntervalSince1970: TimeInterval(unixSeconds)))
    }
}
