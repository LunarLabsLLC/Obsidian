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
            guard id != model.selectedVaultId else { return }
            model.leaveEditor(switchingTo: model.scope(for: id).name) { Task { await model.selectVault(id) } }
        }
    }

    private var editor: some View {
        LoginEditorScreen(pushed: true)
            .modifier(ToastLayer(active: true, gap: gapAboveKey))
            .background { SwipeBack() }
    }

    private func showingEditor(overDetail: Bool) -> Binding<Bool> {
        Binding(
            get: { model.editing != nil && (model.selected != nil) == overDetail },
            set: { shown in
                if !shown, !model.draftChanged { model.leaveEditor() }
            }
        )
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
        NavigationStack {
            list
                .toolbar(.hidden, for: .navigationBar)
                .navigationDestination(isPresented: $showingSettings) {
                    VaultSettingsScreen { showingSettings = false }
                        .modifier(ToastLayer(active: true))
                        .background { SwipeBack() }
                }
                .navigationDestination(isPresented: showingDetail) {
                    DetailPane(pushed: true)
                        .toolbar(.hidden, for: .navigationBar)
                        .modifier(ToastLayer(active: model.editing == nil, gap: gapAboveKey))
                        .background { SwipeBack() }
                        .navigationDestination(isPresented: showingEditor(overDetail: true)) { editor }
                }
                .navigationDestination(isPresented: showingEditor(overDetail: false)) { editor }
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
