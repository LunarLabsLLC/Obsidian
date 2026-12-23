#if os(macOS)
import SwiftUI

struct DrawerButton: View {
    let focused: AccessibilityFocusState<Bool>.Binding
    let open: () -> Void

    var body: some View {
        Button(action: open) {
            Icon(.navVault)
        }
        .buttonStyle(IconButtonStyle(size: Size.listButton))
        .accessibilityLabel("Open vault switcher")
        .accessibilityIdentifier("open-vault-sidebar")
        .help("Open vault switcher")
        .accessibilityFocused(focused)
    }
}

struct VaultColumns: View {
    @Binding var showingSettings: Bool
    @Binding var arrangement: ItemArrangement
    let searchFocused: FocusState<Bool>.Binding
    @EnvironmentObject private var model: AppModel
    @Environment(\.palette) private var palette
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @AppStorage(VaultSidebarMode.collapsedKey) private var collapsed = false
    @State private var drawerOpen = false
    @State private var resumeSearch = false
    @State private var listWidth: CGFloat?
    @State private var dragStart: CGFloat?
    @AccessibilityFocusState private var openerFocused: Bool

    private var motion: Animation { reduceMotion ? Motion.reduced : Motion.standard }

    var body: some View {
        GeometryReader { proxy in
            let mode = VaultSidebarMode.resolve(width: proxy.size.width, collapsed: collapsed)
            HStack(spacing: 0) {
                if mode != .drawer {
                    sidebar(mode) {
                        if proxy.size.width < VaultSidebarMode.expandedWidth {
                            openDrawer()
                        } else {
                            withAnimation(reduceMotion ? nil : Motion.standard) { collapsed.toggle() }
                        }
                    }
                    .frame(width: mode == .rail ? Size.sidebarRail : Size.sidebarColumn)
                }
                if showingSettings {
                    VaultSettingsScreen()
                        .overlay(alignment: .topLeading) {
                            if mode == .drawer {
                                opener.padding(Space.x12)
                            }
                        }
                } else {
                    items(width: proxy.size.width, drawer: mode == .drawer)
                }
            }
            .modifier(ToastLayer(active: true))
            .disabled(drawerOpen)
            .accessibilityHidden(drawerOpen)
            .overlay {
                if drawerOpen {
                    Button(action: closeDrawer) {
                        Color.black.opacity(0.32)
                    }
                    .buttonStyle(.plain)
                    .focusable(false)
                    .keyboardShortcut(.cancelAction)
                    .accessibilityHidden(true)
                }
            }
            .overlay(alignment: .leading) {
                if drawerOpen {
                    sidebar(.drawer, toggle: closeDrawer)
                        .frame(width: Size.sidebarColumn)
                        .accessibilityAddTraits(.isModal)
                        .accessibilityAction(.escape) { closeDrawer() }
                        .transition(reduceMotion ? .opacity : .move(edge: .leading))
                }
            }
            .onChange(of: mode) {
                if drawerOpen { closeDrawer() }
            }
        }
        .onChange(of: drawerOpen) {
            if drawerOpen {
                openerFocused = false
            } else if resumeSearch, !showingSettings {
                searchFocused.wrappedValue = true
            } else {
                openerFocused = true
            }
        }
    }

    private var opener: DrawerButton {
        DrawerButton(focused: $openerFocused, open: openDrawer)
    }

    private func sidebar(_ mode: VaultSidebarMode, toggle: @escaping () -> Void) -> some View {
        VaultSidebar(mode: mode, showingSettings: showingSettings, toggle: toggle, select: select) {
            if drawerOpen { closeDrawer() }
            model.leaveEditor { showingSettings = true }
        }
    }

    private func items(width: CGFloat, drawer: Bool) -> some View {
        let column = Size.listColumn(in: width, dragged: listWidth)
        return HStack(spacing: 0) {
            ItemListView(
                pushes: false, showingSettings: $showingSettings, arrangement: $arrangement,
                searchFocused: searchFocused, opener: drawer ? opener : nil, select: select
            )
            .frame(width: column)
            Rectangle()
                .fill(palette.borderDefault)
                .frame(width: 1)
                .overlay {
                    Color.clear
                        .frame(width: Space.x8)
                        .contentShape(.rect)
                        .pointerStyle(.columnResize)
                        .gesture(
                            DragGesture(minimumDistance: 1, coordinateSpace: .global)
                                .onChanged { drag in
                                    let start = dragStart ?? column
                                    dragStart = start
                                    listWidth = start + drag.translation.width
                                }
                                .onEnded { _ in dragStart = nil }
                        )
                }
                .accessibilityHidden(true)
                .zIndex(1)
            DetailPane(pushed: false)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    private func openDrawer() {
        resumeSearch = searchFocused.wrappedValue
        searchFocused.wrappedValue = false
        withAnimation(motion) { drawerOpen = true }
    }

    private func closeDrawer() {
        withAnimation(motion) { drawerOpen = false }
    }

    private func select(_ id: String?) {
        showingSettings = false
        if drawerOpen {
            if id != model.selectedVaultId { resumeSearch = false }
            closeDrawer()
        }
        guard id != model.selectedVaultId else { return }
        model.leaveEditor(switchingTo: model.scope(for: id).name) { Task { await model.selectVault(id) } }
    }
}
#endif
