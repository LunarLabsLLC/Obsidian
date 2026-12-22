import ObsidianVault
import SwiftUI
#if os(iOS)
import UIKit
#endif

struct Icon: View {
    let glyph: IconGlyph
    let size: CGFloat

    init(_ glyph: IconGlyph, size: CGFloat = Size.icon) {
        self.glyph = glyph
        self.size = size
    }

    var body: some View {
        glyph.outline
            .applying(CGAffineTransform(scaleX: size / IconGlyph.grid, y: size / IconGlyph.grid))
            .fill(.foreground)
            .layoutDirectionBehavior(glyph == .chevronLeft || glyph == .chevronRight ? .mirrors : .fixed)
            .frame(width: size, height: size)
            .accessibilityHidden(true)
    }
}

enum KeyCap {
    case system(String)
    case glyph(IconGlyph)
}

struct PrimaryButtonStyle: ButtonStyle {
    var icon: KeyCap = .system("return")
    var busy = false
    var done = false

    func makeBody(configuration: Configuration) -> some View {
        PrimaryKey(configuration: configuration, icon: done ? .system("checkmark") : icon, busy: busy, done: done)
    }
}

private struct PrimaryKey: View {
    let configuration: ButtonStyleConfiguration
    let icon: KeyCap
    let busy: Bool
    let done: Bool
    @State private var hovering = false
    @Environment(\.palette) private var palette
    @Environment(\.isEnabled) private var isEnabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private var active: Bool {
        isEnabled || busy
    }

    private var fill: Color {
        guard active else { return palette.borderSubtle }
        if done { return palette.success }
        if configuration.isPressed { return palette.accentPressed }
        return hovering ? palette.accentHover : palette.accent
    }

    private var ink: Color {
        guard active else { return palette.textSecondary }
        return done ? palette.surface : palette.textOnAccent
    }

    var body: some View {
        configuration.label
            .textStyle(.action)
            .multilineTextAlignment(.leading)
            .padding(.vertical, Space.x8)
            .padding(.leading, Space.x20)
            .padding(.trailing, active ? Size.cap + Space.x12 : Space.x20)
            .frame(maxWidth: .infinity, minHeight: Size.key, alignment: .leading)
            .background(alignment: .trailing) {
                if active { cap }
            }
            .background(fill)
            .clipShape(.rect(cornerRadius: Radius.key))
            .foregroundStyle(ink)
            .contentShape(.rect)
            .scaleEffect(configuration.isPressed && !reduceMotion ? 0.975 : 1)
            .animation(.easeOut(duration: Motion.fast), value: configuration.isPressed)
            .onHover { hovering = $0 }
    }

    private var cap: some View {
        ZStack {
            Seam()
                .fill(palette.surface)
                .offset(x: -Space.x2)
            Seam()
                .fill(done ? palette.success : palette.cap)
            if busy {
                ProgressView()
                    .tint(palette.textOnAccent)
            } else {
                switch icon {
                case .system(let name):
                    Image(systemName: name)
                        .font(.system(size: Size.icon, weight: .medium))
                case .glyph(let glyph):
                    Icon(glyph)
                }
            }
        }
        .frame(width: Size.cap)
        .accessibilityHidden(true)
    }
}

struct TextButtonStyle: ButtonStyle {
    var inset = Space.x16
    @Environment(\.palette) private var palette
    @Environment(\.isEnabled) private var isEnabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .textStyle(.quietAction)
            .multilineTextAlignment(.center)
            .padding(.horizontal, inset)
            .padding(.vertical, Space.x8)
            .frame(maxWidth: .infinity, minHeight: Size.touch)
            .foregroundStyle(isEnabled ? palette.link : palette.textSecondary)
            .contentShape(.rect)
            .scaleEffect(configuration.isPressed && !reduceMotion ? 0.975 : 1)
            .animation(.easeOut(duration: Motion.fast), value: configuration.isPressed)
    }
}

struct IconButtonStyle: ButtonStyle {
    var size: CGFloat = Size.touch
    @Environment(\.palette) private var palette

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .frame(width: size, height: size)
            .background(configuration.isPressed ? palette.selected : .clear, in: .rect(cornerRadius: Radius.md))
            .foregroundStyle(palette.textSecondary)
            .contentShape(.rect)
    }
}

struct ActionBar<Content: View>: View {
    @ViewBuilder var content: Content
    @Environment(\.palette) private var palette

    var body: some View {
        VStack(spacing: Space.x8) {
            content
        }
        .padding(.horizontal, Space.x24)
        .padding(.vertical, Space.x12)
        .frame(maxWidth: Size.flowColumnWide)
        .frame(maxWidth: .infinity)
        .background(palette.surface)
        .overlay(alignment: .top) {
            Rectangle()
                .fill(palette.borderSubtle)
                .frame(height: 1)
        }
    }
}

struct BusyLabel: View {
    let text: String
    let busyText: String
    let busy: Bool

    var body: some View {
        Text(busy ? busyText : text)
            .task(id: busy) {
                guard busy else { return }
                await announce(busyText)
            }
    }
}

struct FlowHeading: View {
    let title: String
    let text: String
    var takesFocus = false
    var alignment = HorizontalAlignment.center
    @AccessibilityFocusState private var focused: Bool
    @Environment(\.palette) private var palette

    var body: some View {
        VStack(alignment: alignment, spacing: Space.x4) {
            Text(title)
                .textStyle(.display)
                .foregroundStyle(palette.textPrimary)
                .accessibilityAddTraits(.isHeader)
                .accessibilityFocused($focused)
            Text(text)
                .textStyle(.body)
                .foregroundStyle(palette.textSecondary)
        }
        .multilineTextAlignment(alignment == .center ? .center : .leading)
        .onAppear { focused = takesFocus }
    }
}

struct FieldLabel: View {
    let text: String
    @Environment(\.palette) private var palette

    var body: some View {
        Text(text)
            .textStyle(.fieldLabel)
            .foregroundStyle(palette.textPrimary)
    }
}

struct FieldError: View {
    static let anchor = "inline-error"
    let text: String
    @Environment(\.palette) private var palette

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: Space.x8) {
            Icon(.statusDanger, size: Size.iconError)
            Text(text)
                .textStyle(.support)
        }
        .foregroundStyle(palette.danger)
        .task(id: text) { await announce(text) }
        .id(Self.anchor)
    }
}

struct StrengthLabel: View {
    let text: String
    let strength: PasswordStrength?

    var body: some View {
        ViewThatFits(in: .horizontal) {
            HStack(spacing: Space.x8) {
                FieldLabel(text: text)
                Spacer(minLength: 0)
                StrengthMeter(strength: strength)
            }
            VStack(alignment: .leading, spacing: Space.x8) {
                FieldLabel(text: text)
                StrengthMeter(strength: strength)
            }
        }
    }
}

struct StrengthMeter: View {
    let strength: PasswordStrength?
    @Environment(\.palette) private var palette

    private var filled: Int {
        switch strength {
        case .weak: return 1
        case .fair: return 2
        case .strong: return 3
        case .veryStrong: return 4
        case nil: return 0
        }
    }

    private var color: Color {
        switch strength {
        case .strong, .veryStrong: return palette.success
        default: return palette.warning
        }
    }

    var body: some View {
        HStack(spacing: Space.x4) {
            if let strength {
                Text(Messages.strength(strength))
                    .textStyle(.support)
                    .foregroundStyle(color)
                    .padding(.trailing, Space.x4)
            }
            ForEach(0..<4, id: \.self) { bar in
                Capsule()
                    .fill(bar < filled ? color : palette.borderSubtle)
                    .frame(width: Space.x16, height: Size.meterBar)
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(strength.map { "Password strength: \(Messages.strength($0))" } ?? "")
        .accessibilityHidden(strength == nil)
        .accessibilityIdentifier("password-strength")
    }
}

struct StepDots: View {
    let step: Int
    @Environment(\.palette) private var palette

    var body: some View {
        HStack(spacing: Space.x8) {
            ForEach(1...3, id: \.self) { dot in
                Capsule()
                    .fill(dot == step ? palette.accent : dot < step ? palette.borderStrong : palette.borderSubtle)
                    .frame(width: dot == step ? Space.x24 : Space.x8, height: Space.x8)
            }
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Step \(step) of 3")
    }
}

struct FlowScroll<Content: View, Actions: View>: View {
    let error: String?
    var phoneKeyboardAnchor: String?
    @ViewBuilder var content: Content
    @ViewBuilder var actions: Actions
    @Environment(\.dynamicTypeSize) private var typeSize

    private var pinned: Bool {
        !typeSize.isAccessibilitySize
    }

    var body: some View {
        ScrollViewReader { scroll in
            ScrollView {
                VStack(spacing: 0) {
                    content
                    if !pinned { bar }
                }
            }
            .onChange(of: error) { reveal(scroll) }
            .onScrollGeometryChange(for: CGFloat.self) { geometry in
                geometry.contentInsets.bottom
            } action: { previous, bottom in
                #if os(iOS)
                if pinned, let phoneKeyboardAnchor, bottom > previous, error == nil, UIDevice.current.userInterfaceIdiom == .phone {
                    scroll.scrollTo(phoneKeyboardAnchor)
                }
                #endif
                reveal(scroll)
            }
        }
        .safeAreaInset(edge: .bottom, spacing: pinned ? nil : 0) {
            if pinned { bar }
        }
    }

    @ViewBuilder
    private var bar: some View {
        if Actions.self != EmptyView.self {
            ActionBar { actions }
        }
    }

    private func reveal(_ scroll: ScrollViewProxy) {
        guard error != nil else { return }
        scroll.scrollTo(FieldError.anchor, anchor: .bottom)
    }
}

extension FlowScroll where Actions == EmptyView {
    init(error: String?, @ViewBuilder content: () -> Content) {
        self.init(error: error, content: content, actions: { EmptyView() })
    }
}

func announce(_ text: String) async {
    try? await Task.sleep(for: .milliseconds(120))
    postAnnouncement(text)
}

func postAnnouncement(_ text: String, politely: Bool = false) {
    var announcement = AttributedString(text)
    if politely { announcement.accessibilitySpeechAnnouncementPriority = .low }
    AccessibilityNotification.Announcement(announcement).post()
}

struct InputBox<Content: View>: View {
    var invalid = false
    var focused = false
    @ViewBuilder var content: Content
    @Environment(\.palette) private var palette

    var body: some View {
        HStack(spacing: Space.x4) {
            content
        }
        .padding(.leading, Space.x16)
        .padding(.trailing, Space.x4)
        .padding(.vertical, Space.x8)
        .frame(minHeight: Size.field)
        .background(palette.surface, in: .rect(cornerRadius: Radius.field))
        .overlay {
            RoundedRectangle(cornerRadius: Radius.field)
                .strokeBorder(invalid ? palette.danger : palette.borderStrong, lineWidth: 1)
        }
        .overlay {
            if focused {
                RoundedRectangle(cornerRadius: Radius.field + Size.focusOutset)
                    .strokeBorder(palette.borderFocus, lineWidth: Size.focusRing)
                    .padding(-Size.focusOutset)
            }
        }
    }
}

struct SecretField: View {
    let label: String
    @Binding var text: String
    var prompt: String?
    var invalid = false
    var focus: FocusState<Bool>.Binding?
    var nativeFocus: Binding<Bool>?
    var submit: (() -> Void)?
    @State private var revealed = false
    @FocusState private var ownFocus: Bool
    @Environment(\.palette) private var palette
    @Environment(\.scenePhase) private var scenePhase

    private var placeholder: Text? {
        prompt.map { Text($0).foregroundStyle(palette.textSecondary) }
    }

    var body: some View {
        InputBox(invalid: invalid, focused: nativeFocus?.wrappedValue ?? focus?.wrappedValue ?? ownFocus) {
            input
                .onChange(of: scenePhase) { _, phase in
                    if phase != .active { revealed = false }
                }

            Button {
                revealed.toggle()
            } label: {
                Icon(revealed ? .actionConceal : .actionReveal)
            }
            .buttonStyle(IconButtonStyle())
            .accessibilityLabel(revealed ? "Hide \(label.lowercased())" : "Show \(label.lowercased())")
        }
    }

    @ViewBuilder
    private var input: some View {
        #if os(iOS)
        if let nativeFocus {
            FocusedSecretTextField(
                text: $text,
                focused: nativeFocus,
                label: label,
                prompt: prompt,
                revealed: revealed,
                submit: submit
            )
        } else {
            swiftUIInput
        }
        #else
        swiftUIInput
        #endif
    }

    private var swiftUIInput: some View {
        Group {
            if revealed {
                TextField("", text: $text, prompt: placeholder)
            } else {
                SecureField("", text: $text, prompt: placeholder)
            }
        }
        .textStyle(.secret)
        .textFieldStyle(.plain)
        .labelsHidden()
        .accessibilityLabel(label)
        .focused(focus ?? $ownFocus)
        .onSubmit { submit?() }
        #if os(iOS)
        .textInputAutocapitalization(.never)
        .keyboardType(.asciiCapable)
        .textContentType(nil)
        #endif
        .autocorrectionDisabled()
        .writingToolsBehavior(.disabled)
    }
}

struct PlainField: View {
    let label: String
    @Binding var text: String
    var keyboard: FieldKeyboard = .text
    var invalid = false
    var focus: FocusState<Bool>.Binding?
    @FocusState private var ownFocus: Bool

    enum FieldKeyboard {
        case text, url, email
    }

    var body: some View {
        InputBox(invalid: invalid, focused: focus?.wrappedValue ?? ownFocus) {
            TextField("", text: $text)
                .textStyle(.bodyLarge)
                .textFieldStyle(.plain)
                .accessibilityLabel(label)
                .focused(focus ?? $ownFocus)
                .autocorrectionDisabled()
                #if os(iOS)
                .textInputAutocapitalization(keyboard == .text ? .sentences : .never)
                .keyboardType(keyboard == .url ? .URL : keyboard == .email ? .emailAddress : .default)
                #endif
        }
    }
}

struct Tile: View {
    let text: String
    var size: CGFloat = Size.tile
    @Environment(\.palette) private var palette

    var body: some View {
        RoundedRectangle(cornerRadius: size >= Size.tileRow ? Radius.lg : Radius.md)
            .fill(palette.neutralSurface)
            .overlay {
                RoundedRectangle(cornerRadius: size >= Size.tileRow ? Radius.lg : Radius.md)
                    .stroke(palette.neutralBorder, lineWidth: 1)
            }
            .overlay {
                Text(text.uppercased())
                    .textStyle(size >= Size.tileHead ? .heading : size >= Size.tileRow ? .title : .label)
                    .foregroundStyle(palette.textSecondary)
            }
            .frame(width: size, height: size)
            .accessibilityHidden(true)
    }
}

struct ItemRow: View {
    let item: ItemSummary
    @Environment(\.palette) private var palette

    var body: some View {
        HStack(spacing: Space.x12) {
            ItemTile(item: item, size: Size.tileRow)
            VStack(alignment: .leading, spacing: Space.x2) {
                Text(item.title)
                    .textStyle(.body)
                    .fontWeight(.medium)
                    .foregroundStyle(palette.textPrimary)
                    .lineLimit(1)
                if !item.subtitle.isEmpty {
                    Text(item.subtitle)
                        .textStyle(.label)
                        .fontWeight(.regular)
                        .foregroundStyle(palette.textSecondary)
                        .lineLimit(1)
                }
            }
            Spacer(minLength: Space.x8)
            if item.kind != "login" {
                Icon(.chevronRight, size: Size.iconSm)
                    .foregroundStyle(palette.textTertiary)
            }
        }
        .padding(.leading, Space.x16)
        .padding(.trailing, item.kind == "login" ? 0 : Space.x16)
        .frame(minHeight: Size.row)
        .contentShape(.rect)
    }
}

struct ValueRow: View {
    let label: String
    let value: String
    var concealed = false
    var revealed: String?
    var onReveal: (() -> Void)?
    var onCopy: (() -> Void)?
    @Environment(\.palette) private var palette
    @Environment(\.dynamicTypeSize) private var typeSize

    private var layout: AnyLayout {
        typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: Space.x4))
            : AnyLayout(HStackLayout(alignment: .center, spacing: Space.x12))
    }

    var body: some View {
        layout {
            VStack(alignment: .leading, spacing: Space.x2) {
                FieldLabel(text: label)
                if concealed, let revealed {
                    Text(revealed)
                        .textStyle(.secret)
                        .foregroundStyle(palette.textPrimary)
                        .privacySensitive()
                } else if concealed {
                    Text("••••••••••••")
                        .textStyle(.secret)
                        .foregroundStyle(palette.textSecondary)
                        .accessibilityLabel("Hidden")
                } else {
                    Text(value)
                        .textStyle(.bodyLarge)
                        .foregroundStyle(palette.textPrimary)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            HStack(spacing: Space.x12) {
                buttons
            }
        }
        .padding(.vertical, Space.x8)
        .frame(minHeight: Size.fieldRow)
        .overlay(alignment: .bottom) {
            Rectangle()
                .fill(palette.borderDefault)
                .frame(height: 1)
        }
    }

    @ViewBuilder
    private var buttons: some View {
        if concealed, let onReveal {
            Button(action: onReveal) {
                Icon(revealed == nil ? .actionReveal : .actionConceal)
            }
            .buttonStyle(IconButtonStyle())
            .accessibilityLabel(revealed == nil ? "Show \(label.lowercased())" : "Hide \(label.lowercased())")
            .accessibilityIdentifier("reveal-\(label.lowercased())")
        }
        if let onCopy {
            Button(action: onCopy) {
                Icon(.actionCopy)
            }
            .buttonStyle(IconButtonStyle())
            .accessibilityLabel("Copy \(label.lowercased())")
            .accessibilityIdentifier("copy-\(label.lowercased())")
        }
    }
}

struct Banner: View {
    let text: String
    var title: String?
    var message: String?
    var warning = false
    var failure = false
    var dismiss: (() -> Void)?
    @Environment(\.palette) private var palette

    private var icon: (glyph: IconGlyph, color: Color) {
        if failure { return (.statusDanger, palette.danger) }
        if warning { return (.statusWarning, palette.warning) }
        return (.statusInfo, palette.textSecondary)
    }

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: Space.x12) {
            Icon(icon.glyph, size: Size.iconError)
                .foregroundStyle(icon.color)
            VStack(alignment: .leading, spacing: Space.x4) {
                if let title {
                    Text(title)
                        .textStyle(.label)
                        .accessibilityAddTraits(.isHeader)
                }
                Text(text)
                    .textStyle(.support)
                if let message {
                    VStack(alignment: .leading, spacing: Space.x4) {
                        Text("Server message")
                            .textStyle(.label)
                        Text(verbatim: "\u{2068}\(message)\u{2069}")
                            .textStyle(.support)
                            .accessibilityLabel(Text(verbatim: message))
                    }
                    .padding(.top, Space.x4)
                    .accessibilityElement(children: .combine)
                }
            }
            .foregroundStyle(failure ? palette.danger : palette.textPrimary)
            .lineLimit(nil)
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
            if let dismiss {
                Button(action: dismiss) {
                    Icon(.actionClose, size: Size.iconSm)
                }
                .buttonStyle(IconButtonStyle())
                .accessibilityLabel("Dismiss")
                .accessibilityIdentifier("dismiss-banner")
            }
        }
        .padding(.vertical, Space.x12)
        .padding(.horizontal, Space.x16)
        .background(failure ? palette.dangerSurface : palette.neutralSurface, in: .rect(cornerRadius: Radius.xl))
        .accessibilityElement(children: .contain)
        .accessibilityAddTraits(failure ? .isHeader : [])
        .task(id: text) {
            guard failure else { return }
            await announce(text)
        }
    }
}

struct Toast: View {
    let text: String
    var failure = false
    var dismiss: () -> Void
    @Environment(\.palette) private var palette

    var body: some View {
        HStack(spacing: Space.x12) {
            if failure {
                Icon(.statusWarning, size: Size.iconSm)
                    .foregroundStyle(palette.danger)
            }
            Text(text)
                .textStyle(.body)
                .foregroundStyle(failure ? palette.danger : palette.textPrimary)
            Button(action: dismiss) {
                Icon(.actionClose, size: Size.iconSm)
            }
            .buttonStyle(IconButtonStyle())
            .accessibilityLabel("Dismiss")
            .accessibilityIdentifier("dismiss-toast")
        }
        .padding(.leading, Space.x16)
        .padding(.trailing, Space.x8)
        .padding(.vertical, Space.x8)
        .background(failure ? palette.dangerSurface : palette.overlay, in: .rect(cornerRadius: Radius.lg))
        .overlay {
            RoundedRectangle(cornerRadius: Radius.lg)
                .stroke(failure ? palette.danger : palette.borderDefault, lineWidth: 1)
        }
        .shadow(color: .black.opacity(0.24), radius: 12, y: 6)
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("toast")
        .task { await announce(text) }
    }
}

struct EmptyStateView<Action: View>: View {
    let title: String
    var text = ""
    @ViewBuilder var action: Action
    @Environment(\.palette) private var palette

    var body: some View {
        VStack(spacing: Space.x8) {
            Text(title)
                .textStyle(.title)
                .foregroundStyle(palette.textPrimary)
            if !text.isEmpty {
                Text(text)
                    .textStyle(.body)
                    .foregroundStyle(palette.textSecondary)
            }
            action
        }
        .multilineTextAlignment(.center)
        .frame(maxWidth: 320)
        .padding(Space.x24)
    }
}

extension EmptyStateView where Action == EmptyView {
    init(title: String, text: String = "") {
        self.init(title: title, text: text) { EmptyView() }
    }
}
