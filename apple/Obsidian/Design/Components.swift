import ObsidianVault
import SwiftUI
#if os(iOS)
import UIKit
#endif

struct Icon: View {
    let glyph: IconGlyph
    let size: CGFloat
    let bold: Bool

    init(_ glyph: IconGlyph, size: CGFloat = Size.icon, bold: Bool = false) {
        self.glyph = glyph
        self.size = size
        self.bold = bold
    }

    var body: some View {
        let scale = size / IconGlyph.grid
        let outline = glyph.outline.applying(CGAffineTransform(scaleX: scale, y: scale))
        outline
            .fill(.foreground)
            .overlay {
                if bold {
                    outline.stroke(.foreground, style: StrokeStyle(lineWidth: Size.iconBold * scale, lineJoin: .round))
                }
            }
            .layoutDirectionBehavior(glyph == .chevronLeft || glyph == .chevronRight ? .mirrors : .fixed)
            .frame(width: size, height: size)
            .accessibilityHidden(true)
    }
}

struct PrimaryButtonStyle: ButtonStyle {
    var icon = IconGlyph.keyEnter
    var busy = false
    var done = false
    var compact = false
    var keepsIcon = false
    var boldIcon = false

    func makeBody(configuration: Configuration) -> some View {
        PrimaryKey(
            configuration: configuration, icon: done ? .actionConfirm : icon, busy: busy, done: done, compact: compact,
            keepsIcon: keepsIcon, boldIcon: boldIcon
        )
    }
}

private struct PrimaryKey: View {
    let configuration: ButtonStyleConfiguration
    let icon: IconGlyph
    let busy: Bool
    let done: Bool
    let compact: Bool
    let keepsIcon: Bool
    let boldIcon: Bool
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
        return done ? palette.textOnSuccess : palette.textOnAccent
    }

    private var capWidth: CGFloat { compact ? Size.compactCap : Size.cap }
    private var inset: CGFloat { compact ? Space.x16 : Space.x20 }

    var body: some View {
        configuration.label
            .textStyle(compact ? .rowTitle : .action)
            .multilineTextAlignment(.leading)
            .padding(.vertical, Space.x8)
            .padding(.leading, inset)
            .padding(.trailing, active || keepsIcon ? capWidth + (compact ? Space.x16 : Space.x12) : inset)
            .frame(
                maxWidth: compact ? nil : .infinity,
                minHeight: compact ? Size.compactKey : Size.key,
                alignment: .leading
            )
            .background(alignment: .trailing) {
                if active {
                    cap
                } else if keepsIcon {
                    Icon(icon, bold: boldIcon)
                        .offset(x: Space.x2)
                        .frame(width: capWidth)
                }
            }
            .background(fill)
            .clipShape(.rect(cornerRadius: compact ? Radius.xl : Radius.key))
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
                Icon(icon, bold: boldIcon)
                    .offset(x: Space.x2)
            }
        }
        .frame(width: capWidth)
        .accessibilityHidden(true)
    }
}

struct TextButtonStyle: ButtonStyle {
    var inset = Space.x16
    var style = TypeStyle.quietAction
    @Environment(\.palette) private var palette
    @Environment(\.isEnabled) private var isEnabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .textStyle(style)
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
    var strong = false
    @Environment(\.palette) private var palette

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .frame(width: size, height: size)
            .background(configuration.isPressed ? palette.selected : .clear, in: .rect(cornerRadius: Radius.md))
            .foregroundStyle(strong ? palette.textPrimary : palette.textSecondary)
            .contentShape(.rect)
    }
}

struct QuietKeyStyle: ButtonStyle {
    @Environment(\.palette) private var palette
    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .textStyle(.rowTitle)
            .padding(.horizontal, Space.x16)
            .frame(minHeight: 37)
            .foregroundStyle(isEnabled ? palette.textPrimary : palette.textSecondary)
            .background(configuration.isPressed ? palette.selected : palette.canvas, in: .rect(cornerRadius: Radius.window))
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

#if os(iOS)
struct KeyBar<Content: View>: View {
    var typing = false
    @ViewBuilder var content: Content
    @Environment(\.palette) private var palette

    var body: some View {
        content
            .padding(.horizontal, Space.x20)
            .padding(.top, Space.x16)
            .padding(.bottom, typing ? Space.x12 : Size.barBottom)
            .overlay(alignment: .top) { Hairline() }
            .frame(maxWidth: Size.detailColumn + Space.x48)
            .frame(maxWidth: .infinity)
            .background(palette.surface)
    }
}
#endif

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
    var small = false
    @Environment(\.palette) private var palette

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: small ? Space.x4 + Space.x2 : Space.x8) {
            Icon(.statusDanger, size: small ? Size.iconSm : Size.iconError, bold: small)
                .alignmentGuide(.firstTextBaseline) { $0.height - (small ? Space.x2 : 0) }
            Text(text)
                .textStyle(small ? .fieldLabel : .support)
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
    var filled = false
    var radius: CGFloat?
    var height: CGFloat?
    @ViewBuilder var content: Content
    @Environment(\.palette) private var palette

    private var corner: CGFloat { radius ?? (filled ? Radius.search : Radius.field) }

    var body: some View {
        HStack(spacing: Space.x4) {
            content
        }
        .padding(.leading, filled ? Space.x12 : Space.x16)
        .padding(.trailing, Space.x4)
        .padding(.vertical, Space.x8)
        .frame(minHeight: height ?? (filled ? Size.searchBar : Size.field))
        .background(filled ? palette.inset : palette.surface, in: .rect(cornerRadius: corner))
        .overlay {
            if !filled {
                RoundedRectangle(cornerRadius: corner)
                    .strokeBorder(invalid ? palette.danger : palette.borderStrong, lineWidth: 1)
            }
        }
        .overlay {
            if focused {
                RoundedRectangle(cornerRadius: corner + Size.focusOutset)
                    .strokeBorder(palette.borderFocus, lineWidth: Size.focusRing)
                    .padding(-Size.focusOutset)
            }
        }
    }
}

struct SecretField: View, PrintsNoSecrets {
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
    @Environment(\.legibilityWeight) private var legibility
    @ScaledMetric(relativeTo: .body) private var promptSize = TypeStyle.bodyLarge.spec.size

    private var promptFont: PlatformFont {
        TypeStyle.bodyLarge.font(size: promptSize, bold: legibility == .bold)
    }

    private var promptTracking: CGFloat { TypeStyle.bodyLarge.spec.tracking * promptSize }

    private var placeholder: Text? {
        prompt.map {
            Text($0)
                .font(Font(promptFont as CTFont))
                .tracking(promptTracking)
                .foregroundStyle(palette.textSecondary)
        }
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
            .padding(.vertical, -Space.x4)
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
                promptFont: promptFont,
                promptTracking: promptTracking,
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
        SecretInput(label: label, text: $text, prompt: placeholder, revealed: revealed)
            .textStyle(.secret)
            .focused(focus ?? $ownFocus)
            .onSubmit { submit?() }
    }
}

struct SecretInput: View, PrintsNoSecrets {
    let label: String
    @Binding var text: String
    var prompt: Text?
    let revealed: Bool

    var body: some View {
        Group {
            if revealed {
                TextField("", text: $text, prompt: prompt)
            } else {
                SecureField("", text: $text, prompt: prompt)
            }
        }
        .textFieldStyle(.plain)
        .labelsHidden()
        .accessibilityLabel(label)
        #if os(iOS)
        .textInputAutocapitalization(.never)
        .keyboardType(.asciiCapable)
        .textContentType(nil)
        #endif
        .autocorrectionDisabled()
        .writingToolsBehavior(.disabled)
    }
}

struct PlainField: View, PrintsNoSecrets {
    let label: String
    @Binding var text: String
    var prompt: String?
    var keyboard: FieldKeyboard = .text
    var invalid = false
    var focus: FocusState<Bool>.Binding?
    @FocusState private var ownFocus: Bool
    @Environment(\.palette) private var palette

    enum FieldKeyboard {
        case text, url, email
    }

    var body: some View {
        InputBox(invalid: invalid, focused: focus?.wrappedValue ?? ownFocus) {
            TextField("", text: $text, prompt: prompt.map { Text($0).foregroundStyle(palette.textSecondary) })
                .textStyle(.bodyLarge)
                .textFieldStyle(.plain)
                .accessibilityLabel(label)
                .focused(focus ?? $ownFocus)
                .autocorrectionDisabled()
                .keyboard(keyboard)
        }
    }
}

extension View {
    func keyboard(_ kind: PlainField.FieldKeyboard) -> some View {
        #if os(iOS)
        return textInputAutocapitalization(kind == .text ? .sentences : .never)
            .keyboardType(kind == .url ? .URL : kind == .email ? .emailAddress : .default)
        #else
        return self
        #endif
    }
}

struct Hairline: View {
    @Environment(\.palette) private var palette

    var body: some View {
        Rectangle()
            .fill(palette.borderDefault)
            .frame(height: 1)
            .accessibilityHidden(true)
    }
}

struct ItemRow: View {
    let item: ItemSummary
    var selected = false
    var flag: SecurityCheck?
    @Environment(\.palette) private var palette

    #if os(macOS)
    private let gap = Space.x4
    #else
    private let gap = Space.x4 + Space.x2
    #endif

    var body: some View {
        HStack(spacing: Space.x12) {
            ItemTile(item: item, size: Size.tileRow)
            VStack(alignment: .leading, spacing: gap) {
                Text(item.title)
                    .textStyle(.rowTitle, weight: selected ? .bold : nil)
                    .foregroundStyle(palette.textPrimary)
                    .lineLimit(1)
                #if os(iOS)
                label(gap: Space.x4, weight: .semibold)
                #endif
                if !item.subtitle.isEmpty {
                    Text(item.subtitle)
                        .textStyle(.rowDetail)
                        .foregroundStyle(palette.textSecondary)
                        .lineLimit(1)
                }
            }
            Spacer(minLength: Space.x8)
            #if os(macOS)
            label(gap: Space.x4 + Space.x2, weight: .medium)
                .fixedSize()
            #endif
        }
        .padding(.leading, Size.rowInset)
        #if os(iOS)
        .padding(.vertical, Space.x12)
        #endif
        .frame(minHeight: Size.itemRow)
        .contentShape(.rect)
    }

    @ViewBuilder
    private func label(gap: CGFloat, weight: Font.Weight) -> some View {
        if let flag {
            let breached = flag == .breached
            HStack(spacing: gap) {
                Icon(breached ? .statusDanger : .statusWarning, size: Size.iconSm)
                Text(breached ? "Breached" : "Reused")
                    .textStyle(.bodySmall, weight: weight)
            }
            .foregroundStyle(breached ? palette.danger : palette.warning)
        }
    }
}

struct FieldRow<Content: View, Buttons: View>: View {
    let label: String
    var focused = false
    var last = false
    @ViewBuilder var content: Content
    @ViewBuilder var buttons: Buttons
    @Environment(\.palette) private var palette
    @Environment(\.dynamicTypeSize) private var typeSize

    #if os(macOS)
    private let spacing = (value: Space.x4, buttons: Space.x4)
    #else
    private let spacing = (value: Space.x8, buttons: CGFloat(0))
    #endif

    private var layout: AnyLayout {
        typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: Space.x4))
            : AnyLayout(HStackLayout(alignment: .center, spacing: Space.x12))
    }

    var body: some View {
        VStack(spacing: 0) {
            layout {
                VStack(alignment: .leading, spacing: spacing.value) {
                    Text(label)
                        .textStyle(.valueLabel)
                        .foregroundStyle(palette.textSecondary)
                    content
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                HStack(spacing: spacing.buttons) {
                    buttons
                }
            }
            .padding(.vertical, Space.x8)
            .frame(minHeight: Size.fieldRow - 1)
            if !last { Hairline() }
        }
        .overlay(alignment: .bottom) {
            if focused { FocusLine() }
        }
    }
}

struct FocusLine: View {
    @Environment(\.palette) private var palette

    var body: some View {
        Rectangle()
            .fill(palette.link)
            .frame(height: Space.x2)
            .accessibilityHidden(true)
    }
}

struct ValueRow<Buttons: View>: View, PrintsNoSecrets {
    let label: String
    let value: Text
    var style = TypeStyle.value
    var concealed = false
    var revealed: String?
    var last = false
    @ViewBuilder var buttons: Buttons
    @Environment(\.palette) private var palette

    var body: some View {
        FieldRow(label: label, last: last) {
            content
        } buttons: {
            buttons
        }
    }

    @ViewBuilder
    private var content: some View {
        if concealed, let revealed {
            Text(revealed)
                .textStyle(.secret)
                .foregroundStyle(palette.textPrimary)
                .privacySensitive()
        } else if concealed {
            Text("••••••••••••")
                .textStyle(.dots)
                .foregroundStyle(palette.textPrimary)
                .accessibilityLabel("Hidden")
        } else {
            value
                .textStyle(style)
                .foregroundStyle(palette.textPrimary)
        }
    }
}

struct Banner: View {
    let text: String
    var title: String?
    var message: String?
    var warning = false
    var failure = false
    var notice = false
    var dismiss: (() -> Void)?
    @Environment(\.palette) private var palette

    private var icon: (glyph: IconGlyph, color: Color) {
        if failure { return (.statusDanger, palette.danger) }
        if warning { return (.statusWarning, palette.warning) }
        return (.statusInfo, palette.textSecondary)
    }

    var body: some View {
        HStack(alignment: notice ? .center : .firstTextBaseline, spacing: Space.x12) {
            Icon(icon.glyph, size: notice ? Size.icon : Size.iconError)
                .foregroundStyle(icon.color)
            VStack(alignment: .leading, spacing: Space.x4) {
                if let title {
                    Text(title)
                        .textStyle(.label)
                        .accessibilityAddTraits(.isHeader)
                }
                Text(text)
                    .textStyle(notice ? .fieldLabel : .support)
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
            .foregroundStyle(failure && !notice ? palette.danger : palette.textPrimary)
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
        .background(notice ? palette.inset : failure ? palette.dangerSurface : palette.neutralSurface, in: .rect(cornerRadius: Radius.xl))
        .accessibilityElement(children: .contain)
        .accessibilityAddTraits(failure ? .isHeader : [])
        .task(id: text) {
            guard failure else { return }
            await announce(text)
        }
    }
}

struct CopiedBar: View {
    let text: String
    var dismiss: () -> Void
    @Environment(\.palette) private var palette

    var body: some View {
        HStack(spacing: Space.x8) {
            Icon(.actionConfirm, size: Size.iconRow)
            Text(text)
                .textStyle(.support, weight: .semibold)
                .fixedSize(horizontal: false, vertical: true)
        }
        .foregroundStyle(palette.surface)
        .padding(.horizontal, Space.x16)
        .padding(.vertical, Space.x12)
        .background(palette.textPrimary, in: .rect(cornerRadius: Radius.xl))
        .onTapGesture(perform: dismiss)
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("toast")
        .task { await announce(text) }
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
