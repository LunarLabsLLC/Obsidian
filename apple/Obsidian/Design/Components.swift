import SwiftUI

struct BrandMark: View {
    let size: CGFloat
    @Environment(\.palette) private var palette

    var body: some View {
        Circle()
            .fill(palette.textPrimary)
            .frame(width: size, height: size)
            .overlay {
                Ellipse()
                    .frame(width: size * 0.872, height: size * 0.544)
                    .rotationEffect(.degrees(-40))
                    .blendMode(.destinationOut)
            }
            .compositingGroup()
            .accessibilityHidden(true)
    }
}

struct PrimaryButtonStyle: ButtonStyle {
    @Environment(\.palette) private var palette
    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .textStyle(.bodyLarge)
            .fontWeight(.medium)
            .multilineTextAlignment(.center)
            .padding(.horizontal, Space.x16)
            .padding(.vertical, Space.x8)
            .frame(maxWidth: .infinity, minHeight: Size.touch)
            .background(background(configuration.isPressed), in: .rect(cornerRadius: Radius.md))
            .foregroundStyle(isEnabled ? palette.textOnAccent : palette.textDisabled)
            .contentShape(.rect)
    }

    private func background(_ pressed: Bool) -> Color {
        guard isEnabled else { return palette.selected }
        return pressed ? palette.accentPressed : palette.accent
    }
}

struct QuietButtonStyle: ButtonStyle {
    @Environment(\.palette) private var palette
    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .textStyle(.bodyLarge)
            .fontWeight(.medium)
            .multilineTextAlignment(.center)
            .padding(.horizontal, Space.x16)
            .padding(.vertical, Space.x8)
            .frame(maxWidth: .infinity, minHeight: Size.touch)
            .background(configuration.isPressed ? palette.selected : .clear, in: .rect(cornerRadius: Radius.md))
            .overlay {
                RoundedRectangle(cornerRadius: Radius.md)
                    .stroke(palette.borderDefault, lineWidth: 1)
            }
            .foregroundStyle(isEnabled ? palette.textPrimary : palette.textDisabled)
            .contentShape(.rect)
    }
}

struct TextButtonStyle: ButtonStyle {
    @Environment(\.palette) private var palette
    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .textStyle(.body)
            .fontWeight(.medium)
            .multilineTextAlignment(.center)
            .padding(.horizontal, Space.x16)
            .padding(.vertical, Space.x8)
            .frame(maxWidth: .infinity, minHeight: Size.touch)
            .background(configuration.isPressed ? palette.selected : .clear, in: .rect(cornerRadius: Radius.md))
            .foregroundStyle(isEnabled ? palette.textSecondary : palette.textDisabled)
            .contentShape(.rect)
    }
}

struct IconButtonStyle: ButtonStyle {
    @Environment(\.palette) private var palette

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .frame(width: Size.touch, height: Size.touch)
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
        if busy {
            ProgressView()
                .accessibilityLabel(busyText)
                .task { await announce(busyText) }
        } else {
            Text(text)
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

struct SwitchStyle: ToggleStyle {
    @Environment(\.palette) private var palette
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func makeBody(configuration: Configuration) -> some View {
        Button {
            configuration.isOn.toggle()
        } label: {
            HStack(spacing: Space.x12) {
                configuration.label
                    .frame(maxWidth: .infinity, alignment: .leading)
                track(configuration.isOn)
            }
            .frame(minHeight: Size.touch)
            .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .animation(reduceMotion ? Motion.reduced : Motion.standard, value: configuration.isOn)
        .accessibilityRepresentation {
            Toggle(isOn: configuration.$isOn) { configuration.label }
        }
    }

    private func track(_ on: Bool) -> some View {
        Capsule()
            .fill(on ? palette.accent : palette.inset)
            .frame(width: Size.control, height: Space.x24)
            .overlay {
                if !on {
                    Capsule().stroke(palette.borderStrong, lineWidth: 1)
                }
            }
            .overlay(alignment: on ? .trailing : .leading) {
                Circle()
                    .fill(on ? palette.textOnAccent : palette.textSecondary)
                    .frame(width: Space.x16, height: Space.x16)
                    .padding(Space.x4)
            }
    }
}

struct FieldLabel: View {
    let text: String
    @Environment(\.palette) private var palette

    var body: some View {
        Text(text)
            .textStyle(.label)
            .foregroundStyle(palette.textSecondary)
    }
}

struct FieldError: View {
    static let anchor = "inline-error"
    let text: String
    @Environment(\.palette) private var palette

    var body: some View {
        Text(text)
            .textStyle(.bodySmall)
            .foregroundStyle(palette.danger)
            .task(id: text) { await announce(text) }
            .id(Self.anchor)
    }
}

struct FlowScroll<Content: View>: View {
    let error: String?
    @ViewBuilder var content: Content

    var body: some View {
        ScrollViewReader { scroll in
            ScrollView {
                content
            }
            .onChange(of: error) { reveal(scroll) }
            .onScrollGeometryChange(for: CGFloat.self) { geometry in
                geometry.contentInsets.bottom
            } action: { _, _ in
                reveal(scroll)
            }
        }
    }

    private func reveal(_ scroll: ScrollViewProxy) {
        guard error != nil else { return }
        scroll.scrollTo(FieldError.anchor, anchor: .bottom)
    }
}

func announce(_ text: String) async {
    try? await Task.sleep(for: .milliseconds(120))
    AccessibilityNotification.Announcement(text).post()
}

struct InputBox<Content: View>: View {
    var invalid = false
    @ViewBuilder var content: Content
    @Environment(\.palette) private var palette

    var body: some View {
        HStack(spacing: Space.x4) {
            content
        }
        .padding(.leading, Space.x16)
        .padding(.trailing, Space.x4)
        .padding(.vertical, Space.x8)
        .frame(minHeight: Size.touch)
        .background(palette.inset, in: .rect(cornerRadius: Radius.md))
        .overlay {
            RoundedRectangle(cornerRadius: Radius.md)
                .stroke(invalid ? palette.danger : palette.borderStrong, lineWidth: 1)
        }
    }
}

struct SecretField: View {
    let label: String
    @Binding var text: String
    var invalid = false
    var submit: (() -> Void)?
    @State private var revealed = false
    @Environment(\.palette) private var palette
    @Environment(\.scenePhase) private var scenePhase

    var body: some View {
        InputBox(invalid: invalid) {
            Group {
                if revealed {
                    TextField("", text: $text)
                } else {
                    SecureField("", text: $text)
                }
            }
            .textStyle(.secret)
            .textFieldStyle(.plain)
            .labelsHidden()
            .accessibilityLabel(label)
            .onSubmit { submit?() }
            #if os(iOS)
            .textInputAutocapitalization(.never)
            .keyboardType(.asciiCapable)
            .textContentType(nil)
            #endif
            .autocorrectionDisabled()
            .writingToolsBehavior(.disabled)
            .onChange(of: scenePhase) { _, phase in
                if phase != .active { revealed = false }
            }

            Button {
                revealed.toggle()
            } label: {
                Image(systemName: revealed ? "eye.slash" : "eye")
                    .font(.system(size: Size.icon))
            }
            .buttonStyle(IconButtonStyle())
            .accessibilityLabel(revealed ? "Hide \(label.lowercased())" : "Show \(label.lowercased())")
        }
    }
}

struct PlainField: View {
    let label: String
    @Binding var text: String
    var icon: String?
    var keyboard: FieldKeyboard = .text
    var invalid = false
    @Environment(\.palette) private var palette

    enum FieldKeyboard {
        case text, url, email
    }

    var body: some View {
        InputBox(invalid: invalid) {
            if let icon {
                Image(systemName: icon)
                    .font(.system(size: Size.icon))
                    .foregroundStyle(palette.textTertiary)
            }
            TextField("", text: $text)
                .textStyle(.bodyLarge)
                .textFieldStyle(.plain)
                .accessibilityLabel(label)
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
    let title: String
    let subtitle: String
    @Environment(\.palette) private var palette

    var body: some View {
        HStack(spacing: Space.x12) {
            Tile(text: String(title.prefix(1)), size: Size.tileRow)
            VStack(alignment: .leading, spacing: Space.x2) {
                Text(title)
                    .textStyle(.body)
                    .fontWeight(.medium)
                    .foregroundStyle(palette.textPrimary)
                    .lineLimit(1)
                if !subtitle.isEmpty {
                    Text(subtitle)
                        .textStyle(.label)
                        .fontWeight(.regular)
                        .foregroundStyle(palette.textSecondary)
                        .lineLimit(1)
                }
            }
            Spacer(minLength: Space.x8)
            Image(systemName: "chevron.right")
                .font(.system(size: Size.iconSm))
                .foregroundStyle(palette.textTertiary)
        }
        .padding(.horizontal, Space.x16)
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
                Image(systemName: revealed == nil ? "eye" : "eye.slash")
                    .font(.system(size: Size.icon))
            }
            .buttonStyle(IconButtonStyle())
            .accessibilityLabel(revealed == nil ? "Show \(label.lowercased())" : "Hide \(label.lowercased())")
            .accessibilityIdentifier("reveal-\(label.lowercased())")
        }
        if let onCopy {
            Button(action: onCopy) {
                Image(systemName: "doc.on.doc")
                    .font(.system(size: Size.icon))
            }
            .buttonStyle(IconButtonStyle())
            .accessibilityLabel("Copy \(label.lowercased())")
            .accessibilityIdentifier("copy-\(label.lowercased())")
        }
    }
}

struct Banner: View {
    let text: String
    var failure = false
    var dismiss: (() -> Void)?
    @Environment(\.palette) private var palette

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: Space.x8) {
            Image(systemName: failure ? "exclamationmark.triangle" : "info.circle")
                .font(.system(size: Size.iconSm))
            Text(text)
                .textStyle(.bodySmall)
                .frame(maxWidth: .infinity, alignment: .leading)
            if let dismiss {
                Button(action: dismiss) {
                    Image(systemName: "xmark")
                        .font(.system(size: Size.iconSm))
                }
                .buttonStyle(IconButtonStyle())
                .accessibilityLabel("Dismiss")
                .accessibilityIdentifier("dismiss-banner")
            }
        }
        .padding(Space.x12)
        .foregroundStyle(failure ? palette.danger : palette.textSecondary)
        .background(failure ? palette.dangerSurface : palette.neutralSurface, in: .rect(cornerRadius: Radius.md))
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
                Image(systemName: "exclamationmark.triangle")
                    .font(.system(size: Size.iconSm))
                    .foregroundStyle(palette.danger)
            }
            Text(text)
                .textStyle(.body)
                .foregroundStyle(failure ? palette.danger : palette.textPrimary)
            Button(action: dismiss) {
                Image(systemName: "xmark")
                    .font(.system(size: Size.iconSm))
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
