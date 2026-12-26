import SwiftUI

struct GeneratorScreen: View {
    let pushed: Bool
    @State private var closing = PasswordGenerator.Options()
    @EnvironmentObject private var model: AppModel
    @Environment(\.palette) private var palette
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.dynamicTypeSize) private var typeSize

    private var options: PasswordGenerator.Options {
        model.generator?.options ?? closing
    }

    private var failed: Bool {
        model.generator.map { $0.password == nil } ?? false
    }

    private var revealed: Bool {
        model.generator?.revealed ?? false
    }

    private var layout: AnyLayout {
        typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .leading, spacing: 0))
            : AnyLayout(HStackLayout(spacing: Space.x20))
    }

    var body: some View {
        EditorPage(pushed: pushed) {
            BackLink(title: model.editing?.heading ?? "") { model.generator = nil }
        } content: {
            title
            result
                .padding(.vertical, Space.x24)
            length
            Hairline()
            option("Uppercase letters", \.uppercase)
            Hairline()
            option("Digits", \.digits)
            Hairline()
            option("Symbols", \.symbols)
        } action: {
            Button("Use password") { model.useGeneratedPassword() }
                .buttonStyle(PrimaryButtonStyle.editor())
                .disabled(failed)
                .accessibilityIdentifier("use-generated-password")
        }
        .onChange(of: model.generator?.options, initial: true) { _, options in
            if let options { closing = options }
        }
        .onChange(of: scenePhase) { _, phase in
            if phase != .active { model.generator?.revealed = false }
        }
    }

    private var title: some View {
        Text("Generator")
            #if os(macOS)
            .textStyle(.listTitle)
            .padding(.top, Space.x12)
            #else
            .textStyle(.pageTitle)
            #endif
            .foregroundStyle(palette.textPrimary)
            .accessibilityAddTraits(.isHeader)
    }

    private var result: some View {
        InputBox(radius: Radius.key, height: Size.tallField) {
            password
                .foregroundStyle(palette.textPrimary)
                .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)
                .clipped()
                .accessibilityIdentifier("generated-password")
            if !failed {
                Button {
                    model.generator?.revealed.toggle()
                } label: {
                    Icon(revealed ? .actionConceal : .actionReveal)
                }
                .buttonStyle(IconButtonStyle())
                .padding(.vertical, -Space.x4)
                .accessibilityLabel(revealed ? "Hide password" : "Show password")
            }
            Button {
                model.generatePassword(options)
            } label: {
                Icon(.actionRegenerate)
            }
            .buttonStyle(IconButtonStyle())
            .padding(.vertical, -Space.x4)
            .accessibilityLabel(failed ? "Retry generation" : "Regenerate")
            .accessibilityIdentifier("regenerate-password")
        }
    }

    @ViewBuilder
    private var password: some View {
        if failed {
            Text("Couldn’t generate a password")
                .textStyle(.bodyLarge)
                .task { await announce("Couldn’t generate a password") }
        } else if revealed, let text = model.generator?.text {
            Text(verbatim: text)
                .textStyle(.keyText)
                .fixedSize(horizontal: false, vertical: true)
                .privacySensitive()
        } else {
            Text(String(repeating: "•", count: options.length))
                .textStyle(.generatedDots)
                .lineLimit(1)
                .fixedSize()
                .accessibilityLabel("Password generated, hidden")
        }
    }

    private var length: some View {
        layout {
            Text("Length")
                .textStyle(.value)
                .accessibilityHidden(true)
            LengthSlider(length: binding(\.length))
            Text("\(options.length)")
                .textStyle(.value, weight: .semibold)
                .frame(minWidth: Space.x24, alignment: .trailing)
                .accessibilityHidden(true)
        }
        .foregroundStyle(palette.textPrimary)
        .frame(minHeight: Size.row - 1)
    }

    private func option(_ label: String, _ path: WritableKeyPath<PasswordGenerator.Options, Bool>) -> some View {
        HStack(spacing: Space.x12) {
            Text(label)
                .textStyle(.value)
                .foregroundStyle(palette.textPrimary)
                .accessibilityHidden(true)
            Spacer(minLength: 0)
            Toggle(label, isOn: binding(path))
                .labelsHidden()
                #if os(iOS)
                .toggleStyle(SwitchStyle())
                #else
                .toggleStyle(.switch)
                .tint(palette.accent)
                #endif
        }
        .frame(minHeight: Size.row - 1)
    }

    private func binding<Value: Equatable>(
        _ path: WritableKeyPath<PasswordGenerator.Options, Value>
    ) -> Binding<Value> {
        Binding(
            get: { options[keyPath: path] },
            set: { value in
                guard model.generator != nil, options[keyPath: path] != value else { return }
                var changed = options
                changed[keyPath: path] = value
                model.generatePassword(changed)
            }
        )
    }
}
