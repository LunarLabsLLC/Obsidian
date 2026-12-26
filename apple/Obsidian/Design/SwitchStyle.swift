#if os(iOS)
import SwiftUI

struct SwitchStyle: ToggleStyle {
    func makeBody(configuration: Configuration) -> some View {
        Switch(configuration: configuration)
            .accessibilityRepresentation {
                Toggle(isOn: configuration.$isOn) { configuration.label }
                    .toggleStyle(.switch)
            }
    }
}

private struct Switch: View {
    let configuration: ToggleStyleConfiguration
    @Environment(\.palette) private var palette
    @Environment(\.isEnabled) private var isEnabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        let on = configuration.isOn
        let lit = on && isEnabled
        Button {
            configuration.isOn.toggle()
        } label: {
            Capsule()
                .fill(lit ? palette.accent : palette.borderDefault)
                .strokeBorder(lit ? palette.accent : palette.borderStrong, lineWidth: 1)
                .overlay(alignment: on ? .trailing : .leading) {
                    Circle()
                        .fill(lit ? palette.textOnAccent : palette.textSecondary)
                        .frame(width: 22, height: 22)
                        .padding(3)
                }
                .frame(width: 48, height: 28)
                .frame(minHeight: Size.touch)
                .contentShape(.rect)
        }
        .buttonStyle(.plain)
        .animation(reduceMotion ? Motion.reduced : Motion.standard, value: on)
    }
}
#endif
