public protocol PrintsNoSecrets: CustomReflectable {}

public extension PrintsNoSecrets {
    var customMirror: Mirror { Mirror(self, children: [:]) }
}

extension AccountCreated: PrintsNoSecrets {}
extension ItemFieldView: PrintsNoSecrets {}
extension ItemView: PrintsNoSecrets {}
extension LoginInput: PrintsNoSecrets {}
extension OpenedLogin: PrintsNoSecrets {}
