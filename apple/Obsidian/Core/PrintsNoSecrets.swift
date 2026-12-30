protocol PrintsNoSecrets: CustomReflectable {}

extension PrintsNoSecrets {
    var customMirror: Mirror { Mirror(self, children: [:]) }
}
