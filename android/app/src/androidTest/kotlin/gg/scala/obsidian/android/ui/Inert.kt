package gg.scala.obsidian.android.ui

fun inertActions(biometricUnlock: () -> Unit = {}) = VaultActions(
    password = {},
    repeat = {},
    toggleReveal = {},
    createVault = {},
    copyRecoveryKey = {},
    recoveryKeySaved = {},
    unlock = {},
    biometricUnlock = biometricUnlock,
    search = {},
    open = {},
    closeDetail = {},
    newLogin = {},
    editDetail = {},
    changeDraft = {},
    cancelDraft = {},
    saveDraft = {},
    reveal = {},
    copy = { _, _ -> },
    clearNotice = {},
    lock = {},
)
