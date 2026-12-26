package gg.scala.obsidian.android.vault

import gg.scala.obsidian.ffi.NewProtection
import gg.scala.obsidian.ffi.ObsidianStore
import gg.scala.obsidian.ffi.PasswordProfile
import java.io.File

fun VaultSession.createLocal(file: File, password: ByteArray): String {
    ObsidianStore(file.path).use {
        it.createWithPendingRecoveryKey(NewProtection.Password(password, PasswordProfile.STANDARD))
    }
    unlockWithPassword(password)
    return pendingRecoveryKey()
}
