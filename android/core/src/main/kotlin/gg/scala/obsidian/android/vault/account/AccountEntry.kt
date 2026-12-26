package gg.scala.obsidian.android.vault.account

/**
 * @author Luna
 * @date 2026-12-25
 */
data class AccountEntry(
    val account: String,
    val server: String?,
    val synced: Boolean,
    val sealedKey: String,
)
