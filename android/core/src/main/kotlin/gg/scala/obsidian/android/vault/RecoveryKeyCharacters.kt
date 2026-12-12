package gg.scala.obsidian.android.vault

const val RECOVERY_KEY_LENGTH = 56

private const val CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

fun recoveryKeyCharacters(typed: String): String = typed
    .uppercase()
    .replace('O', '0')
    .replace('I', '1')
    .replace('L', '1')
    .filter(CROCKFORD::contains)
    .take(RECOVERY_KEY_LENGTH)
