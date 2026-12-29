package gg.scala.obsidian.android.ui.component

import androidx.annotation.DrawableRes
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.clearAndSetSemantics
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import gg.scala.obsidian.android.R
import gg.scala.obsidian.android.shownIcon
import gg.scala.obsidian.android.ui.theme.Sizes
import gg.scala.obsidian.android.ui.theme.colors
import gg.scala.obsidian.ffi.VaultIcon
import gg.scala.obsidian.ffi.VaultView
import java.util.Locale

private const val CORNER_PERCENT = 28
private const val LETTER_SCALE = 36f / 64f
private const val GLYPH_SCALE = 0.5f

private val tones = listOf(
    Color(0xFF28478B) to Color(0xFF365FC0),
    Color(0xFF403476) to Color(0xFF5C4D98),
    Color(0xFF155768) to Color(0xFF217084),
    Color(0xFF3D445D) to Color(0xFF5C6484),
)

private val pictures = listOf(
    Regex("(e?mail|webmail|gmail|outlook|hotmail|proton|protonmail|fastmail|yahoo|inbox)") to R.drawable.tile_mail,
    Regex("(git|github|gitlab|gitea|forgejo|codeberg|bitbucket|forge|sourcehut)") to R.drawable.tile_code,
    Regex("(shop|store|market|amazon|ebay|etsy|shopify|aliexpress)") to R.drawable.tile_shop,
    Regex("(.*bank|banking|bankof.*|paypal|revolut|monzo|wise|chase|hsbc|barclays)") to R.drawable.tile_bank,
    Regex("(works?|workspace|workday)") to R.drawable.tile_works,
    Regex("(tv|video|streaming|stream|netflix|youtube|twitch|hulu|disneyplus|vimeo)") to R.drawable.tile_video,
)

private val glyphs = mapOf(
    "password" to R.drawable.ic_field_password,
    "note" to R.drawable.ic_item_note,
    "card" to R.drawable.ic_item_card,
    "identity" to R.drawable.ic_item_identity,
    "wifi" to R.drawable.ic_item_wifi,
    "alias" to R.drawable.ic_field_email,
    "passkey" to R.drawable.ic_item_passkey,
    "document" to R.drawable.ic_item_document,
    "ssh-key" to R.drawable.ic_item_ssh_key,
    "api-credential" to R.drawable.ic_item_api_credential,
    "database" to R.drawable.ic_item_database,
    "server" to R.drawable.ic_item_server,
    "env-file" to R.drawable.ic_item_env,
    "certificate" to R.drawable.ic_item_certificate,
    "license" to R.drawable.ic_item_licence,
    "recovery-codes" to R.drawable.ic_item_recovery_codes,
    "crypto-wallet" to R.drawable.ic_item_crypto_phrase,
    "custom" to R.drawable.ic_item_custom,
)

private val kindNames = mapOf(
    "wifi" to "Wi-Fi",
    "ssh-key" to "SSH key",
    "api-credential" to "API credential",
    "env-file" to "Environment file",
)

internal fun kindName(kind: String): String =
    kindNames[kind] ?: kind.replace('-', ' ').replaceFirstChar { it.uppercase(Locale.ROOT) }

@DrawableRes
internal fun kindGlyph(kind: String): Int =
    if (kind == "login") R.drawable.ic_item_login else glyphs[kind] ?: R.drawable.ic_item_custom

@DrawableRes
internal fun vaultGlyph(vault: VaultView): Int = vaultGlyph(vault.shownIcon)

@DrawableRes
internal fun vaultGlyph(icon: VaultIcon): Int = when (icon) {
    VaultIcon.HOME -> R.drawable.ic_vault_home
    VaultIcon.BRIEFCASE -> R.drawable.ic_vault_work
    VaultIcon.PEOPLE -> R.drawable.ic_vault_family
    VaultIcon.SERVER -> R.drawable.ic_vault_servers
    VaultIcon.PLANE -> R.drawable.ic_vault_travel
    VaultIcon.VAULT -> R.drawable.ic_nav_vault
}

@DrawableRes
internal fun loginPicture(host: String?): Int? {
    val words = host.orEmpty().lowercase(Locale.ROOT).split('.', '-')
    return pictures.firstOrNull { (kind, _) -> words.any(kind::matches) }?.second
}

@Composable
fun ItemTile(title: String, kind: String, host: String?, size: Dp = Sizes.tile) {
    val picture = loginPicture(host)
    val shape = Modifier.size(size).clip(RoundedCornerShape(CORNER_PERCENT))
    when {
        kind != "login" -> {
            val database = kind == "database"
            Box(
                modifier = shape.background(if (database) colors.databaseTile else colors.statusNeutralBg),
                contentAlignment = Alignment.Center,
            ) {
                Glyph(
                    icon = kindGlyph(kind),
                    description = null,
                    size = size * GLYPH_SCALE,
                    tint = if (database) colors.databaseTileFg else colors.statusNeutralFg,
                )
            }
        }
        picture != null -> Image(painterResource(picture), contentDescription = null, modifier = shape)
        else -> LoginTile(title, host, size = size)
    }
}

internal fun loginTone(host: String?, title: String): Int {
    val name = (host?.ifEmpty { null } ?: title).lowercase(Locale.ROOT)
    var hash = 0u
    name.codePoints().forEach { hash = hash * 31u + it.toUInt() }
    return (hash % tones.size.toUInt()).toInt()
}

@Composable
fun LoginTile(title: String, host: String?, modifier: Modifier = Modifier, size: Dp = Sizes.tile) {
    val (back, front) = tones[loginTone(host, title)]
    val initial = title.trim().let { if (it.isEmpty()) "?" else it.take(Character.charCount(it.codePointAt(0))) }
    val letterSize = with(LocalDensity.current) { (size * LETTER_SCALE).toSp() }
    Box(
        modifier = modifier
            .size(size)
            .clip(RoundedCornerShape(CORNER_PERCENT))
            .clearAndSetSemantics {}
            .drawWithCache {
                val unit = this.size.width / 64f
                val fold = Path().apply {
                    lineTo(64 * unit, 0f)
                    lineTo(64 * unit, 23 * unit)
                    cubicTo(42 * unit, 44 * unit, 25 * unit, 28 * unit, 0f, 49 * unit)
                    close()
                }
                onDrawBehind {
                    drawRect(back)
                    drawPath(fold, front)
                }
            },
        contentAlignment = Alignment.Center,
    ) {
        Label(
            initial.uppercase(Locale.ROOT),
            style = TextStyle(fontSize = letterSize, lineHeight = letterSize, fontWeight = FontWeight.Bold),
            color = Color.White,
        )
    }
}
