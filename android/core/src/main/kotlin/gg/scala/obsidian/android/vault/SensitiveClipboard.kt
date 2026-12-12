package gg.scala.obsidian.android.vault

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle

/**
 * @author Luna
 * @date 2026-12-11
 */
class SensitiveClipboard(
    private val clipboard: ClipboardManager,
    private val handler: Handler,
) {
    fun copy(label: String, value: ByteArray) {
        val text = String(value, Charsets.UTF_8)
        value.fill(0)
        val clip = ClipData.newPlainText(label, text)
        clip.description.extras = PersistableBundle().apply {
            putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
        }
        clipboard.setPrimaryClip(clip)
        handler.postDelayed({ clearIfStill(label) }, CLEAR_AFTER_MILLIS)
    }

    private fun clearIfStill(label: String) {
        if (clipboard.primaryClipDescription?.label == label) clipboard.clearPrimaryClip()
    }

    companion object {
        const val CLEAR_AFTER_SECONDS = 30L
        const val CLEAR_AFTER_MILLIS = CLEAR_AFTER_SECONDS * 1000

        fun of(context: Context): SensitiveClipboard = SensitiveClipboard(
            context.getSystemService(ClipboardManager::class.java),
            Handler(Looper.getMainLooper()),
        )
    }
}
