package gg.scala.obsidian.android.vault

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.os.SystemClock

/**
 * @author Luna
 * @date 2026-12-11
 */
class SensitiveClipboard(
    private val clipboard: ClipboardManager,
    private val handler: Handler,
) {
    private var stamp = 0
    private var ours = 0
    private var copiedAt = 0L

    init {
        clipboard.addPrimaryClipChangedListener {
            if (SystemClock.uptimeMillis() - copiedAt > OUR_CHANGE_WINDOW_MILLIS) ours = 0
        }
    }

    fun copy(label: String, value: ByteArray) {
        val text = String(value, Charsets.UTF_8)
        value.fill(0)
        if (Looper.myLooper() == handler.looper) {
            put(label, text)
        } else {
            handler.post { put(label, text) }
        }
    }

    private fun put(label: String, text: String) {
        val clip = ClipData.newPlainText(label, text)
        clip.description.extras = PersistableBundle().apply {
            putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
        }
        val copied = ++stamp
        ours = copied
        copiedAt = SystemClock.uptimeMillis()
        clipboard.setPrimaryClip(clip)
        handler.postDelayed({ clearIfStillOurs(copied) }, CLEAR_AFTER_MILLIS)
    }

    private fun clearIfStillOurs(copied: Int) {
        if (ours != copied) return
        ours = 0
        clipboard.clearPrimaryClip()
    }

    companion object {
        const val CLEAR_AFTER_SECONDS = 30L
        const val CLEAR_AFTER_MILLIS = CLEAR_AFTER_SECONDS * 1000
        private const val OUR_CHANGE_WINDOW_MILLIS = 1_000L

        fun of(context: Context): SensitiveClipboard = SensitiveClipboard(
            context.getSystemService(ClipboardManager::class.java),
            Handler(Looper.getMainLooper()),
        )
    }
}
