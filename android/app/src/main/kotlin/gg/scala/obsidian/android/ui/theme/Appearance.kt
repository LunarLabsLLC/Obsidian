package gg.scala.obsidian.android.ui.theme

import android.app.UiModeManager
import android.content.Context
import androidx.annotation.DrawableRes
import androidx.core.content.edit
import gg.scala.obsidian.android.R

private const val APPEARANCE = "appearance"

/**
 * @author Luna
 * @date 2026-12-22
 */
enum class Appearance(val label: String, @DrawableRes val icon: Int, val nightMode: Int) {
    SYSTEM("System", R.drawable.ic_theme_system, UiModeManager.MODE_NIGHT_AUTO),
    LIGHT("Light", R.drawable.ic_theme_light, UiModeManager.MODE_NIGHT_NO),
    DARK("Dark", R.drawable.ic_theme_dark, UiModeManager.MODE_NIGHT_YES),
}

private val Context.preferences
    get() = getSharedPreferences(APPEARANCE, Context.MODE_PRIVATE)

var Context.appearance: Appearance
    get() = preferences.getString(APPEARANCE, null)
        .let { stored -> Appearance.entries.firstOrNull { it.name == stored } ?: Appearance.SYSTEM }
    set(value) {
        preferences.edit { putString(APPEARANCE, value.name) }
        getSystemService(UiModeManager::class.java).setApplicationNightMode(value.nightMode)
    }
