package gg.scala.obsidian.android.signin

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.getAndUpdate

/**
 * @author Luna
 * @date 2026-12-25
 */
object BrowserReturn {
    private val url = MutableStateFlow<String?>(null)
    val waiting: StateFlow<String?> = url.asStateFlow()

    fun put(returned: String?) {
        url.value = returned
    }

    fun take(): String? = url.getAndUpdate { null }
}
