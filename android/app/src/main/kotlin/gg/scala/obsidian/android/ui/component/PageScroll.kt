package gg.scala.obsidian.android.ui.component

import androidx.compose.foundation.MutatePriority
import androidx.compose.foundation.ScrollState
import androidx.compose.foundation.gestures.BringIntoViewSpec
import androidx.compose.foundation.gestures.Orientation
import androidx.compose.foundation.gestures.ScrollScope
import androidx.compose.foundation.gestures.ScrollableState
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.gestures.scrollable
import androidx.compose.foundation.gestures.stopScroll
import androidx.compose.foundation.rememberOverscrollEffect
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.pointerInput
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch

private object Still : BringIntoViewSpec {
    override fun calculateScrollDistance(offset: Float, size: Float, containerSize: Float) = 0f
}

/**
 * @author Luna
 * @date 2026-12-28
 */
private class FingerScroll(private val page: ScrollState) : ScrollableState by page {
    override var isScrollInProgress = false
        private set

    override fun dispatchRawDelta(delta: Float) = if (page.isScrollInProgress) 0f else page.dispatchRawDelta(delta)

    override suspend fun scroll(scrollPriority: MutatePriority, block: suspend ScrollScope.() -> Unit) =
        page.scroll(scrollPriority) {
            isScrollInProgress = true
            try {
                block()
            } finally {
                isScrollInProgress = false
            }
        }
}

@Composable
fun Modifier.pageScroll(): Modifier {
    val page = rememberScrollState()
    val finger = remember(page) { FingerScroll(page) }
    val overscroll = rememberOverscrollEffect()
    return pointerInput(page) {
        coroutineScope {
            awaitEachGesture {
                awaitFirstDown(requireUnconsumed = false, pass = PointerEventPass.Initial)
                if (page.isScrollInProgress && !finger.isScrollInProgress) launch { page.stopScroll() }
            }
        }
    }
        .scrollable(finger, Orientation.Vertical, overscroll, reverseDirection = true, bringIntoViewSpec = Still)
        .verticalScroll(page, overscroll, enabled = false)
}
