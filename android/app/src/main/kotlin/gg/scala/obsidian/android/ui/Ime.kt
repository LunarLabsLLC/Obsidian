package gg.scala.obsidian.android.ui

import android.view.inputmethod.EditorInfo
import android.view.inputmethod.InputConnection
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.exclude
import androidx.compose.foundation.layout.ime
import androidx.compose.foundation.layout.imeAnimationSource
import androidx.compose.foundation.layout.imeAnimationTarget
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.platform.InterceptPlatformTextInput
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.PlatformTextInputInterceptor
import androidx.compose.ui.platform.PlatformTextInputMethodRequest
import androidx.compose.ui.platform.PlatformTextInputSession

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun keyboardShare(): () -> Float {
    val density = LocalDensity.current
    val bar = WindowInsets.navigationBars
    val height = WindowInsets.ime.exclude(bar)
    val from = WindowInsets.imeAnimationSource.exclude(bar)
    val to = WindowInsets.imeAnimationTarget.exclude(bar)
    return { keyboardShare(height.getBottom(density), from.getBottom(density), to.getBottom(density)) }
}

internal fun keyboardShare(height: Int, from: Int, to: Int): Float = when {
    height <= 0 -> 0f
    from > 0 && to > 0 -> 1f
    else -> height.toFloat() / maxOf(height, from, to)
}

@OptIn(ExperimentalComposeUiApi::class)
@Composable
fun NoPersonalisedLearning(content: @Composable () -> Unit) {
    val interceptor = remember {
        object : PlatformTextInputInterceptor {
            override suspend fun interceptStartInputMethod(
                request: PlatformTextInputMethodRequest,
                nextHandler: PlatformTextInputSession,
            ): Nothing = nextHandler.startInputMethod(
                object : PlatformTextInputMethodRequest {
                    override fun createInputConnection(
                        outAttributes: EditorInfo,
                    ): InputConnection {
                        val connection = request.createInputConnection(outAttributes)
                        outAttributes.imeOptions = outAttributes.imeOptions or
                            EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
                        return connection
                    }
                },
            )
        }
    }
    InterceptPlatformTextInput(interceptor, content)
}
