package gg.scala.obsidian.android.ui

import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.DeviceConfigurationOverride
import androidx.compose.ui.test.ForcedSize
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.getUnclippedBoundsInRoot
import androidx.compose.ui.test.junit4.v2.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.unit.DpSize
import androidx.compose.ui.unit.dp
import androidx.test.ext.junit.runners.AndroidJUnit4
import gg.scala.obsidian.android.ui.component.Toast
import gg.scala.obsidian.android.ui.theme.ObsidianTheme
import org.junit.Assert.assertEquals
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * @author Luna
 * @date 2026-12-13
 */
@RunWith(AndroidJUnit4::class)
class NoticeLayoutTest {
    @get:Rule
    val compose = createComposeRule()

    @Test
    fun aNoticeKeepsItsPhoneGuttersAndIsCappedAndCenteredOnATablet() {
        val window = mutableStateOf(DpSize(360.dp, 800.dp))
        compose.setContent {
            DeviceConfigurationOverride(DeviceConfigurationOverride.ForcedSize(window.value)) {
                ObsidianTheme { Toast("Login saved") }
            }
        }

        val notice = compose.onNodeWithText("Login saved")
        val phone = notice.getUnclippedBoundsInRoot()
        assertEquals(304f, (phone.right - phone.left).value, 2f)
        assertEquals(180f, (phone.left.value + phone.right.value) / 2, 2f)

        compose.runOnIdle { window.value = DpSize(1280.dp, 800.dp) }
        val tablet = notice.getUnclippedBoundsInRoot()
        assertEquals(416f, (tablet.right - tablet.left).value, 2f)
        assertEquals(640f, (tablet.left.value + tablet.right.value) / 2, 2f)
        notice.assert(SemanticsMatcher.expectValue(SemanticsProperties.LiveRegion, LiveRegionMode.Polite))
    }
}
