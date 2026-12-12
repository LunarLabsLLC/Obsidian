package gg.scala.obsidian.android.ui

import android.content.pm.ApplicationInfo
import android.view.WindowManager
import androidx.test.core.app.ActivityScenario
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import gg.scala.obsidian.android.ObsidianActivity
import org.junit.Test
import org.junit.runner.RunWith
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue

@RunWith(AndroidJUnit4::class)
class ScreenHardeningTest {
    @Test
    fun theVaultScreensRefuseScreenCapture() {
        ActivityScenario.launch(ObsidianActivity::class.java).use { scenario ->
            var secure = false
            repeat(TRIES) {
                scenario.onActivity {
                    secure = it.window.attributes.flags and
                        WindowManager.LayoutParams.FLAG_SECURE != 0
                }
                if (secure) return@repeat
                Thread.sleep(PAUSE_MILLIS)
            }
            assertTrue("the vault window did not set FLAG_SECURE", secure)
        }
    }

    @Test
    fun theAppIsKeptOutOfBackupsAndDeviceTransfers() {
        val info = ApplicationProvider.getApplicationContext<android.content.Context>()
            .applicationInfo
        assertEquals("the app allows backups", 0, info.flags and ApplicationInfo.FLAG_ALLOW_BACKUP)
        assertTrue(
            "the data extraction rules no longer exclude ${DOMAINS - excludedDomains()}",
            excludedDomains().containsAll(DOMAINS),
        )
    }

    private fun excludedDomains(): Set<String> {
        val context = ApplicationProvider.getApplicationContext<android.content.Context>()
        val parser = context.resources.getXml(
            context.resources.getIdentifier("data_extraction_rules", "xml", context.packageName),
        )
        val found = mutableSetOf<String>()
        while (parser.next() != org.xmlpull.v1.XmlPullParser.END_DOCUMENT) {
            if (parser.eventType == org.xmlpull.v1.XmlPullParser.START_TAG &&
                parser.name == "exclude"
            ) {
                for (index in 0 until parser.attributeCount) {
                    if (parser.getAttributeName(index) == "domain") {
                        found += parser.getAttributeValue(index)
                    }
                }
            }
        }
        return found
    }

    private companion object {
        const val TRIES = 20
        const val PAUSE_MILLIS = 250L
        val DOMAINS = setOf("root", "file", "database", "sharedpref", "external")
    }
}
