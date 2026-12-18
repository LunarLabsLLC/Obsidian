package gg.scala.obsidian.android.vault

import androidx.test.ext.junit.runners.AndroidJUnit4
import gg.scala.obsidian.ffi.ObsidianException
import gg.scala.obsidian.ffi.formatRecoveryKitQr
import gg.scala.obsidian.ffi.parseRecoveryKitQr
import gg.scala.obsidian.ffi.verifySecretKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Test
import org.junit.runner.RunWith

/**
 * @author Luna
 * @date 2026-12-18
 */
@RunWith(AndroidJUnit4::class)
class RecoveryKitTest {
    private val accountId = "0a".repeat(16)
    private val serverUrl = "https://vault.example.com/obsidian"
    private val fixtureSk = listOf(
        "S1",
        "0CA2",
        "ADJ7",
        "B1MQ",
        "N2WW",
        "NPZC",
        "ZR7H",
        "097J",
        "E827",
    ).joinToString("-")
    private val fixtureRk = listOf(
        "BSF5",
        "WQJY",
        "BSF5",
        "WQJY",
        "BSF5",
        "WQJY",
        "BSF5",
        "WQJY",
        "BSF5",
        "WQJY",
        "BSF5",
        "WQJY",
        "BSF0",
        "QPR4",
    ).joinToString("-")
    private val canonicalPayload =
        "obsidian-kit:1?account=$accountId&server=$serverUrl&sk=$fixtureSk&rk=$fixtureRk"

    @Test
    fun recoveryKitQrVectorRoundtripsThroughFfi() {
        verifySecretKey(fixtureSk.toByteArray(), accountId)

        val formatted = formatRecoveryKitQr(
            accountId = accountId,
            serverUrl = serverUrl,
            secretKey = fixtureSk.toByteArray(),
            recoveryKey = fixtureRk.toByteArray(),
        )
        assertEquals(canonicalPayload, formatted.decodeToString())

        val parsed = parseRecoveryKitQr(formatted)
        assertEquals(accountId, parsed.accountId)
        assertEquals(serverUrl, parsed.serverUrl)
        assertEquals(fixtureSk, parsed.secretKey.decodeToString())
        assertEquals(fixtureRk, parsed.recoveryKey.decodeToString())
    }

    @Test
    fun recoveryKitAndSecretKeyRejectInvalidInputs() {
        assertThrows(ObsidianException.InvalidInput::class.java) {
            verifySecretKey(fixtureSk.toByteArray(), "99".repeat(16))
        }
        assertThrows(ObsidianException.Unsupported::class.java) {
            verifySecretKey(
                "S2-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA".toByteArray(),
                accountId,
            )
        }
        val unsupported = canonicalPayload.replaceFirst("obsidian-kit:1?", "obsidian-kit:2?")
        assertThrows(ObsidianException.Unsupported::class.java) {
            parseRecoveryKitQr(unsupported.toByteArray())
        }
        assertThrows(ObsidianException.InvalidInput::class.java) {
            parseRecoveryKitQr("not-a-recovery-kit".toByteArray())
        }
    }
}
