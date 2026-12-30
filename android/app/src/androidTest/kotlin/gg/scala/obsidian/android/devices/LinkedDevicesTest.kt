package gg.scala.obsidian.android.devices

import androidx.test.core.app.ActivityScenario
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import gg.scala.obsidian.android.KeyPrompt
import gg.scala.obsidian.android.ObsidianActivity
import gg.scala.obsidian.android.Route
import gg.scala.obsidian.android.VaultViewModel
import gg.scala.obsidian.android.backup.BackupStep
import gg.scala.obsidian.android.ui.obsidianActivityIntent
import gg.scala.obsidian.android.vault.ScreenLock
import gg.scala.obsidian.android.vault.VaultKey
import gg.scala.obsidian.android.vault.VaultSession
import gg.scala.obsidian.ffi.Credential
import gg.scala.obsidian.ffi.DeviceKey
import gg.scala.obsidian.ffi.ObsidianException
import gg.scala.obsidian.ffi.ObsidianStore
import gg.scala.obsidian.ffi.SyncNowOutcome
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File

/**
 * @author Luna
 * @date 2026-12-28
 */
@RunWith(AndroidJUnit4::class)
class LinkedDevicesTest {
    private val instrumentation = InstrumentationRegistry.getInstrumentation()
    private val directory = File(instrumentation.targetContext.filesDir, "linked-devices")
    private lateinit var relay: RelayTransport
    private lateinit var session: VaultSession
    private lateinit var model: VaultViewModel

    @Before
    fun useTheRelay() {
        val port = InstrumentationRegistry.getArguments().getString("obsidianRelay")
        assumeTrue("Run with scripts/android/linked-devices.sh", port != null)
        relay = RelayTransport(port!!.toInt())
    }

    @After
    fun dropTheVault() {
        if (::session.isInitialized) close()
        directory.deleteRecursively()
    }

    @Test
    fun aCutOffRemovalIsFinishedAfterARestart() {
        for (fault in listOf("lose-request", "lose-reply")) {
            openPhone()
            relay.command(fault)
            remove(laptop())
            assertEquals(NO_CONNECTION, model.ui.value.error)

            restart()
            assertEquals(Route.DEVICES, model.ui.value.route)
            assertEquals(DevicesStep.LIST to laptop(), shown().run { step to unfinished })
            assertEquals("", session.pendingRecoveryKey())

            remove(laptop())
            assertFalse(shown().active.any { it.deviceId == laptop() })
            confirmTheKit()
        }
    }

    @Test
    fun aCutOffNewKeyIsOfferedAgainAfterARestart() {
        for (fault in listOf("lose-request", "lose-reply")) {
            openPhone()
            remove(laptop())
            relay.command("replace-key")
            submitTheKit()
            assertEquals(DevicesStep.KEY_REPLACED, shown().step)
            relay.command(fault)
            replaceTheKey()
            assertEquals(NO_CONNECTION, model.ui.value.error)

            restart()
            assertEquals(Route.DEVICES, model.ui.value.route)
            assertEquals(Triple(DevicesStep.LIST, null, true), shown().run { Triple(step, unfinished, kitPending) })
            onMain { model.showNewKit() }
            assertEquals(DevicesStep.KEY_REPLACED, shown().step)
            replaceTheKey()
            confirmTheKit()
        }
    }

    @Test
    fun aKitThatWaitsIsReachedByFinishingTheNextRemoval() {
        openPhone()
        val other = shown().active.first { !it.thisDevice && it.deviceId != laptop() }.deviceId
        remove(laptop())
        val first = shown().recoveryKey
        onMain { model.leaveDevices() }
        relay.command("lose-reply")
        remove(other)

        restart()
        assertEquals(Triple(DevicesStep.LIST, other, true), shown().run { Triple(step, unfinished, kitPending) })
        onMain { model.showNewKit() }
        assertEquals(DevicesStep.REMOVE to other, shown().run { step to target?.deviceId })
        onMain {
            model.password(PASSWORD)
            model.removeDevice()
        }
        assertNotEquals(first, shown().recoveryKey)
        confirmTheKit()
    }

    @Test
    fun aLostDeviceKeyStopsNeitherARemovalNorANewRecoveryKey() {
        openPhone(::loseTheDeviceKey)
        assertTrue(session.deviceKeyLost())
        remove(laptop())
        assertFalse(session.deviceKeyLost())
        assertFalse(VaultKey(ALIAS).exists())
        confirmTheKit()

        openPhone(::loseTheDeviceKey)
        assertTrue(session.deviceKeyLost())
        assertEquals(session.replaceRecoveryKey(PASSWORD.toByteArray()), session.checkedNewRecoveryKey())
        assertFalse(session.deviceKeyLost())
    }

    @Test
    fun deviceUnlockIsTurnedOnAndOffEvenWhenTheDownloadAfterItFails() {
        for (fault in listOf(null, "lose-download")) {
            openPhone()
            withKeyPrompt { screenLock ->
                fault?.let(relay::command)
                screenLock.confirm { session.enrolDeviceKey(PASSWORD.toByteArray()) }
                assertTrue(session.deviceKeyEnrolled())
                session.lock()
                screenLock.confirm { session.unlockWithDeviceKey() }
            }
            assertEquals(SyncNowOutcome.Synced, session.syncNow())
            fault?.let(relay::command)
            session.removeDeviceKey(PASSWORD.toByteArray())
            assertNull(session.deviceProtection())
            assertFalse(VaultKey(ALIAS).exists())
            assertEquals(SyncNowOutcome.Synced, session.syncNow())
        }
    }

    @Test
    fun aRefusedDeviceKeyIsNotKeptForTheLostOne() {
        openPhone { loseTheDeviceKey(during = "lose-reply") }
        assertTrue(session.deviceKeyLost())
        withKeyPrompt { screenLock ->
            assertThrows(ObsidianException::class.java) {
                screenLock.confirm { session.enrolDeviceKey(PASSWORD.toByteArray()) }
            }
            assertFalse(VaultKey(ALIAS).exists())
            assertFalse(session.deviceKeyEnrolled())
        }
    }

    @Test
    fun aKeyThatWasNotCheckedIsNotShownAfterARecoveryKeyUnlock() {
        openPhone()
        remove(laptop())
        val kept = shown().recoveryKey
        relay.command("replace-key")
        restart { unlockWithRecoveryKey(kept) }
        assertEquals(kept, session.pendingRecoveryKey())
        onMain { model.skipNewPassword() }
        onMain { model.openSettings() }
        onMain { model.openBackup() }
        assertEquals(BackupStep.KEY_UNCHECKED, model.ui.value.backup?.step)
        onMain { model.showBackupKit() }
        assertEquals(Route.BACKUP to "", model.ui.value.run { route to recoveryKey })
    }

    @Test
    fun aPhoneThatWasRemovedIsNotToldToCheckItsConnection() {
        openPhone()
        relay.command("remove ${shown().active.single { it.thisDevice }.deviceId}")
        remove(laptop())
        assertEquals("The sync server returned HTTP 403.", model.ui.value.error)
        assertTrue(shown().active.any { it.deviceId == laptop() })
    }

    @Test
    fun aRecoveryKeyUnlockOpensTheVaultAndLeavesDevicesOut() {
        openPhone()
        val recoveryKey = relay.command("recovery-key").decodeToString()
        relay.command("lose-request")
        remove(laptop())
        onMain { model.lock() }
        onMain { unlockWithRecoveryKey(recoveryKey) }
        onMain { model.skipNewPassword() }
        assertEquals(Route.LIST to null, model.ui.value.run { route to error })
        onMain { model.openSettings() }
        assertFalse(model.ui.value.devicesOffered)
    }

    private fun loseTheDeviceKey(during: String? = null) = withKeyPrompt { screenLock ->
        val password = Credential.Password(PASSWORD.toByteArray())
        val key = VaultKey(ALIAS, KeyPrompt)
        val wrapping = DeviceKey.Wrapping(key)
        ObsidianStore(File(directory, VAULT).path).use { store ->
            key.create()
            store.unlock(password)
            screenLock.confirm { store.enrolDevice(wrapping, password, relay) }
            if (during == null) return@use
            relay.command(during)
            assertThrows(ObsidianException.SyncTransport::class.java) {
                screenLock.confirm {
                    store.revokeDevice(laptop(), password, wrapping, PASSWORD.toByteArray(), null, relay, null)
                }
            }
        }
    }

    private fun withKeyPrompt(step: (ScreenLock) -> Unit) {
        val screenLock = ScreenLock()
        ActivityScenario.launch<ObsidianActivity>(obsidianActivityIntent()).use {
            screenLock.set()
            try {
                step(screenLock)
            } finally {
                screenLock.remove()
            }
        }
    }

    private fun openPhone(prepare: () -> Unit = {}) {
        if (::session.isInitialized) close()
        directory.deleteRecursively()
        directory.mkdirs()
        File(directory, VAULT).writeBytes(relay.command("reset"))
        prepare()
        open()
        onMain { model.openSettings() }
        onMain { model.openDevices() }
        assertEquals(DevicesStep.LIST, shown().step)
    }

    private fun open(unlock: () -> Unit = ::unlockWithPassword) {
        session = VaultSession(
            path = File(directory, VAULT).path,
            keyAlias = ALIAS,
            accepts = { true },
            transport = relay,
            authorize = KeyPrompt,
        )
        onMain {
            model = VaultViewModel(session, { false }, { _, _ -> })
            model.start()
        }
        onMain(unlock)
    }

    private fun unlockWithPassword() {
        model.password(PASSWORD)
        model.unlockWithPassword()
    }

    private fun unlockWithRecoveryKey(recoveryKey: String) {
        model.useRecoveryKey()
        model.recoveryKey(recoveryKey)
        model.unlockWithRecoveryKey()
    }

    private fun close() {
        session.forgetDeviceKey()
        instrumentation.runOnMainSync(model::onCleared)
    }

    private fun restart(unlock: () -> Unit = ::unlockWithPassword) {
        instrumentation.runOnMainSync(model::onCleared)
        open(unlock)
    }

    private fun remove(deviceId: String) = onMain {
        model.askToRemoveDevice(shown().active.first { it.deviceId == deviceId })
        model.password(PASSWORD)
        model.removeDevice()
    }

    private fun replaceTheKey() = onMain {
        model.password(PASSWORD)
        model.replaceRecoveryKey()
    }

    private fun submitTheKit() {
        assertEquals(DevicesStep.KIT, shown().step)
        onMain {
            model.checkKit()
            model.lastFour(shown().recoveryKey.takeLast(4))
            model.password(PASSWORD)
            model.confirmKit()
        }
    }

    private fun confirmTheKit() {
        val newKey = shown().recoveryKey
        submitTheKit()
        assertNull(model.ui.value.error)
        assertEquals(DevicesStep.LIST to false, shown().run { step to kitPending })
        session.lock()
        assertThrows(ObsidianException.WrongCredential::class.java) {
            session.unlockWithRecoveryKey(relay.command("recovery-key"))
        }
        session.unlockWithRecoveryKey(newKey.toByteArray())
    }

    private fun laptop(): String = relay.command("laptop").decodeToString()

    private fun shown(): DevicesState = checkNotNull(model.ui.value.devices) { "${model.ui.value.route}" }

    private fun onMain(step: () -> Unit) {
        instrumentation.runOnMainSync(step)
        val end = System.currentTimeMillis() + WAIT_MILLIS
        var calm = 0
        while (calm < CALM_READS) {
            check(System.currentTimeMillis() < end) { "The app did not settle on ${model.ui.value.route}" }
            Thread.sleep(PAUSE_MILLIS)
            calm = if (model.ui.value.run { busy || syncing }) 0 else calm + 1
        }
    }

    private companion object {
        const val VAULT = "vault.sqlite"
        const val ALIAS = "gg.scala.obsidian.linked.test"
        const val PASSWORD = "correct horse battery"
        const val NO_CONNECTION = "Obsidian could not finish this. Check your connection and try again."
        const val WAIT_MILLIS = 60_000L
        const val PAUSE_MILLIS = 50L
        const val CALM_READS = 4
    }
}
