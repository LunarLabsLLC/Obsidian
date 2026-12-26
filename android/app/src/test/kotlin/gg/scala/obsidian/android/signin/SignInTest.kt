package gg.scala.obsidian.android.signin

import gg.scala.obsidian.android.FakeVault
import gg.scala.obsidian.android.Field
import gg.scala.obsidian.android.Route
import gg.scala.obsidian.android.VaultViewModel
import gg.scala.obsidian.android.vault.account.SecretKeyLost
import gg.scala.obsidian.ffi.CheckedServer
import gg.scala.obsidian.ffi.HostedAccount
import gg.scala.obsidian.ffi.ObsidianException
import gg.scala.obsidian.ffi.RecoveryKitView
import gg.scala.obsidian.ffi.SyncSignupMode
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.advanceUntilIdle
import kotlinx.coroutines.test.resetMain
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import kotlinx.coroutines.test.setMain
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * @author Luna
 * @date 2026-12-25
 */
@OptIn(ExperimentalCoroutinesApi::class)
class SignInTest {
    private val dispatcher = StandardTestDispatcher()
    private val opened = mutableListOf<String>()
    private var browser = true

    @BeforeTest
    fun useTestDispatcher() = Dispatchers.setMain(dispatcher)

    @AfterTest
    fun releaseDispatcher() = Dispatchers.resetMain()

    @Test
    fun aNewMoonsteadAccountGoesFromTheBrowserToAnOpenVault() = runTest(dispatcher) {
        val vault = FakeVault()
        val model = waiting(vault)
        assertEquals(1, opened.size)
        model.leftForeground()
        model.cameForeground()
        assertEquals(Route.CONNECT, model.ui.value.route)

        returned(model)
        assertEquals(Route.CREATE, model.ui.value.route)
        create(model)
        val kit = assertNotNullKit(model)
        assertEquals("00000000000000000000000000000000", kit.accountId)
        assertTrue(kit.secretKey.startsWith("S1-"))
        assertTrue(vault.signUps.isEmpty())

        model.recoveryKeySaved()
        advanceUntilIdle()
        assertEquals(Route.LIST, model.ui.value.route)
        assertNull(model.ui.value.kit)
        assertEquals(listOf(PASSWORD), vault.signUps)
        assertEquals(1, opened.size)
        assertWiped(vault)
        model.lock()
        assertEquals("Moonstead", model.ui.value.syncedServer)
    }

    @Test
    fun anExistingMoonsteadAccountOpensItsVaultWithTheSecretKey() = runTest(dispatcher) {
        val vault = FakeVault().apply { hostedAccount = HostedAccount.Existing(ACCOUNT) }
        val model = atLogIn(vault)
        assertFalse(model.ui.value.readyToLogIn)
        fill(model)
        model.logIn()
        advanceUntilIdle()
        assertEquals(Route.LIST, model.ui.value.route)
        assertEquals(listOf(HOSTED, ACCOUNT, SECRET_KEY, PASSWORD), vault.signIns.single())
        assertEquals("", model.ui.value.password)
        assertEquals("", model.ui.value.signIn.secretKey)
        assertWiped(vault)
    }

    @Test
    fun aReturnWithNoRunningSignInIsIgnoredAndWiped() = runTest(dispatcher) {
        val vault = FakeVault()
        val model = started(vault)
        val stray = RETURN.toByteArray()
        model.browserReturned(stray)
        advanceUntilIdle()
        assertEquals(Route.WELCOME, model.ui.value.route)
        assertTrue(stray.all { it == 0.toByte() })
        assertTrue(vault.browserReturns.isEmpty())

        val existing = FakeVault(created = true)
        val locked = started(existing)
        locked.browserReturned(RETURN.toByteArray())
        advanceUntilIdle()
        assertEquals(Route.UNLOCK, locked.ui.value.route)
        assertTrue(existing.browserReturns.isEmpty())
    }

    @Test
    fun aForeignReturnKeepsWaitingForTheRealOne() = runTest(dispatcher) {
        val vault = FakeVault().apply { failFinishWith = ObsidianException.SignInReturnInvalid() }
        val model = waiting(vault)
        returned(model, "https://portal.lunarlabs.dev/elsewhere?code=1")
        assertEquals(Route.CONNECT, model.ui.value.route)
        assertEquals(BrowserStep.WAITING, model.ui.value.signIn.step)
        assertNull(model.ui.value.error)
        returned(model)
        assertEquals(Route.CREATE, model.ui.value.route)
    }

    @Test
    fun aCancelInTheBrowserAndInTheAppBothGoBackToWelcome() = runTest(dispatcher) {
        val vault = FakeVault().apply { failFinishWith = ObsidianException.SignInCancelled() }
        val model = waiting(vault)
        returned(model)
        assertEquals(Route.WELCOME, model.ui.value.route)
        assertNull(model.ui.value.error)

        model.continueWithMoonstead()
        advanceUntilIdle()
        model.cancelSignIn()
        advanceUntilIdle()
        assertEquals(Route.WELCOME, model.ui.value.route)
        assertFalse(vault.signInRunning)
        returned(model)
        assertEquals(Route.WELCOME, model.ui.value.route)
        assertEquals(1, vault.browserReturns.size)
    }

    @Test
    fun aSilentOrRefusingMoonsteadOffersTryAgainWithANewSignIn() = runTest(dispatcher) {
        for (refusal in listOf(
            ObsidianException.SignInUnavailable(),
            ObsidianException.SignInRefused(),
            ObsidianException.SyncTransport(),
        )) {
            opened.clear()
            val vault = FakeVault().apply { failFinishWith = refusal }
            val model = waiting(vault)
            returned(model)
            assertEquals(Route.CONNECT, model.ui.value.route)
            assertEquals(BrowserStep.UNANSWERED, model.ui.value.signIn.step)
            assertEquals(
                "Moonstead did not answer.\nCheck your connection and try again.",
                model.ui.value.error,
            )
            model.retryConnect()
            advanceUntilIdle()
            assertEquals(2, opened.size)
            assertEquals(BrowserStep.WAITING, model.ui.value.signIn.step)
            assertNull(model.ui.value.error)
            returned(model)
            assertEquals(Route.CREATE, model.ui.value.route)
        }
    }

    @Test
    fun aDeviceWithoutABrowserSaysSo() = runTest(dispatcher) {
        browser = false
        val vault = FakeVault()
        val model = waiting(vault)
        assertEquals(BrowserStep.UNANSWERED, model.ui.value.signIn.step)
        assertEquals("Obsidian could not open your browser. Try again.", model.ui.value.error)
        assertFalse(vault.signInRunning)
    }

    @Test
    fun anExpiredTicketGoesThroughTheBrowserAgainAndKeepsWhatWasTyped() = runTest(dispatcher) {
        val vault = FakeVault().apply { hostedAccount = HostedAccount.Existing(ACCOUNT) }
        val model = atLogIn(vault)
        fill(model)
        vault.failSignInWith = ObsidianException.SignInExpired()
        model.logIn()
        advanceUntilIdle()
        assertEquals(Route.CONNECT, model.ui.value.route)
        assertEquals(2, opened.size)
        model.leftForeground()
        assertEquals(PASSWORD, model.ui.value.password)
        assertEquals(SECRET_KEY, model.ui.value.signIn.secretKey)
        model.cameForeground()

        returned(model)
        assertEquals(Route.LIST, model.ui.value.route)
        assertEquals(2, vault.signIns.size)
        assertEquals(vault.signIns.first(), vault.signIns.last())
        assertWiped(vault)
    }

    @Test
    fun aVaultLockedWhileItsSignUpWaitsInTheBrowserNeedsThePasswordAndNoSecondBrowserStep() = runTest(dispatcher) {
        val vault = FakeVault()
        val model = waiting(vault)
        returned(model)
        create(model)
        vault.failSignUpWith = ObsidianException.SignInExpired()
        model.recoveryKeySaved()
        advanceUntilIdle()
        assertEquals(Route.CONNECT, model.ui.value.route)
        assertEquals("", model.ui.value.recoveryKey)
        assertNull(model.ui.value.kit)
        assertEquals(2, opened.size)

        model.leftForeground()
        assertTrue(vault.locked)
        assertEquals(Route.CONNECT, model.ui.value.route)
        model.cameForeground()
        returned(model)
        assertEquals(Route.UNLOCK, model.ui.value.route)
        assertTrue(vault.locked)
        assertEquals("", model.ui.value.password)
        assertEquals(1, vault.signUps.size)

        model.password(PASSWORD)
        model.unlockWithPassword()
        advanceUntilIdle()
        assertEquals(Route.LIST, model.ui.value.route)
        assertEquals(listOf(PASSWORD, PASSWORD), vault.signUps)
        assertEquals(HOSTED, vault.synced)
        assertEquals(2, opened.size)
        assertWiped(vault)
    }

    @Test
    fun anAccountThatAlreadyHasAVaultKeepsThisOneLocalAndAsksAgainAtTheNextUnlock() = runTest(dispatcher) {
        for (refusal in listOf(ObsidianException.HostedAccountExists(), ObsidianException.HostedAccountMismatch())) {
            val vault = FakeVault()
            val model = waiting(vault)
            returned(model)
            create(model)
            vault.failSignUpWith = refusal
            model.recoveryKeySaved()
            advanceUntilIdle()
            assertEquals(Route.LIST, model.ui.value.route)
            assertFalse(vault.locked)
            assertFalse(vault.signInRunning)
            assertEquals(
                "This Moonstead account already has a vault. This vault stays on this device. " +
                    "To sync it, use another account the next time you unlock.",
                model.ui.value.error,
            )

            model.lock()
            opened.clear()
            model.password(PASSWORD)
            model.unlockWithPassword()
            advanceUntilIdle()
            assertEquals(Route.CONNECT, model.ui.value.route)
            assertEquals(BrowserStep.READY, model.ui.value.signIn.step)
            model.retryConnect()
            advanceUntilIdle()
            assertEquals(1, opened.size)
            returned(model)
            assertEquals(Route.LIST, model.ui.value.route)
            assertEquals(HOSTED, vault.synced)
        }
    }

    @Test
    fun typedSecretsAreDroppedAfterTenMinutesAway() = runTest(dispatcher) {
        val vault = FakeVault().apply { hostedAccount = HostedAccount.Existing(ACCOUNT) }
        val model = atLogIn(vault)
        fill(model)
        model.leftForeground()
        advanceTimeBy(599_000)
        runCurrent()
        assertEquals(PASSWORD, model.ui.value.password)
        advanceTimeBy(2_000)
        runCurrent()
        assertEquals(Route.SIGN_IN, model.ui.value.route)
        assertEquals("", model.ui.value.password)
        assertEquals("", model.ui.value.signIn.secretKey)
    }

    @Test
    fun leavingWhileALogInRunsStopsItAndKeepsTheForm() = runTest(dispatcher) {
        val vault = FakeVault().apply { hostedAccount = HostedAccount.Existing(ACCOUNT) }
        val model = atLogIn(vault)
        fill(model)
        vault.during = { model.leftForeground() }
        vault.failSignInWith = ObsidianException.Locked()
        model.logIn()
        runCurrent()
        assertEquals(Route.SIGN_IN, model.ui.value.route)
        assertFalse(model.ui.value.busy)
        assertNull(model.ui.value.error)
        assertEquals(PASSWORD, model.ui.value.password)
        assertTrue(vault.locked)
    }

    @Test
    fun aLogInThatFinishesAfterLeavingEndsLocked() = runTest(dispatcher) {
        val vault = FakeVault().apply { hostedAccount = HostedAccount.Existing(ACCOUNT) }
        val model = atLogIn(vault)
        fill(model)
        vault.during = { model.leftForeground() }
        model.logIn()
        advanceTimeBy(1_000)
        assertTrue(vault.locked)
        assertTrue(model.ui.value.items.isEmpty())
    }

    @Test
    fun aRefusedLogInNamesNoSingleCauseAndKeepsTheText() = runTest(dispatcher) {
        val vault = FakeVault().apply { hostedAccount = HostedAccount.Existing(ACCOUNT) }
        val model = atLogIn(vault)
        fill(model)
        vault.failSignInWith = ObsidianException.WrongCredential()
        model.logIn()
        advanceUntilIdle()
        assertEquals(
            "Sign-in was refused. The master password or Secret Key is incorrect. " +
                "Obsidian does not say which one.",
            model.ui.value.error,
        )
        assertNull(model.ui.value.errorField)
        assertEquals(SECRET_KEY, model.ui.value.signIn.secretKey)

        vault.failSignInWith = ObsidianException.SecretKeyMismatch()
        model.logIn()
        advanceUntilIdle()
        assertEquals(Field.SECRET_KEY, model.ui.value.errorField)
        model.secretKey("S1")
        assertNull(model.ui.value.error)
        assertNull(model.ui.value.errorField)
    }

    @Test
    fun aSelfHostedLogInNeverNamesMoonsteadAndRetriesASilentServer() = runTest(dispatcher) {
        val vault = FakeVault()
        val model = started(vault)
        chooseServer(model)
        assertEquals("vault.example.com", model.ui.value.signIn.serverName)
        model.startLogIn()
        assertEquals(Route.SIGN_IN, model.ui.value.route)
        fill(model)
        assertFalse(model.ui.value.readyToLogIn)
        model.accountId(ACCOUNT)
        vault.failSignInWith = ObsidianException.SyncTransport()
        model.logIn()
        advanceUntilIdle()
        assertEquals(
            "vault.example.com did not answer.\nCheck the address and your connection.",
            model.ui.value.error,
        )
        assertTrue(model.ui.value.signIn.retry)
        assertEquals(ACCOUNT, model.ui.value.signIn.accountId)

        vault.failSignInWith = ObsidianException.InvalidInput()
        model.logIn()
        advanceUntilIdle()
        assertEquals(Field.ACCOUNT_ID, model.ui.value.errorField)

        vault.failSignInWith = ObsidianException.WrongCredential()
        model.logIn()
        advanceUntilIdle()
        assertFalse(model.ui.value.error!!.contains("Moonstead"))
        assertTrue(model.ui.value.error!!.contains("Account ID"))

        model.logIn()
        advanceUntilIdle()
        assertEquals(Route.LIST, model.ui.value.route)
        assertEquals(SERVER, vault.signIns.last().first())
        assertTrue(opened.isEmpty())
        model.lock()
        assertEquals("vault.example.com", model.ui.value.syncedServer)
    }

    @Test
    fun aSelfHostedAccountIsCreatedWithoutTheBrowserAndCanBeRetried() = runTest(dispatcher) {
        val vault = FakeVault()
        val model = started(vault)
        chooseServer(model)
        model.createAccount()
        create(model)
        vault.failSignUpWith = ObsidianException.SyncTransport()
        model.recoveryKeySaved()
        advanceUntilIdle()
        assertEquals(Route.CONNECT, model.ui.value.route)
        assertEquals(SERVER, model.ui.value.signIn.server)
        assertEquals("vault.example.com did not answer.\nCheck the address and your connection.", model.ui.value.error)
        model.retryConnect()
        advanceUntilIdle()
        assertEquals(Route.LIST, model.ui.value.route)
        assertEquals(SERVER, vault.synced)
        assertTrue(opened.isEmpty())
    }

    @Test
    fun anUnfinishedSignUpIsOfferedAgainAfterUnlockingAndCanBeSkipped() = runTest(dispatcher) {
        val vault = FakeVault(created = true).apply {
            accountVault = true
            unfinished = HOSTED
            enrolled = true
        }
        val model = started(vault, biometrics = true)
        assertFalse(model.ui.value.biometricOffered)
        assertNull(model.ui.value.syncedServer)
        model.password(PASSWORD)
        model.unlockWithPassword()
        advanceUntilIdle()
        assertEquals(Route.CONNECT, model.ui.value.route)
        assertEquals(BrowserStep.READY, model.ui.value.signIn.step)
        assertNull(model.ui.value.error)
        assertTrue(opened.isEmpty())

        model.cancelSignIn()
        advanceUntilIdle()
        assertEquals(Route.LIST, model.ui.value.route)
        assertFalse(vault.locked)
        assertWiped(vault)
    }

    @Test
    fun deviceUnlockWaitsUntilTheNewAccountIsOnItsServer() = runTest(dispatcher) {
        val vault = FakeVault()
        val model = started(vault, biometrics = true)
        model.continueWithMoonstead()
        advanceUntilIdle()
        returned(model)
        model.deviceUnlock(true)
        create(model)
        assertTrue(vault.enrolled)
        model.leftForeground()
        model.cameForeground()
        assertEquals(Route.UNLOCK, model.ui.value.route)
        assertFalse(model.ui.value.biometricOffered)
        model.unlockWithDeviceKey()
        advanceUntilIdle()
        assertEquals(Route.UNLOCK, model.ui.value.route)
        assertTrue(vault.locked)

        model.password(PASSWORD)
        model.unlockWithPassword()
        advanceUntilIdle()
        assertEquals(Route.RECOVERY_KEY, model.ui.value.route)
        model.recoveryKeySaved()
        advanceUntilIdle()
        if (model.ui.value.route == Route.CONNECT) returned(model)
        assertEquals(Route.LIST, model.ui.value.route)
        assertEquals(HOSTED, vault.synced)
        assertEquals(PASSWORD, vault.signUps.last())

        model.lock()
        assertTrue(model.ui.value.biometricOffered)
        model.unlockWithDeviceKey()
        advanceUntilIdle()
        assertEquals(Route.LIST, model.ui.value.route)
        assertWiped(vault)
    }

    @Test
    fun aLostSecretKeyPointsToTheRecoveryKey() = runTest(dispatcher) {
        val vault = FakeVault(created = true).apply {
            accountVault = true
            synced = HOSTED
            failUnlockWith = SecretKeyLost()
        }
        val model = started(vault)
        model.password(PASSWORD)
        model.unlockWithPassword()
        advanceUntilIdle()
        assertEquals(Route.UNLOCK, model.ui.value.route)
        assertFalse(model.ui.value.busy)
        assertEquals(
            "Your Secret Key is no longer on this device. Use your Recovery Key to unlock this vault.",
            model.ui.value.error,
        )
        assertTrue(model.ui.value.recoveryOffered)
    }

    @Test
    fun switchingTheServerWarnsFirstAndForgetsTheChoiceOnAFreshStart() = runTest(dispatcher) {
        val vault = FakeVault()
        val model = started(vault)
        model.changeInstance()
        model.address(" $SERVER ")
        model.checkAddress()
        advanceUntilIdle()
        assertEquals(Route.CONFIRM_INSTANCE, model.ui.value.route)
        assertTrue(model.ui.value.signIn.hosted)
        model.keepInstance()
        assertEquals(Route.WELCOME, model.ui.value.route)
        assertTrue(model.ui.value.signIn.hosted)

        chooseServer(model)
        assertEquals(SERVER, model.ui.value.signIn.server)
        model.leftForeground()
        assertEquals(SERVER, model.ui.value.signIn.server)
        assertTrue(started(vault).ui.value.signIn.hosted)

        model.changeInstance()
        assertEquals(SERVER, model.ui.value.signIn.address)
        model.chooseSelfHosted(false)
        model.checkAddress()
        assertEquals(Route.WELCOME, model.ui.value.route)
        assertTrue(model.ui.value.signIn.hosted)
    }

    @Test
    fun addressErrorsStayAtTheFieldAndTheBuiltInAddressNeedsNoWarning() = runTest(dispatcher) {
        val vault = FakeVault()
        val model = started(vault)
        model.changeInstance()
        for ((refusal, words) in listOf(
            ObsidianException.InsecureAddress() to "http://",
            ObsidianException.InvalidInput() to "HTTPS address",
            ObsidianException.NotObsidianServer() to "not an Obsidian server",
            ObsidianException.HostedServerRefused() to "account system",
            ObsidianException.Unsupported() to "version",
            ObsidianException.SyncTransport() to "did not answer",
        )) {
            vault.checked = { throw refusal }
            model.address(SERVER)
            model.checkAddress()
            advanceUntilIdle()
            assertEquals(Route.INSTANCE, model.ui.value.route)
            assertEquals(Field.ADDRESS, model.ui.value.errorField)
            assertTrue(model.ui.value.error!!.contains(words), model.ui.value.error)
            assertEquals(SERVER, model.ui.value.signIn.address)
        }
        vault.checked = { CheckedServer(HOSTED, true, SyncSignupMode.CLOSED) }
        model.checkAddress()
        advanceUntilIdle()
        assertEquals(Route.WELCOME, model.ui.value.route)
        assertTrue(model.ui.value.signIn.hosted)
    }

    @Test
    fun aServerWithClosedSignUpStillAllowsLogIn() = runTest(dispatcher) {
        val vault = FakeVault().apply { checked = { CheckedServer(it, false, SyncSignupMode.CLOSED) } }
        val model = started(vault)
        chooseServer(model)
        model.createAccount()
        assertEquals(Route.WELCOME, model.ui.value.route)
        assertTrue(model.ui.value.error!!.startsWith("vault.example.com does not accept new accounts."))
        model.startLogIn()
        assertEquals(Route.SIGN_IN, model.ui.value.route)
        assertNull(model.ui.value.error)
    }

    @Test
    fun aScannedKitFillsTheFormAndAWrongOneIsRefused() = runTest(dispatcher) {
        val vault = FakeVault()
        val model = started(vault)
        chooseServer(model)
        model.startLogIn()
        model.scanKit()
        assertEquals(Route.SCAN_KIT, model.ui.value.route)
        vault.kit = { throw ObsidianException.KitForAnotherAccount() }
        model.kitScanned("kit".toByteArray())
        advanceUntilIdle()
        assertEquals(Route.SIGN_IN, model.ui.value.route)
        assertEquals("This kit belongs to another account.", model.ui.value.error)

        for ((server, name) in listOf(HOSTED to "Moonstead", "https://other.example.com" to "other.example.com")) {
            val foreign = SECRET_KEY.toByteArray()
            vault.kit = { RecoveryKitView(ACCOUNT, server, foreign, ByteArray(4)) }
            model.scanKit()
            model.kitScanned("kit".toByteArray())
            advanceUntilIdle()
            assertEquals(Route.SIGN_IN, model.ui.value.route)
            assertEquals("This kit is for $name. Go back and change the instance first.", model.ui.value.error)
            assertEquals("", model.ui.value.signIn.secretKey)
            assertTrue(foreign.all { it == 0.toByte() })
        }

        val secretKey = SECRET_KEY.toByteArray()
        vault.kit = { RecoveryKitView(ACCOUNT, SERVER, secretKey, ByteArray(4)) }
        model.scanKit()
        model.kitScanned("kit".toByteArray())
        advanceUntilIdle()
        assertEquals(ACCOUNT, model.ui.value.signIn.accountId)
        assertEquals(SECRET_KEY, model.ui.value.signIn.secretKey)
        assertNull(model.ui.value.error)
        assertTrue(secretKey.all { it == 0.toByte() })
        assertWiped(vault)

        model.scanKit()
        model.leftForeground()
        assertEquals(Route.SIGN_IN, model.ui.value.route)
    }

    @Test
    fun anExistingLocalVaultOpensAsBeforeAndNeverSeesWelcome() = runTest(dispatcher) {
        val vault = FakeVault(created = true)
        val model = started(vault)
        assertEquals(Route.UNLOCK, model.ui.value.route)
        assertNull(model.ui.value.syncedServer)
        model.password(PASSWORD)
        model.unlockWithPassword()
        advanceUntilIdle()
        assertEquals(Route.LIST, model.ui.value.route)
        assertTrue(vault.signUps.isEmpty())
        assertTrue(opened.isEmpty())
        model.leftForeground()
        assertEquals(Route.UNLOCK, model.ui.value.route)
    }

    @Test
    fun aRecoveryKeyOpensAnAccountVaultWithoutAskingForANewPassword() = runTest(dispatcher) {
        val vault = FakeVault(created = true).apply {
            accountVault = true
            synced = HOSTED
        }
        val model = started(vault)
        assertEquals("Moonstead", model.ui.value.syncedServer)
        model.useRecoveryKey()
        model.recoveryKey("0123456789ABCDEFGHJKMNPQRSTVWXYZ0123456789ABCDEFGHJKMNPQ")
        model.unlockWithRecoveryKey()
        advanceUntilIdle()
        assertEquals(Route.LIST, model.ui.value.route)
        assertWiped(vault)
    }

    private fun TestScope.started(vault: FakeVault, biometrics: Boolean = false): VaultViewModel {
        val model = VaultViewModel(
            session = vault,
            biometricsReady = { biometrics },
            copyToClipboard = { _, _ -> error("nothing is copied while signing in") },
            worker = dispatcher,
            elapsedMillis = { testScheduler.currentTime },
            openBrowser = {
                opened += it
                browser
            },
        )
        model.start()
        advanceUntilIdle()
        return model
    }

    private fun TestScope.waiting(vault: FakeVault): VaultViewModel = started(vault).also {
        it.continueWithMoonstead()
        advanceUntilIdle()
        assertEquals(Route.CONNECT, it.ui.value.route)
    }

    private fun TestScope.atLogIn(vault: FakeVault): VaultViewModel = waiting(vault).also {
        returned(it)
        assertEquals(Route.SIGN_IN, it.ui.value.route)
    }

    private fun TestScope.returned(model: VaultViewModel, url: String = RETURN) {
        model.browserReturned(url.toByteArray())
        advanceUntilIdle()
    }

    private fun fill(model: VaultViewModel) {
        model.secretKey(SECRET_KEY)
        model.password(PASSWORD)
    }

    private fun TestScope.create(model: VaultViewModel) {
        assertEquals(Route.CREATE, model.ui.value.route)
        model.password(PASSWORD)
        model.repeat(PASSWORD)
        model.createVault()
        advanceUntilIdle()
        assertEquals(Route.RECOVERY_KEY, model.ui.value.route)
    }

    private fun TestScope.chooseServer(model: VaultViewModel) {
        model.changeInstance()
        model.address(SERVER)
        model.checkAddress()
        advanceUntilIdle()
        model.useInstance()
        assertEquals(Route.WELCOME, model.ui.value.route)
    }

    private fun assertNotNullKit(model: VaultViewModel): AccountKit = checkNotNull(model.ui.value.kit)

    private fun assertWiped(vault: FakeVault) =
        assertTrue(vault.handed.all { bytes -> bytes.all { it == 0.toByte() } })

    private companion object {
        const val PASSWORD = "correct horse battery staple"
        const val SECRET_KEY = "S1-ABCDE-ABCDE-ABCDE-ABCDE-ABCDE-ABCDE"
        const val ACCOUNT = "a734029c81df4b029e51f6a06b7c1e32"
        const val HOSTED = "https://vault.example"
        const val SERVER = "https://vault.example.com"
        const val RETURN = "https://portal.lunarlabs.dev/connect/obsidian/done?code=1"
    }
}
