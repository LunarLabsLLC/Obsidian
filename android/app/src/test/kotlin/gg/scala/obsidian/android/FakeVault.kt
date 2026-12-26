package gg.scala.obsidian.android

import gg.scala.obsidian.android.vault.Vault
import gg.scala.obsidian.ffi.AccountCreated
import gg.scala.obsidian.ffi.AccountDeletionStatusView
import gg.scala.obsidian.ffi.AccountSignUpResult
import gg.scala.obsidian.ffi.BreachConsentState
import gg.scala.obsidian.ffi.BreachCoverageView
import gg.scala.obsidian.ffi.BreachPlanView
import gg.scala.obsidian.ffi.BreachRunView
import gg.scala.obsidian.ffi.CheckedServer
import gg.scala.obsidian.ffi.EmergencyRequestView
import gg.scala.obsidian.ffi.HostedAccount
import gg.scala.obsidian.ffi.ItemFieldView
import gg.scala.obsidian.ffi.ItemSummary
import gg.scala.obsidian.ffi.ItemView
import gg.scala.obsidian.ffi.LoginInput
import gg.scala.obsidian.ffi.ObsidianException
import gg.scala.obsidian.ffi.PasswordStrength
import gg.scala.obsidian.ffi.ProtectionLevel
import gg.scala.obsidian.ffi.RecoveryClaimView
import gg.scala.obsidian.ffi.RecoveryKitView
import gg.scala.obsidian.ffi.RestorePreview
import gg.scala.obsidian.ffi.RestoreSummary
import gg.scala.obsidian.ffi.SecurityCheck
import gg.scala.obsidian.ffi.SecurityReportView
import gg.scala.obsidian.ffi.SecurityReportWithBreachView
import gg.scala.obsidian.ffi.SyncNowOutcome
import gg.scala.obsidian.ffi.SyncServerInfo
import gg.scala.obsidian.ffi.SyncSignupMode
import gg.scala.obsidian.ffi.SyncStatus
import gg.scala.obsidian.ffi.VaultView
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.advanceUntilIdle

@OptIn(ExperimentalCoroutinesApi::class)
internal fun TestScope.startCreate(model: VaultViewModel) {
    model.changeInstance()
    model.address("https://vault.example.com")
    model.checkAddress()
    advanceUntilIdle()
    model.useInstance()
    model.createAccount()
}

class FakeVault(
    private var created: Boolean = false,
    private val strength: PasswordStrength = PasswordStrength.STRONG,
) : Vault {
    private val stored = linkedMapOf<String, Pair<LoginInput, Long>>()
    private var next = 1
    var enrolled = false
    var keyLost = false
    var keyOutdated = false
    private var generation = 0uL
    var locked = true
        set(value) {
            if (field && !value) generation++
            field = value
        }
    var catalog = listOf(VaultView(VAULT, "Personal", true))
    var readOnlyVaults = emptySet<String>()
    var queries = mutableListOf<String?>()
    val itemReads = mutableListOf<String>()
    val revealReads = mutableListOf<String>()
    val codeFields = mutableListOf<String>()
    var breachPlanReads = 0
    var failUnlockWith: Exception? = null
    var failEnrolWith: Exception? = null
    var failRemoveWith: Exception? = null
    var failPasswordWith: Exception? = null
    var recoverable = true
    var masterPassword: String? = null
    var syncServerUrl: String? = null
    var syncRegistered = false
    var syncAccountId = "00000000000000000000000000000000"
    var syncStatusReads = 0
    var syncCalls = 0
    private var syncing = false
    var syncResponse: () -> SyncNowOutcome = { SyncNowOutcome.Synced }
    var serverInfoResponse: SyncServerInfo = SyncServerInfo(SyncSignupMode.OPEN, null)
    val enrolledWith = mutableListOf<String>()
    var createdWith: String? = null
    var closed = false
    var pending = ""
    var during: (() -> Unit)? = null
    var duringItems: (() -> Unit)? = null
    var duringItem: (() -> Unit)? = null
    var itemFailure: ObsidianException? = null
    var whileLocking: (() -> Unit)? = null
    var whileEnrolling: (() -> Unit)? = null
    val handed = mutableListOf<ByteArray>()

    override fun exists(): Boolean {
        whileLocking?.also { whileLocking = null }?.invoke()
        return created
    }

    override fun isLocked(): Boolean = locked

    override fun deviceKeyEnrolled(): Boolean = enrolled

    override fun deviceKeyLost(): Boolean = keyLost

    override fun deviceKeyOutdated(): Boolean = keyOutdated

    override fun hasRecoveryKey(): Boolean = created && recoverable

    override fun deviceProtection(): ProtectionLevel? = ProtectionLevel.TEE.takeIf { enrolled }

    var generatePassword: (Int) -> ByteArray = { length -> ByteArray(length) { 'a'.code.toByte() } }

    override fun generate(length: Int, uppercase: Boolean, digits: Boolean, symbols: Boolean): ByteArray =
        generatePassword(length)

    override fun strength(password: ByteArray): PasswordStrength {
        handed += password
        return strength
    }

    private fun create(password: ByteArray) {
        handed += password
        created = true
        locked = false
        createdWith = String(password)
        pending = RECOVERY_KEY
        interrupted()
    }

    override fun pendingRecoveryKey(): String = pending

    override fun confirmRecoveryKey() {
        pending = ""
    }

    override fun unlockWithPassword(password: ByteArray) {
        handed += password
        if (syncing) throw ObsidianException.Busy()
        failUnlockWith?.let { throw it }
        interrupted()
        locked = false
    }

    override fun unlockWithDeviceKey() {
        if (syncing) throw ObsidianException.Busy()
        failUnlockWith?.let { throw it }
        interrupted()
        locked = false
    }

    override fun unlockWithRecoveryKey(recoveryKey: ByteArray) {
        handed += recoveryKey
        if (syncing) throw ObsidianException.Busy()
        failUnlockWith?.let { throw it }
        interrupted()
        locked = false
    }

    override fun setMasterPassword(recoveryKey: ByteArray, password: ByteArray) {
        handed += recoveryKey
        handed += password
        failPasswordWith?.let { throw it }
        interrupted()
        if (locked) throw ObsidianException.Locked()
        masterPassword = String(password)
    }

    override fun removeDeviceKey(password: ByteArray) {
        handed += password
        failRemoveWith?.let { throw it }
        interrupted()
        if (locked) throw ObsidianException.Locked()
        enrolled = false
    }

    override fun enrolDeviceKey(password: ByteArray) {
        handed += password
        enrolledWith += String(password)
        failEnrolWith?.let { throw it }
        whileEnrolling?.also { whileEnrolling = null }?.invoke()
        if (locked) throw ObsidianException.Locked()
        enrolled = true
        keyLost = false
    }

    override fun forgetDeviceKey() {
        keyLost = enrolled
        enrolled = false
    }

    override fun lock() {
        locked = true
    }

    override fun personalVault(): String = VAULT

    override fun vaults(): List<VaultView> = catalog

    override fun items(query: String?): List<ItemSummary> {
        queries += query
        if (syncing) throw ObsidianException.Busy()
        val wanted = query.orEmpty().trim().lowercase()
        val items = stored.entries
            .filter { (_, held) -> wanted.isEmpty() || held.first.title.lowercase().contains(wanted) }
            .map { (id, held) -> summary(id, held.first, held.second) }
        duringItems?.also { duringItems = null }?.invoke()
        return items
    }

    override fun item(vaultId: String, itemId: String): ItemView {
        itemReads += itemId
        itemFailure?.let { throw it }
        if (syncing) throw ObsidianException.Busy()
        val held = stored.getValue(itemId)
        check(held.first.vaultId == vaultId)
        return ItemView(
            summary = summary(itemId, held.first, held.second),
            fields = buildList {
                add(ItemFieldView("username", "text", false, held.first.username))
                if (held.first.password != null) add(ItemFieldView("password", "hidden", true, null))
                add(ItemFieldView("url", "url", false, held.first.website))
                codeFields.forEach { add(ItemFieldView(it, "hidden", true, null, codePeriod = 30u)) }
            },
        ).also { duringItem?.also { duringItem = null }?.invoke() }
    }

    override fun canEditItem(vaultId: String, itemId: String): Boolean =
        !locked && vaultId !in readOnlyVaults && catalog.any { it.id == vaultId } &&
            stored[itemId]?.first?.vaultId == vaultId

    var report = SecurityReportView(0u, emptyList())
    val findingChanges = mutableListOf<Pair<SecurityCheck, Boolean>>()

    var plan = BreachPlanView("https://api.pwnedpasswords.com", null, false, false, BreachConsentState.PENDING, 2u, 2u, 1uL)
    var coverage: BreachCoverageView? = null
    val approvals = mutableListOf<Boolean>()
    var check: (BreachPlanView) -> BreachRunView = { error("Unexpected breach check") }

    override fun securityReportWithBreachCoverage(): SecurityReportWithBreachView {
        if (syncing) throw ObsidianException.Busy()
        interrupted()
        return SecurityReportWithBreachView(report, coverage)
    }

    override fun breachPlan(): BreachPlanView {
        breachPlanReads++
        if (syncing) throw ObsidianException.Busy()
        return plan
    }

    override fun setBreachConsent(plan: BreachPlanView, allow: Boolean): BreachPlanView {
        approvals += allow
        this.plan = plan.copy(consent = if (allow) BreachConsentState.ON else BreachConsentState.OFF)
        coverage = null
        return this.plan
    }

    override fun runBreachCheck(plan: BreachPlanView) = check(plan)

    override fun dismissFinding(vaultId: String, itemId: String, check: SecurityCheck) {
        findingChanges += check to true
    }

    override fun showFinding(vaultId: String, itemId: String, check: SecurityCheck) {
        findingChanges += check to false
    }

    override fun reveal(vaultId: String, itemId: String, field: String): ByteArray =
        revealField(field, null)

    override fun reveal(vaultId: String, itemId: String, field: String, generation: ULong): ByteArray =
        revealField(field, generation)

    override fun oneTimeCode(vaultId: String, itemId: String, field: String, generation: ULong): ByteArray =
        revealField("code-$field", generation)

    private fun revealField(field: String, expectedGeneration: ULong?): ByteArray {
        if (!field.startsWith("code-")) revealReads += field
        if (syncing) throw ObsidianException.Busy()
        if (expectedGeneration != null && expectedGeneration != unlockGeneration()) throw ObsidianException.Locked()
        interrupted()
        return "revealed-$field".toByteArray().also { handed += it }
    }

    override fun unlockGeneration(): ULong {
        if (locked) throw ObsidianException.Locked()
        if (syncing) throw ObsidianException.Busy()
        return generation
    }

    override fun saveLogin(input: LoginInput, generation: ULong): String {
        if (syncing) throw ObsidianException.Busy()
        input.password?.let { handed += it }
        interrupted()
        if (generation != unlockGeneration()) throw ObsidianException.Locked()
        return storeLogin(input)
    }

    fun seedLogin(title: String): String = storeLogin(LoginInput(VAULT, null, title, "", null, "", ""))

    fun receiveLogin(title: String) {
        check(syncing)
        seedLogin(title)
    }

    private fun storeLogin(input: LoginInput): String {
        val id = input.itemId ?: "item-${next++}"
        val carried = input.password?.copyOf() ?: stored[id]?.first?.password
        stored[id] = input.copy(itemId = id, password = carried) to 1_765_000_000L
        return id
    }

    override fun syncStatus(): SyncStatus {
        syncStatusReads++
        return SyncStatus(
            accountId = syncAccountId,
            serverUrl = syncServerUrl,
            registered = syncRegistered,
            vaults = emptyList(),
        )
    }

    override fun syncNow(): SyncNowOutcome = runSync {
        syncCalls++
        syncResponse()
    }

    override fun turnOnSync(serverUrl: String, invite: ByteArray?): SyncNowOutcome = runSync {
        if (syncServerUrl != null && syncServerUrl != serverUrl) throw ObsidianException.NotAllowed()
        syncServerUrl = serverUrl
        syncRegistered = true
        syncResponse()
    }

    private fun runSync(perform: () -> SyncNowOutcome): SyncNowOutcome {
        if (locked) throw ObsidianException.Locked()
        if (syncing) throw ObsidianException.Busy()
        syncing = true
        return try {
            perform()
        } finally {
            syncing = false
        }
    }

    override fun serverInfo(serverUrl: String): SyncServerInfo = serverInfoResponse

    override fun accountId(): String? = ACCOUNT.takeIf { created }

    override fun createAccount(password: ByteArray, serverUrl: String?): AccountCreated {
        create(password)
        accountVault = true
        unfinished = serverUrl
        return AccountCreated(accountId = ACCOUNT, secretKey = SECRET_KEY.toByteArray())
    }

    var accountVault = false
    var unfinished: String? = null
    var synced: String? = null
    var hostedAccount: HostedAccount = HostedAccount.New
    var failSignInWith: ObsidianException? = null
    var failFinishWith: ObsidianException? = null
    var failSignUpWith: ObsidianException? = null
    var checked: (String) -> CheckedServer = { CheckedServer(it, false, SyncSignupMode.OPEN) }
    var kit: () -> RecoveryKitView = { error("Unexpected kit") }
    var signInRunning = false
    var whileFinishing: (() -> Unit)? = null
    val browserReturns = mutableListOf<String>()
    val signIns = mutableListOf<List<String>>()
    val signUps = mutableListOf<String>()

    override fun hasLocalPassword(): Boolean = !accountVault

    override fun secretKey(): ByteArray? = if (accountVault) SECRET_KEY.toByteArray() else null

    override fun syncedServer(): String? = synced

    override fun signUpPending(): Boolean = unfinished != null

    override fun unfinishedSignUp(): String? = unfinished

    override fun finishSignUp(password: ByteArray) {
        handed += password
        if (locked) throw ObsidianException.Locked()
        signUps += String(password)
        if (unfinished == builtInServer() && !signInRunning) throw ObsidianException.SignInOver()
        failSignUpWith?.also { failSignUpWith = null }?.let { throw it }
        synced = unfinished
        unfinished = null
    }

    override fun builtInServer(): String = HOSTED

    override fun checkServer(address: String): CheckedServer = checked(address)

    override fun beginSignIn(): String {
        signInRunning = true
        return "https://portal.example/connect"
    }

    override fun finishSignIn(returnUrl: ByteArray): HostedAccount {
        handed += returnUrl
        browserReturns += String(returnUrl)
        whileFinishing?.also { whileFinishing = null }?.invoke()
        failFinishWith?.also { failFinishWith = null }?.let { throw it }
        if (!signInRunning) throw ObsidianException.SignInOver()
        return hostedAccount
    }

    override fun cancelSignIn() {
        signInRunning = false
    }

    override fun readKit(serverUrl: String, payload: ByteArray): RecoveryKitView {
        handed += payload
        return kit()
    }

    override fun signInHosted(accountId: String, secretKey: ByteArray, password: ByteArray) {
        if (!signInRunning) throw ObsidianException.SignInOver()
        signIn(HOSTED, accountId, secretKey, password)
    }

    private fun signIn(server: String, accountId: String, secretKey: ByteArray, password: ByteArray) {
        handed += secretKey
        handed += password
        signIns += listOf(server, accountId, String(secretKey), String(password))
        interrupted()
        failSignInWith?.also { failSignInWith = null }?.let { throw it }
        created = true
        locked = false
        accountVault = true
        synced = server
    }

    override fun unlockWithAccount(secretKey: ByteArray, password: ByteArray) {
        handed += secretKey
        handed += password
        failUnlockWith?.let { throw it }
        locked = false
    }

    override fun signUpServer(
        serverUrl: String,
        email: String?,
        secretKey: ByteArray,
        password: ByteArray,
    ): AccountSignUpResult {
        handed += secretKey
        handed += password
        syncServerUrl = serverUrl
        syncRegistered = true
        return AccountSignUpResult(
            serverUrl = serverUrl,
            accountId = "00000000000000000000000000000000",
            email = email,
        )
    }

    override fun signInServer(
        serverUrl: String,
        accountId: String,
        secretKey: ByteArray,
        password: ByteArray,
    ): String {
        signIn(serverUrl, accountId, secretKey, password)
        syncServerUrl = serverUrl
        syncRegistered = true
        return serverUrl
    }

    var deletionStatus = AccountDeletionStatusView(dueAtUnixSeconds = null, blockingOrgs = emptyList())

    override fun accountDeletionStatus(): AccountDeletionStatusView = deletionStatus

    override fun scheduleAccountDeletion(
        secretKey: ByteArray,
        password: ByteArray,
    ): AccountDeletionStatusView {
        handed += secretKey
        handed += password
        return deletionStatus
    }

    override fun cancelAccountDeletion() {
        deletionStatus = deletionStatus.copy(dueAtUnixSeconds = null)
    }

    var backup: () -> ByteArray = { error("Unexpected backup") }

    override fun createBackup(): ByteArray = backup()

    var restorePreview: () -> RestorePreview = { error("Unexpected restore preview") }
    var restoreRecount: () -> RestorePreview = { error("Unexpected restore recount") }
    var restoreApply: () -> RestoreSummary = { error("Unexpected restore") }
    val restoreCalls = mutableListOf<String>()

    override fun previewRestore(file: ByteArray, recoveryKey: ByteArray): RestorePreview {
        handed += recoveryKey
        restoreCalls += "preview"
        return restorePreview()
    }

    override fun recountRestore(ticket: String): RestorePreview {
        restoreCalls += "recount $ticket"
        return restoreRecount()
    }

    override fun cancelRestore() {
        restoreCalls += "cancel"
    }

    override fun applyRestore(ticket: String): RestoreSummary {
        restoreCalls += "apply $ticket"
        return restoreApply()
    }

    var recoveries = listOf<RecoveryClaimView>()
    var emergencies = listOf<EmergencyRequestView>()

    override fun recoveryClaims(): List<RecoveryClaimView> = recoveries

    override fun cancelRecovery(claimId: String) {
        recoveries = recoveries.filterNot { it.id == claimId }
    }

    override fun emergencyRequests(): List<EmergencyRequestView> = emergencies

    override fun denyEmergencyRequest(grantId: String) {
        emergencies = emergencies.filterNot { it.grantId == grantId }
    }

    override fun close() {
        closed = true
    }

    private fun interrupted() = during?.also { during = null }?.invoke()

    private fun summary(id: String, input: LoginInput, updated: Long) = ItemSummary(
        vaultId = input.vaultId,
        itemId = id,
        kind = "login",
        title = input.title,
        subtitle = input.username,
        host = input.website.takeIf(String::isNotEmpty),
        updatedUnixSeconds = updated.toULong(),
    )

    private companion object {
        const val VAULT = "vault-1"
        const val RECOVERY_KEY = "aaaa bbbb cccc dddd"
        const val HOSTED = "https://vault.example"
        const val ACCOUNT = "00000000000000000000000000000000"
        const val SECRET_KEY = "S1-00000-00000-00000-00000-00000-00000"
    }
}
