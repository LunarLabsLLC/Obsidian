package gg.scala.obsidian.android.ui

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.SemanticsNodeInteractionsProvider
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasScrollAction
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.v2.AndroidComposeTestRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performSemanticsAction
import androidx.compose.ui.test.performTextInput
import androidx.test.ext.junit.rules.ActivityScenarioRule
import androidx.test.platform.app.InstrumentationRegistry
import gg.scala.obsidian.android.ObsidianActivity
import gg.scala.obsidian.android.vault.VaultSession
import gg.scala.obsidian.android.vault.createLocal
import java.io.File

private val groupedRecoveryKey = Regex("[0-9A-Z]{4}(-[0-9A-Z]{4}){13}")

val isShownRecoveryKey = SemanticsMatcher("is a grouped recovery key") { node ->
    node.config.getOrNull(SemanticsProperties.Text)
        ?.joinToString("") { it.text }
        ?.replace("\u200B", "")
        ?.matches(groupedRecoveryKey) == true
}

fun SemanticsNodeInteractionsProvider.shownRecoveryKey(): String = onNode(isShownRecoveryKey, useUnmergedTree = true)
    .fetchSemanticsNode()
    .config[SemanticsProperties.Text]
    .joinToString("") { it.text }
    .replace("\u200B", "")

fun SemanticsNodeInteractionsProvider.checkSavedRecoveryKey(recoveryKey: String) {
    onNodeWithText("I saved it, continue").performScrollTo().performClick()
    onNode(hasSetTextAction()).performScrollTo().performTextInput(recoveryKey.takeLast(4).lowercase())
    press("Confirm")
}

fun SemanticsNodeInteractionsProvider.unlockShown(): Boolean = onAllNodes(
    SemanticsMatcher.expectValue(SemanticsProperties.PaneTitle, "Unlock Obsidian"),
).fetchSemanticsNodes().isNotEmpty()

fun obsidianActivityIntent(): Intent = Intent.makeMainActivity(
    ComponentName(InstrumentationRegistry.getInstrumentation().targetContext, ObsidianActivity::class.java),
)

fun obsidianComposeRule() = AndroidComposeTestRule(
    ActivityScenarioRule<ObsidianActivity>(obsidianActivityIntent()),
) { rule ->
    var activity: ObsidianActivity? = null
    rule.scenario.onActivity { activity = it }
    checkNotNull(activity)
}

fun deleteVault() {
    InstrumentationRegistry.getInstrumentation().targetContext.filesDir
        .listFiles { file -> file.name.startsWith(VaultSession.VAULT_FILE) }
        ?.forEach(File::delete)
}

fun seedVault(password: String, recoveryKeySaved: Boolean = true) {
    deleteVault()
    val context: Context = InstrumentationRegistry.getInstrumentation().targetContext
    VaultSession.open(context) { false }
        .seed(File(context.filesDir, VaultSession.VAULT_FILE), password, recoveryKeySaved)
}

fun VaultSession.seed(file: File, password: String, recoveryKeySaved: Boolean = true): String =
    createLocal(file, password.toByteArray()).also {
        if (recoveryKeySaved) confirmRecoveryKey()
        close()
    }

fun SemanticsNodeInteractionsProvider.unlockWith(password: String) {
    onNode(hasSetTextAction()).performTextInput(password)
    press("Unlock")
}

fun SemanticsNodeInteractionsProvider.press(text: String) {
    val button = onNodeWithText(text)
    val scrolls = onAllNodes(hasText(text) and hasAnyAncestor(hasScrollAction()))
    if (scrolls.fetchSemanticsNodes().isNotEmpty()) button.performScrollTo()
    button.assertIsEnabled().performSemanticsAction(SemanticsActions.OnClick)
}

fun SemanticsNodeInteractionsProvider.openFromMenu(entry: String) {
    onNodeWithText("All items").performClick()
    press(entry)
}
