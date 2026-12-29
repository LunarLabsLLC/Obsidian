package gg.scala.obsidian.android.ui

import android.content.ComponentName
import android.content.Intent
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.SemanticsMatcher
import androidx.compose.ui.test.SemanticsNodeInteractionsProvider
import androidx.compose.ui.test.assertIsEnabled
import androidx.compose.ui.test.hasAnyAncestor
import androidx.compose.ui.test.hasClickAction
import androidx.compose.ui.test.hasContentDescription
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

private val groupedRecoveryKey = Regex("[0-9A-Z]{4}(-[0-9A-Z]{4}){13}")

val isShownRecoveryKey = SemanticsMatcher("is a grouped recovery key") { node ->
    node.config.getOrNull(SemanticsProperties.Text)
        ?.joinToString("") { it.text }
        ?.replace("\u200B", "")
        ?.matches(groupedRecoveryKey) == true
}

fun SemanticsNodeInteractionsProvider.shownRecoveryKey(): String = onNode(isShownRecoveryKey)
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

fun SemanticsNodeInteractionsProvider.pressCreateVault() = press("Create vault")

fun SemanticsNodeInteractionsProvider.press(text: String) {
    val target = hasClickAction() and (hasText(text) or hasContentDescription(text))
    val button = onNode(target)
    val scrolls = onAllNodes(target and hasAnyAncestor(hasScrollAction()))
    if (scrolls.fetchSemanticsNodes().isNotEmpty()) button.performScrollTo()
    button.assertIsEnabled().performSemanticsAction(SemanticsActions.OnClick)
}

fun SemanticsNodeInteractionsProvider.openFromMenu(entry: String) {
    onNodeWithText("All items").performClick()
    press(entry)
}
