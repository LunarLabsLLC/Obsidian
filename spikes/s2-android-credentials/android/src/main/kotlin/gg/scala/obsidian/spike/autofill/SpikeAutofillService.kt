package gg.scala.obsidian.spike.autofill

import android.app.assist.AssistStructure.ViewNode
import android.os.CancellationSignal
import android.os.Process
import android.os.SystemClock
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.Field
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.Presentations
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.text.InputType
import android.util.Log
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import gg.scala.obsidian.spike.R
import gg.scala.obsidian.spike.vault.SpikeVault

/**
 * @author Luna
 * @date 2026-12-03
 */
class SpikeAutofillService : AutofillService() {
    override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
        val structure = request.fillContexts.last().structure
        val candidates = mutableListOf<ViewNode>()
        val sources = mutableListOf<String>()
        fun visit(node: ViewNode) {
            if (node.autofillId != null && (isPassword(node) || isUsername(node))) candidates += node
            node.webDomain?.let { sources += "web:$it" }
            for (index in 0 until node.childCount) visit(node.getChildAt(index))
        }
        for (index in 0 until structure.windowNodeCount) visit(structure.getWindowNodeAt(index).rootViewNode)
        val web = candidates.firstOrNull { it.isFocused }?.htmlInfo != null
        val group = candidates.filter { (it.htmlInfo != null) == web }
        val password = group.firstOrNull { isPassword(it) }?.autofillId
        val username = group.firstOrNull { !isPassword(it) }?.autofillId
        Log.i(SpikeVault.TAG, "fill request package=${structure.activityComponent.packageName} sources=${sources.distinct()} user=${username != null} pass=${password != null}")
        if (username == null && password == null) {
            callback.onSuccess(null)
            return
        }
        val login = SpikeVault.login(this)
        val presentation = RemoteViews(packageName, R.layout.dataset).apply {
            setTextViewText(R.id.label, "Obsidian S2: ${login.username}")
        }
        val dataset = Dataset.Builder(Presentations.Builder().setMenuPresentation(presentation).build())
        username?.let { dataset.setField(it, Field.Builder().setValue(AutofillValue.forText(login.username)).build()) }
        password?.let { dataset.setField(it, Field.Builder().setValue(AutofillValue.forText(login.password)).build()) }
        callback.onSuccess(FillResponse.Builder().addDataset(dataset.build()).build())
        Log.i(SpikeVault.TAG, "fill answered sinceProcessStart ms=${SystemClock.elapsedRealtime() - Process.getStartElapsedRealtime()}")
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        callback.onSuccess()
    }

    private fun isPassword(node: ViewNode): Boolean {
        if (node.autofillHints?.any { it.contains("password", ignoreCase = true) } == true) return true
        val variation = node.inputType and InputType.TYPE_MASK_VARIATION
        if (node.inputType and InputType.TYPE_MASK_CLASS == InputType.TYPE_CLASS_TEXT &&
            (variation == InputType.TYPE_TEXT_VARIATION_PASSWORD || variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD)
        ) return true
        return htmlAttribute(node, "type") == "password"
    }

    private fun isUsername(node: ViewNode): Boolean {
        if (node.autofillHints?.any { it.contains("username", ignoreCase = true) || it.contains("email", ignoreCase = true) } == true) return true
        val variation = node.inputType and InputType.TYPE_MASK_VARIATION
        if (node.inputType and InputType.TYPE_MASK_CLASS == InputType.TYPE_CLASS_TEXT &&
            (variation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS || variation == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS)
        ) return true
        return htmlAttribute(node, "type") == "email" || htmlAttribute(node, "autocomplete") == "username"
    }

    private fun htmlAttribute(node: ViewNode, name: String): String? =
        node.htmlInfo?.attributes?.firstOrNull { it.first == name }?.second
}
