package gg.scala.obsidian.spike.provider

import android.app.PendingIntent
import android.content.Intent
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import android.os.Process
import android.os.SystemClock
import android.util.Log
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnsupportedException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPasswordOption
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.PasswordCredentialEntry
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import gg.scala.obsidian.spike.vault.SpikeVault
import org.json.JSONObject

/**
 * @author Luna
 * @date 2026-12-03
 */
class SpikeCredentialProvider : CredentialProviderService() {
    override fun onCreate() {
        super.onCreate()
        Log.i(SpikeVault.TAG, "provider onCreate sinceProcessStart ms=${SystemClock.elapsedRealtime() - Process.getStartElapsedRealtime()}")
    }

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        if (request !is BeginCreatePublicKeyCredentialRequest) {
            callback.onError(CreateCredentialUnsupportedException())
            return
        }
        val entry = CreateEntry.Builder("Obsidian S2 vault", pendingIntent(ProviderActivity.ACTION_CREATE, 1, null)).build()
        callback.onResult(BeginCreateCredentialResponse.Builder().addCreateEntry(entry).build())
    }

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        val response = BeginGetCredentialResponse.Builder()
        request.beginGetCredentialOptions.forEach { option ->
            when (option) {
                is BeginGetPublicKeyCredentialOption -> {
                    val rpId = JSONObject(option.requestJson).optString("rpId")
                    SpikeVault.passkeys(this).filter { it.rpId == rpId }.forEachIndexed { index, passkey ->
                        val intent = pendingIntent(ProviderActivity.ACTION_GET, 100 + index, SpikeVault.encode(passkey.credentialId))
                        response.addCredentialEntry(PublicKeyCredentialEntry.Builder(this, passkey.userName, intent, option).build())
                    }
                }
                is BeginGetPasswordOption -> {
                    val login = SpikeVault.login(this)
                    val intent = pendingIntent(ProviderActivity.ACTION_GET, 50, null)
                    response.addCredentialEntry(PasswordCredentialEntry.Builder(this, login.username, intent, option).build())
                }
            }
        }
        callback.onResult(response.build())
        Log.i(SpikeVault.TAG, "provider beginGet answered sinceProcessStart ms=${SystemClock.elapsedRealtime() - Process.getStartElapsedRealtime()}")
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) {
        callback.onResult(null)
    }

    private fun pendingIntent(action: String, requestCode: Int, credentialId: String?): PendingIntent {
        val intent = Intent(this, ProviderActivity::class.java)
            .setAction(action)
            .putExtra(ProviderActivity.EXTRA_CREDENTIAL_ID, credentialId)
        return PendingIntent.getActivity(this, requestCode, intent, PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    }
}
