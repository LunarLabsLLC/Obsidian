package gg.scala.obsidian.spike.provider

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.util.Log
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPasswordOption
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PasswordCredential
import androidx.credentials.PublicKeyCredential
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.PendingIntentHandler
import gg.scala.obsidian.spike.core.passkeyAssert
import gg.scala.obsidian.spike.core.passkeyRegister
import gg.scala.obsidian.spike.vault.Passkey
import gg.scala.obsidian.spike.vault.SpikeVault
import gg.scala.obsidian.spike.vault.SpikeVault.decode
import gg.scala.obsidian.spike.vault.SpikeVault.encode
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest

/**
 * @author Luna
 * @date 2026-12-03
 */
class ProviderActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val result = Intent()
        runCatching {
            when (intent.action) {
                ACTION_CREATE -> create(result)
                ACTION_GET -> get(result)
            }
        }.onFailure { Log.e(SpikeVault.TAG, "provider failed", it) }
        setResult(RESULT_OK, result)
        finish()
    }

    private fun create(result: Intent) {
        val request = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent) ?: return
        val call = request.callingRequest as CreatePublicKeyCredentialRequest
        val options = JSONObject(call.requestJson)
        val rpId = options.getJSONObject("rp").getString("id")
        val user = options.getJSONObject("user")
        val clientData = clientData("webauthn.create", options.getString("challenge"), request.callingAppInfo)
        val registration = passkeyRegister(rpId, false)
        SpikeVault.addPasskey(
            this,
            Passkey(rpId, registration.credentialId, decode(user.getString("id")), user.getString("name"), registration.privateKey),
        )
        val response = JSONObject()
            .put("clientDataJSON", clientData?.let { encode(it) })
            .put("attestationObject", encode(registration.attestationObject))
            .put("authenticatorData", encode(registration.authenticatorData))
            .put("publicKey", encode(registration.spkiPublicKey))
            .put("publicKeyAlgorithm", -7)
            .put("transports", JSONArray().put("internal").put("hybrid"))
        val credential = credentialJson(registration.credentialId, response)
            .put("clientExtensionResults", JSONObject().put("credProps", JSONObject().put("rk", true)))
        Log.i(SpikeVault.TAG, "create rpId=$rpId origin=${origin(request.callingAppInfo)} callerHash=${call.clientDataHash != null}")
        PendingIntentHandler.setCreateCredentialResponse(result, CreatePublicKeyCredentialResponse(credential.toString()))
    }

    private fun get(result: Intent) {
        val request = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent) ?: return
        val credential = when (val option = request.credentialOptions.first()) {
            is GetPasswordOption -> SpikeVault.login(this).let { PasswordCredential(it.username, it.password) }
            is GetPublicKeyCredentialOption -> {
                val options = JSONObject(option.requestJson)
                val id = intent.getStringExtra(EXTRA_CREDENTIAL_ID)
                val passkey = SpikeVault.passkeys(this).first { encode(it.credentialId) == id }
                val clientData = clientData("webauthn.get", options.getString("challenge"), request.callingAppInfo)
                val hash = option.clientDataHash ?: sha256(clientData!!)
                val assertion = passkeyAssert(passkey.rpId, passkey.privateKey, hash, false)
                val response = JSONObject()
                    .put("clientDataJSON", clientData?.let { encode(it) })
                    .put("authenticatorData", encode(assertion.authenticatorData))
                    .put("signature", encode(assertion.signature))
                    .put("userHandle", encode(passkey.userHandle))
                PublicKeyCredential(credentialJson(passkey.credentialId, response).put("clientExtensionResults", JSONObject()).toString())
            }
            else -> return
        }
        PendingIntentHandler.setGetCredentialResponse(result, GetCredentialResponse(credential))
    }

    private fun credentialJson(credentialId: ByteArray, response: JSONObject): JSONObject = JSONObject()
        .put("id", encode(credentialId))
        .put("rawId", encode(credentialId))
        .put("type", "public-key")
        .put("authenticatorAttachment", "platform")
        .put("response", response)

    private fun clientData(type: String, challenge: String, caller: CallingAppInfo): ByteArray? {
        if (caller.isOriginPopulated()) return null
        return JSONObject()
            .put("type", type)
            .put("challenge", challenge)
            .put("origin", origin(caller))
            .put("androidPackageName", caller.packageName)
            .toString()
            .toByteArray()
    }

    private fun origin(caller: CallingAppInfo): String =
        "android:apk-key-hash:" + encode(sha256(caller.signingInfo.apkContentsSigners.first().toByteArray()))

    private fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)

    companion object {
        const val ACTION_CREATE = "gg.scala.obsidian.spike.CREATE"
        const val ACTION_GET = "gg.scala.obsidian.spike.GET"
        const val EXTRA_CREDENTIAL_ID = "credential_id"
    }
}
