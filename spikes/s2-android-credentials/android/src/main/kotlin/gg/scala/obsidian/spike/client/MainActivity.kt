package gg.scala.obsidian.spike.client

import android.app.Activity
import android.app.ActivityManager
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Bundle
import android.os.CancellationSignal
import android.os.Process
import android.util.Log
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.credentials.CreateCredentialResponse
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.CredentialManager
import androidx.credentials.CredentialManagerCallback
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPasswordOption
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PasswordCredential
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.GetCredentialException
import gg.scala.obsidian.spike.vault.SpikeVault
import gg.scala.obsidian.spike.vault.SpikeVault.decode
import gg.scala.obsidian.spike.vault.SpikeVault.encode
import org.json.JSONArray
import org.json.JSONObject
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

/**
 * @author Luna
 * @date 2026-12-03
 */
class MainActivity : Activity() {
    private lateinit var output: TextView
    private val credentials by lazy { CredentialManager.create(this) }
    private val prefs by lazy { getSharedPreferences("client", MODE_PRIVATE) }
    private var started = 0L

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val column = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(32, 160, 32, 32)
        }
        fun button(label: String, action: () -> Unit) = column.addView(Button(this).apply {
            text = label
            setOnClickListener { action() }
        })
        button("Vault and key status") { status() }
        button("Kill provider process") { killProvider() }
        button("Create passkey") { createPasskey() }
        button("Get passkey") { getCredential(passkey = true) }
        button("Get password") { getCredential(passkey = false) }
        button("Open login form") { startActivity(Intent(this, LoginActivity::class.java)) }
        output = TextView(this).apply { setTextIsSelectable(true) }
        column.addView(output)
        setContentView(ScrollView(this).apply { addView(column) })
    }

    private fun show(text: String) {
        Log.i(SpikeVault.TAG, "client $text")
        output.text = text
    }

    private fun status() {
        val store = SpikeVault.open(this)
        val key = SpikeVault.keystoreKey
        val info = key.info()
        val chain = runCatching { key.attestationChain() }
        show(
            listOf(
                "vaults=${store.vaults().size} locked=${store.isLocked()}",
                "core protectionLevel=${key.protectionLevel()}",
                "KeyInfo.securityLevel=${info.securityLevel} insideSecureHardware=${@Suppress("DEPRECATION") info.isInsideSecureHardware}",
                "strongBoxRefused=${key.strongBoxRefused}",
                "feature strongbox=${packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)} hardwareKeystore=${packageManager.hasSystemFeature(PackageManager.FEATURE_HARDWARE_KEYSTORE)}",
                "attestation chain=${chain.getOrNull()?.size} root=${chain.getOrNull()?.lastOrNull()?.subjectX500Principal} error=${chain.exceptionOrNull()?.javaClass?.simpleName}",
            ).joinToString("\n"),
        )
    }

    private fun killProvider() {
        val manager = getSystemService(ActivityManager::class.java)
        val provider = manager.runningAppProcesses.filter { it.processName.endsWith(":provider") }
        provider.forEach { Process.killProcess(it.pid) }
        show("killed provider pids=${provider.map { it.pid }}")
    }

    private fun challenge(): String = encode(ByteArray(32).also(SecureRandom()::nextBytes))

    private fun createPasskey() {
        val options = JSONObject()
            .put("challenge", challenge())
            .put("rp", JSONObject().put("id", RP_ID).put("name", "S2 test RP"))
            .put("user", JSONObject().put("id", encode(ByteArray(16).also(SecureRandom()::nextBytes))).put("name", "s2.tester").put("displayName", "S2 tester"))
            .put("pubKeyCredParams", JSONArray().put(JSONObject().put("type", "public-key").put("alg", -7)))
            .put("authenticatorSelection", JSONObject().put("residentKey", "required").put("userVerification", "preferred"))
            .put("attestation", "none")
        started = System.nanoTime()
        credentials.createCredentialAsync(
            this,
            CreatePublicKeyCredentialRequest(options.toString()),
            CancellationSignal(),
            mainExecutor,
            object : CredentialManagerCallback<CreateCredentialResponse, CreateCredentialException> {
                override fun onResult(result: CreateCredentialResponse) {
                    val json = JSONObject((result as CreatePublicKeyCredentialResponse).registrationResponseJson)
                    val response = json.getJSONObject("response")
                    val authData = decode(response.getString("authenticatorData"))
                    prefs.edit().putString("spki", response.getString("publicKey")).apply()
                    show(
                        "created in ms=${(System.nanoTime() - started) / 1_000_000}\n" +
                            "rpIdHash ok=${authData.copyOfRange(0, 32).contentEquals(sha256(RP_ID.toByteArray()))}\n" +
                            "flags=0x%02x aaguid=%s\nREGISTRATION %s".format(authData[32], hex(authData.copyOfRange(37, 53)), json),
                    )
                }

                override fun onError(e: CreateCredentialException) = show("create error ${e.type} ${e.message}")
            },
        )
    }

    private fun getCredential(passkey: Boolean) {
        val challenge = challenge()
        val option = if (passkey) {
            GetPublicKeyCredentialOption(JSONObject().put("challenge", challenge).put("rpId", RP_ID).put("userVerification", "preferred").toString())
        } else {
            GetPasswordOption()
        }
        started = System.nanoTime()
        credentials.getCredentialAsync(
            this,
            GetCredentialRequest(listOf(option)),
            CancellationSignal(),
            mainExecutor,
            object : CredentialManagerCallback<GetCredentialResponse, GetCredentialException> {
                override fun onResult(result: GetCredentialResponse) {
                    val elapsed = (System.nanoTime() - started) / 1_000_000
                    when (val credential = result.credential) {
                        is PasswordCredential -> show("password in ms=$elapsed id=${credential.id} passwordLength=${credential.password.length}")
                        is PublicKeyCredential -> show("passkey in ms=$elapsed\n" + verify(JSONObject(credential.authenticationResponseJson), challenge))
                        else -> show("unexpected ${credential.type}")
                    }
                }

                override fun onError(e: GetCredentialException) = show("get error ${e.type} ${e.message}")
            },
        )
    }

    private fun verify(json: JSONObject, challenge: String): String {
        val response = json.getJSONObject("response")
        val authData = decode(response.getString("authenticatorData"))
        val clientData = decode(response.getString("clientDataJSON"))
        val publicKey = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(decode(prefs.getString("spki", "")!!)))
        val valid = Signature.getInstance("SHA256withECDSA").run {
            initVerify(publicKey)
            update(authData + sha256(clientData))
            verify(decode(response.getString("signature")))
        }
        val challengeOk = JSONObject(String(clientData)).getString("challenge") == challenge
        return "signature valid=$valid challenge ok=$challengeOk rpIdHash ok=${authData.copyOfRange(0, 32).contentEquals(sha256(RP_ID.toByteArray()))}\n" +
            "flags=0x%02x\nASSERTION %s".format(authData[32], json)
    }

    private fun sha256(bytes: ByteArray) = MessageDigest.getInstance("SHA-256").digest(bytes)

    private fun hex(bytes: ByteArray) = bytes.joinToString("") { "%02x".format(it) }

    private companion object {
        const val RP_ID = "s2.example.test"
    }
}
