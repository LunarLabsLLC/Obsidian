package gg.scala.obsidian.spike.vault

import android.content.Context
import android.os.Process
import android.os.SystemClock
import android.util.Log
import gg.scala.obsidian.ffi.Credential
import gg.scala.obsidian.ffi.DeviceKey
import gg.scala.obsidian.ffi.NewProtection
import gg.scala.obsidian.ffi.ObsidianStore
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.SecureRandom
import java.util.Base64

/**
 * @author Luna
 * @date 2026-12-03
 */
data class Passkey(
    val rpId: String,
    val credentialId: ByteArray,
    val userHandle: ByteArray,
    val userName: String,
    val privateKey: ByteArray,
)

/**
 * @author Luna
 * @date 2026-12-03
 */
data class Login(val username: String, val password: String)

/**
 * @author Luna
 * @date 2026-12-03
 */
object SpikeVault {
    const val TAG = "ObsidianS2"
    private const val AAD = "obsidian-s2-credentials"
    private val key = KeystoreKey("obsidian-s2-device")
    private var store: ObsidianStore? = null

    val keystoreKey: KeystoreKey get() = key

    @Synchronized
    fun open(context: Context): ObsidianStore {
        store?.takeIf { !it.isLocked() }?.let { return it }
        val started = SystemClock.elapsedRealtime()
        val opened = store ?: ObsidianStore(File(context.filesDir, "vault.sqlite").path)
        if (!opened.exists()) {
            opened.create(NewProtection.Device(DeviceKey.Wrapping(key)))
        } else if (opened.isLocked()) {
            opened.unlock(Credential.Device(DeviceKey.Wrapping(key)))
        }
        store = opened
        val now = SystemClock.elapsedRealtime()
        Log.i(TAG, "core unlock ms=${now - started} sinceProcessStart ms=${now - Process.getStartElapsedRealtime()}")
        return opened
    }

    @Synchronized
    fun passkeys(context: Context): List<Passkey> {
        val array = read(context).optJSONArray("passkeys") ?: return emptyList()
        return (0 until array.length()).map { index ->
            val item = array.getJSONObject(index)
            Passkey(
                rpId = item.getString("rpId"),
                credentialId = decode(item.getString("credentialId")),
                userHandle = decode(item.getString("userHandle")),
                userName = item.getString("userName"),
                privateKey = decode(item.getString("privateKey")),
            )
        }
    }

    @Synchronized
    fun addPasskey(context: Context, passkey: Passkey) {
        val root = read(context)
        val array = root.optJSONArray("passkeys") ?: JSONArray().also { root.put("passkeys", it) }
        array.put(
            JSONObject()
                .put("rpId", passkey.rpId)
                .put("credentialId", encode(passkey.credentialId))
                .put("userHandle", encode(passkey.userHandle))
                .put("userName", passkey.userName)
                .put("privateKey", encode(passkey.privateKey)),
        )
        write(context, root)
    }

    @Synchronized
    fun login(context: Context): Login {
        val root = read(context)
        val saved = root.optJSONObject("login")
        if (saved != null) return Login(saved.getString("username"), saved.getString("password"))
        val alphabet = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        val random = SecureRandom()
        val password = (1..20).map { alphabet[random.nextInt(alphabet.length)] }.joinToString("")
        val login = Login("s2.tester@example.test", password)
        root.put("login", JSONObject().put("username", login.username).put("password", login.password))
        write(context, root)
        return login
    }

    private fun file(context: Context) = File(context.filesDir, "credentials.bin")

    private fun read(context: Context): JSONObject {
        open(context)
        val file = file(context)
        if (!file.exists()) return JSONObject()
        return JSONObject(String(key.unwrap(AAD.toByteArray(), file.readBytes())))
    }

    private fun write(context: Context, root: JSONObject) {
        file(context).writeBytes(key.wrap(AAD.toByteArray(), root.toString().toByteArray()))
    }

    fun encode(bytes: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)

    fun decode(text: String): ByteArray = Base64.getUrlDecoder().decode(text)
}
