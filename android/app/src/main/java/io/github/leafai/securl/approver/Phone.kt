package io.github.leafai.securl.approver

import android.app.Activity
import android.content.Context
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG
import android.hardware.biometrics.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import android.hardware.biometrics.BiometricPrompt
import android.os.CancellationSignal
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import io.github.leafai.securl.approver.protocol.Computer
import io.github.leafai.securl.approver.protocol.Connection
import io.github.leafai.securl.approver.protocol.Relay
import io.github.leafai.securl.approver.protocol.b64
import io.github.leafai.securl.approver.protocol.unb64
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException
import kotlinx.coroutines.suspendCancellableCoroutine
import org.json.JSONArray
import org.json.JSONObject

/** The person did not confirm, or the phone could not ask. */
class NotConfirmed(message: String) : Exception(message)

/**
 * The phone's keys. Each computer has one of its own, in the phone's key store: it never leaves it, and it signs once for
 * every fingerprint (or screen lock, on a phone without one).
 */
class Phone(private val activity: Activity) {
    private val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
    private val manager = activity.getSystemService(BiometricManager::class.java)

    private fun authenticators(): Int = when {
        manager.canAuthenticate(BIOMETRIC_STRONG) == BiometricManager.BIOMETRIC_SUCCESS -> BIOMETRIC_STRONG
        manager.canAuthenticate(DEVICE_CREDENTIAL) == BiometricManager.BIOMETRIC_SUCCESS -> DEVICE_CREDENTIAL
        else -> throw NotConfirmed(activity.getString(R.string.no_lock))
    }

    /** Makes a key and returns its public half. */
    fun newKey(alias: String): ByteArray {
        val by = authenticators()
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(0, if (by == BIOMETRIC_STRONG) KeyProperties.AUTH_BIOMETRIC_STRONG else KeyProperties.AUTH_DEVICE_CREDENTIAL)
            .setInvalidatedByBiometricEnrollment(true)
            .setUnlockedDeviceRequired(true)
            .build()
        return KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").run { initialize(spec); generateKeyPair() }.public.encoded
    }

    /** Makes the key that the phone connects with. It needs no fingerprint, and approves nothing. */
    fun newConnectionKey(alias: String): ByteArray {
        val spec = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1")).setDigests(KeyProperties.DIGEST_SHA256).setUnlockedDeviceRequired(true).build()
        return KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").run { initialize(spec); generateKeyPair() }.public.encoded
    }

    fun signConnection(alias: String, data: ByteArray): ByteArray =
        Signature.getInstance("SHA256withECDSA").run { initSign(store.getKey(alias, null) as PrivateKey); update(data); sign() }

    fun publicKey(alias: String): ByteArray = store.getCertificate(alias)?.publicKey?.encoded ?: throw NotConfirmed(activity.getString(R.string.key_gone))

    fun forget(alias: String) = store.deleteEntry(alias)

    fun forget(c: Computer) {
        forget(c.alias)
        c.connection?.let { forget(it.alias) }
    }

    /** Asks for the fingerprint and signs with it. The key store signs nothing without. */
    suspend fun sign(alias: String, title: String, subtitle: String, data: ByteArray): ByteArray {
        val key = store.getKey(alias, null) as? PrivateKey ?: throw NotConfirmed(activity.getString(R.string.key_gone))
        val signature = Signature.getInstance("SHA256withECDSA")
        try {
            signature.initSign(key)
        } catch (e: java.security.InvalidKeyException) { // a fingerprint was added since: the key is gone for good
            throw NotConfirmed(activity.getString(R.string.key_gone))
        }
        val by = authenticators()
        return suspendCancellableCoroutine { c ->
            val prompt = BiometricPrompt.Builder(activity).setTitle(title).setSubtitle(subtitle).setAllowedAuthenticators(by).apply {
                // the system tells the callback below nothing when this button is pressed
                if (by == BIOMETRIC_STRONG) setNegativeButton(activity.getString(R.string.cancel), activity.mainExecutor) { _, _ ->
                    if (c.isActive) c.resumeWithException(NotConfirmed(activity.getString(R.string.not_confirmed)))
                }
            }.build()
            val cancel = CancellationSignal()
            c.invokeOnCancellation { cancel.cancel() }
            prompt.authenticate(BiometricPrompt.CryptoObject(signature), cancel, activity.mainExecutor, object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    if (c.isActive) runCatching { signature.run { update(data); sign() } }.fold(c::resume, c::resumeWithException)
                }

                override fun onAuthenticationError(code: Int, message: CharSequence) {
                    if (c.isActive) c.resumeWithException(NotConfirmed(message.toString()))
                }
            })
        }
    }
}

/** What the app remembers: the paired computers and which requests were answered. Of it only a relay's key is a secret, and that opens nothing but the way to securl. */
class Memory(context: Context) {
    private val prefs = context.getSharedPreferences("securl", Context.MODE_PRIVATE)

    fun computers(): List<Computer> {
        val a = JSONArray(prefs.getString("computers", "[]"))
        return (0 until a.length()).map { a.getJSONObject(it) }
            .map { Computer(it.getString("id"), it.getString("name"), Base64.decode(it.getString("key"), Base64.NO_WRAP), it.getString("alias"), it.getLong("at"),
                it.optJSONObject("connection")?.let { l -> l.optJSONObject("relay")?.let { r ->
                    Connection(Relay(r.getString("at"), r.getString("user"), unb64(r.getString("host")), unb64(r.getString("key"))), Base64.decode(l.getString("key"), Base64.NO_WRAP), l.getString("alias")) } }) }
    }

    fun save(list: List<Computer>) {
        val a = JSONArray()
        for (c in list) {
            a.put(JSONObject().put("id", c.id).put("name", c.name).put("key", Base64.encodeToString(c.publicKey, Base64.NO_WRAP)).put("alias", c.alias).put("at", c.pairedAt)
                .put("connection", c.connection?.let { JSONObject().put("key", Base64.encodeToString(it.hostKey, Base64.NO_WRAP)).put("alias", it.alias)
                    .put("relay", it.relay.let { r -> JSONObject().put("at", r.at).put("user", r.user).put("host", b64(r.hostKey)).put("key", b64(r.key)) }) }))
        }
        prefs.edit().putString("computers", a.toString()).commit()
    }

    private fun answers() = prefs.getString("answered", "").orEmpty().split(' ').filter { it.isNotEmpty() }

    fun answered(id: String) = id in answers()

    fun markAnswered(id: String) = prefs.edit().putString("answered", (answers() + id).takeLast(200).joinToString(" ")).apply()
}
