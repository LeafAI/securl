package cc.leafai.securl_core

import android.app.KeyguardManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Handler
import android.os.Looper
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.embedding.engine.plugins.activity.ActivityAware
import io.flutter.embedding.engine.plugins.activity.ActivityPluginBinding
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.io.File
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.concurrent.Executors
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** The Go library. */
internal object Native {
    init { System.loadLibrary("securlcore") }
    external fun call(json: ByteArray): ByteArray
}

/**
 * Calls the Go library, and keeps keys and secrets that only the person at the device can use. The keys are made in the Android key store
 * and cannot be exported; each use asks for a fingerprint, a face or the screen lock.
 */
class SecurlCorePlugin : FlutterPlugin, MethodChannel.MethodCallHandler, ActivityAware {
    private lateinit var channel: MethodChannel
    private lateinit var context: Context
    private var activity: FragmentActivity? = null
    private val work = Executors.newCachedThreadPool()
    private val main = Handler(Looper.getMainLooper())
    private val store by lazy { KeyStore.getInstance("AndroidKeyStore").apply { load(null) } }

    override fun onAttachedToEngine(b: FlutterPlugin.FlutterPluginBinding) {
        context = b.applicationContext
        channel = MethodChannel(b.binaryMessenger, "securl_core").also { it.setMethodCallHandler(this) }
    }

    override fun onDetachedFromEngine(b: FlutterPlugin.FlutterPluginBinding) = channel.setMethodCallHandler(null)
    override fun onAttachedToActivity(b: ActivityPluginBinding) { activity = b.activity as? FragmentActivity }
    override fun onReattachedToActivityForConfigChanges(b: ActivityPluginBinding) = onAttachedToActivity(b)
    override fun onDetachedFromActivity() { activity = null }
    override fun onDetachedFromActivityForConfigChanges() { activity = null }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        fun ok(v: Any?) { main.post { result.success(v) } }
        fun fail(e: Throwable) { main.post { result.error(if (e is Cancelled) "cancelled" else "failed", e.message ?: e.toString(), null) } }
        fun text(name: String) = call.argument<String>(name) ?: throw Exception("${call.method}: $name is missing")
        if (call.method !in setOf("call", "protection", "makeKey", "sign", "deleteKey", "save", "load", "clear")) return result.notImplemented()
        work.execute {
            try {
                when (call.method) {
                    "call" -> ok(String(Native.call(text("json").toByteArray())))
                    "protection" -> ok(if (hardware()) "hardware" else "software")
                    "makeKey" -> ok(makeKey(text("alias")))
                    "sign" -> sign(text("alias"), call.argument<ByteArray>("digest")!!, text("reason"), ::ok, ::fail)
                    "deleteKey" -> { store.deleteEntry(text("alias")); ok(null) }
                    "save" -> { save(text("value")); ok(null) }
                    "load" -> load(text("reason"), ::ok, ::fail)
                    "clear" -> { box.delete(); store.deleteEntry(SECRETS); ok(null) }
                }
            } catch (e: Throwable) { fail(e) }
        }
    }

    private class Cancelled : Exception("You did not confirm.")

    private fun spec(alias: String, purposes: Int, strongBox: Boolean, more: KeyGenParameterSpec.Builder.() -> Unit): KeyGenParameterSpec {
        check(context.getSystemService(KeyguardManager::class.java).isDeviceSecure) { "Set a screen lock first: it protects the keys of this app." }
        return KeyGenParameterSpec.Builder(alias, purposes).apply(more).setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
            .setInvalidatedByBiometricEnrollment(true).setIsStrongBoxBacked(strongBox).build()
    }

    private fun <T> strongest(make: (Boolean) -> T): T {
        if (!context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)) return make(false)
        return try { make(true) } catch (e: StrongBoxUnavailableException) { make(false) }
    }

    private fun makeKey(alias: String): ByteArray = strongest { strong ->
        KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore").run {
            initialize(spec(alias, KeyProperties.PURPOSE_SIGN, strong) {
                setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1")).setDigests(KeyProperties.DIGEST_NONE)
            })
            generateKeyPair().public.encoded
        }
    }

    private fun hardware(): Boolean {
        val alias = "protection-probe"
        val g = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        g.initialize(KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN).setDigests(KeyProperties.DIGEST_NONE).build())
        val key = g.generateKeyPair().private
        val info = KeyFactory.getInstance(key.algorithm, "AndroidKeyStore").getKeySpec(key, KeyInfo::class.java)
        store.deleteEntry(alias)
        @Suppress("DEPRECATION")
        return info.isInsideSecureHardware
    }

    private fun sign(alias: String, digest: ByteArray, reason: String, ok: (Any?) -> Unit, fail: (Throwable) -> Unit) {
        val key = store.getKey(alias, null) as? PrivateKey ?: throw Exception("The key of this device is gone. Pair again.")
        val s = Signature.getInstance("NONEwithECDSA").apply { initSign(key) }
        ask(reason, BiometricPrompt.CryptoObject(s), fail) { c -> ok(c.signature!!.run { update(digest); sign() }) }
    }

    private val box get() = File(context.noBackupFilesDir, "secrets.box")

    // Each writing makes a new key: encrypting then needs no fingerprint, and reading does.
    private fun save(value: String) {
        val alias = "$SECRETS-${System.nanoTime()}"
        val data = strongest { strong ->
            KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore").run {
                initialize(spec(alias, KeyProperties.PURPOSE_DECRYPT, strong) {
                    setKeySize(2048).setBlockModes(KeyProperties.BLOCK_MODE_ECB).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
                        .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA1)
                })
                val pub = KeyFactory.getInstance("RSA").generatePublic(java.security.spec.X509EncodedKeySpec(generateKeyPair().public.encoded))
                val aes = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
                val wrapped = Cipher.getInstance(OAEP).apply { init(Cipher.ENCRYPT_MODE, pub, oaep) }.doFinal(aes.encoded)
                val c = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, aes) }
                val name = alias.toByteArray()
                byteArrayOf(name.size.toByte()) + name + wrapped + c.iv + c.doFinal(value.toByteArray())
            }
        }
        val tmp = File(context.noBackupFilesDir, "secrets.tmp")
        tmp.writeBytes(data)
        check(tmp.renameTo(box)) { "The secrets could not be saved." }
        store.aliases().toList().filter { it.startsWith("$SECRETS-") && it != alias }.forEach { store.deleteEntry(it) }
    }

    private fun load(reason: String, ok: (Any?) -> Unit, fail: (Throwable) -> Unit) {
        if (!box.exists()) return ok(null)
        val b = box.readBytes()
        val n = 1 + b[0]
        val key = store.getKey(String(b, 1, n - 1), null) as? PrivateKey ?: throw Exception("The key of this device is gone. Pair again.")
        val c = Cipher.getInstance(OAEP).apply { init(Cipher.DECRYPT_MODE, key, oaep) }
        ask(reason, BiometricPrompt.CryptoObject(c), fail) { o ->
            val aes: SecretKey = javax.crypto.spec.SecretKeySpec(o.cipher!!.doFinal(b, n, 256), "AES")
            val g = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.DECRYPT_MODE, aes, GCMParameterSpec(128, b, n + 256, 12)) }
            ok(String(g.doFinal(b, n + 268, b.size - n - 268)))
        }
    }

    private fun ask(reason: String, crypto: BiometricPrompt.CryptoObject, fail: (Throwable) -> Unit, then: (BiometricPrompt.CryptoObject) -> Unit) {
        main.post {
            val a = activity ?: return@post fail(Exception("The app is not open."))
            val p = BiometricPrompt(a, ContextCompat.getMainExecutor(a), object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationError(code: Int, text: CharSequence) = fail(
                    if (code in setOf(BiometricPrompt.ERROR_USER_CANCELED, BiometricPrompt.ERROR_NEGATIVE_BUTTON, BiometricPrompt.ERROR_CANCELED)) Cancelled() else Exception(text.toString()))
                override fun onAuthenticationSucceeded(r: BiometricPrompt.AuthenticationResult) {
                    work.execute { try { then(r.cryptoObject!!) } catch (e: Throwable) { fail(e) } }
                }
            })
            val info = BiometricPrompt.PromptInfo.Builder().setTitle("Securl Approver").setSubtitle(reason)
                .setAllowedAuthenticators(BIOMETRIC_STRONG or DEVICE_CREDENTIAL).build()
            p.authenticate(info, crypto)
        }
    }

    private companion object {
        const val SECRETS = "secrets"
        const val OAEP = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding"
        val oaep = javax.crypto.spec.OAEPParameterSpec("SHA-256", "MGF1", java.security.spec.MGF1ParameterSpec.SHA1, javax.crypto.spec.PSource.PSpecified.DEFAULT)
    }
}
