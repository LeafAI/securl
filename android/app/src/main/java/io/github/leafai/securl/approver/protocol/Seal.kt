package io.github.leafai.securl.approver.protocol

import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec
import org.json.JSONObject

/** The seal of an answer and the encrypted part of a link: package seal of securl, byte for byte. */
object Seal {
    private const val ITERATIONS = 200_000
    private const val IV = 12
    private const val SLOT = IV + 32 + 16
    private val random = SecureRandom()

    fun randomBytes(n: Int) = ByteArray(n).also(random::nextBytes)

    private fun hmac(key: ByteArray, data: ByteArray): ByteArray =
        Mac.getInstance("HmacSHA256").run { init(SecretKeySpec(key, "HmacSHA256")); doFinal(data) }

    /** HKDF-SHA256 for one block, which is all that is needed here. */
    internal fun hkdf(ikm: ByteArray, salt: ByteArray, info: String): ByteArray = hmac(hmac(salt, ikm), info.toByteArray() + 1)

    /** code is digits only, so how the platform turns characters into bytes does not matter. */
    internal fun stretch(code: String, salt: ByteArray): ByteArray =
        SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(PBEKeySpec(code.toCharArray(), salt, ITERATIONS, 256)).encoded

    private fun gcm(mode: Int, key: ByteArray, iv: ByteArray, aad: String, data: ByteArray): ByteArray =
        Cipher.getInstance("AES/GCM/NoPadding").run {
            init(mode, SecretKeySpec(key, "AES"), GCMParameterSpec(128, iv))
            updateAAD(aad.toByteArray())
            doFinal(data)
        }

    internal fun sealKey(password: ByteArray, factor: String?, site: String, mode: String, round: Int): ByteArray {
        val label = label(factor)
        val ikm = if (factor == null) password else password + stretch(factor, password)
        return hkdf(ikm, sha256(label.toByteArray()), "$label|$site|$mode|$round")
    }

    private fun label(factor: String?) = if (factor == null) "securl/seal/v1" else "securl/seal/v2"

    fun seal(plain: ByteArray, password: ByteArray, factor: String?, site: String, mode: String, round: Int, nonce: String): String {
        val iv = randomBytes(IV)
        val sealed = gcm(Cipher.ENCRYPT_MODE, sealKey(password, factor, site, mode, round), iv, "${label(factor)}|$site|$mode|$round|$nonce", plain)
        return (if (factor == null) "v1." else "v2.") + b64(iv + sealed)
    }

    class Hidden(val site: String, val address: String, val password: ByteArray, val open: String, val openHost: String, val about: Map<String, String>)

    /** Opens the encrypted part of a link. A wrong code and a damaged link look the same. */
    fun openLink(blob: String, code: String, fingerprint: String, mode: String, round: Int): Hidden {
        val label = "securl/link/v1"
        val context = "$fingerprint|$mode|$round"
        val raw = unb64(blob.removePrefix("l1."))
        val slots = raw.firstOrNull()?.toInt() ?: 0
        if (slots !in 1..4 || raw.size < 1 + slots * SLOT + IV + 16) refuse(Refusal.NOT_UNDERSTOOD)
        val slotKey = hkdf(stretch(code, sha256("$label|$context".toByteArray())), sha256(label.toByteArray()), "$label|slot|$context")
        val linkKey = (0 until slots).firstNotNullOfOrNull { i ->
            val slot = raw.copyOfRange(1 + i * SLOT, 1 + (i + 1) * SLOT)
            runCatching { gcm(Cipher.DECRYPT_MODE, slotKey, slot.copyOf(IV), "$label|slot|$context", slot.copyOfRange(IV, SLOT)) }.getOrNull()
        } ?: refuse(Refusal.WRONG_CODE)
        val body = raw.copyOfRange(1 + slots * SLOT, raw.size)
        val plain = runCatching { gcm(Cipher.DECRYPT_MODE, linkKey, body.copyOf(IV), "$label|body|$context", body.copyOfRange(IV, body.size)) }
            .getOrElse { refuse(Refusal.WRONG_CODE) }
        val j = JSONObject(String(plain))
        val x = j.optJSONObject("x")
        val about = x?.keys()?.asSequence()?.associateWith(x::getString).orEmpty()
        return Hidden(j.getString("site"), j.getString("u"), unb64(j.getString("s").replace('+', '-').replace('/', '_').trimEnd('=')), j.optString("a"), j.optString("h"), about)
    }
}
