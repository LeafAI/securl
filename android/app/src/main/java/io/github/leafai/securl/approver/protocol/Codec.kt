package io.github.leafai.securl.approver.protocol

import java.net.URLDecoder
import java.security.MessageDigest
import java.util.Base64

/** Why something is not accepted. The screen has the words for each. */
enum class Refusal { NOT_A_LINK, NOT_PAIRED, NOT_FROM_COMPUTER, EXPIRED, NOT_UNDERSTOOD, WRONG_CODE, BAD_ADDRESS }

class RefusedException(val refusal: Refusal) : Exception(refusal.name)

internal fun refuse(r: Refusal): Nothing = throw RefusedException(r)

internal fun b64(b: ByteArray): String = Base64.getUrlEncoder().withoutPadding().encodeToString(b)

internal fun unb64(s: String): ByteArray = try {
    Base64.getUrlDecoder().decode(s)
} catch (e: IllegalArgumentException) {
    refuse(Refusal.NOT_UNDERSTOOD)
}

internal fun hex(b: ByteArray): String = b.joinToString("") { "%02x".format(it) }

internal fun sha256(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)

/** The name of a key: the first 8 bytes of its hash. */
fun keyId(publicKey: ByteArray): String = hex(sha256(publicKey).copyOf(8))

/** Reads "a=1&b=2". A name that is there twice is refused: two readers could each see another value. */
internal fun query(s: String): Map<String, String> {
    val out = LinkedHashMap<String, String>()
    for (pair in s.split('&')) {
        val i = pair.indexOf('=')
        if (i <= 0) refuse(Refusal.NOT_UNDERSTOOD)
        val value = try {
            URLDecoder.decode(pair.substring(i + 1), "UTF-8")
        } catch (e: IllegalArgumentException) {
            refuse(Refusal.NOT_UNDERSTOOD)
        }
        if (out.put(pair.substring(0, i), value) != null) refuse(Refusal.NOT_UNDERSTOOD)
    }
    return out
}
