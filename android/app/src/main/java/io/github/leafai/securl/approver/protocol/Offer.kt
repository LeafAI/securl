package io.github.leafai.securl.approver.protocol

import java.nio.ByteBuffer
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import org.json.JSONObject

/** The code that a computer shows to be paired with. */
class Offer private constructor(
    val address: Address, private val secret: ByteArray, val computerKey: ByteArray, val name: String,
    /** The way to the computer, and the key that it shows itself with; null when it takes no connections. */
    val relay: Relay?, val hostKey: ByteArray?,
) {
    val computerId get() = keyId(computerKey)

    private fun hmac(text: String) = Mac.getInstance("HmacSHA256").run { init(SecretKeySpec(secret, "HmacSHA256")); doFinal(text.toByteArray()) }

    private fun text(key: String, link: String, phone: String) = "securl/approver/pair/v1\n${b64(computerKey)}\n$key\n$link\n$phone"

    /** What the phone signs, to show that it holds the key it sends. link is the key it connects with, empty when it does not. */
    fun toSign(phoneKey: ByteArray, link: ByteArray, phone: String): ByteArray = text(b64(phoneKey), b64(link), phone).toByteArray()

    fun hello(phoneKey: ByteArray, link: ByteArray, phone: String, signature: ByteArray): String = JSONObject()
        .put("key", b64(phoneKey)).put("link", b64(link)).put("name", phone)
        .put("mac", b64(hmac(text(b64(phoneKey), b64(link), phone)))).put("sig", b64(signature)).toString()

    /** The six digits that the computer shows too. */
    fun check(phoneKey: ByteArray): String {
        val h = hmac("securl/approver/check/v1\n${b64(computerKey)}\n${b64(phoneKey)}")
        return "%06d".format(java.lang.Long.remainderUnsigned(ByteBuffer.wrap(h).long, 1_000_000))
    }

    companion object {
        private const val SCHEME = "securl-pair:1?"

        fun isOne(text: String) = text.trim().startsWith(SCHEME)

        fun read(text: String, now: Long, allowLocal: Boolean = false): Offer {
            if (!isOne(text)) refuse(Refusal.NOT_A_LINK)
            // a terminal may have broken the text into lines
            val p = query(text.filterNot(Char::isWhitespace).removePrefix(SCHEME))
            val address = checkAddress(p["u"].orEmpty(), allowLocal)
            val secret = unb64(p["s"].orEmpty())
            val key = unb64(p["k"].orEmpty())
            if (address.zulip || secret.size != 16 || key.size != 32) refuse(Refusal.NOT_UNDERSTOOD)
            val expires = p["x"]?.toLongOrNull() ?: refuse(Refusal.NOT_UNDERSTOOD)
            if (now >= expires * 1000) refuse(Refusal.EXPIRED)
            val parts = listOf("h", "ra", "ru", "rh", "rk").mapNotNull { p[it] }
            if (parts.size != if (address.direct) 5 else 0) refuse(Refusal.NOT_UNDERSTOOD)
            val host = p["h"]?.let(::unb64)
            val relay = if (!address.direct) null else Relay(p.getValue("ra"), p.getValue("ru"), unb64(p.getValue("rh")), unb64(p.getValue("rk")))
            if (relay != null && (host?.size != 32 || !isAt(relay.at) || !Regex("[a-z_][a-z0-9_.-]{0,31}").matches(relay.user) || relay.hostKey.size != 32 || relay.key.size != 97 || relay.key[32] != 4.toByte())) {
                refuse(Refusal.NOT_UNDERSTOOD)
            }
            return Offer(address, secret, key, p["n"].orEmpty().take(40).ifEmpty { keyId(key) }, relay, host)
        }
    }
}
