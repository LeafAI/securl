package io.github.leafai.securl.approver.protocol

import java.net.URI
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.operator.bc.BcKeyFingerprintCalculator
import org.json.JSONArray

/** How the phone connects to a computer: where, with which key it shows itself, and the phone's own key for that in the key store. */
class Connection(val relay: Relay, val hostKey: ByteArray, val alias: String)

/**
 * An SSH server between the phone and the computer's securl. key (a P-256 number and its point) is the same for every phone and opens
 * the way to securl and nothing else; securl then asks for this phone's own key.
 */
class Relay(val at: String, val user: String, val hostKey: ByteArray, val key: ByteArray)

/** A computer this phone is paired with. alias is the phone's own key for it in the key store. */
data class Computer(val id: String, val name: String, val publicKey: ByteArray, val alias: String, val pairedAt: Long, val connection: Connection? = null) {
    override fun equals(other: Any?) = other is Computer && other.id == id && other.alias == alias
    override fun hashCode() = id.hashCode()
}

/** What the answer goes to: securl through a tunnel, a Zulip channel that securl reads, or the connection to the computer. */
data class Address(val url: String, val zulip: Boolean, val direct: Boolean = false) {
    /** The path on the connection. */
    val path get() = "/" + url.removePrefix(DIRECT)
}

internal const val DIRECT = "securl-approver://direct/"
private val DIRECT_PATH = Regex("[A-Za-z0-9_-]{1,64}(/[A-Za-z0-9_-]{1,64}){0,2}")

/** What is in the clear in a link, or was encrypted in it. about is what securl says of the request. */
class Details(val site: String, address: String, val password: ByteArray, val open: String, val openHost: String, about: Map<String, String>, allowLocal: Boolean) {
    val address = checkAddress(address, allowLocal)
    val origin = about["ao"].orEmpty()
    val heading = about["ah"].orEmpty()
    val warning = about["aw"].orEmpty()
    val reason = about["ar"].orEmpty()
    val detail = about["ad"].orEmpty()

    init {
        if (password.size != 32) refuse(Refusal.NOT_UNDERSTOOD)
    }
}

/**
 * One request of a paired computer. It is made only from a link whose signature is that computer's, over every character of
 * it, so everything here is what the computer said.
 */
class Request private constructor(
    val computer: Computer,
    val mode: String,
    val round: Int,
    val fingerprint: String,
    val key: PGPPublicKeyRing,
    val expiresAt: Long,
    val fields: List<Field>,
    val sealDigits: Int,
    val unlockDigits: Int,
    private val hidden: String,
    private val clear: Details?,
    private val allowLocal: Boolean,
    /** Names this very request, to know one that was answered before. */
    val id: String,
) {
    /** The details, or null when they are encrypted and take the unlock code. */
    fun details(): Details? = clear

    fun unlock(code: String): Details {
        val h = Seal.openLink(hidden, code, fingerprint, mode, round)
        return Details(h.site, h.address, h.password, h.open, h.openHost, h.about, allowLocal)
    }

    /** The last 16 digits of the key, as in the message. */
    val keyCode: String get() = fingerprint.takeLast(16).chunked(4).joinToString(" ")

    fun expired(now: Long) = now >= expiresAt

    companion object {
        private const val SIGNED = "securl/approver/request/v1\n"
        private val LINK = Regex("""(?:securl-approver://request\?|https?://[^\s#)]*#|^#?)([A-Za-z0-9%&=._~*+-]+&as=[A-Za-z0-9_-]+)""")
        private val MODE = Regex("[a-z0-9_-]{1,32}")

        /** Finds the link in a text (a link, or a whole message that was shared) and checks it. */
        fun read(text: String, computers: List<Computer>, now: Long, allowLocal: Boolean = false): Request {
            val fragment = LINK.find(text.trim())?.groupValues?.get(1) ?: refuse(Refusal.NOT_A_LINK)
            val at = fragment.lastIndexOf("&as=")
            val signed = fragment.substring(0, at)
            val p = query(signed)
            val computer = computers.find { it.id == p["ac"] } ?: refuse(Refusal.NOT_PAIRED)
            // nothing of the link is used before this
            val ok = Ed25519Signer().run {
                init(false, Ed25519PublicKeyParameters(computer.publicKey, 0))
                val m = (SIGNED + signed).toByteArray()
                update(m, 0, m.size)
                verifySignature(unb64(fragment.substring(at + 4)))
            }
            if (!ok) refuse(Refusal.NOT_FROM_COMPUTER)
            if (p["v"] != "2" && p["v"] != "3") refuse(Refusal.NOT_UNDERSTOOD)
            val expires = (p["ax"]?.toLongOrNull() ?: refuse(Refusal.NOT_UNDERSTOOD)) * 1000
            if (now >= expires) refuse(Refusal.EXPIRED)

            val mode = p["mode"].orEmpty()
            val round = p["round"]?.toIntOrNull()?.takeIf { it in 1..9999 } ?: refuse(Refusal.NOT_UNDERSTOOD)
            if (!MODE.matches(mode)) refuse(Refusal.NOT_UNDERSTOOD)
            val key = try {
                PGPPublicKeyRing(unb64(p["k"].orEmpty()), BcKeyFingerprintCalculator())
            } catch (e: RefusedException) {
                throw e
            } catch (e: Exception) {
                refuse(Refusal.NOT_UNDERSTOOD)
            }
            val fingerprint = hex(key.publicKey.fingerprint).uppercase()
            if (fingerprint != p["f"]?.uppercase()) refuse(Refusal.NOT_UNDERSTOOD)

            val encrypted = p.containsKey("e") && p.containsKey("c")
            val clear = if (encrypted) null else Details(p["site"].orEmpty(), p["u"].orEmpty(), unb64(p["s"].orEmpty()), "", "", p, allowLocal)
            return Request(
                computer, mode, round, fingerprint, key, expires,
                Steps.fields(mode, p["fields"]?.let { linkFields(it) }), digits(p["t"], 0), if (encrypted) digits(p["c"], -1) else 0,
                p["e"].orEmpty(), clear, allowLocal, hex(sha256(signed.toByteArray())),
            )
        }

        private fun digits(s: String?, none: Int): Int = when {
            s == null && none == 0 -> 0
            s == "6" || s == "7" || s == "8" -> s.toInt()
            else -> refuse(Refusal.NOT_UNDERSTOOD)
        }

        private fun linkFields(s: String): List<Field> = try {
            val a = JSONArray(String(unb64(s)))
            (0 until a.length()).map {
                val f = a.getJSONObject(it)
                val image = f.optString("image").substringAfter(";base64,", "")
                Field(f.getString("name"), f.optString("label").ifEmpty { f.getString("name") }, if (f.optBoolean("secret")) Kind.SECRET else Kind.TEXT, image = image)
            }
        } catch (e: org.json.JSONException) {
            refuse(Refusal.NOT_UNDERSTOOD)
        }
    }
}

/** Only https, and no user name or part after '#'. A query is only for a Zulip webhook, and is exactly what one has. */
internal fun checkAddress(s: String, allowLocal: Boolean): Address {
    if (s.startsWith(DIRECT)) return if (DIRECT_PATH.matches(s.removePrefix(DIRECT))) Address(s, zulip = false, direct = true) else refuse(Refusal.BAD_ADDRESS)
    val u = runCatching { URI(s) }.getOrNull() ?: refuse(Refusal.BAD_ADDRESS)
    val local = allowLocal && u.scheme == "http" && u.host == "127.0.0.1"
    if (u.host.isNullOrEmpty() || u.rawUserInfo != null || u.rawFragment != null || (u.scheme != "https" && !local)) refuse(Refusal.BAD_ADDRESS)
    if (u.rawQuery == null) return Address(s.trimEnd('/'), false)
    val names = query(u.rawQuery).keys.sorted()
    if (u.path != "/api/v1/external/json" || names != listOf("api_key", "stream", "topic")) refuse(Refusal.BAD_ADDRESS)
    return Address(s, true)
}

/** Whether an address to open in the browser is at the host that the owner of the computer configured. */
fun mayOpen(address: String, host: String): Boolean {
    if (address.isEmpty() || address.length > 2000 || address.any { it <= ' ' || it == '\\' || it.code == 127 }) return false
    val u = runCatching { URI(address) }.getOrNull() ?: return false
    val at = if (u.port == -1) u.host else "${u.host}:${u.port}"
    return u.scheme == "https" && u.rawUserInfo == null && u.rawFragment == null && u.host != null && at.equals(host, ignoreCase = true)
}
