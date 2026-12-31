package io.github.leafai.securl.approver.protocol

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPrivateKeySpec
import java.security.spec.X509EncodedKeySpec

/** The few things of SSH's own format (RFC 4253, RFC 5656) that the connection needs beside its library. */
object Wire {
    const val PHONE_KEY = "ecdsa-sha2-nistp256"
    const val HOST_KEY = "ssh-ed25519"

    private fun write(vararg parts: ByteArray) = ByteArrayOutputStream().also { b ->
        DataOutputStream(b).run { for (p in parts) { writeInt(p.size); write(p) } }
    }.toByteArray()

    private fun unsigned(n: BigInteger): ByteArray = n.toByteArray().let { b -> ByteArray(32).also { b.copyInto(it, maxOf(0, 32 - b.size), maxOf(0, b.size - 32)) } }

    fun hostKey(ed25519: ByteArray): ByteArray = write(HOST_KEY.toByteArray(), ed25519)

    fun phoneKey(spki: ByteArray): ByteArray {
        val w = (KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki)) as ECPublicKey).w
        return pointKey(byteArrayOf(4) + unsigned(w.affineX) + unsigned(w.affineY))
    }

    private fun pointKey(point: ByteArray) = write(PHONE_KEY.toByteArray(), "nistp256".toByteArray(), point)

    fun relayKey(r: Relay): ByteArray = pointKey(r.key.copyOfRange(32, 97))

    fun signRelay(r: Relay, data: ByteArray): ByteArray {
        val curve = AlgorithmParameters.getInstance("EC").run { init(ECGenParameterSpec("secp256r1")); getParameterSpec(ECParameterSpec::class.java) }
        val key = KeyFactory.getInstance("EC").generatePrivate(ECPrivateKeySpec(BigInteger(1, r.key.copyOf(32)), curve))
        return Signature.getInstance("SHA256withECDSA").run { initSign(key); update(data); sign() }
    }

    /** SSH has the two numbers of a signature in its own format, the key store gives them as DER. Both are shorter than 128 bytes. */
    fun signature(der: ByteArray): ByteArray {
        val r = der.copyOfRange(4, 4 + der[3])
        val s = der.copyOfRange(6 + der[3], 6 + der[3] + der[5 + der[3]])
        return write(PHONE_KEY.toByteArray(), write(r, s)) // DER and SSH write a number the same way
    }
}

/** Splits host:port; the host of an IPv6 address is in brackets. */
fun hostAndPort(at: String): Pair<String, Int>? {
    val i = at.lastIndexOf(':')
    val port = at.substring(i + 1).toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
    val host = at.substring(0, maxOf(0, i)).let { if (it.startsWith('[') && it.endsWith(']')) it.substring(1, it.length - 1) else if (':' in it) "" else it }
    return if (Regex("[A-Za-z0-9.:_-]{1,253}").matches(host)) host to port else null
}

internal fun isAt(s: String?) = s != null && hostAndPort(s) != null
