package io.github.leafai.securl.approver.protocol

import java.io.ByteArrayOutputStream
import java.security.SecureRandom
import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.openpgp.PGPEncryptedDataGenerator
import org.bouncycastle.openpgp.PGPLiteralData
import org.bouncycastle.openpgp.PGPLiteralDataGenerator
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.operator.bc.BcPGPDataEncryptorBuilder
import org.bouncycastle.openpgp.operator.bc.BcPublicKeyKeyEncryptionMethodGenerator
import org.json.JSONObject

/** An answer that is sealed and waits for the phone's signature, which the person gives with the fingerprint. */
class Answer private constructor(private val request: Request, private val nonce: String, private val sealed: String) {
    /** What the phone signs: which request, which site, and the sealed answer. */
    fun toSign(site: String): ByteArray = listOf(
        "securl/approver/answer/v1", request.computer.id, request.fingerprint, request.mode, request.round.toString(),
        hex(sha256(site.toByteArray())), nonce, sealed,
    ).joinToString("\n").toByteArray()

    /** The message to send. */
    fun message(phoneId: String, signature: ByteArray): String {
        val envelope = JSONObject().put("sealed", sealed).put("nonce", nonce).put("phone", phoneId).put("sig", b64(signature))
        return encrypt(envelope.toString().toByteArray())
    }

    private fun encrypt(plain: ByteArray): String {
        val keys = request.key.publicKeys.asSequence().filter { it.isEncryptionKey }.toList()
        val key: PGPPublicKey = keys.firstOrNull { !it.isMasterKey } ?: keys.firstOrNull() ?: refuse(Refusal.NOT_UNDERSTOOD)
        val out = ByteArrayOutputStream()
        ArmoredOutputStream(out).use { armor ->
            val gen = PGPEncryptedDataGenerator(BcPGPDataEncryptorBuilder(SymmetricKeyAlgorithmTags.AES_256).setWithIntegrityPacket(true).setSecureRandom(SecureRandom()))
            gen.addMethod(BcPublicKeyKeyEncryptionMethodGenerator(key))
            gen.open(armor, ByteArray(1024)).use { enc ->
                PGPLiteralDataGenerator().open(enc, PGPLiteralData.BINARY, "", plain.size.toLong(), java.util.Date(0)).use { it.write(plain) }
            }
        }
        return out.toString("US-ASCII")
    }

    companion object {
        private fun make(r: Request, d: Details, factor: String?, now: Long, body: JSONObject): Answer {
            val nonce = hex(Seal.randomBytes(16))
            body.put("nonce", nonce).put("ts", now / 1000).put("mode", r.mode).put("round", r.round)
            return Answer(r, nonce, Seal.seal(body.toString().toByteArray(), d.password, factor, d.site, r.mode, r.round, nonce))
        }

        fun submit(r: Request, d: Details, factor: String?, now: Long, fields: Map<String, String>) =
            make(r, d, factor, now, JSONObject().put("action", "submit").put("fields", JSONObject(fields)))

        fun reject(r: Request, d: Details, factor: String?, now: Long, reason: String) =
            make(r, d, factor, now, JSONObject().put("action", "reject").put("reason", reason.trim().take(500)))
    }
}
