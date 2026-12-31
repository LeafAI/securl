package io.github.leafai.securl.approver

import io.github.leafai.securl.approver.protocol.*
import java.io.File
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

/** Holds the app to securl through what securl made (from-securl.json) and leaves what the app makes for securl's tests. */
class ProtocolTest {
    private val f = JSONObject(File("src/test/resources/from-securl.json").readText())
    private val key = Base64.getUrlDecoder().decode(f.getString("computer"))
    private val computer = Computer(keyId(key), "laptop", key, "alias", 0)
    private val now = System.currentTimeMillis()

    private fun read(link: String, vararg known: Computer = arrayOf(computer), at: Long = now) = Request.read(link, known.toList(), at)

    private fun refused(why: Refusal, what: () -> Any?) {
        try {
            what()
        } catch (e: RefusedException) {
            assertEquals(why, e.refusal)
            return
        }
        fail("accepted, want $why")
    }

    @Test fun readsARequest() {
        val r = read(f.getString("link"))
        assertEquals("credential_setup", r.mode)
        assertEquals(2, r.round)
        assertEquals("https://build.example", r.details()!!.origin)
        assertEquals("读取构建日志 & 100% + \"x\"", r.details()!!.reason)
        assertEquals("nothing else", r.details()!!.detail)
        assertEquals(f.getString("site"), r.details()!!.site)
        assertEquals(Address(f.getString("address"), false), r.details()!!.address)
        assertEquals(listOf("username", "password", "remember", "remember_totp", "totp_secret"), r.fields.map { it.name })
    }

    @Test fun findsTheLinkInAMessage() {
        val link = f.getString("link")
        val id = read(link).id
        for (text in listOf("### Login\n- **Step**: x\n\n[Open in the app]($link)\n\nReject it", "securl-approver://request?" + link.substringAfter('#'), link.substringAfter('#'), "$link\n")) {
            assertEquals(id, read(text).id)
        }
        refused(Refusal.NOT_A_LINK) { read("hello") }
        refused(Refusal.NOT_A_LINK) { read(f.getString("unsigned")) }
    }

    @Test fun refusesWhatThePairedComputerDidNotSign() {
        val link = f.getString("link")
        val changes = listOf(
            "tunnel.example" to "tunnel.evil.example", "build.example" to "other.example", "round=2" to "round=3",
            "mode=credential_setup" to "mode=login", "ax=4102444800" to "ax=4102444801", "v=3" to "v=2",
        )
        for ((a, b) in changes) {
            assertTrue(a, a in link)
            refused(Refusal.NOT_FROM_COMPUTER) { read(link.replace(a, b)) }
        }
        refused(Refusal.NOT_FROM_COMPUTER) { read(link.replace("&as=", "&zz=1&as=")) }
        // a signature by somebody else under the id of the paired computer
        refused(Refusal.NOT_FROM_COMPUTER) { read(link, computer.copy(publicKey = ByteArray(32) { 9 })) }
        refused(Refusal.NOT_PAIRED) { read(link, computer.copy(id = "0011223344556677")) }
        refused(Refusal.EXPIRED) { read(link, at = 4102444800_000) }
    }

    @Test fun opensHiddenDetailsWithTheCodeOnly() {
        val r = read(f.getString("hidden"))
        assertNull(r.details())
        assertEquals(8, r.unlockDigits)
        assertEquals(6, r.sealDigits)
        refused(Refusal.WRONG_CODE) { r.unlock("00000000") }
        val d = r.unlock(f.getString("code"))
        assertEquals(f.getString("site"), d.site)
        assertEquals("https://build.example", d.origin)
        assertEquals("nothing else", d.detail)
        assertFalse("the site is in the clear", "build.example" in f.getString("hidden"))
    }

    @Test fun addressesAreHttpsOrAWebhook() {
        assertEquals(Address("https://a.example/t", false), checkAddress("https://a.example/t/", false))
        assertTrue(checkAddress("https://z.example/api/v1/external/json?api_key=k&stream=1&topic=t", false).zulip)
        assertFalse(checkAddress("http://127.0.0.1:8080/t", true).zulip)
        for (bad in listOf("http://a.example/t", "http://127.0.0.1:1/t", "https://u@a.example/t", "https://a.example/t#x", "https://a.example/t?x=1",
            "https://a.example/api/v1/external/json?api_key=k&stream=1&topic=t&x=1", "ftp://a.example", "", "file:///etc")) {
            refused(Refusal.BAD_ADDRESS) { checkAddress(bad, false) }
        }
        refused(Refusal.BAD_ADDRESS) { checkAddress("http://a.example/t", true) }
    }

    @Test fun opensOnlyTheConfiguredProvider() {
        assertTrue(mayOpen("https://id.example/auth?x=1", "id.example"))
        for (bad in listOf("http://id.example/", "https://evil.example/", "https://id.example@evil.example/", "https://u@id.example/", "https://id.example/#x",
            "https://id.example\\@evil.example/", "https://id.example:8443/", "javascript:alert(1)", "https://id.example/ x", "")) {
            assertFalse(bad, mayOpen(bad, "id.example"))
        }
    }

    @Test fun derivesTheSameKeysAsSecurl() { // the vectors of internal/seal/vectors.go
        val hex = { b: ByteArray -> b.joinToString("") { "%02x".format(it) } }
        val pw = ByteArray(32) { 0x11 }
        assertEquals("030a1cf8549879b43fe463afcd69ddb513747665f0e9e74a49a0382a8b9e4981", hex(Seal.stretch("12345678", pw)))
        assertEquals("4a019600ad637419cc6fc22be003861a1c3d8950000bc7dbd2e99f9324abfd58", hex(Seal.sealKey(pw, null, "gitlab.corp.example", "login", 1)))
        assertEquals("7c7f82307a84d834822413bfea3a4888858fd0a81f0d4039e361f48d23989e06", hex(Seal.sealKey(pw, "12345678", "gitlab.corp.example", "login", 1)))
    }

    @Test fun answersAndPairs() {
        val phone = KeyPairGenerator.getInstance("EC").run { initialize(ECGenParameterSpec("secp256r1")); generateKeyPair() }
        val spki = phone.public.encoded
        val sign = { b: ByteArray -> Signature.getInstance("SHA256withECDSA").run { initSign(phone.private); update(b); sign() } }
        val fields = mapOf("username" to "u", "password" to "密码 pw", "remember" to "yes", "remember_totp" to "no")
        val plain = read(f.getString("link"))
        val hidden = read(f.getString("hidden"))
        val details = hidden.unlock(f.getString("code"))
        val quantum = read(f.getString("postQuantum"))
        assertTrue(quantum.details()!!.address.zulip)
        val send = { a: Answer, site: String -> a.message(keyId(spki), sign(a.toSign(site))) }
        val offer = Offer.read(f.getString("direct"), now)
        val link = KeyPairGenerator.getInstance("EC").run { initialize(ECGenParameterSpec("secp256r1")); generateKeyPair() }.public.encoded
        val out = JSONObject()
            .put("phoneKey", b64(spki))
            .put("link", send(Answer.submit(plain, plain.details()!!, null, now, fields), plain.details()!!.site))
            .put("hidden", send(Answer.submit(hidden, details, f.getString("factor"), now, fields), details.site))
            .put("reject", send(Answer.reject(plain, plain.details()!!, null, now, " not me "), plain.details()!!.site))
            .put("postQuantum", send(Answer.submit(quantum, quantum.details()!!, null, now, fields), quantum.details()!!.site))
            .put("hello", JSONObject(offer.hello(spki, link, "Pixel 手机", sign(offer.toSign(spki, link, "Pixel 手机")))))
            .put("check", offer.check(spki))
            .put("sshKey", b64(Wire.phoneKey(spki)))
            .put("sshSigned", b64("hello".toByteArray()))
            .put("sshSignature", b64(Wire.signature(sign("hello".toByteArray()))))
        assertTrue("Zulip cuts a longer message", out.getString("postQuantum").length < 9500)
        if (System.getenv("SECURL_WRITE_FIXTURES") != null) File("src/test/resources/from-app.json").writeText(out.toString(2) + "\n")
    }

    @Test fun readsACodeThatOffersAConnection() {
        val text = f.getString("direct")
        val o = Offer.read(text, now)
        assertEquals(32 to "/pair/x", o.hostKey?.size to o.address.path.replaceAfterLast('/', "x"))
        assertNull(Offer.read(f.getString("offer"), now).hostKey)
        assertNull(Offer.read(f.getString("offer"), now).relay)
        for ((a, b) in listOf("&h=" to "&h=AA", "&h=" to "&y=", "securl-approver%3A%2F%2Fdirect%2F" to "https%3A%2F%2Fa.example%2F")) {
            assertTrue(a, a in text)
            refused(Refusal.NOT_UNDERSTOOD) { Offer.read(text.replace(a, b), now) }
        }
    }

    @Test fun anAddressOnTheConnectionIsAPathAndNothingElse() {
        assertEquals("/a1/b_-2", checkAddress("securl-approver://direct/a1/b_-2", false).path)
        for (bad in listOf("", "/", "a/", "a//b", "../a", "a?x=1", "a#x", "a/b/c/d", "a b", "%2e")) refused(Refusal.BAD_ADDRESS) { checkAddress("securl-approver://direct/$bad", false) }
        refused(Refusal.BAD_ADDRESS) { checkAddress("securl-approver://other/a", false) }
        assertEquals("fd00::1" to 22, hostAndPort("[fd00::1]:22"))
        for (bad in listOf("", "a", "a:", ":1", "a:0", "a:65536", "fd00::1:1", "a b:1", "u@a:1")) assertNull(bad, hostAndPort(bad))
    }

    @Test fun readsAPairingCode() {
        val text = f.getString("offer")
        assertEquals("laptop", Offer.read(text.chunked(80).joinToString("\n"), now).name)
        assertEquals(computer.id, Offer.read(text, now).computerId)
        refused(Refusal.EXPIRED) { Offer.read(text, 4102444800_000) }
        refused(Refusal.NOT_UNDERSTOOD) { Offer.read(text.substringBefore("&x="), now) } // only a part of it was copied
        refused(Refusal.BAD_ADDRESS) { Offer.read(text.replace("https%3A", "http%3A"), now) }
        refused(Refusal.NOT_A_LINK) { Offer.read(f.getString("link"), now) }
    }

    @Test fun readsTheWayThroughAnSshServer() {
        val text = f.getString("direct")
        val r = Offer.read(text, now).relay!!
        assertEquals("10.0.0.1:22" to "securl-phone", r.at to r.user)
        assertArrayEquals(computer.publicKey, r.hostKey)
        // the number and the point of the key belong together
        val spki = KeyPairGenerator.getInstance("EC").run { initialize(ECGenParameterSpec("secp256r1")); generateKeyPair() }.public.encoded.copyOf(26) + r.key.copyOfRange(32, 97)
        val data = "x".toByteArray()
        assertTrue(Signature.getInstance("SHA256withECDSA").run {
            initVerify(KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(spki))); update(data); verify(Wire.signRelay(r, data))
        })
        assertArrayEquals(Wire.phoneKey(spki), Wire.relayKey(r))
        for ((a, b) in listOf("ra=10.0.0.1%3A22" to "ra=10.0.0.1", "ru=securl-phone" to "ru=a%20b", "&rh=" to "&rh=AA", "&rk=" to "&rk=AA", "&ru=securl-phone" to "")) {
            assertTrue(a in text)
            refused(Refusal.NOT_UNDERSTOOD) { Offer.read(text.replace(a, b), now) }
        }
    }
}
