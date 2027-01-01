package io.github.leafai.securl.approver

import com.jcraft.jsch.ChannelExec
import com.jcraft.jsch.ChannelSubsystem
import com.jcraft.jsch.HostKey
import com.jcraft.jsch.HostKeyRepository
import com.jcraft.jsch.Identity
import com.jcraft.jsch.JSch
import com.jcraft.jsch.JSchException
import com.jcraft.jsch.Proxy
import com.jcraft.jsch.Session
import com.jcraft.jsch.SocketFactory
import com.jcraft.jsch.UserInfo
import io.github.leafai.securl.approver.protocol.Connection
import io.github.leafai.securl.approver.protocol.Wire
import io.github.leafai.securl.approver.protocol.hostAndPort
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicLong
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import org.json.JSONObject

/**
 * One connection to a computer (docs/APPROVER.md). The computer must show the key that was in its pairing code, or nothing is
 * said to it. sign signs with the phone's connection key, which approves nothing.
 */
class Link(private val to: Connection, private val pairing: Boolean, private val phoneKey: ByteArray, private val sign: (ByteArray) -> ByteArray) {
    class Reply(val status: Int, val body: String)

    private val waiting = ConcurrentHashMap<Long, CompletableDeferred<Reply>>()
    private val ids = AtomicLong()
    private val up = CompletableDeferred<OutputStream>()

    /** Connects and hears what the computer says until the connection ends, which it always does with an exception. */
    suspend fun run(heard: suspend (JSONObject) -> Unit): Unit = coroutineScope {
        val session = session(to.relay.at, "phone", to.hostKey, Me(Wire.phoneKey(phoneKey), sign))
        val relay = to.relay.let { r -> session(r.at, r.user, r.hostKey, Me(Wire.relayKey(r)) { Wire.signRelay(r, it) }) }
        session.setProxy(Through(relay, if (pairing) "pair" else "connect"))
        // jsch waits where a cancelled coroutine does not reach it
        val stop = launch(start = CoroutineStart.UNDISPATCHED) { try { awaitCancellation() } finally { Thread { relay.disconnect(); session.disconnect() }.start() } }
        try {
            withContext(Dispatchers.IO) {
                val channel: ChannelSubsystem
                val input: InputStream
                try {
                    relay.connect(10_000)
                    session.connect(10_000)
                    channel = session.openChannel("subsystem") as ChannelSubsystem
                    channel.setSubsystem("securl-approver")
                    input = channel.inputStream
                    val out = channel.outputStream
                    channel.connect(10_000)
                    up.complete(out)
                } catch (e: JSchException) {
                    throw IOException(e.message, e)
                }
                val line = StringBuilder()
                val reader = input.bufferedReader()
                while (true) {
                    val c = reader.read()
                    if (c < 0) throw IOException("the connection ended")
                    if (c != '\n'.code) {
                        if (line.length >= MAX) throw IOException("too long")
                        line.append(c.toChar())
                        continue
                    }
                    val m = runCatching { JSONObject(line.toString()) }.getOrElse { throw IOException("not understood") }
                    line.setLength(0)
                    val id = m.optLong("id")
                    if (id != 0L) waiting.remove(id)?.complete(Reply(m.optInt("status"), m.optString("body"))) else heard(m)
                }
            }
        } finally {
            stop.cancel()
            val e = IOException("the connection ended")
            up.completeExceptionally(e)
            waiting.values.forEach { it.completeExceptionally(e) }
        }
    }

    private suspend fun write(m: JSONObject) {
        val out = up.await()
        withContext(Dispatchers.IO) { synchronized(out) { out.write((m.toString() + "\n").toByteArray()); out.flush() } }
    }

    /** Tells the computer that the request is here. */
    suspend fun got(id: String) = write(JSONObject().put("got", id))

    suspend fun call(method: String, path: String, query: String, body: String): Reply {
        val id = ids.incrementAndGet()
        val reply = CompletableDeferred<Reply>()
        waiting[id] = reply
        try {
            return withTimeout(20_000) {
                write(JSONObject().put("id", id).put("method", method).put("path", path).put("query", query).put("body", body))
                reply.await()
            }
        } catch (e: kotlinx.coroutines.TimeoutCancellationException) {
            throw IOException("no answer")
        } finally {
            waiting.remove(id)
        }
    }

    private companion object {
        fun session(at: String, user: String, hostKey: ByteArray, me: Identity): Session {
            val (host, port) = hostAndPort(at) ?: throw IOException("bad address")
            val s = JSch().apply { addIdentity(me, null); hostKeyRepository = Only(Wire.hostKey(hostKey)) }.getSession(user, host, port)
            for ((k, v) in mapOf(
                "StrictHostKeyChecking" to "yes", "server_host_key" to Wire.HOST_KEY, "PubkeyAcceptedAlgorithms" to Wire.PHONE_KEY, "PreferredAuthentications" to "publickey",
                "kex" to "curve25519-sha256", "cipher.c2s" to CIPHERS, "cipher.s2c" to CIPHERS, "compression.c2s" to "none", "compression.s2c" to "none",
            )) s.setConfig(k, v)
            s.setServerAliveInterval(20_000)
            s.serverAliveCountMax = 2
            return s
        }

        const val CIPHERS = "aes256-gcm@openssh.com,aes128-gcm@openssh.com"
        const val MAX = 256 shl 10
    }
}

/** The way through the computer's SSH server: what it runs for this key joins the channel to securl (`securl approver relay`). */
private class Through(private val relay: Session, private val word: String) : Proxy {
    private val channel by lazy { relay.openChannel("exec") as ChannelExec }
    private lateinit var input: InputStream
    private lateinit var output: OutputStream

    override fun connect(factory: SocketFactory?, host: String?, port: Int, timeout: Int) {
        channel.setCommand(word)
        input = channel.inputStream
        output = channel.outputStream
        channel.connect(timeout)
    }

    override fun getInputStream() = input
    override fun getOutputStream() = output
    override fun getSocket(): Socket? = null
    override fun close() = relay.disconnect()
}

/** The key store signs; the key itself is never here. */
private class Me(private val blob: ByteArray, private val sign: (ByteArray) -> ByteArray) : Identity {
    override fun setPassphrase(passphrase: ByteArray?) = true
    override fun getPublicKeyBlob() = blob
    override fun getSignature(data: ByteArray): ByteArray = Wire.signature(sign(data))
    override fun getAlgName() = Wire.PHONE_KEY
    override fun getName() = "phone"
    override fun isEncrypted() = false
    override fun clear() = Unit
}

/** Knows one key, that of the pairing code. */
private class Only(private val key: ByteArray) : HostKeyRepository {
    override fun check(host: String?, k: ByteArray?) = if (k != null && k.contentEquals(key)) HostKeyRepository.OK else HostKeyRepository.CHANGED
    override fun add(hostkey: HostKey?, ui: UserInfo?) = Unit
    override fun remove(host: String?, type: String?) = Unit
    override fun remove(host: String?, type: String?, key: ByteArray?) = Unit
    override fun getKnownHostsRepositoryID() = "pairing"
    override fun getHostKey(): Array<HostKey> = emptyArray()
    override fun getHostKey(host: String?, type: String?): Array<HostKey> = emptyArray()
}
