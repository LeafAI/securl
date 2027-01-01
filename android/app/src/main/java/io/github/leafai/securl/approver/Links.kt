package io.github.leafai.securl.approver

import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateMapOf
import io.github.leafai.securl.approver.protocol.Computer
import io.github.leafai.securl.approver.protocol.Connection
import io.github.leafai.securl.approver.protocol.RefusedException
import io.github.leafai.securl.approver.protocol.Request
import java.io.IOException
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/** A request that a connected computer shows here. id is the computer's name for it. */
class Shown(val computer: String, val id: String, val request: Request)

/**
 * The connections to the paired computers, and to no other: there is no search for computers, and a request is taken only when
 * the computer at the other end of the connection signed it. Everything here runs on the main thread.
 */
class Links(private val scope: CoroutineScope, private val phone: Phone, private val computers: () -> List<Computer>, private val came: (Shown) -> Unit, private val over: (Shown) -> Unit) {
    /** By computer: true, or false when the last try failed; nothing while the first one runs. */
    val connected = mutableStateMapOf<String, Boolean>()
    val requests = mutableStateListOf<Shown>()
    private val jobs = HashMap<String, Job>()
    private val lines = HashMap<String, Link>()

    fun line(c: Connection, pairing: Boolean = false) = Link(c, pairing, phone.publicKey(c.alias)) { phone.signConnection(c.alias, it) }

    /** Connects to the paired computers that it is not connected to. */
    fun start() {
        for (c in computers()) {
            val to = c.connection ?: continue
            if (jobs[c.id]?.isActive != true) jobs[c.id] = scope.launch { keep(c, to) }
        }
    }

    fun stop() = jobs.keys.toList().forEach(::stop)

    private fun stop(id: String) {
        jobs.remove(id)?.cancel()
        lines.remove(id)
        connected.remove(id)
    }

    fun forget(id: String) {
        stop(id)
        requests.removeAll { it.computer == id }
    }

    private suspend fun keep(c: Computer, to: Connection) {
        var wait = 1_000L
        while (true) {
            try {
                val line = line(to)
                lines[c.id] = line
                val seen = HashSet<String>()
                line.run { m ->
                    scope.launch { // back on the main thread, in order
                        if (lines[c.id] !== line) return@launch
                        connected[c.id] = true
                        wait = 1_000
                        val show = m.optString("show")
                        val gone = m.optString("gone")
                        if (show.isNotEmpty()) {
                            seen += show
                            take(c, line, show, m.optString("link"))
                        }
                        if (gone.isNotEmpty()) drop { it.computer == c.id && it.id == gone }
                        if (m.optBoolean("all")) drop { it.computer == c.id && it.id !in seen }
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) { // no network, another network, the computer is off: it is tried again
                connected[c.id] = false
            }
            delay(wait)
            wait = minOf(wait * 2, 15_000)
        }
    }

    private suspend fun take(c: Computer, line: Link, id: String, link: String) {
        val r = try {
            Request.read(link, listOf(c), System.currentTimeMillis(), BuildConfig.DEBUG)
        } catch (e: RefusedException) {
            return // not for this phone, or over
        }
        runCatching { line.got(id) }
        if (requests.any { it.computer == c.id && it.id == id && it.request.id == r.id }) return
        requests.removeAll { it.computer == c.id && it.id == id }
        Shown(c.id, id, r).let { requests += it; came(it) }
    }

    private fun drop(which: (Shown) -> Boolean) {
        val gone = requests.filter(which)
        requests.removeAll(gone)
        gone.forEach(over)
    }

    /** Asks the computer something. It waits a little for the connection: the app may have been opened this moment. */
    suspend fun call(computer: String, method: String, path: String, query: String, body: String): Link.Reply {
        for (i in 0 until 50) {
            if (connected[computer] == true) break
            delay(200)
        }
        val line = lines[computer]?.takeIf { connected[computer] == true } ?: throw IOException("not connected")
        return line.call(method, path, query, body)
    }
}
