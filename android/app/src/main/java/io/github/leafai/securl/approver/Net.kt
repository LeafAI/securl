package io.github.leafai.securl.approver

import io.github.leafai.securl.approver.protocol.Address
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import java.net.URLEncoder
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext
import org.json.JSONObject

/** The other side said no. */
class Refused(val status: Int, message: String) : IOException(message)

/** Asks a computer over its connection: method, path, query, body. */
typealias Call = suspend (String, String, String, String) -> Link.Reply

object Net {
    private const val MAX_ZULIP = 9500 // Zulip cuts a longer message, which then cannot be opened

    private suspend fun call(url: String, type: String?, body: String?): JSONObject = withContext(Dispatchers.IO) {
        val c = URL(url).openConnection() as HttpURLConnection
        try {
            c.instanceFollowRedirects = false
            c.connectTimeout = 15_000
            c.readTimeout = 20_000
            c.useCaches = false
            if (body != null) {
                c.requestMethod = "POST"
                c.doOutput = true
                c.setRequestProperty("Content-Type", type)
                c.outputStream.use { it.write(body.toByteArray()) }
            }
            val status = c.responseCode
            val text = (if (status < 400) c.inputStream else c.errorStream)?.use { s ->
                val b = ByteArray(16 shl 10)
                var n = 0
                while (n < b.size) {
                    val k = s.read(b, n, b.size - n)
                    if (k < 0) break
                    n += k
                }
                String(b, 0, n)
            }.orEmpty()
            read(status, text)
        } finally {
            c.disconnect()
        }
    }

    private fun read(status: Int, text: String): JSONObject {
        val json = runCatching { JSONObject(text) }.getOrDefault(JSONObject())
        if (status != 200) throw Refused(status, json.optString("error").ifEmpty { json.optString("msg") }.take(120))
        return json
    }

    /** line asks over the connection to the computer, for an address that is reached so. */
    private suspend fun call(to: Address, more: String, query: String, type: String?, body: String?, line: Call) =
        if (to.direct) {
            line(if (body == null) "GET" else "POST", to.path + more, query, body.orEmpty()).let { read(it.status, it.body) }
        } else {
            call(to.url + more + if (query.isEmpty()) "" else "?$query", type, body)
        }

    suspend fun pair(to: Address, hello: String, line: Call) = call(to, "", "", "application/json", hello, line)

    /** Waits for how the pairing ended: true when the person confirmed it on the computer. */
    suspend fun paired(to: Address, line: Call): Boolean {
        repeat(300) {
            when (runCatching { call(to, "", "", null, null, line).optString("state") }.getOrDefault("")) {
                "done" -> return true
                "refused" -> return false
            }
            delay(1000)
        }
        return false
    }

    suspend fun send(to: Address, mode: String, round: Int, message: String, line: Call) {
        if (to.zulip) {
            val body = JSONObject().put("securl", message).toString()
            if (body.length > MAX_ZULIP) throw Refused(413, "too long")
            call(to.url, "application/json", body)
        } else {
            call(to, "/submit", "mode=${URLEncoder.encode(mode, "UTF-8")}&round=$round", "text/plain", message, line)
        }
    }

    /** Follows a request that was answered; returns the last state and its message. */
    suspend fun outcome(to: Address, line: Call): Pair<String, String> {
        var failures = 0
        repeat(400) {
            delay(1500)
            try {
                val s = call(to, "/status", "", null, null, line)
                failures = 0
                val state = s.optString("state")
                if (state in setOf("done", "failed", "rejected", "next_round")) return state to s.optString("message").take(300)
            } catch (e: IOException) {
                if (++failures >= 8) return "lost" to ""
            }
        }
        return "lost" to ""
    }
}
