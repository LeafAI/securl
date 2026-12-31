@file:OptIn(ExperimentalComposeUiApi::class)

package io.github.leafai.securl.approver

import android.content.ClipboardManager
import android.content.Intent
import android.graphics.BitmapFactory
import android.graphics.Color
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.BackHandler
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.autofill.AutofillNode
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.ComposeView
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.lifecycleScope
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import io.github.leafai.securl.approver.protocol.*
import java.io.IOException
import java.text.DateFormat
import java.util.Date
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

sealed interface Screen {
    data object Home : Screen
    data class Ask(val request: Request) : Screen
    data class Pair(val offer: Offer) : Screen
    /** state: what is said; tone: 0 plain, 1 good, 2 bad. */
    data class Told(val title: String, val text: String, val tone: Int) : Screen
}

// What securl says itself when it asks for the vault, to show it in the language of the phone. Anything else is shown as it came.
private const val VAULT_HEADING = "Unlock the securl vault"
private const val VAULT_WARNING = "If you did not ask for the vault to be unlocked, ignore this message: nobody can open it without the passphrase."

class MainActivity : ComponentActivity() {
    private var screen by mutableStateOf<Screen>(Screen.Home)
    private lateinit var phone: Phone
    private lateinit var memory: Memory
    private lateinit var lines: Links
    private lateinit var page: Page
    private var leaving: Job? = null
    private var starts by mutableIntStateOf(0)

    /** The request whose answer is on its way: it stays on the screen when the computer takes it back, which it does then. */
    private var answering = ""

    private val scanner = registerForActivityResult(ScanContract()) { r -> r.contents?.let { open(it, true) } }

    override fun onCreate(saved: Bundle?) {
        enableEdgeToEdge(SystemBarStyle.dark(Color.TRANSPARENT), SystemBarStyle.dark(Color.TRANSPARENT))
        super.onCreate(saved)
        // Nothing of a request may be in a screenshot or in the list of recent apps, and no other app may draw over it.
        if (!BuildConfig.DEBUG) window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        if (Build.VERSION.SDK_INT >= 31) window.setHideOverlayWindows(true)
        window.decorView.filterTouchesWhenObscured = true
        phone = Phone(this)
        memory = Memory(this)
        lines = Links(lifecycleScope, phone, memory::computers, ::came, ::over)
        page = Page(this).apply { addView(ComposeView(this@MainActivity).apply { setContent { AppTheme { this@MainActivity.Content() } } }) }
        setContentView(page)
        if (saved == null) take(intent)
    }

    override fun onStart() {
        super.onStart()
        leaving?.cancel()
        starts++
        lines.start()
    }

    /** The person may only be getting a password from another app, so the connections stay for a minute. */
    override fun onStop() {
        super.onStop()
        leaving = lifecycleScope.launch {
            delay(60_000)
            lines.stop()
        }
    }

    /** A computer shows a request. It opens by itself unless the person is in the middle of something. */
    private fun came(s: Shown) {
        if (!memory.answered(s.request.id) && (screen == Screen.Home || screen is Screen.Told)) screen = Screen.Ask(s.request)
    }

    private fun over(s: Shown) {
        val now = screen
        if (now is Screen.Ask && now.request.id == s.request.id && answering != s.request.id) screen = Screen.Told(getString(R.string.over), "", 0)
    }

    private fun open() = lines.requests.map { it.request }.filter { !memory.answered(it.id) && !it.expired(System.currentTimeMillis()) }

    private fun line(computer: String): Call = { method, path, query, body -> lines.call(computer, method, path, query, body) }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        take(intent)
    }

    private fun take(i: Intent) {
        when (i.action) {
            Intent.ACTION_VIEW -> i.dataString?.let { open(it, false) }
            Intent.ACTION_SEND -> i.getStringExtra(Intent.EXTRA_TEXT)?.let { open(it, false) }
        }
    }

    /**
     * Pairing starts only from the camera, so only a computer whose screen the person has in front of them can become one of theirs.
     * A test build has no camera to scan with and may paste the code.
     */
    private fun open(text: String, mayPair: Boolean) {
        screen = try {
            if (mayPair && Offer.isOne(text)) {
                Screen.Pair(Offer.read(text, System.currentTimeMillis(), BuildConfig.DEBUG))
            } else {
                val r = Request.read(text, memory.computers(), System.currentTimeMillis(), BuildConfig.DEBUG)
                if (memory.answered(r.id)) Screen.Told(getString(R.string.already), "", 0) else Screen.Ask(r)
            }
        } catch (e: RefusedException) {
            Screen.Told(getString(R.string.refused_title), words(e.refusal), 2)
        }
    }

    private fun words(r: Refusal) = getString(
        when (r) {
            Refusal.NOT_A_LINK -> R.string.r_NOT_A_LINK
            Refusal.NOT_PAIRED -> R.string.r_NOT_PAIRED
            Refusal.NOT_FROM_COMPUTER -> R.string.r_NOT_FROM_COMPUTER
            Refusal.EXPIRED -> R.string.r_EXPIRED
            Refusal.NOT_UNDERSTOOD -> R.string.r_NOT_UNDERSTOOD
            Refusal.WRONG_CODE -> R.string.r_WRONG_CODE
            Refusal.BAD_ADDRESS -> R.string.r_BAD_ADDRESS
        },
    )

    private fun words(e: Exception) = when (e) {
        is RefusedException -> words(e.refusal)
        is NotConfirmed -> e.message.orEmpty()
        is Refused -> if (e.status == 404 || e.status == 502) getString(R.string.send_404) else getString(R.string.send_no, e.message.orEmpty().ifEmpty { e.status.toString() })
        is IOException -> getString(R.string.send_net)
        else -> e.message ?: e.javaClass.simpleName
    }

    @Composable
    private fun Content() {
        BackHandler(screen != Screen.Home) { screen = Screen.Home }
        when (val s = screen) {
            Screen.Home -> Home()
            is Screen.Ask -> key(s.request.id) {
                DisposableEffect(Unit) { onDispose { answering = "" } }
                Ask(s.request)
            }
            is Screen.Pair -> key(s.offer) { PairWith(s.offer) }
            is Screen.Told -> Told(s)
        }
    }

    @Composable
    private fun Home() {
        var list by remember { mutableStateOf(memory.computers()) }
        var asking by remember { mutableStateOf<Computer?>(null) }
        Sheet({ HomeButtons() }) {
            Title(stringResource(R.string.app_name))
            Note(stringResource(R.string.home_line))
            for (r in open()) Card(Cyan) {
                Column(Modifier.fillMaxWidth().clickable { screen = Screen.Ask(r) }) {
                    Text(stringResource(R.string.request_waits), color = Cyan, fontWeight = FontWeight.SemiBold)
                    Note((r.details()?.let { it.origin.ifEmpty { it.heading } } ?: modeTitle(r.mode)) + " · " + r.computer.name)
                }
            }
            Spacer(Modifier.height(4.dp))
            Note(stringResource(R.string.computers))
            if (list.isEmpty()) Card { Note(stringResource(R.string.none_paired)) }
            for (c in list) Card {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text(c.name, fontSize = 18.sp, fontWeight = FontWeight.Medium)
                        Note(stringResource(R.string.paired_on, DateFormat.getDateInstance().format(Date(c.pairedAt))) + " · " + c.id.take(8)) // two can have one name
                        if (c.connection != null) {
                            when (lines.connected[c.id]) {
                                true -> Note("● " + stringResource(R.string.connected), Good)
                                false -> Note("○ " + stringResource(R.string.not_connected), Bad)
                                null -> Note("○ " + stringResource(R.string.connecting))
                            }
                        }
                    }
                    TextButton({ asking = c }) { Text(stringResource(R.string.unpair), color = Bad) }
                }
            }
            asking?.let { c ->
                Confirm(stringResource(R.string.unpair_ask, c.name), { asking = null }) {
                    asking = null
                    lines.forget(c.id)
                    phone.forget(c)
                    memory.save(list - c)
                    list = memory.computers()
                }
            }
        }
    }

    @Composable
    private fun HomeButtons() {
        Main(stringResource(R.string.scan)) {
            scanner.launch(ScanOptions().setDesiredBarcodeFormats(ScanOptions.QR_CODE).setBeepEnabled(false).setOrientationLocked(true).setPrompt(""))
        }
        Second(stringResource(R.string.paste)) {
            val t = getSystemService(ClipboardManager::class.java).primaryClip?.getItemAt(0)?.coerceToText(this@MainActivity)?.toString().orEmpty()
            if (t.isBlank()) screen = Screen.Told(getString(R.string.paste_empty), "", 0) else open(t, BuildConfig.DEBUG)
        }
    }

    @Composable
    private fun Confirm(text: String, no: () -> Unit, yes: () -> Unit) = AlertDialog(
        no, text = { Text(text, color = Ink) },
        confirmButton = { TextButton(yes) { Text(stringResource(R.string.yes), color = Bad) } },
        dismissButton = { TextButton(no) { Text(stringResource(R.string.cancel)) } },
    )

    @Composable
    private fun Told(s: Screen.Told) {
        val color = listOf(Cyan, Good, Bad)[s.tone]
        Sheet({ Second(stringResource(R.string.close)) { screen = open().firstOrNull()?.let { Screen.Ask(it) } ?: Screen.Home } }, centered = true) {
            Column(Modifier.fillMaxWidth(), Arrangement.spacedBy(16.dp), Alignment.CenterHorizontally) {
                Sign(listOf("i", "✓", "!")[s.tone], color)
                Text(s.title, color = color, fontSize = 24.sp, lineHeight = 32.sp, fontWeight = FontWeight.SemiBold, textAlign = TextAlign.Center)
                if (s.text.isNotEmpty()) Text(s.text, color = Dim, lineHeight = 23.sp, textAlign = TextAlign.Center)
            }
        }
    }

    // ---- pairing ----

    @Composable
    private fun PairWith(offer: Offer) {
        val scope = rememberCoroutineScope()
        var number by remember { mutableStateOf("") }
        var busy by remember { mutableStateOf(false) }
        var wrong by remember { mutableStateOf("") }
        fun go() {
            busy = true
            wrong = ""
            scope.launch {
                val at = System.currentTimeMillis()
                val alias = "securl-${offer.computerId}-$at"
                val linkAlias = "$alias-connection"
                var reading: Job? = null
                var paired = false
                try {
                    val key = phone.newKey(alias)
                    val name = Build.MODEL.take(40)
                    val direct = offer.address.direct
                    val linkKey = if (direct) phone.newConnectionKey(linkAlias) else ByteArray(0)
                    val signature = phone.sign(alias, getString(R.string.pair_prompt, offer.name), "", offer.toSign(key, linkKey, name))
                    val line = if (direct) lines.line(Connection(offer.relay!!, offer.hostKey!!, linkAlias), pairing = true) else null
                    if (line != null) reading = launch { runCatching { line.run { } } }
                    val ask: Call = { method, path, query, body -> line!!.call(method, path, query, body) }
                    Net.pair(offer.address, offer.hello(key, linkKey, name, signature), ask)
                    number = offer.check(key)
                    paired = Net.paired(offer.address, ask)
                    if (paired) {
                        val old = memory.computers()
                        val connection = if (direct) Connection(offer.relay!!, offer.hostKey!!, linkAlias) else null
                        lines.forget(offer.computerId)
                        memory.save(old.filter { it.id != offer.computerId } + Computer(offer.computerId, offer.name, offer.computerKey, alias, at, connection))
                        old.filter { it.id == offer.computerId }.forEach { phone.forget(it) }
                        lines.start()
                    }
                    screen = if (paired) Screen.Told(getString(R.string.pair_done, offer.name), "", 1) else Screen.Told(getString(R.string.pair_no), "", 2)
                } catch (e: kotlinx.coroutines.CancellationException) {
                    throw e
                } catch (e: Exception) {
                    wrong = words(e)
                } finally {
                    reading?.cancel()
                    if (!paired) {
                        phone.forget(alias)
                        phone.forget(linkAlias)
                    }
                    busy = false
                }
            }
        }

        Sheet({
            if (number.isEmpty()) Pair2({ Second(stringResource(R.string.cancel), !busy) { screen = Screen.Home } }) { Main(stringResource(R.string.pair_go), !busy) { go() } }
        }) {
            Title(stringResource(if (number.isEmpty()) R.string.pair_title else R.string.pair_check))
            Card(Cyan) {
                Text(offer.name, fontSize = 22.sp, fontWeight = FontWeight.SemiBold)
                if (number.isEmpty()) {
                    Note(stringResource(R.string.pair_line))
                } else {
                    Text("${number.take(3)} ${number.drop(3)}", Modifier.align(Alignment.CenterHorizontally), Cyan, 48.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.Bold)
                    Note(stringResource(R.string.pair_check_line))
                }
            }
            if (wrong.isNotEmpty()) Note(wrong, Bad)
        }
    }

    // ---- a request ----

    @Composable
    private fun Ask(r: Request) {
        val scope = rememberCoroutineScope()
        var details by remember { mutableStateOf(r.details()) }
        var code by remember { mutableStateOf("") }
        val texts = remember { mutableStateMapOf<String, String>() }
        var ticked by remember { mutableStateOf(emptySet<String>()) }
        var choice by remember { mutableStateOf(Choice.PLAIN) }
        var sealCode by remember { mutableStateOf("") }
        var rejecting by remember { mutableStateOf(false) }
        var why by remember { mutableStateOf("") }
        var status by remember { mutableStateOf("") }
        var wrong by remember { mutableStateOf("") }
        var sure by remember { mutableStateOf(false) }
        var left by remember { mutableLongStateOf(r.expiresAt - System.currentTimeMillis()) }
        LaunchedEffect(r) {
            while (left > 0) {
                delay(1000)
                left = r.expiresAt - System.currentTimeMillis()
            }
            if (status.isEmpty()) screen = Screen.Told(getString(R.string.refused_title), words(Refusal.EXPIRED), 2)
        }

        val top: @Composable () -> Unit = {
            Text("✓ " + stringResource(R.string.verified_from, r.computer.name), color = Good, fontSize = 14.sp)
            Title(details?.heading.orEmpty().ifEmpty { modeTitle(r.mode) }.let { if (it == VAULT_HEADING) modeTitle(r.mode) else it })
        }

        val d = details
        if (d == null) {
            Sheet({
                Main(stringResource(R.string.unlock_go), code.length == r.unlockDigits) {
                    try {
                        details = r.unlock(code)
                        wrong = ""
                    } catch (e: RefusedException) {
                        wrong = words(e.refusal)
                    }
                    code = ""
                }
            }) {
                top()
                Card(Cyan) {
                    Note(stringResource(R.string.unlock_line))
                    Input(stringResource(R.string.unlock_code, r.unlockDigits), code, true, true) { code = it.filter(Char::isDigit).take(r.unlockDigits) }
                }
                if (wrong.isNotEmpty()) Note(wrong, Bad)
            }
            return
        }

        val grant = Regex("^(\\S+)(?: \\| Identity provider: (\\S+))? \\| Grant: (\\S+)$").find(d.site)
        val site = grant?.groupValues?.get(1) ?: d.origin.ifEmpty { d.site }
        val http = site.startsWith("http://")
        val busy = status.isNotEmpty()
        val opens = r.mode != "oauth_paste" || mayOpen(d.open, d.openHost)
        /** Seals, asks for the fingerprint, sends, and follows it to its end. */
        fun answer(reject: Boolean) {
            wrong = ""
            val (fields, missing) = if (reject) emptyMap<String, String>() to null else Steps.collect(r.fields, r.mode, choice, texts, ticked)
            if (missing != null) {
                wrong = getString(R.string.fill_in, r.fields.find { it.name == missing }?.label?.ifEmpty { null } ?: fieldLabel(missing))
                return
            }
            if (r.sealDigits > 0 && sealCode.length != r.sealDigits) {
                wrong = getString(R.string.fill_in, getString(R.string.seal_code, r.sealDigits))
                return
            }
            status = getString(R.string.sending)
            answering = r.id
            scope.launch {
                try {
                    val factor = sealCode.ifEmpty { null }
                    val now = System.currentTimeMillis()
                    val a = if (reject) Answer.reject(r, d, factor, now, why) else Answer.submit(r, d, factor, now, fields)
                    val signature = phone.sign(r.computer.alias, getString(if (reject) R.string.prompt_reject else R.string.prompt_approve), d.heading.ifEmpty { site }, a.toSign(d.site))
                    Net.send(d.address, r.mode, r.round, a.message(keyId(phone.publicKey(r.computer.alias)), signature), line(r.computer.id))
                    memory.markAnswered(r.id)
                    texts.clear()
                    if (d.address.zulip) {
                        screen = Screen.Told(getString(R.string.sent_zulip), "", 1)
                        return@launch
                    }
                    status = getString(R.string.waiting)
                    val (state, message) = Net.outcome(d.address, line(r.computer.id))
                    // the next step may be here already
                    val next = if (state == "next_round" && d.address.direct) open().firstOrNull { it.fingerprint == r.fingerprint && it.round > r.round } else null
                    screen = if (next != null) Screen.Ask(next) else when (state) {
                        "done" -> Screen.Told(getString(R.string.done), message, 1)
                        "rejected" -> Screen.Told(getString(R.string.rejected), "", 0)
                        "next_round" -> Screen.Told(getString(if (d.address.direct) R.string.next_round_here else R.string.next_round), message, 0)
                        "failed" -> Screen.Told(getString(R.string.failed), message, 2)
                        else -> Screen.Told(getString(R.string.lost), "", 0)
                    }
                } catch (e: kotlinx.coroutines.CancellationException) {
                    throw e
                } catch (e: Exception) {
                    wrong = words(e)
                    status = ""
                    answering = ""
                }
            }
        }

        Sheet({
            if (busy) {
                LinearProgressIndicator(Modifier.fillMaxWidth(), Cyan, Line)
                Note(status)
            } else if (rejecting) {
                Pair2({ Second(stringResource(R.string.back)) { rejecting = false; wrong = "" } }) { Main(stringResource(R.string.reject_go), color = Bad) { answer(true) } }
            } else {
                val go = when {
                    choice != Choice.PLAIN -> R.string.submit
                    Steps.isApproval(r.mode) -> R.string.approve
                    r.mode == "vault" -> R.string.unlock_vault
                    else -> R.string.submit
                }
                val no: @Composable () -> Unit = { Second(stringResource(R.string.reject), color = Bad) { rejecting = true; wrong = "" } }
                if (opens) Pair2(no) { Main(stringResource(go)) { if (choice.dangerous) sure = true else answer(false) } } else no()
            }
        }) {
            top()
            Card(if (http) Bad else Cyan) {
                if (d.heading.isEmpty() || d.origin.isNotEmpty()) {
                    Note(stringResource(R.string.site))
                    Text(site, color = if (http) Bad else Cyan, fontSize = 20.sp, lineHeight = 27.sp, fontFamily = FontFamily.Monospace, fontWeight = FontWeight.SemiBold)
                    if (http) Note(stringResource(R.string.http_warning), Bad)
                    if (!http && !site.startsWith("https://")) Note(stringResource(R.string.scheme_unknown), Warn)
                }
                grant?.groupValues?.get(2)?.takeIf { it.isNotEmpty() }?.let { Row2(stringResource(R.string.provider), it, true) }
                grant?.groupValues?.get(3)?.let { Row2(stringResource(R.string.grant), it.replace(Regex("(?<=[hm])0[ms]"), "")) }
                if (d.detail.isNotEmpty()) Row2(stringResource(R.string.detail), d.detail)
                Row2(stringResource(R.string.reason), d.reason.ifEmpty { stringResource(R.string.reason_none) }, color = Violet)
                if (d.warning.isNotEmpty()) Note(if (d.warning == VAULT_WARNING) stringResource(R.string.vault_warning) else d.warning, Warn)
                Note(stringResource(R.string.expires, "%d:%02d".format(maxOf(0, left) / 60000, maxOf(0, left) / 1000 % 60)))
            }

            if (r.mode == "oauth_paste") Card {
                if (opens) {
                    Note(stringResource(R.string.open_line))
                    Text(d.open, fontSize = 13.sp, fontFamily = FontFamily.Monospace)
                    Second(stringResource(R.string.open_go)) { runCatching { startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(d.open)).addCategory(Intent.CATEGORY_BROWSABLE)) } }
                } else {
                    Note(stringResource(R.string.open_bad), Bad)
                }
            }

            if (!rejecting && opens) {
                if (Steps.shown(r.fields, r.mode, choice, ticked).any { fillType(it.name) != null }) FillSite(grant?.groupValues?.get(2).orEmpty().ifEmpty { d.origin })
                for (f in Steps.shown(r.fields, r.mode, choice, ticked)) {
                    val label = f.label.ifEmpty { fieldLabel(f.name) }
                    if (f.kind == Kind.CHECK) {
                        val fixed = f.name == "remember" && choice != Choice.PLAIN
                        Row(Modifier.fillMaxWidth().clickable(!busy && !fixed) { ticked = if (f.name in ticked) ticked - f.name else ticked + f.name }, verticalAlignment = Alignment.CenterVertically) {
                            Checkbox(fixed || f.name in ticked, null, Modifier.padding(12.dp), !busy && !fixed)
                            Text(label)
                        }
                        continue
                    }
                    Picture(f.image)
                    val node = fillType(f.name)?.let { type -> key(f.name) { rememberFill(type) { if (answering.isEmpty()) texts[f.name] = it } } }
                    Input(label, texts[f.name].orEmpty(), f.kind != Kind.TEXT, f.kind == Kind.CODE, !busy, node, node?.let { n -> { FillButton(n, !busy) } }) { texts[f.name] = it }
                }
                val choices = Steps.choices(r.mode)
                if (choices.size > 1) Options(choices, choice, !busy) { choice = it; texts.clear() }
            }
            if (rejecting) Input(stringResource(R.string.reject_reason), why, false, enabled = !busy) { why = it.take(500) }
            if (r.sealDigits > 0) Input(stringResource(R.string.seal_code, r.sealDigits), sealCode, true, true, !busy) { sealCode = it.filter(Char::isDigit).take(r.sealDigits) }
            if (wrong.isNotEmpty()) Note(wrong, Bad)
            Row2(stringResource(R.string.key_code), r.keyCode, true, Dim)
        }
        if (sure) Confirm(choiceLabel(choice) + "?", { sure = false }) { sure = false; answer(false) }
    }

    /** Lets the password manager in, for the login of the site that gets it: the login service, when there is one. */
    @Composable
    private fun FillSite(site: String) {
        DisposableEffect(site) {
            page.site = site
            page.allow(true)
            onDispose {
                Fill.end(this@MainActivity)
                page.allow(false)
                page.site = ""
            }
        }
    }

    /** Opens the password manager for a field, from its right end. */
    @Composable
    private fun FillButton(node: AutofillNode, enabled: Boolean) {
        val view = LocalView.current
        val name = remember(starts) { Fill.name(this) } // it may have been chosen in the settings just now
        if (name != null) {
            FillPill(stringResource(R.string.fill_with, name), remember(starts) { Fill.icon(this) }, true, enabled) { Fill.ask(this, view, node) }
        } else if (Fill.supported(this)) {
            FillPill(stringResource(R.string.fill_set_up), null, false, enabled) { Fill.choose(this) }
        }
    }

    @Composable
    private fun Picture(base64: String) {
        if (base64.isEmpty()) return
        val b = remember(base64) { runCatching { android.util.Base64.decode(base64, 0).let { BitmapFactory.decodeByteArray(it, 0, it.size) } }.getOrNull() } ?: return
        Image(b.asImageBitmap(), null, Modifier.fillMaxWidth().heightIn(max = 160.dp))
    }

    @Composable
    private fun Options(all: List<Choice>, now: Choice, enabled: Boolean, pick: (Choice) -> Unit) {
        var shown by remember { mutableStateOf(false) }
        if (!shown) {
            TextButton({ shown = true }, enabled = enabled) { Text(stringResource(R.string.more), color = Dim) }
            return
        }
        Card {
            for (c in all) Row(Modifier.fillMaxWidth().clickable(enabled) { pick(c) }, verticalAlignment = Alignment.CenterVertically) {
                RadioButton(c == now, null, Modifier.padding(8.dp), enabled)
                Text(choiceLabel(c), color = if (c.dangerous) Bad else Ink)
            }
        }
    }

    private fun choiceLabel(c: Choice) = getString(
        when (c) {
            Choice.PLAIN -> R.string.c_PLAIN
            Choice.REPLACE -> R.string.c_REPLACE
            Choice.SHARE -> R.string.c_SHARE
            Choice.JOIN -> R.string.c_JOIN
            Choice.ROTATE -> R.string.c_ROTATE
            Choice.SET_TOTP -> R.string.c_SET_TOTP
            Choice.CLEAR_TOTP -> R.string.c_CLEAR_TOTP
            Choice.FORGET -> R.string.c_FORGET
        },
    )

    private fun fieldLabel(name: String) = when (name) {
        "username" -> getString(R.string.f_username)
        "password" -> getString(R.string.f_password)
        "remember" -> getString(R.string.f_remember)
        "remember_totp" -> getString(R.string.f_remember_totp)
        "totp_secret" -> getString(R.string.f_totp_secret)
        "code" -> getString(R.string.f_code)
        "callback_url" -> getString(R.string.f_callback_url)
        "passphrase" -> getString(R.string.f_passphrase)
        "login_name" -> getString(R.string.f_login_name)
        else -> name
    }

    private fun modeTitle(mode: String) = getString(
        when (Steps.base(mode)) {
            "login" -> R.string.m_login
            "totp" -> R.string.m_totp
            "vault" -> R.string.m_vault
            "oauth_paste" -> R.string.m_oauth_paste
            "daily_approval", "shared_approval" -> R.string.m_daily_approval
            "credential_setup" -> R.string.m_credential_setup
            "credential_replace" -> R.string.m_credential_replace
            "credential_totp" -> R.string.m_credential_totp
            else -> R.string.m_custom
        },
    )
}
