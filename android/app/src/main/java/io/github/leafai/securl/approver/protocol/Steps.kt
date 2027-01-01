package io.github.leafai.securl.approver.protocol

enum class Kind { TEXT, SECRET, CODE, CHECK }

/** One input. label is text of a paired computer; a field of a fixed step has none, and the screen names it. */
data class Field(
    val name: String,
    val label: String = "",
    val kind: Kind = Kind.TEXT,
    /** Shown only while this box is ticked. */
    val requires: String = "",
    /** Shown only while this box is not ticked. */
    val unless: String = "",
    val image: String = "",
)

/** What a person can choose in a step beside filling it in. wire is what securl calls it. */
enum class Choice(val wire: String, val dangerous: Boolean = false) {
    PLAIN(""), REPLACE("REPLACE"), SHARE("SHARE"), JOIN("JOIN", true), ROTATE("ROTATE", true),
    SET_TOTP("SET_TOTP"), CLEAR_TOTP("CLEAR_TOTP", true), FORGET("FORGET", true)
}

/** The steps of a login, the same as on securl's web page. */
object Steps {
    private val user = Field("username")
    private val password = Field("password", kind = Kind.SECRET)
    private val rememberTotp = Field("remember_totp", kind = Kind.CHECK)
    private val totpSecret = Field("totp_secret", kind = Kind.SECRET, requires = "remember_totp")
    private val fixed = mapOf(
        "credential_setup" to listOf(user, password, Field("remember", kind = Kind.CHECK), rememberTotp.copy(requires = "remember"), totpSecret),
        "credential_replace" to listOf(user, password, rememberTotp, totpSecret),
        "credential_totp" to listOf(rememberTotp, totpSecret, Field("code", kind = Kind.CODE, unless = "remember_totp")),
        "shared_approval" to emptyList(),
        "daily_approval" to emptyList(),
        "login" to listOf(user, password),
        "totp" to listOf(Field("code", kind = Kind.CODE)),
        "oauth_paste" to listOf(Field("callback_url", kind = Kind.SECRET)),
        "vault" to listOf(Field("passphrase", kind = Kind.SECRET)),
    )
    private val name = Regex("[a-z_][a-z0-9_]{0,31}")

    fun base(mode: String) = mode.removeSuffix("_x")

    fun isApproval(mode: String) = mode == "daily_approval" || mode == "shared_approval"

    private fun isSetup(mode: String) = base(mode) == "credential_setup" || base(mode) == "credential_replace"

    fun fields(mode: String, fromLink: List<Field>?): List<Field> {
        val own = fixed[base(mode)]
        val extras = mode == "credential_setup_x" || mode == "credential_replace_x"
        if (mode != "custom" && (own == null || (mode != base(mode) && !extras))) refuse(Refusal.NOT_UNDERSTOOD)
        if ((mode == "custom" || extras) != (fromLink != null)) refuse(Refusal.NOT_UNDERSTOOD)
        val all = own.orEmpty() + fromLink.orEmpty()
        if (fromLink != null && (fromLink.isEmpty() || fromLink.size > 8 || fromLink.any { !name.matches(it.name) }) || all.map { it.name }.toSet().size != all.size) {
            refuse(Refusal.NOT_UNDERSTOOD)
        }
        return all
    }

    fun choices(mode: String): List<Choice> = when {
        mode == "shared_approval" -> listOf(Choice.PLAIN, Choice.REPLACE, Choice.ROTATE, Choice.SET_TOTP, Choice.CLEAR_TOTP, Choice.FORGET)
        mode == "daily_approval" -> listOf(Choice.PLAIN, Choice.REPLACE, Choice.SHARE, Choice.JOIN, Choice.SET_TOTP, Choice.CLEAR_TOTP, Choice.FORGET)
        mode == "credential_setup" || mode == "credential_replace" -> listOf(Choice.PLAIN, Choice.SHARE, Choice.JOIN)
        else -> listOf(Choice.PLAIN)
    }

    /** The inputs to show, with the boxes ticked as they are. */
    fun shown(fields: List<Field>, mode: String, choice: Choice, ticked: Set<String>): List<Field> {
        val skip = if (choice == Choice.JOIN) setOf("username", "password") else emptySet()
        val added = when (choice) {
            Choice.SHARE, Choice.JOIN -> listOf(Field("login_name"))
            Choice.ROTATE -> listOf(user, password)
            Choice.SET_TOTP -> listOf(totpSecret.copy(requires = ""))
            else -> emptyList()
        }
        val on = ticked + if (isSetup(mode) && choice != Choice.PLAIN) setOf("remember") else emptySet()
        // a box that depends on another one that is off is off itself
        fun visible(f: Field): Boolean {
            val by = f.requires.ifEmpty { f.unless }
            if (by.isEmpty()) return true
            val box = fields.find { it.name == by } ?: return true
            val set = by in on && visible(box)
            return if (f.requires.isNotEmpty()) set else !set
        }
        return fields.filter { it.name !in skip && visible(it) } + added
    }

    private val loginName = Regex("[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}")

    /** The fields to send, or the name of the first one that is empty or wrong. */
    fun collect(fields: List<Field>, mode: String, choice: Choice, texts: Map<String, String>, ticked: Set<String>): Pair<Map<String, String>, String?> {
        val out = LinkedHashMap<String, String>()
        if (isApproval(mode)) {
            out["confirm"] = choice.wire.ifEmpty { "APPROVE" }
            if (choice == Choice.SET_TOTP) out["remember_totp"] = "yes"
        } else if (choice != Choice.PLAIN) {
            out["login_action"] = choice.wire
        }
        for (f in shown(fields, mode, choice, ticked)) {
            if (f.kind == Kind.CHECK) {
                out[f.name] = if (f.name in ticked || (f.name == "remember" && choice != Choice.PLAIN)) "yes" else "no"
                continue
            }
            val v = texts[f.name].orEmpty()
            if (v.isEmpty() || (f.name == "login_name" && !loginName.matches(v))) return emptyMap<String, String>() to f.name
            out[f.name] = v
        }
        return out to null
    }
}
