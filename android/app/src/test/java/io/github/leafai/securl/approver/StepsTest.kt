package io.github.leafai.securl.approver

import io.github.leafai.securl.approver.protocol.*
import org.junit.Assert.*
import org.junit.Test

class StepsTest {
    private fun names(mode: String, choice: Choice = Choice.PLAIN, vararg ticked: String) =
        Steps.shown(Steps.fields(mode, null), mode, choice, ticked.toSet()).map { it.name }

    private fun collect(mode: String, choice: Choice, texts: Map<String, String> = emptyMap(), vararg ticked: String) =
        Steps.collect(Steps.fields(mode, null), mode, choice, texts, ticked.toSet())

    @Test fun showsWhatTheBoxesAskFor() {
        assertEquals(listOf("username", "password", "remember"), names("credential_setup"))
        assertEquals(listOf("username", "password", "remember", "remember_totp"), names("credential_setup", Choice.PLAIN, "remember"))
        // the box it depends on is off, so a tick that was left on it does not count
        assertEquals(listOf("username", "password", "remember"), names("credential_setup", Choice.PLAIN, "remember_totp"))
        assertEquals(listOf("username", "password", "remember", "remember_totp", "totp_secret"), names("credential_setup", Choice.PLAIN, "remember", "remember_totp"))
        assertEquals(listOf("remember", "remember_totp", "login_name"), names("credential_setup", Choice.JOIN))
        assertEquals(listOf("remember_totp", "code"), names("credential_totp"))
        assertEquals(listOf("remember_totp", "totp_secret"), names("credential_totp", Choice.PLAIN, "remember_totp"))
    }

    @Test fun sendsWhatThePageSends() {
        assertEquals(mapOf("confirm" to "APPROVE") to null, collect("daily_approval", Choice.PLAIN))
        assertEquals(mapOf("confirm" to "FORGET") to null, collect("shared_approval", Choice.FORGET))
        assertEquals(mapOf("confirm" to "SET_TOTP", "remember_totp" to "yes", "totp_secret" to "ABC") to null,
            collect("daily_approval", Choice.SET_TOTP, mapOf("totp_secret" to "ABC")))
        assertEquals(mapOf("username" to "u", "password" to " p ", "remember" to "no") to null,
            collect("credential_setup", Choice.PLAIN, mapOf("username" to "u", "password" to " p ", "totp_secret" to "left over")))
        assertEquals(mapOf("login_action" to "JOIN", "remember" to "yes", "remember_totp" to "no", "login_name" to "team") to null,
            collect("credential_setup", Choice.JOIN, mapOf("username" to "left over", "login_name" to "team")))
        assertEquals("password", collect("login", Choice.PLAIN, mapOf("username" to "u")).second)
        assertEquals("login_name", collect("daily_approval", Choice.SHARE, mapOf("login_name" to "not a name")).second)
    }

    @Test fun refusesAStepItDoesNotKnow() {
        val salt = listOf(Field("salt", "Salt", Kind.SECRET))
        assertEquals(6, Steps.fields("credential_setup_x", salt).size)
        for (bad in listOf<() -> Any>(
            { Steps.fields("other", null) }, { Steps.fields("login_x", salt) }, { Steps.fields("login", salt) }, { Steps.fields("custom", null) },
            { Steps.fields("custom", emptyList()) }, { Steps.fields("credential_setup_x", listOf(Field("password"))) }, { Steps.fields("custom", listOf(Field("A b"))) },
        )) assertThrows(RefusedException::class.java) { bad() }
    }
}
