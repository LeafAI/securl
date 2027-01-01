@file:OptIn(ExperimentalComposeUiApi::class)

package io.github.leafai.securl.approver

import android.annotation.SuppressLint
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import android.view.View
import android.view.ViewStructure
import android.view.autofill.AutofillManager
import android.widget.FrameLayout
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.autofill.AutofillNode
import androidx.compose.ui.autofill.AutofillType
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.boundsInWindow
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.platform.LocalAutofill
import androidx.compose.ui.platform.LocalAutofillTree
import androidx.core.graphics.drawable.toBitmap
import kotlin.math.roundToInt

/**
 * Filling in from the person's password manager (1Password, or whichever the phone is set to), through the system's autofill. The
 * app asks for nothing and sees only what the person picks.
 */
@SuppressLint("ViewConstructor")
class Page(context: Context) : FrameLayout(context) {
    /**
     * The site of the open request. The password manager is told this, as a browser would tell it, so that it can offer the login of
     * that site and not one of another. The paired computer signed it.
     */
    var site = ""

    init {
        allow(false)
    }

    /** Nothing but the fields of a request is shown to a password manager. */
    fun allow(yes: Boolean) {
        importantForAutofill = if (yes) View.IMPORTANT_FOR_AUTOFILL_YES else View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
    }

    override fun onProvideAutofillStructure(structure: ViewStructure, flags: Int) {
        super.onProvideAutofillStructure(structure, flags)
        if (site.isNotEmpty()) structure.setWebDomain(site)
    }
}

/** What a password manager can put into a field, or null. A code that securl's own second factor asks for is never among them. */
fun fillType(field: String): AutofillType? = when (field) {
    "username" -> AutofillType.Username
    "password", "passphrase" -> AutofillType.Password
    "code" -> AutofillType.SmsOtpCode
    else -> null
}

/** Lets the password manager see one field while it is on the screen. */
@Composable
fun rememberFill(type: AutofillType, fill: (String) -> Unit): AutofillNode {
    val now by rememberUpdatedState(fill)
    val node = remember(type) { AutofillNode(listOf(type), onFill = { now(it) }) }
    val tree = LocalAutofillTree.current
    DisposableEffect(node) {
        tree += node
        onDispose { tree.children.remove(node.id) }
    }
    return node
}

@Composable
fun fillable(node: AutofillNode): Modifier {
    val autofill = LocalAutofill.current
    return Modifier.onGloballyPositioned { node.boundingBox = it.boundsInWindow() }.onFocusChanged {
        if (node.boundingBox != null) if (it.isFocused) autofill?.requestAutofillForNode(node) else autofill?.cancelAutofillForNode(node)
    }
}

object Fill {
    private fun manager(a: Activity) = a.getSystemService(AutofillManager::class.java)

    /** The name to put on the button; null when no password manager is set up on this phone. */
    fun name(a: Activity): String? {
        val m = manager(a) ?: return null
        if (!m.isEnabled) return null
        return if (m.autofillServiceComponentName?.packageName.orEmpty().contains("onepassword")) "1Password" else a.getString(R.string.fill_manager)
    }

    /** The password manager's own icon, as it is on this phone; null when the system does not show that app to this one. */
    fun icon(a: Activity): ImageBitmap? = runCatching {
        a.packageManager.getApplicationIcon(manager(a)!!.autofillServiceComponentName!!.packageName).toBitmap(96, 96).asImageBitmap()
    }.getOrNull()

    fun supported(a: Activity) = manager(a)?.isAutofillSupported == true

    /** Opens the password manager for a field, as if the person had asked for it there. */
    fun ask(a: Activity, view: View, node: AutofillNode) {
        val b = node.boundingBox ?: return
        manager(a)?.requestAutofill(view, node.id, android.graphics.Rect(b.left.roundToInt(), b.top.roundToInt(), b.right.roundToInt(), b.bottom.roundToInt()))
    }

    /** Ends it without the offer to save what was typed: it would be saved under the name of this app. */
    fun end(a: Activity) = manager(a)?.cancel()

    /** The system's screen to choose 1Password, or another one. */
    fun choose(a: Activity) = runCatching {
        a.startActivity(Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE, Uri.parse("package:com.onepassword.android")))
    }.isSuccess
}
