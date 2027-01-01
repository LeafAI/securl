@file:OptIn(ExperimentalComposeUiApi::class, ExperimentalMaterial3Api::class)

package io.github.leafai.securl.approver

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.autofill.AutofillNode
import androidx.compose.ui.draw.alpha
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

val Ground = Color(0xFF070B14)
val Panel = Color(0xFF101828)
val Line = Color(0xFF233047)
val Cyan = Color(0xFF22D3EE)
val Violet = Color(0xFFA78BFA)
val Ink = Color(0xFFE6EDF7)
val Dim = Color(0xFF93A4BD)
val Bad = Color(0xFFFB7185)
val Warn = Color(0xFFFBBF24)
val Good = Color(0xFF34D399)

private val colors = darkColorScheme(
    primary = Cyan, onPrimary = Ground, secondary = Violet, background = Ground, surface = Panel, onSurface = Ink, onBackground = Ink,
    onSurfaceVariant = Dim, outline = Line, error = Bad, surfaceContainerHigh = Panel,
)

@Composable
fun AppTheme(content: @Composable () -> Unit) = MaterialTheme(colorScheme = colors) {
    Box(
        Modifier.fillMaxSize().background(Ground).drawBehind {
            drawRect(Brush.radialGradient(listOf(Cyan.copy(alpha = .16f), Color.Transparent), Offset(size.width * .9f, 0f), size.width * .9f))
            drawRect(Brush.radialGradient(listOf(Violet.copy(alpha = .13f), Color.Transparent), Offset(0f, size.height * .45f), size.width * .9f))
        }.systemBarsPadding().imePadding(),
    ) { CompositionLocalContent(content) }
}

/** One screen: what scrolls, and below it what the person can do, always at the foot of the screen. */
@Composable
fun Sheet(foot: @Composable ColumnScope.() -> Unit, centered: Boolean = false, content: @Composable ColumnScope.() -> Unit) = Column(Modifier.fillMaxSize()) {
    Box(Modifier.weight(1f).fillMaxWidth(), if (centered) Alignment.Center else Alignment.TopStart) {
        Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(20.dp), Arrangement.spacedBy(14.dp), content = content)
    }
    Column(Modifier.fillMaxWidth().padding(20.dp, 8.dp, 20.dp, 16.dp), Arrangement.spacedBy(12.dp), content = foot)
}

/** Two buttons beside each other, the main one wider. */
@Composable
fun Pair2(second: @Composable () -> Unit, main: @Composable () -> Unit) = Row(Modifier.fillMaxWidth(), Arrangement.spacedBy(12.dp)) {
    Box(Modifier.weight(1f)) { second() }
    Box(Modifier.weight(1.8f)) { main() }
}

/** How something ended, as a sign in a ring. */
@Composable
fun Sign(sign: String, color: Color) = Box(Modifier.size(88.dp).clip(CircleShape).background(color.copy(alpha = .12f)).border(2.dp, color, CircleShape), Alignment.Center) {
    Text(sign, color = color, fontSize = 40.sp, fontWeight = FontWeight.SemiBold)
}

@Composable
private fun CompositionLocalContent(content: @Composable () -> Unit) =
    androidx.compose.runtime.CompositionLocalProvider(LocalContentColor provides Ink) { content() }

@Composable
fun Title(text: String) = Text(text, fontSize = 26.sp, lineHeight = 32.sp, fontWeight = FontWeight.SemiBold)

@Composable
fun Note(text: String, color: Color = Dim) = Text(text, color = color, fontSize = 14.sp, lineHeight = 20.sp)

@Composable
fun Card(accent: Color = Line, content: @Composable ColumnScope.() -> Unit) {
    val shape = RoundedCornerShape(16.dp)
    Column(Modifier.fillMaxWidth().clip(shape).background(Panel.copy(alpha = .85f)).border(1.dp, accent, shape).padding(16.dp), Arrangement.spacedBy(10.dp), content = content)
}

@Composable
fun Row2(name: String, value: String, mono: Boolean = false, color: Color = Ink) = Column {
    Text(name, color = Dim, fontSize = 12.sp)
    Text(value, color = color, fontSize = 15.sp, lineHeight = 21.sp, fontFamily = if (mono) FontFamily.Monospace else null)
}

@Composable
fun Main(text: String, enabled: Boolean = true, color: Color = Cyan, onClick: () -> Unit) = Button(
    onClick, Modifier.fillMaxWidth().height(52.dp), enabled, RoundedCornerShape(14.dp),
    ButtonDefaults.buttonColors(containerColor = color, contentColor = Ground, disabledContainerColor = Line, disabledContentColor = Dim),
) { Text(text, fontSize = 17.sp, fontWeight = FontWeight.SemiBold) }

@Composable
fun Second(text: String, enabled: Boolean = true, color: Color = Ink, onClick: () -> Unit) = OutlinedButton(
    onClick, Modifier.fillMaxWidth().height(52.dp), enabled, RoundedCornerShape(14.dp), ButtonDefaults.outlinedButtonColors(contentColor = color), border = BorderStroke(1.dp, Line),
) { Text(text, fontSize = 16.sp) }

/** No suggestions and no learning: the keyboard is told that every secret is one. filled is what a password manager may fill in here. */
@Composable
fun Input(label: String, value: String, secret: Boolean, digits: Boolean = false, enabled: Boolean = true, filled: AutofillNode? = null, end: (@Composable () -> Unit)? = null, onChange: (String) -> Unit) = OutlinedTextField(
    value, onChange, Modifier.fillMaxWidth().then(if (filled == null) Modifier else fillable(filled)), enabled, label = { Text(label) }, trailingIcon = end, singleLine = true, shape = RoundedCornerShape(12.dp),
    visualTransformation = if (secret) PasswordVisualTransformation() else VisualTransformation.None,
    keyboardOptions = KeyboardOptions(KeyboardCapitalization.None, autoCorrectEnabled = false,
        keyboardType = if (digits) KeyboardType.NumberPassword else if (secret) KeyboardType.Password else KeyboardType.Ascii),
)

/**
 * The password manager at the right end of a field: a lock, and its own icon (or a key). A long press says what it is. ready is
 * false while the phone has none, and then it leads to the setting.
 */
@Composable
fun FillPill(text: String, icon: ImageBitmap?, ready: Boolean, enabled: Boolean, onClick: () -> Unit) = TooltipBox(
    TooltipDefaults.rememberPlainTooltipPositionProvider(), { PlainTooltip { Text(text) } }, rememberTooltipState(),
) {
    Box(Modifier.size(64.dp, 48.dp).clip(CircleShape).clickable(enabled, role = Role.Button, onClick = onClick).semantics { contentDescription = text }, Alignment.Center) {
        Row(
            Modifier.alpha(if (ready && enabled) 1f else .5f).clip(CircleShape).background(Line).border(1.dp, Dim.copy(alpha = .5f), CircleShape).padding(start = 7.dp, top = 3.dp, end = 3.dp, bottom = 3.dp),
            Arrangement.spacedBy(4.dp), Alignment.CenterVertically,
        ) {
            Icon(painterResource(R.drawable.ic_lock), null, Modifier.size(14.dp), Ink)
            if (icon != null) Image(icon, null, Modifier.size(20.dp).clip(CircleShape)) else Icon(painterResource(R.drawable.ic_key), null, Modifier.size(20.dp), Cyan)
        }
    }
}
