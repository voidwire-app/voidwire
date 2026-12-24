package app.voidwire.android

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.res.Configuration
import android.os.Looper
import android.view.View
import android.view.ViewGroup
import androidx.compose.ui.semantics.SemanticsActions
import androidx.compose.ui.semantics.SemanticsNode
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.semantics.getOrNull
import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createEmptyComposeRule
import androidx.compose.ui.test.onNodeWithTag
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import java.lang.reflect.Proxy
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RuntimeEnvironment
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.android.controller.ActivityController
import org.robolectric.annotation.Config
import org.robolectric.annotation.GraphicsMode
import uniffi.voidwire_core.FileSendResult
import uniffi.voidwire_core.IncomingSnapshot
import uniffi.voidwire_core.PcInfo
import uniffi.voidwire_core.PhoneInterface
import uniffi.voidwire_core.UpdateCheckResult
import uniffi.voidwire_core.UpdateSettings

/**
 * The larger-files test, step 7: rotating the phone during a file send from
 * the main screen removed the progress card and its Cancel button while the
 * send kept going. Recreating MainActivity mid-send must bring both back, and
 * Cancel must still stop the send.
 */
@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], qualifiers = "w411dp-h891dp")
@GraphicsMode(GraphicsMode.Mode.NATIVE)
class HomeSendRotationTest {
    @get:Rule
    val compose = createEmptyComposeRule()

    private var startQualifiers: String? = null
    private val release = CountDownLatch(1)
    private val calls = CopyOnWriteArrayList<String?>()

    /** A phone whose file send blocks until [release], like a long transfer. */
    private val phone: PhoneInterface = Proxy.newProxyInstance(
        PhoneInterface::class.java.classLoader,
        arrayOf(PhoneInterface::class.java),
    ) { _, m, args ->
        when (m.name) {
            "pairedPcs" -> listOf(PcInfo("aa11", "Desk PC"))
            "pollIncoming" -> IncomingSnapshot(emptyList(), emptyList(), emptyList())
            "deviceName" -> "Test phone"
            "updateSettings" -> UpdateSettings(false, false, "1.2.0", true)
            "updateCheck" -> UpdateCheckResult.Off
            "oldPairingsDropped", "connectionStatsEnabled", "neverSendFilesOverRelay" -> false
            "pairingRelays", "relayChangeStatuses", "relayChangeRequests", "relays" -> emptyList<Any>()
            "setIncomingListener", "clearIncomingListener", "setMailboxPeer", "setAppForeground" -> Unit
            "sendFileNamed" -> {
                val decision = args[4] as String?
                calls += decision
                if (decision != "cancel") {
                    release.await(60, TimeUnit.SECONDS)
                } else {
                    release.countDown()
                }
                FileSendResult("t1", "shared-text.txt", 9000uL, 1uL, 0uL, false, 10uL, null)
            }
            "toString" -> "BlockingPhone"
            "hashCode" -> 1
            "equals" -> false
            else -> when (m.returnType) {
                java.lang.Boolean.TYPE -> false
                java.lang.Integer.TYPE -> 0
                java.lang.Long.TYPE -> 0L
                java.lang.Void.TYPE -> Unit
                else -> null
            }
        }
    } as PhoneInterface

    @Before
    fun setUp() {
        startQualifiers = RuntimeEnvironment.getQualifiers()
        DebugSeams.fakePhone = phone
        HomeFileSend.screenGone()
    }

    @After
    fun tearDown() {
        release.countDown()
        // The rotation's configuration change otherwise stays in effect for
        // later test classes in the same JVM (ShareActivityTest taps missed).
        startQualifiers?.let { RuntimeEnvironment.setQualifiers(it) }
        HomeFileSend.screenGone()
        DebugSeams.fakePhone = null
    }

    private fun idle() {
        shadowOf(Looper.getMainLooper()).idle()
        compose.waitForIdle()
    }

    private fun waitFor(what: String, cond: () -> Boolean) {
        val end = System.currentTimeMillis() + 15_000
        while (System.currentTimeMillis() < end) {
            idle()
            if (cond()) return
            Thread.sleep(50)
        }
        throw AssertionError("timed out waiting for $what")
    }

    /*
     * The recreated activity's semantics, read from its own Compose view.
     * After a configuration change the Compose test rule reports "No compose
     * hierarchies found", so checks after rotation read the tree directly
     * (AndroidComposeView is internal, hence reflection).
     */
    private fun semanticsRoot(activity: MainActivity): SemanticsNode {
        fun find(v: View): View? {
            if (v.javaClass.name == "androidx.compose.ui.platform.AndroidComposeView") return v
            if (v is ViewGroup) for (i in 0 until v.childCount) find(v.getChildAt(i))?.let { return it }
            return null
        }
        val cv = find(activity.window.decorView) ?: throw AssertionError("no Compose view")
        val owner = cv.javaClass.getMethod("getSemanticsOwner").invoke(cv)
        return owner.javaClass.getMethod("getUnmergedRootSemanticsNode").invoke(owner) as SemanticsNode
    }

    private fun findByTag(n: SemanticsNode, tag: String): SemanticsNode? {
        if (n.config.getOrNull(SemanticsProperties.TestTag) == tag) return n
        for (c in n.children) findByTag(c, tag)?.let { return it }
        return null
    }

    private fun hasText(n: SemanticsNode, text: String): Boolean {
        if (n.config.getOrNull(SemanticsProperties.Text)?.any { it.text == text } == true) return true
        return n.children.any { hasText(it, text) }
    }

    private fun startSendFromClipboard(context: Context) {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText("t", "x".repeat(9000)))
        compose.onNodeWithTag("send_clipboard_btn").performClick()
        waitFor("progress card") { HomeFileSend.active.value != null }
        compose.onNodeWithTag("cancel_home_file_btn").performScrollTo().assertIsDisplayed()
        compose.onNodeWithText("shared-text.txt").performScrollTo().assertIsDisplayed()
    }

    @Test
    fun rotationMidSendKeepsProgressCardAndCancel() {
        val controller: ActivityController<MainActivity> = Robolectric.buildActivity(MainActivity::class.java).setup()
        idle()
        startSendFromClipboard(controller.get())

        // Rotate: pause and stop, recreate for the new configuration, resume.
        val before = controller.get()
        val rotated = Configuration(before.resources.configuration).apply {
            orientation = Configuration.ORIENTATION_LANDSCAPE
        }
        controller.pause().stop()
        controller.configurationChange(rotated)
        controller.start().resume().visible()
        idle()
        val after = controller.get()
        assertTrue("activity recreated", before !== after && before.isDestroyed)
        assertEquals(Configuration.ORIENTATION_LANDSCAPE, after.resources.configuration.orientation)

        assertNotNull("send still running after rotation", HomeFileSend.active.value)
        val root = semanticsRoot(after)
        val cancel = findByTag(root, "cancel_home_file_btn")
        assertNotNull("Cancel button back after rotation", cancel)
        assertTrue("file name back after rotation", hasText(root, "shared-text.txt"))
        assertTrue("progress bar back after rotation", hasProgress(root))

        // Cancel after rotation still reaches the core and clears the card.
        val onClick = cancel!!.config.getOrNull(SemanticsActions.OnClick)?.action
        assertNotNull("Cancel is clickable", onClick)
        onClick!!.invoke()
        waitFor("cancel call") { calls.contains("cancel") }
        waitFor("card gone") { HomeFileSend.active.value == null }
        idle()
        assertNull("Cancel button gone after cancelling", findByTag(semanticsRoot(controller.get()), "cancel_home_file_btn"))
        assertEquals(listOf<String?>(null, "cancel"), calls.toList())
        release.countDown()
        controller.pause().stop().destroy()
    }

    private fun hasProgress(n: SemanticsNode): Boolean {
        if (n.config.getOrNull(SemanticsProperties.ProgressBarRangeInfo) != null) return true
        return n.children.any { hasProgress(it) }
    }

    @Test
    fun finishingTheScreenClearsTheSend() {
        val controller = Robolectric.buildActivity(MainActivity::class.java).setup()
        idle()
        startSendFromClipboard(controller.get())
        controller.pause().stop().destroy()
        assertNull(HomeFileSend.active.value)
    }
}
