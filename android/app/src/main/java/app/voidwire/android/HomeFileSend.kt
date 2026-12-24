package app.voidwire.android

import android.content.Context
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import uniffi.voidwire_core.PhoneInterface

/**
 * A file send started from the main screen ("Send File", or large clipboard
 * text sent as a file).
 *
 * This used to be Compose state plus a coroutine in HomeScreen's own scope.
 * Rotating the phone recreates MainActivity, which threw that state away and
 * cancelled the scope, so the progress card and its Cancel button vanished
 * while the blocking core send kept running with no indication on screen.
 * The send now lives here, for the life of the process: a recreated screen
 * reads the same state and reattaches to the running send, its progress card
 * and Cancel. Nothing is written to disk.
 *
 * When the main screen goes away for good (not a configuration change),
 * [screenGone] does what leaving the old composition did: it cancels the
 * waiting coroutine and removes the staged copy.
 */
internal object HomeFileSend {
    data class Active(val staged: StagedShareFile, val target: ShareTarget)
    data class RelayPrompt(val staged: StagedShareFile, val target: ShareTarget, val text: String)

    /** Something to tell the user once the send ends. */
    sealed interface Notice {
        data class Snackbar(val message: String) : Notice
        data class Error(val dialog: PhoneErrors.ErrorDialogInfo) : Notice
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var job: Job? = null

    private val _active = MutableStateFlow<Active?>(null)
    val active: StateFlow<Active?> = _active

    private val _relayPrompt = MutableStateFlow<RelayPrompt?>(null)
    val relayPrompt: StateFlow<RelayPrompt?> = _relayPrompt

    private val _notice = MutableStateFlow<Notice?>(null)
    val notice: StateFlow<Notice?> = _notice

    fun start(context: Context, phone: PhoneInterface, staged: StagedShareFile, target: ShareTarget, relayDecision: String?) {
        val app = context.applicationContext
        _active.value = Active(staged, target)
        job = scope.launch {
            try {
                val r = withContext(Dispatchers.IO) {
                    Core.withMulticast(app) {
                        phone.sendFileNamed(target.id, staged.filePath, staged.displayName, staged.mime, relayDecision)
                    }
                }
                FileShareStaging.cleanup(staged.filePath)
                clearActive(staged)
                val via = SendText.via(if (r.relayed) "relay" else "direct", r.relayHost)
                _notice.value = Notice.Snackbar("$via: ${r.filename} to ${target.name}.")
            } catch (e: CancellationException) {
                FileShareStaging.cleanup(staged.filePath)
                clearActive(staged)
            } catch (e: uniffi.voidwire_core.PhoneException.Other) {
                clearActive(staged)
                if (e.detail.contains("relay_prompt_required")) {
                    val sizeLabel = FileShareStaging.formatSize(staged.sizeBytes)
                    val largeWarn = if (staged.sizeBytes > 25L * 1024L * 1024L) {
                        " Large file ($sizeLabel) — sending over the relay may use mobile data."
                    } else {
                        ""
                    }
                    _relayPrompt.value = RelayPrompt(
                        staged,
                        target,
                        "Not on the same network — send $sizeLabel via relay?$largeWarn",
                    )
                } else {
                    FileShareStaging.cleanup(staged.filePath)
                    val neverRelay = runCatching { phone.neverSendFilesOverRelay() }.getOrDefault(false)
                    _notice.value = Notice.Error(PhoneErrors.dialogForPc(e, target.name, neverRelay))
                }
            } catch (e: Exception) {
                FileShareStaging.cleanup(staged.filePath)
                clearActive(staged)
                val neverRelay = runCatching { phone.neverSendFilesOverRelay() }.getOrDefault(false)
                _notice.value = Notice.Error(PhoneErrors.dialogForPc(e, target.name, neverRelay))
            }
        }
    }

    /** The progress card's Cancel: stop waiting, tell the core, remove the staged copy. */
    fun cancel(phone: PhoneInterface) {
        val a = _active.value ?: return
        job?.cancel()
        job = null
        _active.value = null
        scope.launch {
            runCatching {
                withContext(Dispatchers.IO) {
                    phone.sendFileNamed(a.target.id, a.staged.filePath, a.staged.displayName, a.staged.mime, "cancel")
                }
            }
            FileShareStaging.cleanup(a.staged.filePath)
        }
    }

    /** The relay question's answer: send over the relay, or drop the staged copy. */
    fun answerRelayPrompt(context: Context, phone: PhoneInterface, sendViaRelay: Boolean) {
        val p = _relayPrompt.value ?: return
        _relayPrompt.value = null
        if (sendViaRelay) {
            start(context, phone, p.staged, p.target, relayDecision = "send_via_relay")
        } else {
            scope.launch {
                runCatching {
                    withContext(Dispatchers.IO) {
                        phone.sendFileNamed(p.target.id, p.staged.filePath, p.staged.displayName, p.staged.mime, "cancel")
                    }
                }
                FileShareStaging.cleanup(p.staged.filePath)
            }
        }
    }

    fun noticeShown() {
        _notice.value = null
    }

    /** MainActivity is going away for good (not rotating). */
    fun screenGone() {
        job?.cancel()
        job = null
        _relayPrompt.value?.staged?.filePath?.let { FileShareStaging.cleanup(it) }
        _relayPrompt.value = null
        _active.value?.staged?.filePath?.let { FileShareStaging.cleanup(it) }
        _active.value = null
        _notice.value = null
    }

    private fun clearActive(staged: StagedShareFile) {
        if (_active.value?.staged === staged) {
            _active.value = null
            job = null
        }
    }
}
