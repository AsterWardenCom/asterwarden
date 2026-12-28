package dev.asterwarden.android

import android.app.Activity
import android.app.Application
import android.os.Bundle
import dev.asterwarden.android.core.I18nCatalog
import dev.asterwarden.android.core.NativeBridge
import dev.asterwarden.android.core.OtpClipboardNotifier
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class AsterWardenApp : Application() {
    private val startedActivities = AtomicInteger(0)
    private val isChangingConfigurations = AtomicBoolean(false)
    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lifecycleEvents = Channel<Pair<Boolean, CompletableDeferred<Unit>>>(Channel.UNLIMITED)

    @Volatile
    private var lastLifecycleBarrier: CompletableDeferred<Unit>? = null

    private fun enqueueLifecycleTransition(isForeground: Boolean) {
        val barrier = CompletableDeferred<Unit>()
        lastLifecycleBarrier = barrier
        lifecycleEvents.trySend(isForeground to barrier)
    }

    suspend fun awaitPendingLifecycleTransitions() {
        lastLifecycleBarrier?.await()
    }

    override fun onCreate() {
        super.onCreate()
        I18nCatalog.ensureInitialized(this)
        NativeBridge.ensureInitialized(this)
        OtpClipboardNotifier.ensureChannel(this)

        appScope.launch(Dispatchers.IO) {
            for ((isForeground, barrier) in lifecycleEvents) {
                try {
                    runCatching {
                        NativeBridge.ensureInitialized(applicationContext)
                        val prefs = NativeBridge.loadPrefs()
                        if (isForeground) {
                            NativeBridge.notifyForegrounded(prefs.autoLockMinutes)
                        } else {
                            NativeBridge.notifyBackgrounded(prefs.autoLockMinutes)
                        }
                    }
                } finally {
                    barrier.complete(Unit)
                }
            }
        }

        registerActivityLifecycleCallbacks(
            object : ActivityLifecycleCallbacks {
                override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) {}

                override fun onActivityStarted(activity: Activity) {
                    val wasChanging = isChangingConfigurations.getAndSet(false)
                    val prev = startedActivities.getAndIncrement()
                    if (prev == 0 && !wasChanging) {
                        enqueueLifecycleTransition(isForeground = true)
                    }
                }

                override fun onActivityResumed(activity: Activity) {}

                override fun onActivityPaused(activity: Activity) {}

                override fun onActivityStopped(activity: Activity) {
                    val changing = activity.isChangingConfigurations
                    isChangingConfigurations.set(changing)
                    val remaining = startedActivities.updateAndGet { (it - 1).coerceAtLeast(0) }
                    if (remaining == 0 && !changing) {
                        enqueueLifecycleTransition(isForeground = false)
                    }
                }

                override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) {}

                override fun onActivityDestroyed(activity: Activity) {}
            },
        )
    }
}
