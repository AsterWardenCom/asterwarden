package dev.asterwarden.android

import android.app.Activity
import android.app.Application
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Bundle
import dev.asterwarden.android.core.BiometricKeystoreManager
import dev.asterwarden.android.core.FaviconCache
import dev.asterwarden.android.core.I18nCatalog
import dev.asterwarden.android.core.NativeBridge
import dev.asterwarden.android.core.OtpClipboardNotifier
import dev.asterwarden.android.core.TempCacheCleaner
import dev.asterwarden.android.core.VaultSnapshot
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

internal enum class AppLifecycleTransition {
    NONE,
    FOREGROUNDED,
    BACKGROUNDED,
}

internal class AppLockLifecycleTracker {
    private val startedMainActivities = AtomicInteger(0)
    private val isChangingConfigurations = AtomicBoolean(false)
    private val transientExternalFlowActive = AtomicBoolean(false)

    fun isExemptActivity(className: String): Boolean =
        className in EXEMPT_ACTIVITY_CLASSES

    fun setTransientExternalFlowActive(active: Boolean) {
        transientExternalFlowActive.set(active)
    }

    fun isTransientExternalFlowActive(): Boolean =
        transientExternalFlowActive.get()

    fun onActivityStarted(className: String): AppLifecycleTransition {
        if (isExemptActivity(className)) return AppLifecycleTransition.NONE
        val wasChanging = isChangingConfigurations.getAndSet(false)
        val wasExternalFlow = transientExternalFlowActive.getAndSet(false)
        val prev = startedMainActivities.getAndIncrement()
        return if (prev == 0 && !wasChanging && !wasExternalFlow) {
            AppLifecycleTransition.FOREGROUNDED
        } else {
            AppLifecycleTransition.NONE
        }
    }

    fun onActivityStopped(
        className: String,
        changingConfigurations: Boolean,
    ): AppLifecycleTransition {
        if (isExemptActivity(className)) return AppLifecycleTransition.NONE
        isChangingConfigurations.set(changingConfigurations)
        val remaining = startedMainActivities.updateAndGet { (it - 1).coerceAtLeast(0) }
        if (remaining == 0 && !changingConfigurations && !transientExternalFlowActive.get()) {
            return AppLifecycleTransition.BACKGROUNDED
        }
        return AppLifecycleTransition.NONE
    }

    fun onScreenOff() {
        transientExternalFlowActive.set(false)
    }

    companion object {
        private val EXEMPT_ACTIVITY_CLASSES = setOf(
            "dev.asterwarden.android.service.AsterAutofillAuthActivity",
            "dev.asterwarden.android.service.AsterCredentialProviderActivity",
        )
    }
}

class AsterWardenApp : Application() {
    internal val lifecycleTracker = AppLockLifecycleTracker()
    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lifecycleEvents = Channel<Pair<Boolean, CompletableDeferred<Unit>>>(Channel.UNLIMITED)
    private val _lockEvents = MutableSharedFlow<VaultSnapshot>(extraBufferCapacity = 4)
    val lockEvents = _lockEvents.asSharedFlow()

    @Volatile
    private var lastLifecycleBarrier: CompletableDeferred<Unit>? = null

    fun setTransientExternalFlowActive(active: Boolean) {
        lifecycleTracker.setTransientExternalFlowActive(active)
    }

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
        TempCacheCleaner.sweepSensitiveTempFiles(cacheDir)
        I18nCatalog.ensureInitialized(this)
        NativeBridge.ensureInitialized(this)
        OtpClipboardNotifier.ensureChannel(this)

        appScope.launch(Dispatchers.IO) {
            for ((isForeground, barrier) in lifecycleEvents) {
                try {
                    runCatching {
                        NativeBridge.ensureInitialized(applicationContext)
                        val prefs = NativeBridge.loadPrefs()
                        val updated = if (isForeground) {
                            NativeBridge.notifyForegrounded(prefs.autoLockMinutes)
                        } else {
                            NativeBridge.notifyBackgrounded(prefs.autoLockMinutes)
                        }
                        if (updated.status != "unlocked") {
                            FaviconCache.clear()
                            TempCacheCleaner.sweepSensitiveTempFiles(cacheDir)
                            if (updated.status == "logged_out") {
                                BiometricKeystoreManager.clearEnrollment(applicationContext)
                            }
                            if (!isForeground) {
                                _lockEvents.tryEmit(updated)
                            }
                        }
                    }
                } finally {
                    barrier.complete(Unit)
                }
            }
        }

        val screenOffReceiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                if (intent?.action == Intent.ACTION_SCREEN_OFF) {
                    lifecycleTracker.onScreenOff()
                    appScope.launch(Dispatchers.IO) {
                        runCatching {
                            NativeBridge.ensureInitialized(applicationContext)
                            val locked = NativeBridge.lock()
                            FaviconCache.clear()
                            TempCacheCleaner.sweepSensitiveTempFiles(cacheDir)
                            if (locked.status == "logged_out") {
                                BiometricKeystoreManager.clearEnrollment(applicationContext)
                            }
                            _lockEvents.tryEmit(locked)
                        }
                    }
                }
            }
        }
        registerReceiver(screenOffReceiver, IntentFilter(Intent.ACTION_SCREEN_OFF))

        registerActivityLifecycleCallbacks(
            object : ActivityLifecycleCallbacks {
                override fun onActivityCreated(activity: Activity, savedInstanceState: Bundle?) {}

                override fun onActivityStarted(activity: Activity) {
                    if (lifecycleTracker.onActivityStarted(activity.javaClass.name) == AppLifecycleTransition.FOREGROUNDED) {
                        enqueueLifecycleTransition(isForeground = true)
                    }
                }

                override fun onActivityResumed(activity: Activity) {}

                override fun onActivityPaused(activity: Activity) {}

                override fun onActivityStopped(activity: Activity) {
                    val transition = lifecycleTracker.onActivityStopped(
                        className = activity.javaClass.name,
                        changingConfigurations = activity.isChangingConfigurations,
                    )
                    if (transition == AppLifecycleTransition.BACKGROUNDED) {
                        enqueueLifecycleTransition(isForeground = false)
                    }
                }

                override fun onActivitySaveInstanceState(activity: Activity, outState: Bundle) {}

                override fun onActivityDestroyed(activity: Activity) {}
            },
        )
    }
}
