package dev.asterwarden.android.core

import android.Manifest
import android.app.AlarmManager
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.os.SystemClock
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import dev.asterwarden.android.R

/**
 * Handles sensitive clipboard copying (Android 13+ EXTRA_IS_SENSITIVE masked preview + auto-clear
 * via Handler + AlarmManager + JobScheduler) AND automatic OTP copy + privacy-hardened local
 * notification banner upon Autofill login.
 */
object OtpClipboardNotifier {
    const val CHANNEL_ID = "asterwarden_otp_channel_v2"
    internal const val LEGACY_CHANNEL_ID = "asterwarden_otp_channel"
    internal const val CHANNEL_LOCKSCREEN_VISIBILITY = Notification.VISIBILITY_SECRET
    const val GENERIC_CLIPBOARD_LABEL = "Aster Warden Secret"
    const val OTP_CLIPBOARD_LABEL = "Aster Warden OTP"

    private const val OTP_NOTIFICATION_ID = 4201
    private const val CLIPBOARD_CLEAR_REQUEST_CODE = 4202
    private const val CLIPBOARD_CLEAR_JOB_ID = 4203

    private val mainHandler: Handler by lazy { Handler(Looper.getMainLooper()) }
    private var clearRunnable: Runnable? = null
    private var cancelNotifRunnable: Runnable? = null

    internal fun clampClipboardClearSeconds(raw: Int): Int =
        if (raw <= 0) 0 else raw.coerceIn(5, 300)

    internal fun sanitizeClipboardLabel(label: String?): String =
        if (label == OTP_CLIPBOARD_LABEL) OTP_CLIPBOARD_LABEL else GENERIC_CLIPBOARD_LABEL

    internal fun buildTaggedClipboardLabel(label: String?, token: Long = System.nanoTime()): String =
        "${sanitizeClipboardLabel(label)} · AW#$token"

    internal fun shouldClearClipboardForLabel(currentLabel: String?, expectedTaggedLabel: String): Boolean =
        currentLabel == null || currentLabel == expectedTaggedLabel

    internal fun formatOtpNotificationContent(
        remainingSeconds: Int,
        i18n: AppI18n,
    ): Pair<String, String> {
        val title = i18n.l("已自动复制验证码", "One-time code copied")
        val body = i18n.l("已复制到剪贴板 · 剩余 {s} 秒有效", "Copied to clipboard · valid {s}s")
            .replace("{s}", remainingSeconds.toString())
        return title to body
    }

    fun ensureChannel(context: Context) {
        val mgr = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        runCatching { mgr.deleteNotificationChannel(LEGACY_CHANNEL_ID) }
        val channel = NotificationChannel(
            CHANNEL_ID,
            "One-Time Passwords (OTP)",
            NotificationManager.IMPORTANCE_HIGH,
        ).apply {
            description = "Notifies when a one-time verification code is copied to clipboard after autofilling"
            lockscreenVisibility = CHANNEL_LOCKSCREEN_VISIBILITY
            enableVibration(false)
            setShowBadge(false)
        }
        mgr.createNotificationChannel(channel)
    }

    internal fun clearClipboardIfMatching(context: Context, expectedTaggedLabel: String) {
        try {
            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
            // Only wipe if the clipboard still holds THIS secret (primaryClipDescription is readable even in background)
            val curLabel = cm.primaryClipDescription?.label?.toString()
            if (!shouldClearClipboardForLabel(curLabel, expectedTaggedLabel)) return
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                cm.clearPrimaryClip()
            } else {
                cm.setPrimaryClip(ClipData.newPlainText("", ""))
            }
        } catch (_: Exception) {
        }
    }

    private fun cancelScheduledBackgroundClear(context: Context) {
        runCatching {
            val alarmMgr = context.getSystemService(Context.ALARM_SERVICE) as? AlarmManager
            val intent = Intent(context, ClipboardClearReceiver::class.java).apply {
                action = ClipboardClearReceiver.ACTION_CLEAR_CLIPBOARD
            }
            val pi = PendingIntent.getBroadcast(
                context,
                CLIPBOARD_CLEAR_REQUEST_CODE,
                intent,
                PendingIntent.FLAG_NO_CREATE or PendingIntent.FLAG_IMMUTABLE,
            )
            if (pi != null) {
                alarmMgr?.cancel(pi)
                pi.cancel()
            }
        }
        runCatching {
            val jobScheduler = context.getSystemService(Context.JOB_SCHEDULER_SERVICE) as? JobScheduler
            jobScheduler?.cancel(CLIPBOARD_CLEAR_JOB_ID)
        }
    }

    private fun scheduleBackgroundClear(
        context: Context,
        taggedLabel: String,
        delayMs: Long,
    ) {
        val appCtx = context.applicationContext ?: context
        cancelScheduledBackgroundClear(appCtx)

        runCatching {
            val alarmMgr = appCtx.getSystemService(Context.ALARM_SERVICE) as? AlarmManager ?: return@runCatching
            val intent = Intent(appCtx, ClipboardClearReceiver::class.java).apply {
                action = ClipboardClearReceiver.ACTION_CLEAR_CLIPBOARD
                putExtra(ClipboardClearReceiver.EXTRA_TAGGED_LABEL, taggedLabel)
            }
            val pi = PendingIntent.getBroadcast(
                appCtx,
                CLIPBOARD_CLEAR_REQUEST_CODE,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
            alarmMgr.setAndAllowWhileIdle(
                AlarmManager.ELAPSED_REALTIME_WAKEUP,
                SystemClock.elapsedRealtime() + delayMs,
                pi,
            )
        }

        runCatching {
            val jobScheduler = appCtx.getSystemService(Context.JOB_SCHEDULER_SERVICE) as? JobScheduler
                ?: return@runCatching
            val extras = PersistableBundle().apply {
                putString(ClipboardClearReceiver.EXTRA_TAGGED_LABEL, taggedLabel)
            }
            val job = JobInfo.Builder(
                CLIPBOARD_CLEAR_JOB_ID,
                ComponentName(appCtx, ClipboardClearJobService::class.java),
            )
                .setMinimumLatency(delayMs)
                .setOverrideDeadline(delayMs + 5_000L)
                .setExtras(extras)
                .build()
            jobScheduler.schedule(job)
        }
    }

    fun copySensitive(
        context: Context,
        label: String,
        value: String,
        clearAfterSeconds: Int = 30,
    ) {
        val effectiveClearSeconds = clampClipboardClearSeconds(clearAfterSeconds)
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val taggedLabel = buildTaggedClipboardLabel(label)
        val clip = ClipData.newPlainText(taggedLabel, value).apply {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                description.extras = PersistableBundle().apply {
                    putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                }
            }
        }
        cm.setPrimaryClip(clip)

        clearRunnable?.let { mainHandler.removeCallbacks(it) }
        val appCtx = context.applicationContext ?: context
        if (effectiveClearSeconds > 0) {
            val delayMs = effectiveClearSeconds * 1000L
            val r = Runnable {
                clearClipboardIfMatching(appCtx, taggedLabel)
            }
            clearRunnable = r
            mainHandler.postDelayed(r, delayMs)
            scheduleBackgroundClear(appCtx, taggedLabel, delayMs)
        } else {
            cancelScheduledBackgroundClear(appCtx)
        }
    }

    fun copyOtpAndNotify(
        context: Context,
        @Suppress("UNUSED_PARAMETER") itemName: String,
        code: String,
        @Suppress("UNUSED_PARAMETER") formatted: String,
        remainingSeconds: Int,
        i18n: AppI18n,
        clearAfterSeconds: Int = 30,
        showNotification: Boolean = true,
    ) {
        val effectiveClearSeconds = clampClipboardClearSeconds(clearAfterSeconds)
        copySensitive(context, OTP_CLIPBOARD_LABEL, code, effectiveClearSeconds)

        if (!showNotification) return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) return
        }

        ensureChannel(context)

        val copyAgainIntent = Intent(context, OtpNotificationActionReceiver::class.java).apply {
            action = OtpNotificationActionReceiver.ACTION_COPY_OTP
            putExtra(OtpNotificationActionReceiver.EXTRA_CODE, code)
            putExtra(OtpNotificationActionReceiver.EXTRA_CLEAR_SECONDS, effectiveClearSeconds)
        }
        val copyPending = PendingIntent.getBroadcast(
            context,
            101,
            copyAgainIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val (title, body) = formatOtpNotificationContent(remainingSeconds, i18n)
        val actionLabel = i18n.l("重新复制", "Copy Again")

        val notif = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_aster_notification)
            .setContentTitle(title)
            .setContentText(body)
            .setVisibility(NotificationCompat.VISIBILITY_SECRET)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_STATUS)
            .setAutoCancel(true)
            .setOnlyAlertOnce(true)
            .setTimeoutAfter((remainingSeconds.coerceAtLeast(10)) * 1000L)
            .addAction(0, actionLabel, copyPending)
            .build()

        NotificationManagerCompat.from(context).notify(OTP_NOTIFICATION_ID, notif)

        cancelNotifRunnable?.let { mainHandler.removeCallbacks(it) }
        val cr = Runnable {
            NotificationManagerCompat.from(context).cancel(OTP_NOTIFICATION_ID)
        }
        cancelNotifRunnable = cr
        mainHandler.postDelayed(cr, (remainingSeconds.coerceAtLeast(10)) * 1000L)
    }
}

class OtpNotificationActionReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action == ACTION_COPY_OTP) {
            val code = intent.getStringExtra(EXTRA_CODE) ?: return
            val rawClearSeconds = intent.getIntExtra(EXTRA_CLEAR_SECONDS, 30)
            val clearSeconds = OtpClipboardNotifier.clampClipboardClearSeconds(rawClearSeconds)
            OtpClipboardNotifier.copySensitive(
                context,
                OtpClipboardNotifier.OTP_CLIPBOARD_LABEL,
                code,
                clearSeconds,
            )
        }
    }

    companion object {
        const val ACTION_COPY_OTP = "dev.asterwarden.android.ACTION_COPY_OTP"
        const val EXTRA_CODE = "extra_otp_code"
        const val EXTRA_CLEAR_SECONDS = "extra_clear_seconds"
    }
}

class ClipboardClearReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        if (intent?.action != ACTION_CLEAR_CLIPBOARD) return
        val taggedLabel = intent.getStringExtra(EXTRA_TAGGED_LABEL) ?: return
        OtpClipboardNotifier.clearClipboardIfMatching(context, taggedLabel)
    }

    companion object {
        const val ACTION_CLEAR_CLIPBOARD = "dev.asterwarden.android.ACTION_CLEAR_CLIPBOARD"
        const val EXTRA_TAGGED_LABEL = "extra_tagged_label"
    }
}

class ClipboardClearJobService : JobService() {
    override fun onStartJob(params: JobParameters?): Boolean {
        val taggedLabel = params?.extras?.getString(ClipboardClearReceiver.EXTRA_TAGGED_LABEL)
        if (!taggedLabel.isNullOrBlank()) {
            OtpClipboardNotifier.clearClipboardIfMatching(applicationContext, taggedLabel)
        }
        return false
    }

    override fun onStopJob(params: JobParameters?): Boolean = false
}
