package dev.asterwarden.android.core

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import dev.asterwarden.android.R

/**
 * Handles sensitive clipboard copying (Android 13+ EXTRA_IS_SENSITIVE masked preview + auto-clear)
 * AND automatic OTP copy + local notification banner upon Autofill login.
 */
object OtpClipboardNotifier {
    const val CHANNEL_ID = "asterwarden_otp_channel"
    private const val OTP_NOTIFICATION_ID = 4201
    private val mainHandler = Handler(Looper.getMainLooper())
    private var clearRunnable: Runnable? = null
    private var cancelNotifRunnable: Runnable? = null

    fun ensureChannel(context: Context) {
        val mgr = context.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        val channel = NotificationChannel(
            CHANNEL_ID,
            "One-Time Passwords (OTP)",
            NotificationManager.IMPORTANCE_HIGH,
        ).apply {
            description = "Displays copied TOTP verification codes after autofilling a login"
            enableVibration(false)
            setShowBadge(false)
        }
        mgr.createNotificationChannel(channel)
    }

    fun copySensitive(
        context: Context,
        label: String,
        value: String,
        clearAfterSeconds: Int = 30,
    ) {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val taggedLabel = "$label · AW#${System.nanoTime()}"
        val clip = ClipData.newPlainText(taggedLabel, value).apply {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                description.extras = PersistableBundle().apply {
                    putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
                }
            }
        }
        cm.setPrimaryClip(clip)

        clearRunnable?.let { mainHandler.removeCallbacks(it) }
        if (clearAfterSeconds > 0) {
            val r = Runnable {
                try {
                    // Only wipe if the clipboard still holds THIS secret (primaryClipDescription is readable even in background!)
                    val curLabel = cm.primaryClipDescription?.label?.toString()
                    if (curLabel != null && curLabel != taggedLabel) return@Runnable
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        cm.clearPrimaryClip()
                    } else {
                        cm.setPrimaryClip(ClipData.newPlainText("", ""))
                    }
                } catch (_: Exception) {
                }
            }
            clearRunnable = r
            mainHandler.postDelayed(r, clearAfterSeconds * 1000L)
        }
    }

    fun copyOtpAndNotify(
        context: Context,
        itemName: String,
        code: String,
        formatted: String,
        remainingSeconds: Int,
        isEn: Boolean,
        clearAfterSeconds: Int = 30,
        showNotification: Boolean = true,
    ) {
        copySensitive(context, "Aster Warden OTP", code, clearAfterSeconds)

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
        }
        val copyPending = PendingIntent.getBroadcast(
            context,
            101,
            copyAgainIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
        )

        val title = if (isEn) {
            "One-time code copied · $itemName"
        } else {
            "已自动复制验证码 · $itemName"
        }
        val body = if (isEn) {
            "$formatted  (valid ${remainingSeconds}s)"
        } else {
            "$formatted（剩余 ${remainingSeconds} 秒有效）"
        }
        val actionLabel = if (isEn) "Copy Again" else "重新复制"

        val notif = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_aster_notification)
            .setContentTitle(title)
            .setContentText(body)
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
            OtpClipboardNotifier.copySensitive(context, "Aster Warden OTP", code, 30)
        }
    }

    companion object {
        const val ACTION_COPY_OTP = "dev.asterwarden.android.ACTION_COPY_OTP"
        const val EXTRA_CODE = "extra_otp_code"
    }
}
