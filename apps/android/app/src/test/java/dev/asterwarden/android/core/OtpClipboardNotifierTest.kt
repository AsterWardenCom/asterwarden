package dev.asterwarden.android.core

import android.app.Notification
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class OtpClipboardNotifierTest {

    @Test
    fun otpNotificationChannelAndContent_hidePlaintextCodeAndUseSecretVisibility() {
        assertEquals("asterwarden_otp_channel_v2", OtpClipboardNotifier.CHANNEL_ID)
        assertEquals("asterwarden_otp_channel", OtpClipboardNotifier.LEGACY_CHANNEL_ID)
        assertEquals(Notification.VISIBILITY_SECRET, OtpClipboardNotifier.CHANNEL_LOCKSCREEN_VISIBILITY)

        val (enTitle, enBody) = OtpClipboardNotifier.formatOtpNotificationContent(24, AppI18n("en"))
        assertEquals("One-time code copied", enTitle)
        assertEquals("Copied to clipboard · valid 24s", enBody)
        assertFalse(enTitle.contains("123456"))
        assertFalse(enBody.contains("123456"))
        assertFalse(enTitle.contains("Bank"))

        val (zhTitle, zhBody) = OtpClipboardNotifier.formatOtpNotificationContent(18, AppI18n("zh-CN"))
        assertEquals("已自动复制验证码", zhTitle)
        assertTrue(zhBody.contains("18"))
        assertFalse(zhBody.contains("123"))
    }

    @Test
    fun clampClipboardClearSeconds_preservesZeroAndClampsPositiveRange() {
        assertEquals(0, OtpClipboardNotifier.clampClipboardClearSeconds(0))
        assertEquals(0, OtpClipboardNotifier.clampClipboardClearSeconds(-1))
        assertEquals(5, OtpClipboardNotifier.clampClipboardClearSeconds(1))
        assertEquals(5, OtpClipboardNotifier.clampClipboardClearSeconds(5))
        assertEquals(30, OtpClipboardNotifier.clampClipboardClearSeconds(30))
        assertEquals(300, OtpClipboardNotifier.clampClipboardClearSeconds(300))
        assertEquals(300, OtpClipboardNotifier.clampClipboardClearSeconds(999))
    }

    @Test
    fun sanitizeClipboardLabel_stripsCustomFieldNamesAndMatchesExactTag() {
        assertEquals(
            OtpClipboardNotifier.GENERIC_CLIPBOARD_LABEL,
            OtpClipboardNotifier.sanitizeClipboardLabel("My Secret API Key"),
        )
        assertEquals(
            OtpClipboardNotifier.GENERIC_CLIPBOARD_LABEL,
            OtpClipboardNotifier.sanitizeClipboardLabel(null),
        )
        assertEquals(
            OtpClipboardNotifier.OTP_CLIPBOARD_LABEL,
            OtpClipboardNotifier.sanitizeClipboardLabel(OtpClipboardNotifier.OTP_CLIPBOARD_LABEL),
        )

        val tagged = OtpClipboardNotifier.buildTaggedClipboardLabel("Custom Bank PIN", token = 42L)
        assertFalse(tagged.contains("Bank"))
        assertEquals("Aster Warden Secret · AW#42", tagged)
        assertTrue(OtpClipboardNotifier.shouldClearClipboardForLabel(tagged, tagged))
        assertTrue(OtpClipboardNotifier.shouldClearClipboardForLabel(null, tagged))
        assertFalse(OtpClipboardNotifier.shouldClearClipboardForLabel("Other · AW#99", tagged))
    }
}
