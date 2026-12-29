package dev.asterwarden.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AsterWardenAppLifecycleTest {

    @Test
    fun exemptActivities_doNotTriggerOrResetMainAutoLockLifecycle() {
        val tracker = AppLockLifecycleTracker()

        assertEquals(
            AppLifecycleTransition.FOREGROUNDED,
            tracker.onActivityStarted("dev.asterwarden.android.MainActivity"),
        )
        // Autofill / CredMan overlay starts and stops without triggering background/foreground transitions
        assertEquals(
            AppLifecycleTransition.NONE,
            tracker.onActivityStarted("dev.asterwarden.android.service.AsterAutofillAuthActivity"),
        )
        assertEquals(
            AppLifecycleTransition.NONE,
            tracker.onActivityStopped("dev.asterwarden.android.service.AsterAutofillAuthActivity", false),
        )
        assertEquals(
            AppLifecycleTransition.NONE,
            tracker.onActivityStarted("dev.asterwarden.android.service.AsterCredentialProviderActivity"),
        )
        assertEquals(
            AppLifecycleTransition.NONE,
            tracker.onActivityStopped("dev.asterwarden.android.service.AsterCredentialProviderActivity", false),
        )

        // MainActivity stopping still triggers BACKGROUNDED because its start count remained 1
        assertEquals(
            AppLifecycleTransition.BACKGROUNDED,
            tracker.onActivityStopped("dev.asterwarden.android.MainActivity", false),
        )
    }

    @Test
    fun transientExternalFlow_exemptsSafPickerFromAutoLockAndScreenOffClearsSuppression() {
        val tracker = AppLockLifecycleTracker()

        assertEquals(
            AppLifecycleTransition.FOREGROUNDED,
            tracker.onActivityStarted("dev.asterwarden.android.MainActivity"),
        )
        tracker.setTransientExternalFlowActive(true)
        assertEquals(
            AppLifecycleTransition.NONE,
            tracker.onActivityStopped("dev.asterwarden.android.MainActivity", false),
        )
        // Returning from SAF picker restores MainActivity without resetting auto-lock
        assertEquals(
            AppLifecycleTransition.NONE,
            tracker.onActivityStarted("dev.asterwarden.android.MainActivity"),
        )
        assertFalse(tracker.isTransientExternalFlowActive())

        // Screen-off always clears external flow suppression
        tracker.setTransientExternalFlowActive(true)
        assertTrue(tracker.isTransientExternalFlowActive())
        tracker.onScreenOff()
        assertFalse(tracker.isTransientExternalFlowActive())

        // Subsequent normal stop fires BACKGROUNDED
        assertEquals(
            AppLifecycleTransition.BACKGROUNDED,
            tracker.onActivityStopped("dev.asterwarden.android.MainActivity", false),
        )
    }
}
