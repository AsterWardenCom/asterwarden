package dev.asterwarden.android

import android.app.Application
import dev.asterwarden.android.core.I18nCatalog
import dev.asterwarden.android.core.NativeBridge
import dev.asterwarden.android.core.OtpClipboardNotifier

class AsterWardenApp : Application() {
    override fun onCreate() {
        super.onCreate()
        I18nCatalog.ensureInitialized(this)
        NativeBridge.ensureInitialized(this)
        OtpClipboardNotifier.ensureChannel(this)
    }
}
