package dev.asterwarden.android

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class ProguardManifestTest {

    private fun resolveAndroidAppDir(): File {
        val cwd = File(System.getProperty("user.dir") ?: ".")
        val candidates = listOf(
            cwd,
            File(cwd, "app"),
            File(cwd, "apps/android/app"),
        )
        return candidates.firstOrNull { File(it, "build.gradle.kts").isFile }
            ?: error("Could not locate apps/android/app from ${cwd.absolutePath}")
    }

    @Test
    fun releaseBuildEnablesR8MinificationAndProguardRulesKeepJniAndSerialization() {
        val appDir = resolveAndroidAppDir()
        val gradle = File(appDir, "build.gradle.kts").readText()
        assertTrue(gradle.contains("isMinifyEnabled = true"))
        assertTrue(gradle.contains("isShrinkResources = true"))

        val proguardFile = File(appDir, "proguard-rules.pro")
        assertTrue("proguard-rules.pro must exist", proguardFile.isFile)
        val rules = proguardFile.readText()
        assertTrue(rules.contains("dev.asterwarden.android.core.NativeBridge"))
        assertTrue(rules.contains("native <methods>;"))
        assertTrue(rules.contains("dev.asterwarden.android.core.**\$\$serializer"))
        assertTrue(rules.contains("-assumenosideeffects class android.util.Log"))
    }

    @Test
    fun sensitiveActivitiesSetFlagSecureAndMainActivityOmitsDeepLinkLog() {
        val appDir = resolveAndroidAppDir()
        val srcRoot = File(appDir, "src/main/java/dev/asterwarden/android")
        val mainActivity = File(srcRoot, "MainActivity.kt").readText()
        val autofillActivity = File(srcRoot, "service/AsterAutofillAuthActivity.kt").readText()
        val credActivity = File(srcRoot, "service/AsterCredentialProviderActivity.kt").readText()

        assertTrue(mainActivity.contains("WindowManager.LayoutParams.FLAG_SECURE"))
        assertTrue(autofillActivity.contains("WindowManager.LayoutParams.FLAG_SECURE"))
        assertTrue(credActivity.contains("WindowManager.LayoutParams.FLAG_SECURE"))
        assertFalse(mainActivity.contains("DeepLink received"))

        val repoRoot = appDir.parentFile?.parentFile?.parentFile
        val ffiScript = File(repoRoot, "scripts/build-android-ffi.sh").readText()
        assertTrue(ffiScript.contains("llvm-strip"))
        assertTrue(ffiScript.contains("--strip-unneeded"))
    }

    @Test
    fun manifestHardeningNetworkSecurityConfigAndInfoCleanupsAreApplied() {
        val appDir = resolveAndroidAppDir()
        val manifest = File(appDir, "src/main/AndroidManifest.xml").readText()
        assertTrue(manifest.contains("""android:networkSecurityConfig="@xml/network_security_config""""))
        assertTrue(manifest.contains("""android:taskAffinity="""""))
        assertTrue(manifest.contains("""android:allowTaskReparenting="false""""))
        assertTrue(manifest.contains("""android:name=".core.ClipboardClearReceiver""""))
        assertTrue(manifest.contains("""android:name=".core.ClipboardClearJobService""""))

        val nsc = File(appDir, "src/main/res/xml/network_security_config.xml").readText()
        assertTrue(nsc.contains("""cleartextTrafficPermitted="false""""))

        val filePaths = File(appDir, "src/main/res/xml/file_paths.xml").readText()
        assertFalse(filePaths.contains("path=\"exports/\""))

        val gradleProps = File(appDir.parentFile, "gradle.properties").readText()
        assertTrue(gradleProps.contains("compileSdk = 36"))
        assertTrue(gradleProps.contains("1.5.0-rc01"))

        val toolsScreens = File(appDir, "src/main/java/dev/asterwarden/android/ui/ToolsScreens.kt").readText()
        assertFalse(toolsScreens.contains("isV2: Boolean"))

        val mainActivity = File(appDir, "src/main/java/dev/asterwarden/android/MainActivity.kt").readText()
        assertTrue(mainActivity.contains("OtpClipboardNotifier.GENERIC_CLIPBOARD_LABEL"))
    }
}
