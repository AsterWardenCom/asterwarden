package dev.asterwarden.android

import dev.asterwarden.android.core.AppI18n
import dev.asterwarden.android.core.TempCacheCleaner
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

class MainActivityHelpersTest {

    @Test
    fun isRepromptRequiredError_detectsFfiRepromptSentinel() {
        assertTrue(isRepromptRequiredError("REPROMPT_REQUIRED: Master password verification required"))
        assertTrue(isRepromptRequiredError("reprompt_required"))
        assertTrue(isRepromptRequiredError("Master password verification required for this operation"))
        assertFalse(isRepromptRequiredError("Network timeout"))
        assertFalse(isRepromptRequiredError(null))
    }

    @Test
    fun appI18n_localizesPinWipedSentinel() {
        val en = AppI18n("en")
        val zh = AppI18n("zh-CN")
        val raw = "PIN_WIPED: 连续 5 次 PIN 验证失败，本地 PIN 已自动清除，请使用主密码解锁"
        val enMsg = en.localizeError(raw)
        val zhMsg = zh.localizeError(raw)
        assertTrue(enMsg.contains("5 failed attempts", ignoreCase = true))
        assertTrue(zhMsg.contains("5 次"))
    }

    @Test
    fun tempCacheCleaner_sweepsSensitiveFilesAndEnforces100MiBLimit() {
        val tempDir = Files.createTempDirectory("aw_cache_test").toFile()
        try {
            val attUp = File(tempDir, "aw_att_up_123").apply { writeText("secret") }
            val attDl = File(tempDir, "aw_att_dl_456").apply { writeText("secret") }
            val sendTmp = File(tempDir, "send_upload_789.tmp").apply { writeText("secret") }
            val exportTmp = File(tempDir, "aw_export_999.json").apply { writeText("secret") }
            val exportsSubdir = File(tempDir, "exports").apply { mkdirs() }
            File(exportsSubdir, "stale.json").writeText("secret")
            val unrelated = File(tempDir, "compose_cache.dat").apply { writeText("keep") }

            val removed = TempCacheCleaner.sweepSensitiveTempFiles(tempDir)
            assertEquals(5, removed)
            assertFalse(attUp.exists())
            assertFalse(attDl.exists())
            assertFalse(sendTmp.exists())
            assertFalse(exportTmp.exists())
            assertFalse(exportsSubdir.exists())
            assertTrue(unrelated.exists())
        } finally {
            tempDir.deleteRecursively()
        }

        val max = TempCacheCleaner.MAX_ATTACHMENT_OR_SEND_BYTES
        assertTrue(TempCacheCleaner.isWithinSizeLimit(null, max))
        assertTrue(TempCacheCleaner.isWithinSizeLimit(-1L, max))
        assertTrue(TempCacheCleaner.isWithinSizeLimit(max, max))
        assertFalse(TempCacheCleaner.isWithinSizeLimit(max + 1L, max))
    }
}
