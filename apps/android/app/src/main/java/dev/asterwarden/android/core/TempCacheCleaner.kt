package dev.asterwarden.android.core

import android.content.ContentResolver
import android.net.Uri
import android.provider.OpenableColumns
import java.io.File

internal object TempCacheCleaner {
    const val MAX_ATTACHMENT_OR_SEND_BYTES = 100L * 1024L * 1024L // 100 MiB

    private val SENSITIVE_PREFIXES = listOf(
        "aw_att_up_",
        "aw_att_dl_",
        "send_upload_",
        "aw_export_",
    )

    private val SENSITIVE_SUBDIRS = listOf(
        "attachments",
        "exports",
        "sends",
    )

    fun sweepSensitiveTempFiles(cacheDir: File?): Int {
        if (cacheDir == null || !cacheDir.isDirectory) return 0
        var removed = 0
        cacheDir.listFiles()?.forEach { child ->
            if (child.isFile && SENSITIVE_PREFIXES.any { child.name.startsWith(it) }) {
                if (child.delete()) removed++
            } else if (child.isDirectory && child.name in SENSITIVE_SUBDIRS) {
                if (child.deleteRecursively()) removed++
            }
        }
        return removed
    }

    fun isWithinSizeLimit(reportedSize: Long?, maxBytes: Long = MAX_ATTACHMENT_OR_SEND_BYTES): Boolean {
        if (reportedSize == null || reportedSize < 0L) return true
        return reportedSize <= maxBytes
    }

    fun queryContentSizeBytes(contentResolver: ContentResolver, uri: Uri): Long? {
        val columnSize = runCatching {
            contentResolver.query(uri, arrayOf(OpenableColumns.SIZE), null, null, null)?.use { c ->
                if (c.moveToFirst()) {
                    val idx = c.getColumnIndex(OpenableColumns.SIZE)
                    if (idx >= 0 && !c.isNull(idx)) c.getLong(idx) else null
                } else {
                    null
                }
            }
        }.getOrNull()?.takeIf { it >= 0L }
        if (columnSize != null) return columnSize

        return runCatching {
            contentResolver.openAssetFileDescriptor(uri, "r")?.use { afd ->
                afd.length.takeIf { it >= 0L }
            }
        }.getOrNull()
    }
}
