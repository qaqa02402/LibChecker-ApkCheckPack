package com.absinthe.libchecker.utils.apkcheckpack

import android.content.Context
import android.os.SystemClock
import com.absinthe.libchecker.R
import com.absinthe.libchecker.features.statistics.bean.LibStringItem
import com.absinthe.libchecker.features.statistics.bean.LibStringItemChip
import com.absinthe.libchecker.utils.fromJson
import com.squareup.moshi.JsonClass
import java.io.File
import java.util.Locale
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext
import timber.log.Timber

private const val PACK_RULES_ASSET = "apk_check_pack/apkpackdata.json"
private const val SDK_RULES_ASSET = "apk_check_pack/sdkdata.json"
private const val DEFAULT_MAX_ENTRY_BYTES = 500L * 1024L * 1024L
private const val MAX_PARALLEL_SCANS = 4

class ApkCheckPackScanner(private val context: Context) {

  suspend fun scan(
    apkFile: File,
    scanHardcoded: Boolean = false
  ): List<LibStringItemChip> = scan(listOf(apkFile), scanHardcoded)

  suspend fun scan(apkFiles: List<File>, scanHardcoded: Boolean = false): List<LibStringItemChip> = withContext(Dispatchers.IO) {
    val scanStart = SystemClock.elapsedRealtime()
    val files = apkFiles.distinctBy { it.absolutePath }.filter { it.isFile }
    if (files.isEmpty()) {
      Timber.i("ApkCheckPack scan skipped: no readable APK files")
      return@withContext emptyList()
    }
    Timber.i(
      "ApkCheckPack scan start: files=%d, totalSize=%s, hardcoded=%s",
      files.size,
      files.sumOf { it.length() }.toReadableSize(),
      scanHardcoded
    )
    val rulesStart = SystemClock.elapsedRealtime()
    val rules = RuleAssets.load(context)
    Timber.i("ApkCheckPack rules ready: elapsed=%dms", SystemClock.elapsedRealtime() - rulesStart)
    val semaphore = Semaphore(MAX_PARALLEL_SCANS)
    val items = coroutineScope {
      files.map { apkFile ->
        async {
          semaphore.withPermit {
            runCatching {
              scanFile(apkFile, rules.packRulesJson, rules.sdkRulesJson, scanHardcoded)
            }.onFailure {
              Timber.e(it, "Failed to scan APK security signals: %s", apkFile.absolutePath)
            }.getOrDefault(emptyList())
          }
        }
      }.awaitAll().flatten()
    }
    Timber.i(
      "ApkCheckPack scan complete: files=%d, items=%d, elapsed=%dms",
      files.size,
      items.size,
      SystemClock.elapsedRealtime() - scanStart
    )
    items
  }

  private fun scanFile(
    apkFile: File,
    packRulesJson: String,
    sdkRulesJson: String,
    scanHardcoded: Boolean
  ): List<LibStringItemChip> {
    val start = SystemClock.elapsedRealtime()
    Timber.i("ApkCheckPack file start: name=%s, size=%s", apkFile.name, apkFile.length().toReadableSize())
    val resultJson = ApkCheckPackNative.scan(
      apkPath = apkFile.absolutePath,
      packRulesJson = packRulesJson,
      sdkRulesJson = sdkRulesJson,
      maxEntryBytes = DEFAULT_MAX_ENTRY_BYTES,
      scanHardcoded = scanHardcoded
    )
    val items = resultJson.fromJson<ApkCheckPackResult>()
      ?.items
      ?.map { it.toChip(context, apkFile.name) }
      ?: emptyList()
    Timber.i(
      "ApkCheckPack file complete: name=%s, items=%d, elapsed=%dms",
      apkFile.name,
      items.size,
      SystemClock.elapsedRealtime() - start
    )
    return items
  }

  private object RuleAssets {
    @Volatile
    private var cache: Rules? = null

    fun load(context: Context): Rules {
      cache?.let {
        Timber.i("ApkCheckPack rules cache hit")
        return it
      }
      return synchronized(this) {
        cache?.let {
          Timber.i("ApkCheckPack rules cache hit")
          return@synchronized it
        }
        val start = SystemClock.elapsedRealtime()
        cache ?: Rules(
          packRulesJson = context.readAsset(PACK_RULES_ASSET),
          sdkRulesJson = context.readAsset(SDK_RULES_ASSET)
        ).also {
          cache = it
          Timber.i("ApkCheckPack rules loaded from assets: elapsed=%dms", SystemClock.elapsedRealtime() - start)
        }
      }
    }
  }

  private data class Rules(
    val packRulesJson: String,
    val sdkRulesJson: String
  )

  private companion object {
    fun Context.readAsset(name: String): String {
      return assets.open(name).bufferedReader().use { it.readText() }
    }

    fun Long.toReadableSize(): String {
      val mb = this / 1024.0 / 1024.0
      return String.format(Locale.US, "%.2fMB", mb)
    }
  }
}

@JsonClass(generateAdapter = true)
data class ApkCheckPackResult(
  val items: List<ApkCheckPackMatch> = emptyList()
)

@JsonClass(generateAdapter = true)
data class ApkCheckPackMatch(
  val category: String,
  val name: String,
  val matchType: String,
  val path: String,
  val detail: String
) {
  fun toChip(context: Context, containerName: String): LibStringItemChip {
    val categoryText = when (category) {
      "PACK" -> context.getString(R.string.apk_check_pack_category_pack)
      "SDK" -> context.getString(R.string.apk_check_pack_category_sdk)
      "ROOT" -> context.getString(R.string.apk_check_pack_category_root)
      "EMU" -> context.getString(R.string.apk_check_pack_category_emulator)
      "DEBUG" -> context.getString(R.string.apk_check_pack_category_debug)
      "PROXY" -> context.getString(R.string.apk_check_pack_category_proxy)
      "HARDCODE" -> context.getString(R.string.apk_check_pack_category_hardcode)
      "CERT" -> context.getString(R.string.apk_check_pack_category_cert)
      "EMBEDDED_APK" -> context.getString(R.string.apk_check_pack_category_embedded_apk)
      else -> category
    }
    val title = buildString {
      append(categoryText)
      append(": ")
      append(name)
      if (matchType.isNotBlank()) {
        append(" (")
        append(matchType)
        append(")")
      }
      if (path.isNotBlank()) {
        append(" - ")
        append(containerName)
        append(":")
        append(path)
      }
    }
    val source = buildString {
      append(containerName)
      if (path.isNotBlank()) {
        append(":")
        append(path)
      }
      if (detail.isNotBlank()) {
        if (isNotEmpty()) append(" -> ")
        append(detail)
      }
    }.ifBlank { null }
    return LibStringItemChip(
      item = LibStringItem(
        name = title,
        source = source
      ),
      rule = null
    )
  }
}
