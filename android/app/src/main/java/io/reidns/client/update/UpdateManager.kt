package io.reidns.client.update

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import io.reidns.client.BuildConfig
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest

data class ReleaseUpdateInfo(
    val tagName: String,
    val versionName: String,
    val buildNumber: Int,
    val title: String,
    val notes: String,
    val apkName: String,
    val apkUrl: String,
    val apkSizeBytes: Long,
    val expectedSha256: String?,
    val releaseUrl: String
)

data class UpdateUiState(
    val checking: Boolean = false,
    val available: ReleaseUpdateInfo? = null,
    val upToDate: Boolean = false,
    val downloading: Boolean = false,
    val verifying: Boolean = false,
    val downloadedBytes: Long = 0L,
    val totalBytes: Long = 0L,
    val readyApkPath: String? = null,
    val error: String? = null,
    val dismissedTag: String = ""
) {
    val progress: Float
        get() = if (totalBytes > 0L) {
            (downloadedBytes.toFloat() / totalBytes.toFloat()).coerceIn(0f, 1f)
        } else 0f
}

enum class InstallLaunchOutcome {
    LAUNCHED,
    NEEDS_PERMISSION,
    FAILED
}

object UpdateManager {
    private const val LATEST_RELEASE_API =
        "https://api.github.com/repos/AlfredRttz/ReiDns/releases/latest"
    const val REPO_URL = "https://github.com/AlfredRttz/ReiDns"
    const val RELEASES_URL = "https://github.com/AlfredRttz/ReiDns/releases"

    private val BUILD_TAG_RE = Regex("""b(\d+)""", RegexOption.IGNORE_CASE)
    private val SEMVER_RE = Regex("""(\d+)\.(\d+)\.(\d+)""")

    fun checkLatestRelease(
        currentVersionCode: Int = BuildConfig.VERSION_CODE,
        currentVersionName: String = BuildConfig.VERSION_NAME
    ): Result<ReleaseUpdateInfo?> = runCatching {
        val conn = openConn(LATEST_RELEASE_API, timeoutMs = 10_000)
        val code = conn.responseCode
        if (code !in 200..299) {
            throw IllegalStateException("GitHub API returned HTTP $code")
        }
        val body = conn.inputStream.bufferedReader().use { it.readText() }
        val json = JSONObject(body)
        if (json.optBoolean("draft", false)) return@runCatching null

        val tag = json.optString("tag_name", "").trim()
        val title = json.optString("name", tag).trim()
        val notes = json.optString("body", "").trim()
        val releaseUrl = json.optString("html_url", RELEASES_URL).trim()
        if (tag.isEmpty()) return@runCatching null

        val remoteBuild = BUILD_TAG_RE.find(tag)?.groupValues?.getOrNull(1)?.toIntOrNull() ?: 0
        val remoteSemver = SEMVER_RE.find(title)?.value
            ?: SEMVER_RE.find(tag)?.value
            ?: SEMVER_RE.find(notes)?.value
            ?: tag

        val isNewer = when {
            remoteBuild > 0 && currentVersionCode > 1 ->
                remoteBuild > currentVersionCode || compareSemver(remoteSemver, currentVersionName) > 0
            else ->
                compareSemver(remoteSemver, currentVersionName) > 0 || remoteBuild > currentVersionCode
        }
        if (!isNewer) return@runCatching null

        val assetsArr = json.optJSONArray("assets") ?: return@runCatching null
        data class Asset(val name: String, val url: String, val size: Long)
        val assets = buildList {
            for (i in 0 until assetsArr.length()) {
                val a = assetsArr.optJSONObject(i) ?: continue
                val name = a.optString("name", "")
                val url = a.optString("browser_download_url", "")
                val size = a.optLong("size", 0L)
                if (name.isNotBlank() && url.isNotBlank()) {
                    add(Asset(name, url, size))
                }
            }
        }

        val abis = Build.SUPPORTED_ABIS.map { it.lowercase() }
        val preferredNames = buildList {
            if ("arm64-v8a" in abis) add("ReiDns-arm64-v8a.apk")
            if ("armeabi-v7a" in abis) add("ReiDns-armeabi-v7a.apk")
            add("ReiDns-universal.apk")
        }
        val chosen = preferredNames.firstNotNullOfOrNull { target ->
            assets.firstOrNull { it.name.equals(target, ignoreCase = true) }
        } ?: assets.firstOrNull { it.name.endsWith(".apk", ignoreCase = true) }
            ?: return@runCatching null

        // Fetch SHA256SUMS.txt if published alongside the APK to verify integrity end-to-end.
        val sumsAsset = assets.firstOrNull { it.name.equals("SHA256SUMS.txt", ignoreCase = true) }
        val expectedSha = sumsAsset?.let { fetchExpectedSha256(it.url, chosen.name) }

        ReleaseUpdateInfo(
            tagName = tag,
            versionName = remoteSemver,
            buildNumber = remoteBuild,
            title = title,
            notes = notes,
            apkName = chosen.name,
            apkUrl = chosen.url,
            apkSizeBytes = chosen.size,
            expectedSha256 = expectedSha,
            releaseUrl = releaseUrl
        )
    }

    fun downloadAndVerifyApk(
        context: Context,
        info: ReleaseUpdateInfo,
        onProgress: (downloaded: Long, total: Long) -> Unit,
        onVerifying: () -> Unit
    ): Result<File> = runCatching {
        val dir = File(context.cacheDir, "updates").apply { mkdirs() }
        dir.listFiles()?.forEach { old ->
            if (old.name != info.apkName) old.delete()
        }
        val finalFile = File(dir, info.apkName)
        val partFile = File(dir, "${info.apkName}.part")
        if (partFile.exists()) partFile.delete()

        val conn = openConn(info.apkUrl, timeoutMs = 20_000, accept = "application/octet-stream")
        val code = conn.responseCode
        if (code !in 200..299) {
            throw IllegalStateException("Download failed (HTTP $code)")
        }
        val contentLen = conn.contentLengthLong.takeIf { it > 0L } ?: info.apkSizeBytes
        val md = MessageDigest.getInstance("SHA-256")
        var downloaded = 0L
        var lastEmit = 0L

        conn.inputStream.use { input ->
            FileOutputStream(partFile).use { out ->
                val buf = ByteArray(32 * 1024)
                while (true) {
                    val n = input.read(buf)
                    if (n <= 0) break
                    out.write(buf, 0, n)
                    md.update(buf, 0, n)
                    downloaded += n
                    val now = System.currentTimeMillis()
                    if (now - lastEmit >= 120L || (contentLen > 0L && downloaded >= contentLen)) {
                        lastEmit = now
                        onProgress(downloaded, contentLen)
                    }
                }
                out.fd.sync()
            }
        }
        onProgress(downloaded, contentLen.coerceAtLeast(downloaded))
        onVerifying()

        val actualSha = md.digest().joinToString("") { String.format("%02x", it) }
        if (!info.expectedSha256.isNullOrBlank() &&
            !actualSha.equals(info.expectedSha256, ignoreCase = true)
        ) {
            partFile.delete()
            throw SecurityException("APK SHA-256 verification failed")
        }
        if (finalFile.exists()) finalFile.delete()
        if (!partFile.renameTo(finalFile)) {
            partFile.copyTo(finalFile, overwrite = true)
            partFile.delete()
        }
        finalFile
    }

    fun launchApkInstaller(context: Context, apkFile: File): InstallLaunchOutcome {
        if (!apkFile.exists()) return InstallLaunchOutcome.FAILED
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
            !context.packageManager.canRequestPackageInstalls()
        ) {
            runCatching {
                val permIntent = Intent(
                    Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
                    Uri.parse("package:${context.packageName}")
                ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                context.startActivity(permIntent)
            }
            return InstallLaunchOutcome.NEEDS_PERMISSION
        }
        return runCatching {
            val contentUri = FileProvider.getUriForFile(
                context,
                "${context.packageName}.fileprovider",
                apkFile
            )
            val installIntent = Intent(Intent.ACTION_VIEW).apply {
                setDataAndType(contentUri, "application/vnd.android.package-archive")
                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            }
            context.startActivity(installIntent)
            InstallLaunchOutcome.LAUNCHED
        }.getOrDefault(InstallLaunchOutcome.FAILED)
    }

    private fun fetchExpectedSha256(sumsUrl: String, targetName: String): String? = runCatching {
        val conn = openConn(sumsUrl, timeoutMs = 8_000, accept = "text/plain")
        if (conn.responseCode !in 200..299) return@runCatching null
        val text = conn.inputStream.bufferedReader().use { it.readText() }
        for (line in text.lineSequence()) {
            val parts = line.trim().split(Regex("\\s+"))
            if (parts.size >= 2) {
                val hash = parts[0].trim()
                val file = parts[1].trim().removePrefix("*")
                if (file.equals(targetName, ignoreCase = true) && hash.length == 64) {
                    return@runCatching hash.lowercase()
                }
            }
        }
        null
    }.getOrNull()

    private fun openConn(
        urlStr: String,
        timeoutMs: Int,
        accept: String = "application/vnd.github+json"
    ): HttpURLConnection {
        var current = urlStr
        var redirects = 0
        while (redirects < 5) {
            val conn = (URL(current).openConnection() as HttpURLConnection).apply {
                connectTimeout = timeoutMs
                readTimeout = timeoutMs
                instanceFollowRedirects = true
                requestMethod = "GET"
                setRequestProperty("Accept", accept)
                setRequestProperty("User-Agent", "ReiDns-Android/${BuildConfig.VERSION_NAME}")
            }
            val code = conn.responseCode
            if (code in 301..303 || code == 307 || code == 308) {
                val loc = conn.getHeaderField("Location") ?: return conn
                conn.disconnect()
                current = loc
                redirects++
            } else {
                return conn
            }
        }
        throw IllegalStateException("Too many redirects")
    }

    private fun compareSemver(a: String, b: String): Int {
        val pa = SEMVER_RE.find(a)?.groupValues?.drop(1)?.map { it.toIntOrNull() ?: 0 } ?: return 0
        val pb = SEMVER_RE.find(b)?.groupValues?.drop(1)?.map { it.toIntOrNull() ?: 0 } ?: return 0
        for (i in 0 until 3) {
            val d = pa[i].compareTo(pb[i])
            if (d != 0) return d
        }
        return 0
    }
}
