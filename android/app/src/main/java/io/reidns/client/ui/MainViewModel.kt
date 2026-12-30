package io.reidns.client.ui

import android.app.Application
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import io.reidns.client.BuildConfig
import io.reidns.client.ReiDnsApp
import io.reidns.client.model.ALL_CARRIERS
import io.reidns.client.model.AppEntry
import io.reidns.client.model.AppSettings
import io.reidns.client.model.CarrierProbe
import io.reidns.client.model.DEFAULT_PUBLIC_RESOLVERS
import io.reidns.client.model.LogItem
import io.reidns.client.model.ProbeProgress
import io.reidns.client.model.ProbeResult
import io.reidns.client.model.ResolverPoolEntry
import io.reidns.client.model.SelfTestReport
import io.reidns.client.model.ServerProfile
import io.reidns.client.model.SubscriptionItem
import io.reidns.client.model.Telemetry
import io.reidns.client.nativebridge.ReiDnsNative
import io.reidns.client.service.ReiDnsService
import io.reidns.client.update.InstallLaunchOutcome
import io.reidns.client.update.UpdateManager
import io.reidns.client.update.UpdateUiState
import io.reidns.client.util.QrUtils
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.UUID

class MainViewModel(application: Application) : AndroidViewModel(application) {
    private val repo = (application as ReiDnsApp).repo

    private val _profiles = MutableStateFlow(repo.loadProfiles())
    val profiles: StateFlow<List<ServerProfile>> = _profiles.asStateFlow()

    private val _subscriptions = MutableStateFlow(repo.loadSubscriptions())
    val subscriptions: StateFlow<List<SubscriptionItem>> = _subscriptions.asStateFlow()

    private val _refreshingSubIds = MutableStateFlow<Set<String>>(emptySet())
    val refreshingSubIds: StateFlow<Set<String>> = _refreshingSubIds.asStateFlow()

    private val _activeProfileId = MutableStateFlow(
        repo.loadActiveProfileId() ?: _profiles.value.firstOrNull()?.id
    )
    val activeProfileId: StateFlow<String?> = _activeProfileId.asStateFlow()

    private val _activeResolvers = MutableStateFlow(repo.loadActiveResolvers())
    val activeResolvers: StateFlow<List<String>> = _activeResolvers.asStateFlow()

    private val _candidateResolvers = MutableStateFlow(repo.loadCandidateResolvers())
    val candidateResolvers: StateFlow<List<String>> = _candidateResolvers.asStateFlow()

    private val _candidateSourceName = MutableStateFlow(repo.loadCandidateSourceName())
    val candidateSourceName: StateFlow<String> = _candidateSourceName.asStateFlow()

    private val _probeProgress = MutableStateFlow(ProbeProgress())
    val probeProgress: StateFlow<ProbeProgress> = _probeProgress.asStateFlow()

    private val _settings = MutableStateFlow(repo.loadSettings())
    val settings: StateFlow<AppSettings> = _settings.asStateFlow()

    private val _telemetry = MutableStateFlow(Telemetry())
    val telemetry: StateFlow<Telemetry> = _telemetry.asStateFlow()

    private val _rxHistory = MutableStateFlow(List(32) { 0L })
    val rxHistory: StateFlow<List<Long>> = _rxHistory.asStateFlow()

    private val _txHistory = MutableStateFlow(List(32) { 0L })
    val txHistory: StateFlow<List<Long>> = _txHistory.asStateFlow()

    private val _logs = MutableStateFlow<List<LogItem>>(emptyList())
    val logs: StateFlow<List<LogItem>> = _logs.asStateFlow()

    private val _probeResults = MutableStateFlow<List<ProbeResult>>(emptyList())
    val probeResults: StateFlow<List<ProbeResult>> = _probeResults.asStateFlow()

    private val _probing = MutableStateFlow(false)
    val probing: StateFlow<Boolean> = _probing.asStateFlow()

    private val _probeError = MutableStateFlow<String?>(null)
    val probeError: StateFlow<String?> = _probeError.asStateFlow()

    private val _selectedProbeCarriers = MutableStateFlow(setOf("txt", "null", "svcb", "https", "aaaa", "a", "cname"))
    val selectedProbeCarriers: StateFlow<Set<String>> = _selectedProbeCarriers.asStateFlow()

    private val _installedApps = MutableStateFlow<List<AppEntry>>(emptyList())
    val installedApps: StateFlow<List<AppEntry>> = _installedApps.asStateFlow()

    private val _selfTest = MutableStateFlow<SelfTestReport?>(null)
    val selfTest: StateFlow<SelfTestReport?> = _selfTest.asStateFlow()

    private val _testingHealth = MutableStateFlow(false)
    val testingHealth: StateFlow<Boolean> = _testingHealth.asStateFlow()

    private val _updateState = MutableStateFlow(UpdateUiState())
    val updateState: StateFlow<UpdateUiState> = _updateState.asStateFlow()

    private val _nativeVersion = MutableStateFlow(
        if (ReiDnsNative.loaded) runCatching { ReiDnsNative.nativeVersion() }.getOrDefault("0.1.0")
        else "unavailable"
    )
    val nativeVersion: StateFlow<String> = _nativeVersion.asStateFlow()

    val certSha256: String = computeCertSha256(application)

    private var lastLogId = 0L
    private var lastSavedGood = ""
    private var probeJob: Job? = null
    private var updateJob: Job? = null

    init {
        viewModelScope.launch(Dispatchers.IO) {
            while (isActive) {
                if (ReiDnsNative.loaded) {
                    val statusRaw = ReiDnsNative.nativeGetStatusJson()
                    val t = parseTelemetry(statusRaw)
                    _telemetry.value = t
                    if (t.isConnected && t.activeResolver.isNotBlank() && t.activeResolver != lastSavedGood) {
                        lastSavedGood = t.activeResolver
                        val merged = (listOf(t.activeResolver.removeSuffix(":53")) + repo.loadLastGoodResolvers()).distinct()
                        repo.saveLastGoodResolvers(merged)
                    }
                    _rxHistory.value = (_rxHistory.value.drop(1) + t.rxBps)
                    _txHistory.value = (_txHistory.value.drop(1) + t.txBps)

                    val logsRaw = ReiDnsNative.nativeGetLogsJson(lastLogId)
                    val newItems = parseLogs(logsRaw)
                    if (newItems.isNotEmpty()) {
                        lastLogId = newItems.last().id
                        _logs.value = (_logs.value + newItems).takeLast(400)
                    }
                }
                delay(700L)
            }
        }
        // Quietly check GitHub releases on launch (at most once every 6 hours) if enabled.
        if (_settings.value.autoCheckUpdates) {
            val elapsed = System.currentTimeMillis() - repo.loadLastUpdateCheckMs()
            if (elapsed >= 6L * 3600L * 1000L) {
                checkForUpdates(manual = false)
            }
        }
    }

    fun checkForUpdates(manual: Boolean = true) {
        if (_updateState.value.checking || _updateState.value.downloading) return
        _updateState.value = _updateState.value.copy(
            checking = true,
            error = if (manual) null else _updateState.value.error,
            upToDate = false
        )
        viewModelScope.launch(Dispatchers.IO) {
            val res = UpdateManager.checkLatestRelease(
                currentVersionCode = BuildConfig.VERSION_CODE,
                currentVersionName = BuildConfig.VERSION_NAME
            )
            repo.saveLastUpdateCheckMs(System.currentTimeMillis())
            res.onSuccess { info ->
                _updateState.value = _updateState.value.copy(
                    checking = false,
                    available = info,
                    upToDate = manual && info == null,
                    error = null,
                    dismissedTag = if (manual) "" else _updateState.value.dismissedTag
                )
            }.onFailure { err ->
                _updateState.value = _updateState.value.copy(
                    checking = false,
                    upToDate = false,
                    error = if (manual) (err.message ?: "Update check failed") else null
                )
            }
        }
    }

    fun dismissUpdateBanner() {
        val tag = _updateState.value.available?.tagName ?: return
        _updateState.value = _updateState.value.copy(dismissedTag = tag)
    }

    fun downloadAndInstallUpdate(
        context: Context,
        onOutcome: (InstallLaunchOutcome, String?) -> Unit
    ) {
        val info = _updateState.value.available ?: return
        val existingPath = _updateState.value.readyApkPath
        if (!existingPath.isNullOrBlank() && File(existingPath).exists()) {
            val out = UpdateManager.launchApkInstaller(context, File(existingPath))
            onOutcome(out, null)
            return
        }
        if (_updateState.value.downloading) return
        updateJob?.cancel()
        _updateState.value = _updateState.value.copy(
            downloading = true,
            verifying = false,
            downloadedBytes = 0L,
            totalBytes = info.apkSizeBytes,
            error = null
        )
        updateJob = viewModelScope.launch(Dispatchers.IO) {
            val res = UpdateManager.downloadAndVerifyApk(
                context = context.applicationContext,
                info = info,
                onProgress = { dl, tot ->
                    _updateState.value = _updateState.value.copy(
                        downloadedBytes = dl,
                        totalBytes = tot
                    )
                },
                onVerifying = {
                    _updateState.value = _updateState.value.copy(verifying = true)
                }
            )
            withContext(Dispatchers.Main) {
                res.onSuccess { file ->
                    _updateState.value = _updateState.value.copy(
                        downloading = false,
                        verifying = false,
                        readyApkPath = file.absolutePath,
                        error = null
                    )
                    val out = UpdateManager.launchApkInstaller(context, file)
                    onOutcome(out, null)
                }.onFailure { err ->
                    _updateState.value = _updateState.value.copy(
                        downloading = false,
                        verifying = false,
                        error = err.message ?: "Download failed"
                    )
                    onOutcome(InstallLaunchOutcome.FAILED, err.message)
                }
            }
        }
    }

    fun activeProfile(): ServerProfile? {
        val id = _activeProfileId.value
        return _profiles.value.firstOrNull { it.id == id } ?: _profiles.value.firstOrNull()
    }

    fun selectProfile(id: String) {
        _activeProfileId.value = id
        repo.saveActiveProfileId(id)
    }

    fun importUri(
        rawUri: String,
        nameHint: String? = null,
        subscriptionId: String? = null
    ): Result<ServerProfile> {
        val trimmed = rawUri.trim()
        val parsed = if (ReiDnsNative.loaded) {
            parseUriNative(trimmed)
        } else {
            parseUriFallback(trimmed)
        } ?: return Result.failure(IllegalArgumentException("Invalid reidns:// URI"))

        if (!parsed.optBoolean("valid", false)) {
            return Result.failure(
                IllegalArgumentException(parsed.optString("error", "Invalid reidns:// URI"))
            )
        }
        val domArr = parsed.optJSONArray("domains") ?: JSONArray()
        val domains = List(domArr.length()) { domArr.optString(it) }.filter { it.isNotBlank() }
        val pskB64 = parsed.optString("psk_b64", "")
        val hasPsk = parsed.optBoolean("has_psk", pskB64.isNotBlank())
        val profile = ServerProfile(
            id = UUID.randomUUID().toString(),
            name = nameHint?.takeIf { it.isNotBlank() } ?: domains.firstOrNull() ?: "ReiDns Server",
            uri = trimmed,
            domains = domains,
            pubkeyB64 = parsed.optString("pubkey_b64", ""),
            fingerprint = parsed.optString("fingerprint", ""),
            carrier = parsed.optString("carrier", "auto"),
            encoding = parsed.optString("encoding", "base36"),
            mode = parsed.optString("mode", "speed"),
            hasPsk = hasPsk,
            pskB64 = pskB64,
            subscriptionId = subscriptionId
        )
        val updated = _profiles.value + profile
        _profiles.value = updated
        repo.saveProfiles(updated)
        if (_activeProfileId.value.isNullOrBlank()) {
            selectProfile(profile.id)
        }
        return Result.success(profile)
    }

    fun importQrImage(context: Context, imageUri: Uri, onDone: (Result<ServerProfile>) -> Unit) {
        viewModelScope.launch(Dispatchers.IO) {
            val res = QrUtils.decodeQrFromUri(context, imageUri).mapCatching { text ->
                val uriLine = text.lineSequence()
                    .map { it.trim() }
                    .firstOrNull { it.startsWith("reidns://") }
                    ?: throw IllegalArgumentException("QR code does not contain a reidns:// URI")
                importUri(uriLine).getOrThrow()
            }
            withContext(Dispatchers.Main) { onDone(res) }
        }
    }

    fun duplicateProfile(id: String) {
        val src = _profiles.value.firstOrNull { it.id == id } ?: return
        val copy = src.copy(
            id = UUID.randomUUID().toString(),
            name = "${src.name} (Copy)",
            subscriptionId = null
        )
        val updated = _profiles.value + copy
        _profiles.value = updated
        repo.saveProfiles(updated)
    }

    fun saveProfileManual(
        existingId: String?,
        name: String,
        pubkeyB64: String,
        domainsCsv: String,
        carrier: String,
        encoding: String,
        mode: String,
        pskB64: String = ""
    ): Result<ServerProfile> {
        val domains = domainsCsv.split(',', '\n', ' ')
            .map { it.trim().trim('.').lowercase() }
            .filter { it.isNotEmpty() }
        if (domains.isEmpty()) {
            return Result.failure(IllegalArgumentException("Enter at least one delegated domain"))
        }
        val pk = pubkeyB64.trim()
        if (pk.isEmpty()) {
            return Result.failure(IllegalArgumentException("Enter the server Ed25519 public key"))
        }
        val cleanPsk = pskB64.trim()
        val uri = if (ReiDnsNative.loaded) {
            val inp = JSONObject().apply {
                put("pubkey_b64", pk)
                put("domains", JSONArray(domains))
                put("carrier", carrier)
                put("encoding", encoding)
                put("mode", mode)
                if (cleanPsk.isNotEmpty()) put("psk_b64", cleanPsk)
            }.toString()
            ReiDnsNative.nativeBuildUri(inp)
        } else {
            val pskSuffix = if (cleanPsk.isNotEmpty()) "&psk=$cleanPsk" else ""
            val ver = if (cleanPsk.isNotEmpty()) 2 else 1
            "reidns://$pk@${domains.joinToString(",")}?v=$ver&mode=$mode&carrier=$carrier&enc=$encoding$pskSuffix"
        }
        if (uri.isBlank()) {
            return Result.failure(
                IllegalArgumentException("Invalid key (Ed25519 pubkey & optional PSK must be 32-byte base64url)")
            )
        }
        val summary = if (ReiDnsNative.loaded) parseUriNative(uri) else parseUriFallback(uri)
        val fp = summary?.optString("fingerprint", "") ?: ""
        val existingSubId = _profiles.value.firstOrNull { it.id == existingId }?.subscriptionId
        val profile = ServerProfile(
            id = existingId ?: UUID.randomUUID().toString(),
            name = name.ifBlank { domains.first() },
            uri = uri,
            domains = domains,
            pubkeyB64 = pk,
            fingerprint = fp,
            carrier = carrier,
            encoding = encoding,
            mode = mode,
            hasPsk = cleanPsk.isNotEmpty(),
            pskB64 = cleanPsk,
            subscriptionId = existingSubId
        )
        val updated = if (existingId != null) {
            _profiles.value.map { if (it.id == existingId) profile else it }
        } else {
            _profiles.value + profile
        }
        _profiles.value = updated
        repo.saveProfiles(updated)
        if (_activeProfileId.value.isNullOrBlank()) selectProfile(profile.id)
        return Result.success(profile)
    }

    fun deleteProfile(id: String) {
        val updated = _profiles.value.filterNot { it.id == id }
        _profiles.value = updated
        repo.saveProfiles(updated)
        if (_activeProfileId.value == id) {
            selectProfile(updated.firstOrNull()?.id ?: "")
        }
    }

    /** Adds or updates a persistent HTTPS subscription and fetches its profiles cleanly. */
    fun addAndFetchSubscription(
        rawUrl: String,
        nameHint: String,
        onDone: (Result<Int>) -> Unit
    ) {
        val urlStr = rawUrl.trim()
        if (!urlStr.startsWith("https://", ignoreCase = true) &&
            !urlStr.startsWith("http://", ignoreCase = true)
        ) {
            onDone(Result.failure(IllegalArgumentException("Enter an http:// or https:// subscription URL")))
            return
        }
        val existing = _subscriptions.value.firstOrNull { it.url == urlStr }
        val hostFallback = runCatching { java.net.URL(urlStr).host }.getOrDefault("Subscription")
        val sub = existing ?: SubscriptionItem(
            id = UUID.randomUUID().toString(),
            name = nameHint.trim().ifBlank { hostFallback },
            url = urlStr
        )
        if (existing == null) {
            val next = _subscriptions.value + sub
            _subscriptions.value = next
            repo.saveSubscriptions(next)
        }
        refreshSubscription(sub.id, onDone)
    }

    fun refreshSubscription(subId: String, onDone: (Result<Int>) -> Unit = {}) {
        val sub = _subscriptions.value.firstOrNull { it.id == subId } ?: run {
            onDone(Result.failure(IllegalArgumentException("Subscription not found")))
            return
        }
        if (subId in _refreshingSubIds.value) return
        _refreshingSubIds.value = _refreshingSubIds.value + subId
        viewModelScope.launch(Dispatchers.IO) {
            val result = runCatching {
                val conn = (java.net.URL(sub.url).openConnection() as java.net.HttpURLConnection).apply {
                    connectTimeout = 9_000
                    readTimeout = 9_000
                    requestMethod = "GET"
                    setRequestProperty("User-Agent", "ReiDns-Android/${BuildConfig.VERSION_NAME}")
                }
                val code = conn.responseCode
                if (code !in 200..299) {
                    throw IllegalStateException("HTTP $code")
                }
                // Cap subscription body to 512 KiB to guard memory safely.
                val bytes = conn.inputStream.use { inp ->
                    val buf = java.io.ByteArrayOutputStream()
                    val chunk = ByteArray(8192)
                    var total = 0
                    while (total < 512 * 1024) {
                        val n = inp.read(chunk)
                        if (n <= 0) break
                        buf.write(chunk, 0, n)
                        total += n
                    }
                    buf.toByteArray()
                }
                val body = String(bytes, Charsets.UTF_8).trim()
                val decoded = if (body.contains("reidns://")) {
                    body
                } else {
                    runCatching {
                        String(android.util.Base64.decode(body.replace("\\s".toRegex(), ""), android.util.Base64.DEFAULT))
                    }.getOrDefault(body)
                }
                val uris = decoded.lineSequence()
                    .map { it.trim() }
                    .filter { it.startsWith("reidns://") }
                    .distinct()
                    .toList()
                if (uris.isEmpty()) {
                    throw IllegalArgumentException("No reidns:// links found in subscription")
                }

                // Build updated profiles for this subscription while preserving active selection if URI still exists.
                val prevActiveUri = activeProfile()?.uri
                val parsedProfiles = mutableListOf<ServerProfile>()
                for ((idx, u) in uris.withIndex()) {
                    val parsed = if (ReiDnsNative.loaded) parseUriNative(u) else parseUriFallback(u)
                    if (parsed == null || !parsed.optBoolean("valid", false)) continue
                    val domArr = parsed.optJSONArray("domains") ?: JSONArray()
                    val domains = List(domArr.length()) { domArr.optString(it) }.filter { it.isNotBlank() }
                    val pskB64 = parsed.optString("psk_b64", "")
                    val hasPsk = parsed.optBoolean("has_psk", pskB64.isNotBlank())
                    val baseName = if (uris.size > 1) "${sub.name} #${idx + 1}" else domains.firstOrNull() ?: sub.name
                    parsedProfiles.add(
                        ServerProfile(
                            id = UUID.randomUUID().toString(),
                            name = baseName,
                            uri = u,
                            domains = domains,
                            pubkeyB64 = parsed.optString("pubkey_b64", ""),
                            fingerprint = parsed.optString("fingerprint", ""),
                            carrier = parsed.optString("carrier", "auto"),
                            encoding = parsed.optString("encoding", "base36"),
                            mode = parsed.optString("mode", "speed"),
                            hasPsk = hasPsk,
                            pskB64 = pskB64,
                            subscriptionId = sub.id
                        )
                    )
                }
                if (parsedProfiles.isEmpty()) {
                    throw IllegalArgumentException("Subscription contained invalid reidns:// links")
                }
                val kept = _profiles.value.filterNot { it.subscriptionId == sub.id }
                val merged = kept + parsedProfiles
                _profiles.value = merged
                repo.saveProfiles(merged)

                if (prevActiveUri != null) {
                    val matching = merged.firstOrNull { it.uri == prevActiveUri }
                    if (matching != null) {
                        selectProfile(matching.id)
                    } else if (_activeProfileId.value.isNullOrBlank() || merged.none { it.id == _activeProfileId.value }) {
                        selectProfile(merged.first().id)
                    }
                } else if (_activeProfileId.value.isNullOrBlank()) {
                    selectProfile(parsedProfiles.first().id)
                }

                val updatedSub = sub.copy(
                    profileCount = parsedProfiles.size,
                    lastUpdatedMs = System.currentTimeMillis(),
                    lastError = ""
                )
                val updatedSubs = _subscriptions.value.map { if (it.id == sub.id) updatedSub else it }
                _subscriptions.value = updatedSubs
                repo.saveSubscriptions(updatedSubs)
                parsedProfiles.size
            }
            if (result.isFailure) {
                val errMsg = result.exceptionOrNull()?.message ?: "Refresh failed"
                val updatedSubs = _subscriptions.value.map {
                    if (it.id == sub.id) it.copy(lastError = errMsg) else it
                }
                _subscriptions.value = updatedSubs
                repo.saveSubscriptions(updatedSubs)
            }
            _refreshingSubIds.value = _refreshingSubIds.value - subId
            withContext(Dispatchers.Main) { onDone(result) }
        }
    }

    fun deleteSubscription(subId: String, removeProfiles: Boolean = true) {
        val nextSubs = _subscriptions.value.filterNot { it.id == subId }
        _subscriptions.value = nextSubs
        repo.saveSubscriptions(nextSubs)
        if (removeProfiles) {
            val nextProfiles = _profiles.value.filterNot { it.subscriptionId == subId }
            _profiles.value = nextProfiles
            repo.saveProfiles(nextProfiles)
            if (nextProfiles.none { it.id == _activeProfileId.value }) {
                selectProfile(nextProfiles.firstOrNull()?.id ?: "")
            }
        }
    }

    fun updateSettings(transform: (AppSettings) -> AppSettings) {
        val updated = transform(_settings.value)
        _settings.value = updated
        repo.saveSettings(updated)
    }

    fun pinResolver(addr: String) {
        if (ReiDnsNative.loaded && addr.isNotBlank()) {
            ReiDnsNative.nativePinResolver(addr)
        }
    }

    fun toggleActiveResolver(ip: String) {
        val clean = ip.removeSuffix(":53")
        val cur = _activeResolvers.value.toMutableList()
        val matchIdx = cur.indexOfFirst { it.removeSuffix(":53") == clean }
        if (matchIdx >= 0) {
            if (cur.size > 1) cur.removeAt(matchIdx)
        } else {
            cur.add(clean)
        }
        _activeResolvers.value = cur
        repo.saveActiveResolvers(cur)
    }

    fun setActiveResolvers(list: List<String>, reconnectIfRunning: Boolean = false) {
        val clean = list.map { it.trim().removeSuffix(":53") }.filter { it.isNotEmpty() }.distinct()
        if (clean.isEmpty()) return
        _activeResolvers.value = clean
        repo.saveActiveResolvers(clean)
        if (reconnectIfRunning && (_telemetry.value.isConnected || _telemetry.value.isBusy)) {
            reconnectTunnel()
        }
    }

    fun applyResolverPreset(label: String, list: List<String>) {
        val clean = list.distinct()
        _candidateResolvers.value = clean
        _candidateSourceName.value = label
        repo.saveCandidateResolvers(clean, label)
        val initialActive = clean.take(12)
        _activeResolvers.value = initialActive
        repo.saveActiveResolvers(initialActive)
    }

    fun addCandidateResolvers(raw: String, sourceLabel: String? = null): Int {
        val added = io.reidns.client.data.PreferencesRepo.parseResolverText(raw)
        if (added.isEmpty()) return 0
        val merged = (_candidateResolvers.value + added).distinct()
        _candidateResolvers.value = merged
        val label = sourceLabel ?: _candidateSourceName.value
        _candidateSourceName.value = label
        repo.saveCandidateResolvers(merged, label)
        return added.size
    }

    fun importResolversFromFile(
        raw: String,
        fileName: String,
        replaceExisting: Boolean = true,
        autoScan: Boolean = true
    ): Result<Int> {
        val parsed = io.reidns.client.data.PreferencesRepo.parseResolverText(raw)
        if (parsed.isEmpty()) {
            return Result.failure(IllegalArgumentException("No valid IPv4/IPv6 resolver addresses found in file"))
        }
        val finalList = if (replaceExisting) parsed else (_candidateResolvers.value + parsed).distinct()
        _candidateResolvers.value = finalList
        _candidateSourceName.value = fileName
        repo.saveCandidateResolvers(finalList, fileName)
        val initialActive = finalList.take(24)
        _activeResolvers.value = initialActive
        repo.saveActiveResolvers(initialActive)
        if (autoScan && activeProfile() != null && ReiDnsNative.loaded) {
            runProbeScan()
        }
        return Result.success(parsed.size)
    }

    fun removeCandidateResolver(ip: String) {
        val updated = _candidateResolvers.value.filterNot { it == ip }
        if (updated.isNotEmpty()) {
            _candidateResolvers.value = updated
            repo.saveCandidateResolvers(updated)
        }
    }

    fun resetCandidateResolvers() {
        _candidateResolvers.value = DEFAULT_PUBLIC_RESOLVERS
        _candidateSourceName.value = "Global Anycast"
        repo.saveCandidateResolvers(DEFAULT_PUBLIC_RESOLVERS, "Global Anycast")
    }

    fun applyVerifiedAndConnect(results: List<ProbeResult>, maxCount: Int = 24): Int {
        val verified = results.filter { it.verified }.map { it.resolver.removeSuffix(":53") }.distinct()
        val chosen = if (verified.isNotEmpty()) {
            verified.take(maxCount)
        } else {
            results.filter { it.reachable }.map { it.resolver.removeSuffix(":53") }.distinct().take(maxCount)
        }
        if (chosen.isEmpty()) return 0
        _activeResolvers.value = chosen
        repo.saveActiveResolvers(chosen)
        if (_telemetry.value.isConnected || _telemetry.value.isBusy) {
            reconnectTunnel()
        } else {
            startTunnel()
        }
        return chosen.size
    }

    fun clearProbeResults() {
        _probeResults.value = emptyList()
        _probeError.value = null
    }

    fun toggleProbeCarrier(carrier: String) {
        val cur = _selectedProbeCarriers.value.toMutableSet()
        if (cur.contains(carrier)) {
            if (cur.size > 1) cur.remove(carrier)
        } else {
            cur.add(carrier)
        }
        _selectedProbeCarriers.value = cur
    }

    fun runProbeScan() {
        val profile = activeProfile()
        if (profile == null) {
            _probeError.value = "Add a server profile first."
            return
        }
        if (!ReiDnsNative.loaded) {
            _probeError.value = "Native core not loaded."
            return
        }
        probeJob?.cancel()
        _probing.value = true
        _probeError.value = null
        val candidates = _candidateResolvers.value
        _probeProgress.value = ProbeProgress(running = true, total = candidates.size, done = 0, alive = 0, verified = 0, phase = "probing")
        val carriers = _selectedProbeCarriers.value.filter { it in ALL_CARRIERS }.ifEmpty { listOf("txt") }
        val progressPoller = viewModelScope.launch(Dispatchers.IO) {
            while (isActive && _probing.value) {
                runCatching {
                    val pr = JSONObject(ReiDnsNative.nativeGetProbeProgressJson())
                    _probeProgress.value = ProbeProgress(
                        running = pr.optBoolean("running", true),
                        total = pr.optInt("total", candidates.size),
                        done = pr.optInt("done", 0),
                        alive = pr.optInt("alive", 0),
                        verified = pr.optInt("verified", 0),
                        phase = pr.optString("phase", "probing")
                    )
                }
                delay(250L)
            }
        }
        probeJob = viewModelScope.launch(Dispatchers.IO) {
            val raw = ReiDnsNative.nativeProbeResolversJson(
                profile.uri,
                candidates.joinToString(","),
                carriers.joinToString(","),
                1100,
                24
            )
            progressPoller.cancel()
            val parsed = parseProbeResults(raw)
            _probeResults.value = parsed.first
            _probeError.value = parsed.second
            val verifiedIps = parsed.first.filter { it.verified }.map { it.resolver.removeSuffix(":53") }.distinct()
            if (verifiedIps.isNotEmpty()) {
                val activeList = verifiedIps.take(24)
                _activeResolvers.value = activeList
                repo.saveActiveResolvers(activeList)
                repo.saveLastGoodResolvers(activeList)
            }
            _probeProgress.value = ProbeProgress(
                running = false,
                total = candidates.size,
                done = parsed.first.size,
                alive = parsed.first.count { it.reachable },
                verified = verifiedIps.size,
                phase = "done"
            )
            _probing.value = false
        }
    }

    fun cancelProbe() {
        if (ReiDnsNative.loaded) {
            ReiDnsNative.nativeCancelProbe()
        }
        probeJob?.cancel()
        _probing.value = false
    }

    fun runSelfTest() {
        if (!ReiDnsNative.loaded || !_telemetry.value.isConnected) {
            _selfTest.value = SelfTestReport(
                dnsOk = false,
                dnsError = "Connect first",
                httpOk = false,
                httpError = "Connect first"
            )
            return
        }
        _testingHealth.value = true
        viewModelScope.launch(Dispatchers.IO) {
            val raw = ReiDnsNative.nativeRunSelfTestJson(8000)
            _selfTest.value = parseSelfTest(raw)
            _testingHealth.value = false
        }
    }

    fun clearLogs() {
        if (ReiDnsNative.loaded) {
            ReiDnsNative.nativeClearLogs()
        }
        lastLogId = 0L
        _logs.value = emptyList()
    }

    /**
     * Builds a sanitized diagnostics report (safe to share for bug reports: never includes
     * private keys, PSK secrets, or subscription URLs).
     */
    fun buildDiagnosticsReport(): String {
        val t = _telemetry.value
        val s = _settings.value
        val st = _selfTest.value
        val p = activeProfile()
        val fmt = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US)
        return buildString {
            appendLine("=== ReiDns Diagnostics Bundle ===")
            appendLine("Timestamp: ${fmt.format(Date())}")
            appendLine("App: v${BuildConfig.VERSION_NAME} (build #${BuildConfig.VERSION_CODE}) · Core: v${_nativeVersion.value}")
            appendLine("Android: API ${Build.VERSION.SDK_INT} (${Build.SUPPORTED_ABIS.joinToString(",")})")
            appendLine("Mode: ${s.tunnelMode.label} · TrafficProfile: ${s.trafficProfile.id} · IranSafe: ${s.iranSafe} · TCP/53: ${s.tcpDns}")
            appendLine("Profile: ${p?.name ?: "none"} · fp=#${p?.fingerprint.orEmpty()} · pq_psk=${p?.hasPsk ?: false}")
            appendLine("State: ${t.state} (${t.connectProgress}% ${t.connectStage}) · verified=${t.transferVerified}")
            appendLine("Crypto: ${t.cryptoSuite.ifBlank { "n/a" }} (ratchet_epoch=${t.rekeyEpochs}) · Ext256=${t.extWindow}")
            appendLine("Link: ${t.activeResolver} · carrier=${t.activeCarrier} · ${t.transport} · Q${t.qnameCap}/${t.effectiveMaxDown}B · pipe=${t.activePipeline}")
            appendLine("Metrics: rtt=${t.rttMs}ms rto=${t.rtoMs}ms ping=${t.serverPingMs}ms loss=${String.format("%.1f%%", t.lossPct)} ok=${t.okRatioPct}% rt=${t.retransmits} fec=${t.fecRecovered}")
            appendLine("Pool: verified=${t.verifiedResolvers} healthy=${t.healthyResolvers}/${t.totalResolvers} candidates=${t.candidateCount}")
            if (st != null) {
                appendLine("SelfTest: dns=${st.dnsOk}(${st.dnsRttMs}ms) http=${st.httpOk}(${st.httpStatus}/${st.httpRttMs}ms)")
            }
            if (t.lastError.isNotBlank()) {
                appendLine("LastError: ${t.lastError}")
            }
            appendLine()
            appendLine("--- Recent Logs (${_logs.value.size}) ---")
            val logFmt = SimpleDateFormat("HH:mm:ss", Locale.US)
            _logs.value.takeLast(120).forEach { item ->
                val cleanMsg = item.msg
                    .replace(Regex("""psk=[A-Za-z0-9_-]+"""), "psk=<redacted>")
                    .replace(Regex("""https?://\S+"""), "<url-redacted>")
                appendLine("${logFmt.format(Date(item.tsMs))} [${item.level}/${item.tag}] $cleanMsg")
            }
        }
    }

    fun startTunnel() {
        _selfTest.value = null
        ReiDnsService.start(getApplication())
    }

    fun reconnectTunnel() {
        _selfTest.value = null
        ReiDnsService.reconnect(getApplication())
    }

    fun stopTunnel() {
        ReiDnsService.stop(getApplication())
    }

    fun exportBackup(): String = repo.exportBackupJson()

    fun importBackup(raw: String): Result<Int> {
        val res = repo.importBackupJson(raw)
        if (res.isSuccess) {
            _profiles.value = repo.loadProfiles()
            _activeProfileId.value = repo.loadActiveProfileId() ?: _profiles.value.firstOrNull()?.id
            _activeResolvers.value = repo.loadActiveResolvers()
            _candidateResolvers.value = repo.loadCandidateResolvers()
            _candidateSourceName.value = repo.loadCandidateSourceName()
        }
        return res
    }

    fun loadInstalledApps() {
        if (_installedApps.value.isNotEmpty()) return
        viewModelScope.launch {
            val list = withContext(Dispatchers.IO) {
                val app = getApplication<Application>()
                val pm = app.packageManager
                val self = app.packageName
                val intent = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
                val launcherPkgs = pm.queryIntentActivities(intent, PackageManager.MATCH_ALL)
                    .mapNotNull { it.activityInfo?.packageName }
                    .toSet()
                val allInfos = runCatching { pm.getInstalledApplications(PackageManager.GET_META_DATA) }
                    .getOrDefault(emptyList())
                val source = if (allInfos.isNotEmpty()) {
                    allInfos.mapNotNull { info ->
                        val pkg = info.packageName ?: return@mapNotNull null
                        if (pkg == self) return@mapNotNull null
                        val isLauncher = pkg in launcherPkgs
                        val isUpdatedSys = (info.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
                        val isStrictSys = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0 && !isUpdatedSys && !isLauncher
                        val label = runCatching { pm.getApplicationLabel(info).toString() }
                            .getOrDefault(pkg)
                            .ifBlank { pkg }
                        AppEntry(pkg, label, isStrictSys)
                    }
                } else {
                    pm.queryIntentActivities(intent, PackageManager.MATCH_ALL).mapNotNull { ri ->
                        val pkg = ri.activityInfo?.packageName ?: return@mapNotNull null
                        if (pkg == self) return@mapNotNull null
                        val info = runCatching { pm.getApplicationInfo(pkg, 0) }.getOrNull()
                        val isUpdatedSys = info != null && (info.flags and ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0
                        val isSys = info != null && (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0 && !isUpdatedSys
                        val label = ri.loadLabel(pm)?.toString().orEmpty().ifBlank { pkg }
                        AppEntry(pkg, label, isSys)
                    }
                }
                source
                    .distinctBy { it.packageName }
                    .sortedBy { it.label.lowercase() }
            }
            _installedApps.value = list
        }
    }

    private fun parseUriNative(uri: String): JSONObject? =
        runCatching { JSONObject(ReiDnsNative.nativeParseUriJson(uri)) }.getOrNull()

    private fun parseUriFallback(uri: String): JSONObject? {
        if (!uri.startsWith("reidns://") || !uri.contains("@")) return null
        val noScheme = uri.removePrefix("reidns://")
        val auth = noScheme.substringBefore("?")
        val query = noScheme.substringAfter("?", "")
        val pk = auth.substringBefore("@")
        val doms = auth.substringAfter("@").split(",").filter { it.isNotBlank() }
        if (pk.isBlank() || doms.isEmpty()) return null
        val psk = query.split('&')
            .firstOrNull { it.startsWith("psk=") }
            ?.substringAfter("psk=")
            .orEmpty()
        return JSONObject().apply {
            put("valid", true)
            put("pubkey_b64", pk)
            put("fingerprint", pk.take(8).lowercase())
            put("domains", JSONArray(doms))
            put("carrier", "auto")
            put("encoding", "base36")
            put("mode", "speed")
            put("has_psk", psk.isNotBlank())
            put("psk_b64", psk)
        }
    }

    private fun parseTelemetry(raw: String): Telemetry = runCatching {
        val o = JSONObject(raw)
        val entriesArr = o.optJSONArray("pool_entries") ?: JSONArray()
        val poolEntries = buildList {
            for (i in 0 until entriesArr.length()) {
                val e = entriesArr.optJSONObject(i) ?: continue
                add(
                    ResolverPoolEntry(
                        addr = e.optString("addr", ""),
                        carrier = e.optString("carrier", ""),
                        rttMs = e.optInt("rtt_ms", 0),
                        lossPct = e.optDouble("loss_pct", 0.0),
                        qnameCap = e.optInt("qname_cap", 101),
                        maxDown = e.optInt("max_down", 1400),
                        pacerMs = e.optInt("pacer_ms", 0),
                        locked = e.optBoolean("locked", false),
                        verified = e.optBoolean("verified", false),
                        failures = e.optInt("failures", 0)
                    )
                )
            }
        }
        Telemetry(
            state = o.optString("state", "idle"),
            connectProgress = o.optInt("connect_progress", 0),
            connectStage = o.optString("connect_stage", "idle"),
            transferVerified = o.optBoolean("transfer_verified", false),
            trafficProfile = o.optString("traffic_profile", "turbo"),
            serverPingMs = o.optInt("server_ping_ms", 0),
            connectedSinceMs = o.optLong("connected_since_ms", 0L),
            activeResolver = o.optString("active_resolver", ""),
            activeCarrier = o.optString("active_carrier", ""),
            activeDomain = o.optString("active_domain", ""),
            healthyResolvers = o.optInt("healthy_resolvers", 0),
            totalResolvers = o.optInt("total_resolvers", 0),
            txBytes = o.optLong("tx_bytes", 0L),
            rxBytes = o.optLong("rx_bytes", 0L),
            txBps = o.optLong("tx_bps", 0L),
            rxBps = o.optLong("rx_bps", 0L),
            rttMs = o.optInt("rtt_ms", 0),
            rtoMs = o.optInt("rto_ms", 0),
            lossPct = o.optDouble("loss_pct", 0.0),
            queriesSent = o.optLong("queries_sent", 0L),
            responsesOk = o.optLong("responses_ok", 0L),
            retransmits = o.optLong("retransmits", 0L),
            fecRecovered = o.optLong("fec_recovered", 0L),
            activeStreams = o.optLong("active_streams", 0L),
            totalStreams = o.optLong("total_streams", 0L),
            reconnects = o.optLong("reconnects", 0L),
            effectiveMaxDown = o.optInt("effective_max_down", 1400),
            activePipeline = o.optInt("active_pipeline", 0),
            dnsErrors = o.optLong("dns_errors", 0L),
            truncatedReplies = o.optLong("truncated_replies", 0L),
            serverRefused = o.optLong("server_refused", 0L),
            verifiedResolvers = o.optInt("verified_resolvers", 0),
            candidateCount = o.optInt("candidate_count", 0),
            standbyResolvers = o.optInt("standby_resolvers", 0),
            transport = o.optString("transport", "UDP"),
            cryptoSuite = o.optString("crypto_suite", ""),
            rekeyEpochs = o.optInt("rekey_epochs", 0),
            extWindow = o.optBoolean("ext_window", false),
            qnameCap = o.optInt("qname_cap", 101),
            pacerMs = o.optInt("pacer_ms", 0),
            timeoutStreak = o.optInt("timeout_streak", 0),
            poolEntries = poolEntries,
            lastError = o.optString("last_error", "")
        )
    }.getOrDefault(Telemetry())

    private fun parseSelfTest(raw: String): SelfTestReport = runCatching {
        val o = JSONObject(raw)
        SelfTestReport(
            tunnelPingMs = o.optInt("tunnel_ping_ms", 0),
            dnsOk = o.optBoolean("dns_ok", false),
            dnsRttMs = o.optInt("dns_rtt_ms", 0),
            dnsServer = o.optString("dns_server", ""),
            dnsAnswers = o.optInt("dns_answers", 0),
            dnsError = o.optString("dns_error", ""),
            httpOk = o.optBoolean("http_ok", false),
            httpRttMs = o.optInt("http_rtt_ms", 0),
            httpStatus = o.optInt("http_status", 0),
            httpTarget = o.optString("http_target", ""),
            httpError = o.optString("http_error", "")
        )
    }.getOrElse { SelfTestReport(dnsError = it.message ?: "parse error", httpError = "parse error") }

    private fun parseLogs(raw: String): List<LogItem> = runCatching {
        val arr = JSONArray(raw)
        buildList {
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                add(
                    LogItem(
                        id = o.optLong("id", 0L),
                        tsMs = o.optLong("ts_ms", 0L),
                        level = o.optString("level", "INFO"),
                        tag = o.optString("tag", ""),
                        msg = o.optString("msg", "")
                    )
                )
            }
        }
    }.getOrDefault(emptyList())

    private fun parseProbeResults(raw: String): Pair<List<ProbeResult>, String?> {
        val t = raw.trim()
        if (t.startsWith("{")) {
            val err = runCatching { JSONObject(t).optString("error", "Probe error") }.getOrDefault("Probe error")
            return emptyList<ProbeResult>() to err
        }
        return runCatching {
            val arr = JSONArray(t)
            val list = buildList {
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    val wcArr = o.optJSONArray("working_carriers") ?: JSONArray()
                    val wc = List(wcArr.length()) { wcArr.optString(it) }
                    val dArr = o.optJSONArray("details") ?: JSONArray()
                    val details = List(dArr.length()) { idx ->
                        val d = dArr.getJSONObject(idx)
                        CarrierProbe(
                            carrier = d.optString("carrier", ""),
                            ok = d.optBoolean("ok", false),
                            rttMs = d.optInt("rtt_ms", 0),
                            maxUdpPayload = d.optInt("max_udp_payload", 0),
                            serverTagOk = d.optBoolean("server_tag_ok", false),
                            error = d.optString("error").takeIf { it.isNotBlank() && it != "null" }
                        )
                    }
                    add(
                        ProbeResult(
                            resolver = o.optString("resolver", ""),
                            reachable = o.optBoolean("reachable", false),
                            serverTagOk = o.optBoolean("server_tag_ok", false),
                            verified = o.optBoolean("verified", false),
                            bestCarrier = o.optString("best_carrier").takeIf { it.isNotBlank() && it != "null" },
                            bestRttMs = o.optInt("best_rtt_ms", 0),
                            maxUdpPayload = o.optInt("max_udp_payload", 0),
                            maxQname = o.optInt("max_qname", 0),
                            supportsCompress = o.optBoolean("supports_compress", false),
                            supportsFec = o.optBoolean("supports_fec", false),
                            workingCarriers = wc,
                            details = details,
                            error = o.optString("error").takeIf { it.isNotBlank() && it != "null" }
                        )
                    )
                }
            }
            list to null
        }.getOrElse { emptyList<ProbeResult>() to (it.message ?: "Failed to parse probe results") }
    }

    @Suppress("DEPRECATION")
    private fun computeCertSha256(app: Application): String = runCatching {
        val pm = app.packageManager
        val sig = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val info = pm.getPackageInfo(app.packageName, PackageManager.GET_SIGNING_CERTIFICATES)
            info.signingInfo?.apkContentsSigners?.firstOrNull()
        } else {
            val info = pm.getPackageInfo(app.packageName, PackageManager.GET_SIGNATURES)
            info.signatures?.firstOrNull()
        } ?: return@runCatching "unknown"
        val md = MessageDigest.getInstance("SHA-256").digest(sig.toByteArray())
        md.joinToString(":") { String.format("%02X", it) }
    }.getOrDefault("unknown")
}
