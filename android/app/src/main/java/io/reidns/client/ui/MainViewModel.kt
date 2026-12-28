package io.reidns.client.ui

import android.app.Application
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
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
import io.reidns.client.model.SpeedPreset
import io.reidns.client.model.Telemetry
import io.reidns.client.nativebridge.ReiDnsNative
import io.reidns.client.service.ReiDnsService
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
import java.security.MessageDigest
import java.util.UUID

class MainViewModel(application: Application) : AndroidViewModel(application) {
    private val repo = (application as ReiDnsApp).repo

    private val _profiles = MutableStateFlow(repo.loadProfiles())
    val profiles: StateFlow<List<ServerProfile>> = _profiles.asStateFlow()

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

    private val _nativeVersion = MutableStateFlow(
        if (ReiDnsNative.loaded) runCatching { ReiDnsNative.nativeVersion() }.getOrDefault("0.2.0")
        else "unavailable"
    )
    val nativeVersion: StateFlow<String> = _nativeVersion.asStateFlow()

    val certSha256: String = computeCertSha256(application)

    private var lastLogId = 0L
    private var lastSavedGood = ""
    private var probeJob: Job? = null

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
    }

    fun activeProfile(): ServerProfile? {
        val id = _activeProfileId.value
        return _profiles.value.firstOrNull { it.id == id } ?: _profiles.value.firstOrNull()
    }

    fun selectProfile(id: String) {
        _activeProfileId.value = id
        repo.saveActiveProfileId(id)
    }

    fun importUri(rawUri: String, nameHint: String? = null): Result<ServerProfile> {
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
        val profile = ServerProfile(
            id = UUID.randomUUID().toString(),
            name = nameHint?.takeIf { it.isNotBlank() } ?: domains.firstOrNull() ?: "ReiDns Server",
            uri = trimmed,
            domains = domains,
            pubkeyB64 = parsed.optString("pubkey_b64", ""),
            fingerprint = parsed.optString("fingerprint", ""),
            carrier = parsed.optString("carrier", "auto"),
            encoding = parsed.optString("encoding", "base36"),
            mode = parsed.optString("mode", "speed")
        )
        val updated = _profiles.value + profile
        _profiles.value = updated
        repo.saveProfiles(updated)
        if (_activeProfileId.value.isNullOrBlank()) {
            selectProfile(profile.id)
        }
        return Result.success(profile)
    }

    fun duplicateProfile(id: String) {
        val src = _profiles.value.firstOrNull { it.id == id } ?: return
        val copy = src.copy(id = UUID.randomUUID().toString(), name = "${src.name} (Copy)")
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
        mode: String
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
        val uri = if (ReiDnsNative.loaded) {
            val inp = JSONObject().apply {
                put("pubkey_b64", pk)
                put("domains", JSONArray(domains))
                put("carrier", carrier)
                put("encoding", encoding)
                put("mode", mode)
            }.toString()
            ReiDnsNative.nativeBuildUri(inp)
        } else {
            "reidns://$pk@${domains.joinToString(",")}?v=1&mode=$mode&carrier=$carrier&enc=$encoding"
        }
        if (uri.isBlank()) {
            return Result.failure(IllegalArgumentException("Invalid pubkey (must be 32-byte base64url)"))
        }
        val summary = if (ReiDnsNative.loaded) parseUriNative(uri) else parseUriFallback(uri)
        val fp = summary?.optString("fingerprint", "") ?: ""
        val profile = ServerProfile(
            id = existingId ?: UUID.randomUUID().toString(),
            name = name.ifBlank { domains.first() },
            uri = uri,
            domains = domains,
            pubkeyB64 = pk,
            fingerprint = fp,
            carrier = carrier,
            encoding = encoding,
            mode = mode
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

    fun updateSettings(transform: (AppSettings) -> AppSettings) {
        val updated = transform(_settings.value)
        _settings.value = updated
        repo.saveSettings(updated)
    }

    fun applyPreset(preset: SpeedPreset) {
        updateSettings {
            it.copy(
                pipeline = preset.pipeline,
                idlePollMs = preset.idlePollMs,
                ednsUdpSize = preset.ednsUdpSize,
                enableFec = preset.enableFec,
                safeQname = preset.safeQname,
                maxQname = preset.maxQname,
                iranSafe = preset.iranSafe
            )
        }
    }

    fun pinResolver(addr: String) {
        if (ReiDnsNative.loaded && addr.isNotBlank()) {
            ReiDnsNative.nativePinResolver(addr)
        }
    }

    /** Fetches an HTTPS subscription link containing `reidns://` URI(s) or base64-encoded lines. */
    fun importSubscription(rawUrl: String, onDone: (Result<Int>) -> Unit) {
        val urlStr = rawUrl.trim()
        if (!urlStr.startsWith("https://", ignoreCase = true) && !urlStr.startsWith("http://", ignoreCase = true)) {
            onDone(Result.failure(IllegalArgumentException("Enter an http:// or https:// subscription URL")))
            return
        }
        viewModelScope.launch(Dispatchers.IO) {
            val result = runCatching {
                val conn = (java.net.URL(urlStr).openConnection() as java.net.HttpURLConnection).apply {
                    connectTimeout = 8000
                    readTimeout = 8000
                    requestMethod = "GET"
                    setRequestProperty("User-Agent", "ReiDns/0.6")
                }
                val code = conn.responseCode
                if (code !in 200..299) {
                    throw IllegalStateException("HTTP $code")
                }
                val body = conn.inputStream.bufferedReader().use { it.readText() }.trim()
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
                var added = 0
                for (u in uris) {
                    if (importUri(u).isSuccess) added++
                }
                if (added == 0) {
                    throw IllegalArgumentException("Subscription contained invalid reidns:// links")
                }
                added
            }
            withContext(Dispatchers.Main) { onDone(result) }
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

    /**
     * Replaces the candidate pool from an imported `.txt` file (supports 70-5000+ resolvers),
     * clears stale 1-IP pins so the engine immediately uses the imported list, and optionally
     * starts live scanning right away.
     */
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
        // Clear any old single-IP pin so Connect and Multi-AIMD immediately use the imported file!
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
        _candidateSourceName.value = "Built-in defaults"
        repo.saveCandidateResolvers(DEFAULT_PUBLIC_RESOLVERS, "Built-in defaults")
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
        val pk = auth.substringBefore("@")
        val doms = auth.substringAfter("@").split(",").filter { it.isNotBlank() }
        if (pk.isBlank() || doms.isEmpty()) return null
        return JSONObject().apply {
            put("valid", true)
            put("pubkey_b64", pk)
            put("fingerprint", pk.take(8).lowercase())
            put("domains", JSONArray(doms))
            put("carrier", "auto")
            put("encoding", "base36")
            put("mode", "speed")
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
                        maxDown = e.optInt("max_down", 1232),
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
            effectiveMaxDown = o.optInt("effective_max_down", 1232),
            activePipeline = o.optInt("active_pipeline", 0),
            dnsErrors = o.optLong("dns_errors", 0L),
            truncatedReplies = o.optLong("truncated_replies", 0L),
            serverRefused = o.optLong("server_refused", 0L),
            verifiedResolvers = o.optInt("verified_resolvers", 0),
            candidateCount = o.optInt("candidate_count", 0),
            standbyResolvers = o.optInt("standby_resolvers", 0),
            transport = o.optString("transport", "UDP"),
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
