package io.reidns.client.data

import android.content.Context
import io.reidns.client.model.AppLanguage
import io.reidns.client.model.AppSettings
import io.reidns.client.model.DEFAULT_PUBLIC_RESOLVERS
import io.reidns.client.model.ServerProfile
import io.reidns.client.model.SplitMode
import io.reidns.client.model.SubscriptionItem
import io.reidns.client.model.TrafficProfileMode
import io.reidns.client.model.TunnelMode
import org.json.JSONArray
import org.json.JSONObject
import java.io.File

class PreferencesRepo(context: Context) {
    private val prefs = context.getSharedPreferences("reidns_store_v1", Context.MODE_PRIVATE)
    private val poolFile = File(context.filesDir, "resolvers_pool.txt")

    companion object {
        private val IPV4_EXTRACT_RE = Regex("""\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?::(\d{1,5}))?\b""")
        private val IPV6_RE = Regex("""^(\[[0-9a-fA-F:]+\](:\d{1,5})?|[0-9a-fA-F:]+:[0-9a-fA-F:]+)$""")

        /**
         * Parses any resolver list file (`.txt`, `.csv`, Windows CRLF + UTF-8 BOM, scanner output)
         * extracting valid IPv4[:port] and IPv6 addresses while ignoring comments and duplicates.
         */
        fun parseResolverText(raw: String): List<String> {
            val out = LinkedHashSet<String>()
            val cleaned = raw.removePrefix("\uFEFF")
            for (line in cleaned.lineSequence()) {
                val stripped = line.removePrefix("\uFEFF").substringBefore('#').substringBefore(';').trim()
                if (stripped.isEmpty()) continue
                var matchedV4 = false
                for (m in IPV4_EXTRACT_RE.findAll(stripped)) {
                    val ip = m.groupValues[1]
                    val portStr = m.groupValues[2]
                    if (ip.split('.').all { it.toIntOrNull() in 0..255 }) {
                        val portOk = portStr.isEmpty() || (portStr.toIntOrNull() in 1..65535)
                        if (portOk) {
                            out.add(if (portStr.isNotEmpty() && portStr != "53") "$ip:$portStr" else ip)
                            matchedV4 = true
                        }
                    }
                }
                if (!matchedV4) {
                    for (tok in stripped.split(',', ' ', '\t')) {
                        val item = tok.trim()
                        if (item.isNotEmpty() && IPV6_RE.matches(item)) {
                            out.add(item)
                        }
                    }
                }
            }
            return out.toList()
        }
    }

    fun loadProfiles(): List<ServerProfile> {
        val raw = prefs.getString("profiles", null) ?: return emptyList()
        return runCatching {
            val arr = JSONArray(raw)
            buildList {
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    val domArr = o.optJSONArray("domains") ?: JSONArray()
                    val domains = List(domArr.length()) { idx -> domArr.optString(idx) }.filter { it.isNotBlank() }
                    val uri = o.getString("uri")
                    val pskB64 = o.optString("pskB64", "")
                    val hasPsk = o.optBoolean("hasPsk", pskB64.isNotBlank() || uri.contains("psk="))
                    add(
                        ServerProfile(
                            id = o.getString("id"),
                            name = o.optString("name", "ReiDns Server"),
                            uri = uri,
                            domains = domains,
                            pubkeyB64 = o.optString("pubkeyB64", ""),
                            fingerprint = o.optString("fingerprint", ""),
                            carrier = o.optString("carrier", "auto"),
                            encoding = o.optString("encoding", "base36"),
                            mode = o.optString("mode", "speed"),
                            hasPsk = hasPsk,
                            pskB64 = pskB64,
                            subscriptionId = o.optString("subscriptionId", "").takeIf { it.isNotBlank() }
                        )
                    )
                }
            }
        }.getOrDefault(emptyList())
    }

    fun saveProfiles(list: List<ServerProfile>) {
        val arr = JSONArray()
        for (p in list) {
            arr.put(
                JSONObject().apply {
                    put("id", p.id)
                    put("name", p.name)
                    put("uri", p.uri)
                    put("domains", JSONArray(p.domains))
                    put("pubkeyB64", p.pubkeyB64)
                    put("fingerprint", p.fingerprint)
                    put("carrier", p.carrier)
                    put("encoding", p.encoding)
                    put("mode", p.mode)
                    put("hasPsk", p.hasPsk)
                    put("pskB64", p.pskB64)
                    if (!p.subscriptionId.isNullOrBlank()) {
                        put("subscriptionId", p.subscriptionId)
                    }
                }
            )
        }
        prefs.edit().putString("profiles", arr.toString()).apply()
    }

    fun loadSubscriptions(): List<SubscriptionItem> {
        val raw = prefs.getString("subscriptions", null) ?: return emptyList()
        return runCatching {
            val arr = JSONArray(raw)
            buildList {
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    val url = o.optString("url", "").trim()
                    if (url.isBlank()) continue
                    add(
                        SubscriptionItem(
                            id = o.optString("id").ifBlank { java.util.UUID.randomUUID().toString() },
                            name = o.optString("name", "Subscription"),
                            url = url,
                            profileCount = o.optInt("profileCount", 0),
                            lastUpdatedMs = o.optLong("lastUpdatedMs", 0L),
                            lastError = o.optString("lastError", "")
                        )
                    )
                }
            }
        }.getOrDefault(emptyList())
    }

    fun saveSubscriptions(list: List<SubscriptionItem>) {
        val arr = JSONArray()
        for (sub in list) {
            arr.put(
                JSONObject().apply {
                    put("id", sub.id)
                    put("name", sub.name)
                    put("url", sub.url)
                    put("profileCount", sub.profileCount)
                    put("lastUpdatedMs", sub.lastUpdatedMs)
                    put("lastError", sub.lastError)
                }
            )
        }
        prefs.edit().putString("subscriptions", arr.toString()).apply()
    }

    fun loadLastUpdateCheckMs(): Long = prefs.getLong("last_update_check_ms", 0L)

    fun saveLastUpdateCheckMs(ts: Long) {
        prefs.edit().putLong("last_update_check_ms", ts).apply()
    }

    fun loadActiveProfileId(): String? = prefs.getString("active_profile_id", null)

    fun saveActiveProfileId(id: String?) {
        prefs.edit().putString("active_profile_id", id).apply()
    }

    fun loadActiveResolvers(): List<String> {
        val raw = prefs.getString("active_resolvers", null) ?: return listOf("1.1.1.1", "8.8.8.8")
        return runCatching {
            val arr = JSONArray(raw)
            List(arr.length()) { arr.optString(it).trim() }.filter { it.isNotEmpty() }
        }.getOrDefault(listOf("1.1.1.1", "8.8.8.8")).ifEmpty { listOf("1.1.1.1", "8.8.8.8") }
    }

    fun saveActiveResolvers(list: List<String>) {
        prefs.edit().putString("active_resolvers", JSONArray(list.distinct()).toString()).apply()
    }

    /** Persists verified working resolvers across restarts for instant (<0.5s) reconnects. */
    fun loadLastGoodResolvers(): List<String> {
        val raw = prefs.getString("last_good_resolvers", null) ?: return emptyList()
        return runCatching {
            val arr = JSONArray(raw)
            List(arr.length()) { arr.optString(it).trim() }.filter { it.isNotEmpty() }
        }.getOrDefault(emptyList())
    }

    fun saveLastGoodResolvers(list: List<String>) {
        val clean = list.map { it.trim().removeSuffix(":53") }.filter { it.isNotEmpty() }.distinct().take(16)
        if (clean.isNotEmpty()) {
            prefs.edit().putString("last_good_resolvers", JSONArray(clean).toString()).apply()
        }
    }

    /** Reads the potentially large candidate resolver pool from `filesDir/resolvers_pool.txt`. */
    fun loadCandidateResolvers(): List<String> {
        if (poolFile.exists()) {
            val loaded = runCatching { parseResolverText(poolFile.readText()) }.getOrDefault(emptyList())
            if (loaded.isNotEmpty()) return loaded
        }
        val legacy = prefs.getString("candidate_resolvers", null)
        if (legacy != null) {
            val list = runCatching {
                val arr = JSONArray(legacy)
                List(arr.length()) { arr.optString(it).trim() }.filter { it.isNotEmpty() }
            }.getOrDefault(emptyList())
            if (list.isNotEmpty()) {
                saveCandidateResolvers(list, loadCandidateSourceName())
                prefs.edit().remove("candidate_resolvers").apply()
                return list
            }
        }
        return DEFAULT_PUBLIC_RESOLVERS
    }

    fun saveCandidateResolvers(list: List<String>, sourceName: String? = null) {
        val distinct = list.map { it.trim() }.filter { it.isNotEmpty() }.distinct()
        runCatching {
            val tmp = File(poolFile.parentFile, "resolvers_pool.txt.tmp")
            tmp.writeText(distinct.joinToString("\n"))
            if (!tmp.renameTo(poolFile)) {
                poolFile.writeText(distinct.joinToString("\n"))
                tmp.delete()
            }
        }
        if (sourceName != null) {
            prefs.edit().putString("candidate_source_name", sourceName).apply()
        }
    }

    fun loadCandidateSourceName(): String =
        prefs.getString("candidate_source_name", "Built-in defaults") ?: "Built-in defaults"

    fun loadSettings(): AppSettings {
        val raw = prefs.getString("settings", null) ?: return AppSettings()
        return runCatching {
            val o = JSONObject(raw)
            val appsArr = o.optJSONArray("splitApps") ?: JSONArray()
            val apps = buildSet {
                for (i in 0 until appsArr.length()) {
                    val pkg = appsArr.optString(i)
                    if (pkg.isNotBlank()) add(pkg)
                }
            }
            val savedPipe = o.optInt("pipeline", 256)
            val savedEdns = o.optInt("ednsUdpSize", 1400)
            AppSettings(
                tunnelMode = if (o.optString("tunnelMode") == "proxy") TunnelMode.PROXY else TunnelMode.VPN,
                socksPort = o.optInt("socksPort", 10808).coerceIn(1024, 65535),
                httpPort = o.optInt("httpPort", 10809).coerceIn(0, 65535),
                carrierOverride = o.optString("carrierOverride", ""),
                encodingOverride = o.optString("encodingOverride", ""),
                modeOverride = o.optString("modeOverride", ""),
                trafficProfile = when (o.optString("trafficProfile")) {
                    "balanced" -> TrafficProfileMode.BALANCED
                    "low" -> TrafficProfileMode.LOW
                    else -> TrafficProfileMode.TURBO
                },
                lowReductionPct = o.optInt("lowReductionPct", 35).coerceIn(10, 90),
                // Automatically upgrade legacy v0.6/v0.7 192/1232 defaults to v0.8 Turbo 256/1400!
                pipeline = if (savedPipe <= 192) 256 else savedPipe.coerceIn(16, 256),
                idlePollMs = o.optInt("idlePollMs", 450).coerceIn(100, 5000),
                enableFec = o.optBoolean("enableFec", true),
                enableCompression = o.optBoolean("enableCompression", true),
                tcpDns = o.optBoolean("tcpDns", false),
                ednsUdpSize = if (savedEdns <= 1232) 1400 else savedEdns.coerceIn(512, 4096),
                safeQname = o.optInt("safeQname", 101).coerceIn(101, 253),
                maxQname = o.optInt("maxQname", 253).coerceIn(101, 253),
                iranSafe = o.optBoolean("iranSafe", false),
                autoReconnect = o.optBoolean("autoReconnect", true),
                autoDiscover = o.optBoolean("autoDiscover", true),
                autoCheckUpdates = o.optBoolean("autoCheckUpdates", true),
                language = if (o.optString("language") == "fa") AppLanguage.FA else AppLanguage.EN,
                remoteDns = o.optString("remoteDns", "1.1.1.1:53"),
                tunMtu = o.optInt("tunMtu", 1400).coerceIn(1200, 1500),
                blockQuic = o.optBoolean("blockQuic", true),
                enableIpv6 = o.optBoolean("enableIpv6", false),
                startOnBoot = o.optBoolean("startOnBoot", false),
                splitMode = when (o.optString("splitMode")) {
                    "bypass" -> SplitMode.BYPASS
                    "only" -> SplitMode.ONLY
                    else -> SplitMode.ALL
                },
                splitApps = apps,
                shouldAutoResume = o.optBoolean("shouldAutoResume", false)
            )
        }.getOrDefault(AppSettings())
    }

    fun saveSettings(s: AppSettings) {
        val o = JSONObject().apply {
            put("tunnelMode", s.tunnelMode.id)
            put("socksPort", s.socksPort)
            put("httpPort", s.httpPort)
            put("carrierOverride", s.carrierOverride)
            put("encodingOverride", s.encodingOverride)
            put("modeOverride", s.modeOverride)
            put("trafficProfile", s.trafficProfile.id)
            put("lowReductionPct", s.lowReductionPct)
            put("pipeline", s.pipeline)
            put("idlePollMs", s.idlePollMs)
            put("enableFec", s.enableFec)
            put("enableCompression", s.enableCompression)
            put("tcpDns", s.tcpDns)
            put("ednsUdpSize", s.ednsUdpSize)
            put("safeQname", s.safeQname)
            put("maxQname", s.maxQname)
            put("iranSafe", s.iranSafe)
            put("autoReconnect", s.autoReconnect)
            put("autoDiscover", s.autoDiscover)
            put("autoCheckUpdates", s.autoCheckUpdates)
            put("language", s.language.id)
            put("remoteDns", s.remoteDns)
            put("tunMtu", s.tunMtu)
            put("blockQuic", s.blockQuic)
            put("enableIpv6", s.enableIpv6)
            put("startOnBoot", s.startOnBoot)
            put("splitMode", s.splitMode.id)
            put("splitApps", JSONArray(s.splitApps.toList()))
            put("shouldAutoResume", s.shouldAutoResume)
        }
        prefs.edit().putString("settings", o.toString()).apply()
    }

    fun buildEngineConfigJson(
        profile: ServerProfile,
        resolvers: List<String>,
        candidateResolvers: List<String>,
        systemDns: List<String>,
        s: AppSettings
    ): String {
        return JSONObject().apply {
            put("uri", profile.uri)
            put("resolvers", JSONArray(resolvers))
            put("candidate_resolvers", JSONArray(candidateResolvers))
            put("system_dns", JSONArray(systemDns))
            put("cached_resolvers", JSONArray(loadLastGoodResolvers()))
            put("safe_qname", s.safeQname)
            put("max_qname", s.maxQname)
            put("iran_safe", s.iranSafe)
            put("auto_discover", s.autoDiscover)
            put("carrier", s.carrierOverride)
            put("encoding", s.encodingOverride)
            put("mode", s.modeOverride)
            put("traffic_profile", s.trafficProfile.id)
            put("low_reduction_pct", s.lowReductionPct)
            put("pipeline", s.pipeline)
            put("idle_poll_ms", s.idlePollMs)
            put("enable_fec", s.enableFec)
            put("enable_compression", s.enableCompression)
            put("tcp_dns", s.tcpDns)
            put("edns_udp_size", s.ednsUdpSize)
            put("auto_reconnect", s.autoReconnect)
            put("socks_bind", "127.0.0.1:${s.socksPort}")
            put("http_bind", if (s.httpPort > 0) "127.0.0.1:${s.httpPort}" else "")
            put("remote_dns", s.remoteDns.ifBlank { "1.1.1.1:53" })
            put("tun_mtu", s.tunMtu)
            put("block_quic", s.blockQuic)
            put("tun_ipv4", "10.77.0.2")
            put("tun_ipv6", if (s.enableIpv6) "fd77::2" else "")
        }.toString()
    }

    fun exportBackupJson(): String {
        return JSONObject().apply {
            put("app", "ReiDns")
            put("version", 4)
            put("profiles", JSONArray(prefs.getString("profiles", "[]") ?: "[]"))
            put("active_profile_id", loadActiveProfileId() ?: "")
            put("active_resolvers", JSONArray(loadActiveResolvers()))
            put("candidate_resolvers", JSONArray(loadCandidateResolvers().take(500)))
            put("candidate_source_name", loadCandidateSourceName())
        }.toString(2)
    }

    fun importBackupJson(raw: String): Result<Int> = runCatching {
        val o = JSONObject(raw.trim())
        if (o.optString("app") != "ReiDns") {
            throw IllegalArgumentException("Not a ReiDns backup JSON")
        }
        var count = 0
        val pArr = o.optJSONArray("profiles")
        if (pArr != null) {
            val list = buildList {
                for (i in 0 until pArr.length()) {
                    val item = pArr.getJSONObject(i)
                    val uri = item.optString("uri", "")
                    if (uri.isBlank()) continue
                    val domArr = item.optJSONArray("domains") ?: JSONArray()
                    val domains = List(domArr.length()) { idx -> domArr.optString(idx) }.filter { it.isNotBlank() }
                    val pskB64 = item.optString("pskB64", "")
                    add(
                        ServerProfile(
                            id = item.optString("id").ifBlank { java.util.UUID.randomUUID().toString() },
                            name = item.optString("name", "ReiDns Server"),
                            uri = uri,
                            domains = domains,
                            pubkeyB64 = item.optString("pubkeyB64", ""),
                            fingerprint = item.optString("fingerprint", ""),
                            carrier = item.optString("carrier", "auto"),
                            encoding = item.optString("encoding", "base36"),
                            mode = item.optString("mode", "speed"),
                            hasPsk = item.optBoolean("hasPsk", pskB64.isNotBlank() || uri.contains("psk=")),
                            pskB64 = pskB64
                        )
                    )
                }
            }
            if (list.isNotEmpty()) {
                saveProfiles(list)
                count = list.size
                val activeId = o.optString("active_profile_id", "")
                saveActiveProfileId(list.firstOrNull { it.id == activeId }?.id ?: list.first().id)
            }
        }
        o.optJSONArray("active_resolvers")?.let { arr ->
            val list = List(arr.length()) { arr.optString(it).trim() }.filter { it.isNotEmpty() }
            if (list.isNotEmpty()) saveActiveResolvers(list)
        }
        o.optJSONArray("candidate_resolvers")?.let { arr ->
            val list = List(arr.length()) { arr.optString(it).trim() }.filter { it.isNotEmpty() }
            if (list.isNotEmpty()) {
                saveCandidateResolvers(list, o.optString("candidate_source_name", "Backup"))
            }
        }
        count
    }
}
