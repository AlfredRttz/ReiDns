package io.reidns.client.data

import android.content.Context
import io.reidns.client.model.AppSettings
import io.reidns.client.model.DEFAULT_PUBLIC_RESOLVERS
import io.reidns.client.model.ServerProfile
import io.reidns.client.model.SplitMode
import io.reidns.client.model.TunnelMode
import org.json.JSONArray
import org.json.JSONObject

class PreferencesRepo(context: Context) {
    private val prefs = context.getSharedPreferences("reidns_store_v1", Context.MODE_PRIVATE)

    fun loadProfiles(): List<ServerProfile> {
        val raw = prefs.getString("profiles", null) ?: return emptyList()
        return runCatching {
            val arr = JSONArray(raw)
            buildList {
                for (i in 0 until arr.length()) {
                    val o = arr.getJSONObject(i)
                    val domArr = o.optJSONArray("domains") ?: JSONArray()
                    val domains = List(domArr.length()) { idx -> domArr.optString(idx) }.filter { it.isNotBlank() }
                    add(
                        ServerProfile(
                            id = o.getString("id"),
                            name = o.optString("name", "ReiDns Server"),
                            uri = o.getString("uri"),
                            domains = domains,
                            pubkeyB64 = o.optString("pubkeyB64", ""),
                            fingerprint = o.optString("fingerprint", ""),
                            carrier = o.optString("carrier", "auto"),
                            encoding = o.optString("encoding", "base36"),
                            mode = o.optString("mode", "speed")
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
                }
            )
        }
        prefs.edit().putString("profiles", arr.toString()).apply()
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

    fun loadCandidateResolvers(): List<String> {
        val raw = prefs.getString("candidate_resolvers", null) ?: return DEFAULT_PUBLIC_RESOLVERS
        return runCatching {
            val arr = JSONArray(raw)
            List(arr.length()) { arr.optString(it).trim() }.filter { it.isNotEmpty() }
        }.getOrDefault(DEFAULT_PUBLIC_RESOLVERS).ifEmpty { DEFAULT_PUBLIC_RESOLVERS }
    }

    fun saveCandidateResolvers(list: List<String>) {
        prefs.edit().putString("candidate_resolvers", JSONArray(list.distinct()).toString()).apply()
    }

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
            AppSettings(
                tunnelMode = if (o.optString("tunnelMode") == "proxy") TunnelMode.PROXY else TunnelMode.VPN,
                socksPort = o.optInt("socksPort", 10808).coerceIn(1024, 65535),
                httpPort = o.optInt("httpPort", 10809).coerceIn(0, 65535),
                carrierOverride = o.optString("carrierOverride", ""),
                encodingOverride = o.optString("encodingOverride", ""),
                modeOverride = o.optString("modeOverride", ""),
                pipeline = o.optInt("pipeline", 16).coerceIn(1, 48),
                idlePollMs = o.optInt("idlePollMs", 500).coerceIn(100, 5000),
                enableFec = o.optBoolean("enableFec", true),
                enableCompression = o.optBoolean("enableCompression", true),
                tcpDns = o.optBoolean("tcpDns", false),
                ednsUdpSize = o.optInt("ednsUdpSize", 1232).coerceIn(512, 4096),
                autoReconnect = o.optBoolean("autoReconnect", true),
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
            put("pipeline", s.pipeline)
            put("idlePollMs", s.idlePollMs)
            put("enableFec", s.enableFec)
            put("enableCompression", s.enableCompression)
            put("tcpDns", s.tcpDns)
            put("ednsUdpSize", s.ednsUdpSize)
            put("autoReconnect", s.autoReconnect)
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

    fun buildEngineConfigJson(profile: ServerProfile, resolvers: List<String>, s: AppSettings): String {
        return JSONObject().apply {
            put("uri", profile.uri)
            put("resolvers", JSONArray(resolvers))
            put("carrier", s.carrierOverride)
            put("encoding", s.encodingOverride)
            put("mode", s.modeOverride)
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
            put("version", 2)
            put("profiles", JSONArray(prefs.getString("profiles", "[]") ?: "[]"))
            put("active_profile_id", loadActiveProfileId() ?: "")
            put("active_resolvers", JSONArray(loadActiveResolvers()))
            put("candidate_resolvers", JSONArray(loadCandidateResolvers()))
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
                            mode = item.optString("mode", "speed")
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
            if (list.isNotEmpty()) saveCandidateResolvers(list)
        }
        count
    }
}
