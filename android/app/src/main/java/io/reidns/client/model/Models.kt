package io.reidns.client.model

enum class TunnelMode(val id: String, val label: String) {
    VPN("vpn", "VPN"),
    PROXY("proxy", "Proxy")
}

enum class SplitMode(val id: String, val label: String) {
    ALL("all", "All Apps"),
    BYPASS("bypass", "Bypass Selected"),
    ONLY("only", "Only Selected")
}

enum class TrafficProfileMode(val id: String, val label: String, val subtitle: String) {
    TURBO("turbo", "Turbo", "Max speed · cwnd 32–128/node"),
    BALANCED("balanced", "Balanced", "Smooth speed · lower battery"),
    LOW("low", "Low Data", "Conserves DNS burst & quota")
}

enum class AppLanguage(val id: String, val label: String) {
    EN("en", "English"),
    FA("fa", "فارسی")
}

data class ResolverPoolEntry(
    val addr: String,
    val carrier: String,
    val rttMs: Int,
    val lossPct: Double,
    val qnameCap: Int,
    val maxDown: Int,
    val pacerMs: Int,
    val locked: Boolean,
    val verified: Boolean,
    val failures: Int
)

data class ServerProfile(
    val id: String,
    val name: String,
    val uri: String,
    val domains: List<String> = emptyList(),
    val pubkeyB64: String = "",
    val fingerprint: String = "",
    val carrier: String = "auto",
    val encoding: String = "base36",
    val mode: String = "speed",
    val hasPsk: Boolean = false,
    val pskB64: String = "",
    val subscriptionId: String? = null
)

data class SubscriptionItem(
    val id: String,
    val name: String,
    val url: String,
    val profileCount: Int = 0,
    val lastUpdatedMs: Long = 0L,
    val lastError: String = ""
)

data class AppSettings(
    val tunnelMode: TunnelMode = TunnelMode.VPN,
    val socksPort: Int = 10808,
    val httpPort: Int = 10809,
    val carrierOverride: String = "",
    val encodingOverride: String = "",
    val modeOverride: String = "",
    val trafficProfile: TrafficProfileMode = TrafficProfileMode.TURBO,
    val lowReductionPct: Int = 35,
    val pipeline: Int = 256,
    val idlePollMs: Int = 450,
    val enableFec: Boolean = true,
    val enableCompression: Boolean = true,
    val tcpDns: Boolean = false,
    val ednsUdpSize: Int = 1400,
    val safeQname: Int = 101,
    val maxQname: Int = 253,
    val iranSafe: Boolean = false,
    val autoReconnect: Boolean = true,
    val autoDiscover: Boolean = true,
    val autoCheckUpdates: Boolean = true,
    val language: AppLanguage = AppLanguage.EN,
    val remoteDns: String = "1.1.1.1:53",
    val tunMtu: Int = 1400,
    val blockQuic: Boolean = true,
    val enableIpv6: Boolean = false,
    val startOnBoot: Boolean = false,
    val splitMode: SplitMode = SplitMode.ALL,
    val splitApps: Set<String> = emptySet(),
    val shouldAutoResume: Boolean = false
)

data class Telemetry(
    val state: String = "idle",
    val connectProgress: Int = 0,
    val connectStage: String = "idle",
    val transferVerified: Boolean = false,
    val trafficProfile: String = "turbo",
    val serverPingMs: Int = 0,
    val connectedSinceMs: Long = 0L,
    val activeResolver: String = "",
    val activeCarrier: String = "",
    val activeDomain: String = "",
    val healthyResolvers: Int = 0,
    val totalResolvers: Int = 0,
    val txBytes: Long = 0L,
    val rxBytes: Long = 0L,
    val txBps: Long = 0L,
    val rxBps: Long = 0L,
    val rttMs: Int = 0,
    val rtoMs: Int = 0,
    val lossPct: Double = 0.0,
    val queriesSent: Long = 0L,
    val responsesOk: Long = 0L,
    val retransmits: Long = 0L,
    val fecRecovered: Long = 0L,
    val activeStreams: Long = 0L,
    val totalStreams: Long = 0L,
    val reconnects: Long = 0L,
    val effectiveMaxDown: Int = 1400,
    val activePipeline: Int = 0,
    val dnsErrors: Long = 0L,
    val truncatedReplies: Long = 0L,
    val serverRefused: Long = 0L,
    val verifiedResolvers: Int = 0,
    val candidateCount: Int = 0,
    val standbyResolvers: Int = 0,
    val transport: String = "UDP",
    val cryptoSuite: String = "",
    val rekeyEpochs: Int = 0,
    val extWindow: Boolean = false,
    val qnameCap: Int = 101,
    val pacerMs: Int = 0,
    val timeoutStreak: Int = 0,
    val poolEntries: List<ResolverPoolEntry> = emptyList(),
    val lastError: String = ""
) {
    val isConnected: Boolean get() = state == "connected"
    val isBusy: Boolean get() = state == "probing" || state == "handshaking" || state == "reconnecting"
    val okRatioPct: Int
        get() = if (queriesSent > 0L) ((responsesOk * 100L) / queriesSent).toInt().coerceIn(0, 100) else 0
}

data class SelfTestReport(
    val tunnelPingMs: Int = 0,
    val dnsOk: Boolean = false,
    val dnsRttMs: Int = 0,
    val dnsServer: String = "",
    val dnsAnswers: Int = 0,
    val dnsError: String = "",
    val httpOk: Boolean = false,
    val httpRttMs: Int = 0,
    val httpStatus: Int = 0,
    val httpTarget: String = "",
    val httpError: String = ""
)

data class LogItem(
    val id: Long,
    val tsMs: Long,
    val level: String,
    val tag: String,
    val msg: String
)

data class CarrierProbe(
    val carrier: String,
    val ok: Boolean,
    val rttMs: Int,
    val maxUdpPayload: Int,
    val serverTagOk: Boolean,
    val error: String? = null
)

data class ProbeResult(
    val resolver: String,
    val reachable: Boolean,
    val serverTagOk: Boolean,
    val verified: Boolean = false,
    val bestCarrier: String?,
    val bestRttMs: Int,
    val maxUdpPayload: Int,
    val maxQname: Int = 0,
    val supportsCompress: Boolean,
    val supportsFec: Boolean,
    val workingCarriers: List<String>,
    val details: List<CarrierProbe>,
    val error: String?
)

data class ProbeProgress(
    val running: Boolean = false,
    val total: Int = 0,
    val done: Int = 0,
    val alive: Int = 0,
    val verified: Int = 0,
    val phase: String = ""
)

data class AppEntry(
    val packageName: String,
    val label: String,
    val isSystem: Boolean
)

val DEFAULT_PUBLIC_RESOLVERS = listOf(
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "149.112.112.112",
    "208.67.222.222",
    "208.67.220.220",
    "94.140.14.14",
    "94.140.15.15",
    "76.76.2.0",
    "185.228.168.9",
    "45.90.28.0",
    "194.242.2.2"
)

val PRIVACY_RESOLVERS = listOf(
    "9.9.9.9",
    "149.112.112.112",
    "194.242.2.2",
    "94.140.14.14",
    "94.140.15.15",
    "76.76.2.0",
    "76.76.10.0",
    "185.228.168.9",
    "185.228.169.9",
    "45.90.28.0",
    "45.90.30.0"
)

val REGIONAL_IRAN_RESOLVERS = listOf(
    "178.22.122.100",
    "185.51.200.2",
    "10.202.10.202",
    "10.202.10.102",
    "78.157.42.100",
    "78.157.42.101",
    "185.55.226.26",
    "185.55.225.25",
    "194.36.174.161",
    "185.55.224.24",
    "1.1.1.1",
    "8.8.8.8",
    "9.9.9.9"
)

val ALL_CARRIERS = listOf("txt", "svcb", "null", "https", "aaaa", "a", "cname")

fun formatBytes(bytes: Long): String {
    if (bytes < 1024L) return "$bytes B"
    val kb = bytes / 1024.0
    if (kb < 1024.0) return String.format("%.1f KB", kb)
    val mb = kb / 1024.0
    if (mb < 1024.0) return String.format("%.2f MB", mb)
    return String.format("%.2f GB", mb / 1024.0)
}

fun formatRate(bps: Long): String {
    if (bps < 1024L) return "$bps B/s"
    val kb = bps / 1024.0
    if (kb < 1024.0) return String.format("%.1f KB/s", kb)
    return String.format("%.2f MB/s", kb / 1024.0)
}

fun formatDuration(seconds: Long): String {
    val sec = seconds.coerceAtLeast(0L)
    return String.format("%02d:%02d:%02d", sec / 3600, (sec % 3600) / 60, sec % 60)
}
