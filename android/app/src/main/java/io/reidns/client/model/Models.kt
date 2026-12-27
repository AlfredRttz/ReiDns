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

data class ServerProfile(
    val id: String,
    val name: String,
    val uri: String,
    val domains: List<String> = emptyList(),
    val pubkeyB64: String = "",
    val fingerprint: String = "",
    val carrier: String = "auto",
    val encoding: String = "base36",
    val mode: String = "speed"
)

data class AppSettings(
    val tunnelMode: TunnelMode = TunnelMode.VPN,
    val socksPort: Int = 10808,
    val httpPort: Int = 10809,
    val carrierOverride: String = "",
    val encodingOverride: String = "",
    val modeOverride: String = "",
    val pipeline: Int = 8,
    val idlePollMs: Int = 600,
    val enableFec: Boolean = true,
    val enableCompression: Boolean = true,
    val tcpDns: Boolean = false,
    val ednsUdpSize: Int = 1232,
    val autoReconnect: Boolean = true,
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
    val lastError: String = ""
) {
    val isConnected: Boolean get() = state == "connected"
    val isBusy: Boolean get() = state == "probing" || state == "handshaking" || state == "reconnecting"
}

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
    val serverTagOk: Boolean
)

data class ProbeResult(
    val resolver: String,
    val reachable: Boolean,
    val serverTagOk: Boolean,
    val bestCarrier: String?,
    val bestRttMs: Int,
    val maxUdpPayload: Int,
    val supportsCompress: Boolean,
    val supportsFec: Boolean,
    val workingCarriers: List<String>,
    val details: List<CarrierProbe>,
    val error: String?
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
