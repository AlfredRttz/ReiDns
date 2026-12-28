package io.reidns.client.nativebridge

import android.net.VpnService

object ReiDnsNative {
    @Volatile
    var loaded: Boolean = false
        private set

    @Volatile
    var loadError: String = ""
        private set

    init {
        try {
            System.loadLibrary("reidns")
            loaded = true
        } catch (t: Throwable) {
            loaded = false
            loadError = t.message ?: t.javaClass.simpleName
        }
    }

    external fun nativeVersion(): String
    external fun nativeStart(configJson: String, tunFd: Int, vpnService: VpnService?): Int
    external fun nativeStop()
    external fun nativeIsRunning(): Boolean
    external fun nativeGetStatusJson(): String
    external fun nativeGetLogsJson(sinceId: Long): String
    external fun nativeClearLogs()
    external fun nativeProbeResolversJson(
        uri: String,
        resolversCsv: String,
        carriersCsv: String,
        timeoutMs: Int,
        concurrency: Int
    ): String
    external fun nativeCancelProbe()
    external fun nativeGetProbeProgressJson(): String
    external fun nativeParseUriJson(uri: String): String
    external fun nativeBuildUri(inputJson: String): String
    external fun nativeUpdateSystemDns(dnsCsv: String)
    external fun nativePinResolver(addr: String)
    external fun nativeOnNetworkChanged()
    external fun nativeRunSelfTestJson(timeoutMs: Int): String
}
