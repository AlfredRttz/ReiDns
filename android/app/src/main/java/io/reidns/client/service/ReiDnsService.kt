package io.reidns.client.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import io.reidns.client.MainActivity
import io.reidns.client.R
import io.reidns.client.ReiDnsApp
import io.reidns.client.model.SplitMode
import io.reidns.client.model.TunnelMode
import io.reidns.client.model.formatRate
import io.reidns.client.nativebridge.ReiDnsNative
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.net.Inet4Address
import java.util.concurrent.atomic.AtomicLong

class ReiDnsService : VpnService() {
    companion object {
        const val ACTION_START = "io.reidns.client.ACTION_START"
        const val ACTION_STOP = "io.reidns.client.ACTION_STOP"
        const val ACTION_RECONNECT = "io.reidns.client.ACTION_RECONNECT"
        private const val CHANNEL_ID = "reidns_tunnel"
        private const val NOTIF_ID = 4401

        @Volatile
        var isServiceRunning: Boolean = false
            private set

        fun start(context: Context) {
            val intent = Intent(context, ReiDnsService::class.java).apply {
                action = ACTION_START
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun reconnect(context: Context) {
            val intent = Intent(context, ReiDnsService::class.java).apply {
                action = ACTION_RECONNECT
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            val intent = Intent(context, ReiDnsService::class.java).apply {
                action = ACTION_STOP
            }
            context.startService(intent)
        }

        /** Reads DNS servers from the active non-VPN network (kept strictly local, never exported). */
        @Suppress("DEPRECATION")
        fun readSystemDnsServers(context: Context): List<String> = runCatching {
            val cm = context.getSystemService(ConnectivityManager::class.java) ?: return emptyList()
            val out = LinkedHashSet<String>()
            val orderedNets = buildList {
                cm.activeNetwork?.let { add(it) }
                for (n in cm.allNetworks) {
                    if (n !in this) add(n)
                }
            }
            for (net in orderedNets) {
                val caps = cm.getNetworkCapabilities(net) ?: continue
                if (caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) continue
                if (!caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)) continue
                val lp = cm.getLinkProperties(net) ?: continue
                for (addr in lp.dnsServers) {
                    val host = addr.hostAddress ?: continue
                    // Skip loopback / link-local / IPv6 scoped addresses that cannot forward public zones.
                    if (addr.isLoopbackAddress || addr.isLinkLocalAddress || host.contains('%')) continue
                    if (addr is Inet4Address) {
                        out.add(host)
                    }
                }
            }
            out.toList()
        }.getOrDefault(emptyList())
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var startJob: Job? = null
    private var monitorJob: Job? = null
    private var netDebounceJob: Job? = null
    private var tunPfd: ParcelFileDescriptor? = null
    private var netCallback: ConnectivityManager.NetworkCallback? = null
    private val activeNetId = AtomicLong(-1L)
    private val availableNets = java.util.Collections.synchronizedSet(HashSet<Long>())

    override fun onCreate() {
        super.onCreate()
        createChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val app = application as ReiDnsApp
        val repo = app.repo

        when (intent?.action) {
            ACTION_STOP -> {
                repo.saveSettings(repo.loadSettings().copy(shouldAutoResume = false))
                startJob?.cancel()
                startJob = null
                stopEngine()
                stopSelf()
                return START_NOT_STICKY
            }
            null -> {
                if (!repo.loadSettings().shouldAutoResume) {
                    stopSelf()
                    return START_NOT_STICKY
                }
            }
        }

        val profiles = repo.loadProfiles()
        val activeId = repo.loadActiveProfileId()
        val profile = profiles.firstOrNull { it.id == activeId } ?: profiles.firstOrNull()
        if (profile == null) {
            stopSelf()
            return START_NOT_STICKY
        }
        val settings = repo.loadSettings()
        val resolvers = repo.loadActiveResolvers()
        val candidates = repo.loadCandidateResolvers()
        val systemDns = readSystemDnsServers(this)
        repo.saveSettings(settings.copy(shouldAutoResume = true))

        val startLabel = if (intent?.action == ACTION_RECONNECT) "Reconnecting ReiDns…" else "Finding live resolver…"
        promoteForeground(buildNotification(startLabel, "${candidates.size} candidates · ${profile.name}"))

        val prevJob = startJob
        prevJob?.cancel()
        startJob = scope.launch {
            prevJob?.join()
            stopEngineOnly()
            if (!isActive) return@launch
            if (!ReiDnsNative.loaded) {
                updateNotification("Native core unavailable", ReiDnsNative.loadError)
                stopSelf()
                return@launch
            }

            var tunFd = -1
            var pendingPfd: ParcelFileDescriptor? = null
            if (settings.tunnelMode == TunnelMode.VPN) {
                val builder = Builder()
                    .setSession("ReiDns")
                    .setMtu(settings.tunMtu)
                    .addAddress("10.77.0.2", 30)
                    .addRoute("0.0.0.0", 0)
                    .addDnsServer("10.77.0.1")

                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    builder.setMetered(false)
                }

                if (settings.enableIpv6) {
                    runCatching {
                        builder.addAddress("fd77::2", 126)
                        builder.addRoute("::", 0)
                    }
                }

                when (settings.splitMode) {
                    SplitMode.ALL -> {
                        runCatching { builder.addDisallowedApplication(packageName) }
                    }
                    SplitMode.BYPASS -> {
                        runCatching { builder.addDisallowedApplication(packageName) }
                        for (pkg in settings.splitApps) {
                            if (pkg != packageName) {
                                runCatching { builder.addDisallowedApplication(pkg) }
                            }
                        }
                    }
                    SplitMode.ONLY -> {
                        val allowed = settings.splitApps.filter { it != packageName }
                        if (allowed.isEmpty()) {
                            runCatching { builder.addDisallowedApplication(packageName) }
                        } else {
                            for (pkg in allowed) {
                                runCatching { builder.addAllowedApplication(pkg) }
                            }
                        }
                    }
                }

                val pfd = runCatching { builder.establish() }.getOrNull()
                if (pfd == null) {
                    updateNotification("VPN permission required", "Open ReiDns and grant VPN access")
                    stopSelf()
                    return@launch
                }
                if (!isActive) {
                    runCatching { pfd.close() }
                    return@launch
                }
                pendingPfd = pfd
                tunFd = pfd.detachFd()
                pendingPfd = null
                tunPfd = null
            }

            val cfgJson = repo.buildEngineConfigJson(profile, resolvers, candidates, systemDns, settings)
            val vpnObj: VpnService? = if (tunFd >= 0) this@ReiDnsService else null
            val rc = runCatching { ReiDnsNative.nativeStart(cfgJson, tunFd, vpnObj) }.getOrElse {
                runCatching { pendingPfd?.close() }
                -1
            }
            if (rc != 0) {
                updateNotification("Start failed", "Open ReiDns Diagnostics to view logs")
                isServiceRunning = false
                stopSelf()
                return@launch
            }
            isServiceRunning = true
            registerNetworkCallback()
            startMonitorLoop(profile.name, settings.tunnelMode)
        }

        return START_STICKY
    }

    /**
     * Tracks underlying non-VPN network loss/handover with debouncing so secondary interfaces
     * (like captive-portal checks or dual-SIM background radios) never cause spurious 1s reconnects!
     */
    private fun registerNetworkCallback() {
        unregisterNetworkCallback()
        runCatching {
            val cm = getSystemService(ConnectivityManager::class.java) ?: return
            val req = NetworkRequest.Builder()
                .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                .build()
            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    val nid = networkHandleOf(network)
                    availableNets.add(nid)
                    val cur = activeNetId.get()
                    if (cur == -1L) {
                        activeNetId.set(nid)
                        return
                    }
                    if (cur != nid && !availableNets.contains(cur)) {
                        activeNetId.set(nid)
                        scheduleNetworkReset()
                    }
                }

                override fun onLost(network: Network) {
                    val nid = networkHandleOf(network)
                    availableNets.remove(nid)
                    if (activeNetId.get() == nid) {
                        // If another non-VPN network (e.g. Wi-Fi came up before Cellular tore down)
                        // is already available, switch immediately instead of waiting for 18s timeout!
                        val replacement = synchronized(availableNets) { availableNets.firstOrNull() }
                        if (replacement != null) {
                            activeNetId.set(replacement)
                            scheduleNetworkReset()
                        }
                    }
                }
            }
            cm.registerNetworkCallback(req, cb)
            netCallback = cb
        }
    }

    private fun networkHandleOf(network: Network): Long =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) network.networkHandle
        else network.hashCode().toLong()

    private fun scheduleNetworkReset() {
        netDebounceJob?.cancel()
        netDebounceJob = scope.launch {
            delay(1600L)
            if (isActive && ReiDnsNative.loaded && ReiDnsNative.nativeIsRunning()) {
                val freshDns = readSystemDnsServers(this@ReiDnsService)
                ReiDnsNative.nativeUpdateSystemDns(freshDns.joinToString(","))
                ReiDnsNative.nativeOnNetworkChanged()
            }
        }
    }

    private fun unregisterNetworkCallback() {
        netDebounceJob?.cancel()
        netDebounceJob = null
        val cb = netCallback ?: return
        netCallback = null
        activeNetId.set(-1L)
        availableNets.clear()
        runCatching {
            val cm = getSystemService(ConnectivityManager::class.java)
            cm?.unregisterNetworkCallback(cb)
        }
    }

    private fun startMonitorLoop(profileName: String, mode: TunnelMode) {
        monitorJob?.cancel()
        monitorJob = scope.launch {
            while (isActive && ReiDnsNative.loaded && ReiDnsNative.nativeIsRunning()) {
                val raw = ReiDnsNative.nativeGetStatusJson()
                val obj = runCatching { JSONObject(raw) }.getOrNull()
                if (obj != null) {
                    val state = obj.optString("state", "idle")
                    val carrier = obj.optString("active_carrier", "")
                    val rtt = obj.optInt("rtt_ms", 0)
                    val rxBps = obj.optLong("rx_bps", 0L)
                    val txBps = obj.optLong("tx_bps", 0L)
                    val resolver = obj.optString("active_resolver", "")
                    val standby = obj.optInt("standby_resolvers", 0)
                    val lastErr = obj.optString("last_error", "")
                    val title = when (state) {
                        "connected" -> buildList {
                            add("ReiDns · ${mode.label}")
                            if (carrier.isNotBlank()) add(carrier)
                            if (rtt > 0) add("${rtt}ms")
                            if (standby > 0) add("+$standby bak")
                        }.joinToString(" · ")
                        "probing" -> "Finding live resolver…"
                        "handshaking" -> "Handshaking…"
                        "reconnecting" -> "Reconnecting…"
                        "error" -> "ReiDns · Error"
                        else -> "ReiDns · $state"
                    }
                    val detail = when {
                        state == "connected" -> "↓ ${formatRate(rxBps)}  ↑ ${formatRate(txBps)}  ·  ${resolver.ifBlank { profileName }}"
                        state == "error" && lastErr.isNotBlank() -> lastErr
                        else -> profileName
                    }
                    updateNotification(title, detail)
                }
                delay(1500L)
            }
            isServiceRunning = false
        }
    }

    private fun stopEngineOnly() {
        unregisterNetworkCallback()
        monitorJob?.cancel()
        monitorJob = null
        if (ReiDnsNative.loaded) {
            runCatching { ReiDnsNative.nativeStop() }
        }
        runCatching { tunPfd?.close() }
        tunPfd = null
        isServiceRunning = false
    }

    private fun stopEngine() {
        stopEngineOnly()
        stopForeground(STOP_FOREGROUND_REMOVE)
    }

    override fun onRevoke() {
        val app = application as ReiDnsApp
        app.repo.saveSettings(app.repo.loadSettings().copy(shouldAutoResume = false))
        startJob?.cancel()
        startJob = null
        stopEngine()
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
        startJob?.cancel()
        startJob = null
        stopEngine()
        scope.cancel()
        super.onDestroy()
    }

    private fun createChannel() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val nm = getSystemService(NotificationManager::class.java)
            val ch = NotificationChannel(
                CHANNEL_ID,
                "ReiDns Tunnel",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                setShowBadge(false)
                description = "Ongoing encrypted DNS tunnel status"
            }
            nm.createNotificationChannel(ch)
        }
    }

    private fun promoteForeground(notification: Notification) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(
                NOTIF_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
            )
        } else {
            startForeground(NOTIF_ID, notification)
        }
    }

    private fun updateNotification(title: String, text: String) {
        val nm = getSystemService(NotificationManager::class.java)
        nm.notify(NOTIF_ID, buildNotification(title, text))
    }

    private fun buildNotification(title: String, text: String): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openPi = PendingIntent.getActivity(
            this,
            0,
            openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val stopIntent = Intent(this, ReiDnsService::class.java).apply {
            action = ACTION_STOP
        }
        val stopPi = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        val reconnectIntent = Intent(this, ReiDnsService::class.java).apply {
            action = ACTION_RECONNECT
        }
        val reconnectPi = PendingIntent.getService(
            this,
            2,
            reconnectIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
        return NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_reidns)
            .setContentTitle(title)
            .setContentText(text)
            .setContentIntent(openPi)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setSilent(true)
            .setColor(0xFF704221.toInt())
            .addAction(0, "Reconnect", reconnectPi)
            .addAction(0, "Disconnect", stopPi)
            .build()
    }
}
