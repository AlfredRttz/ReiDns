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
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private var monitorJob: Job? = null
    private var tunPfd: ParcelFileDescriptor? = null
    private var netCallback: ConnectivityManager.NetworkCallback? = null
    private val lastNetId = AtomicLong(-1L)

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
        repo.saveSettings(settings.copy(shouldAutoResume = true))

        val startLabel = if (intent?.action == ACTION_RECONNECT) "Reconnecting ReiDns…" else "Starting ReiDns…"
        promoteForeground(buildNotification(startLabel, profile.name))

        scope.launch {
            stopEngineOnly()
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
                        for (pkg in settings.splitApps) {
                            if (pkg != packageName) {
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
                pendingPfd = pfd
                tunFd = pfd.detachFd()
                pendingPfd = null
                tunPfd = null
            }

            val cfgJson = repo.buildEngineConfigJson(profile, resolvers, settings)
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
                    val nid = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                        network.networkHandle
                    } else {
                        network.hashCode().toLong()
                    }
                    val prev = lastNetId.getAndSet(nid)
                    if (prev != -1L && prev != nid && ReiDnsNative.loaded && ReiDnsNative.nativeIsRunning()) {
                        ReiDnsNative.nativeOnNetworkChanged()
                    }
                }
            }
            cm.registerNetworkCallback(req, cb)
            netCallback = cb
        }
    }

    private fun unregisterNetworkCallback() {
        val cb = netCallback ?: return
        netCallback = null
        lastNetId.set(-1L)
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
                    val lastErr = obj.optString("last_error", "")
                    val title = when (state) {
                        "connected" -> buildList {
                            add("ReiDns · ${mode.label}")
                            if (carrier.isNotBlank()) add(carrier)
                            if (rtt > 0) add("${rtt}ms")
                        }.joinToString(" · ")
                        "probing" -> "Probing DNS carriers…"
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
        stopEngine()
        stopSelf()
        super.onRevoke()
    }

    override fun onDestroy() {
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
            .setColor(0xFF10E5A5.toInt())
            .addAction(0, "Reconnect", reconnectPi)
            .addAction(0, "Disconnect", stopPi)
            .build()
    }
}
