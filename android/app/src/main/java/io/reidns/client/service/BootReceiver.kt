package io.reidns.client.service

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import io.reidns.client.ReiDnsApp
import io.reidns.client.model.TunnelMode

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        val app = context.applicationContext as? ReiDnsApp ?: return
        val settings = app.repo.loadSettings()
        if (!settings.startOnBoot || !settings.shouldAutoResume) return
        if (settings.tunnelMode == TunnelMode.VPN && VpnService.prepare(context) != null) return
        ReiDnsService.start(context)
    }
}
