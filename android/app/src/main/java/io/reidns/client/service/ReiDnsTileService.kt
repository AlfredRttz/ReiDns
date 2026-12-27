package io.reidns.client.service

import android.net.VpnService
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import androidx.annotation.RequiresApi
import io.reidns.client.ReiDnsApp
import io.reidns.client.model.TunnelMode
import io.reidns.client.nativebridge.ReiDnsNative

@RequiresApi(Build.VERSION_CODES.N)
class ReiDnsTileService : TileService() {
    override fun onStartListening() {
        super.onStartListening()
        syncTile()
    }

    override fun onClick() {
        super.onClick()
        val running = ReiDnsNative.loaded && ReiDnsNative.nativeIsRunning()
        if (running) {
            ReiDnsService.stop(this)
            qsTile?.state = Tile.STATE_INACTIVE
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                qsTile?.subtitle = "Standby"
            }
            qsTile?.updateTile()
            return
        }
        val app = application as ReiDnsApp
        val settings = app.repo.loadSettings()
        if (settings.tunnelMode == TunnelMode.VPN && VpnService.prepare(this) != null) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                qsTile?.subtitle = "Open app to allow VPN"
            }
            qsTile?.updateTile()
            return
        }
        ReiDnsService.start(this)
        qsTile?.state = Tile.STATE_ACTIVE
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            qsTile?.subtitle = settings.tunnelMode.label
        }
        qsTile?.updateTile()
    }

    private fun syncTile() {
        val tile = qsTile ?: return
        val running = ReiDnsNative.loaded && ReiDnsNative.nativeIsRunning()
        tile.state = if (running) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
        tile.label = "ReiDns"
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            tile.subtitle = if (running) "Online" else "Standby"
        }
        tile.updateTile()
    }
}
