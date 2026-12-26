package app.retunl.vpn

import android.net.VpnService
import android.app.StatusBarManager
import android.content.BroadcastReceiver
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.graphics.drawable.Icon
import android.os.Build
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import android.widget.Toast
import androidx.core.content.ContextCompat

class VpnTileService : TileService() {
    companion object {
        const val CHANGED = "app.retunl.vpn.STATE_CHANGED"
        private const val LABEL = "ReTunl VPN"

        fun requestAdd(ctx: Context, done: (String) -> Unit) {
            if (Build.VERSION.SDK_INT < 33) return done("manual")
            try {
                val manager = ctx.getSystemService(StatusBarManager::class.java) ?: return done("manual")
                manager.requestAddTileService(
                    ComponentName(ctx, VpnTileService::class.java), LABEL,
                    Icon.createWithResource(ctx, R.drawable.ic_retunl_vpn), ctx.mainExecutor
                ) { result ->
                    done(when (result) {
                        StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ADDED -> "added"
                        StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ALREADY_ADDED -> "present"
                        StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_NOT_ADDED -> "cancelled"
                        else -> "manual"
                    })
                }
            } catch (_: Exception) {
                done("manual")
            }
        }
    }

    private val receiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) = refresh()
    }
    private var listening = false

    override fun onStartListening() {
        super.onStartListening()
        if (!listening) {
            ContextCompat.registerReceiver(this, receiver, IntentFilter(CHANGED), ContextCompat.RECEIVER_NOT_EXPORTED)
            listening = true
        }
        refresh()
    }

    override fun onStopListening() {
        if (listening) unregisterReceiver(receiver)
        listening = false
        super.onStopListening()
    }

    private fun live() = VpnState.read(this)?.takeIf {
        it.live && (VpnState.processAlive(this) ||
            (it.state == "starting" && System.currentTimeMillis() - it.at < 15_000))
    }

    private fun refresh() {
        val vpn = live()
        val text = when (vpn?.state) {
            "running" -> "Подключено"
            "starting" -> "Подключение…"
            else -> "Отключено"
        }
        qsTile?.apply {
            label = vpn?.profile?.takeIf { it.isNotBlank() } ?: LABEL
            state = if (vpn == null) Tile.STATE_INACTIVE else Tile.STATE_ACTIVE
            if (Build.VERSION.SDK_INT >= 29) subtitle = text
            contentDescription = "$label. $text"
            updateTile()
        }
    }

    override fun onClick() {
        super.onClick()
        if (isLocked) unlockAndRun { toggle() } else toggle()
    }

    private fun toggle() {
        try {
            val vpn = live()
            if (vpn != null) {
                startService(Intent(this, RetunlVpnService::class.java)
                    .setAction(RetunlVpnService.ACTION_STOP)
                    .putExtra(RetunlVpnService.EXTRA_ID, vpn.id))
                return
            }
            if (VpnService.prepare(this) != null) {
                Toast.makeText(this, "Сначала разрешите VPN при подключении в ReTunl", Toast.LENGTH_LONG).show()
                return
            }
            ContextCompat.startForegroundService(this, Intent(this, RetunlVpnService::class.java)
                .setAction(RetunlVpnService.ACTION_TILE_START))
        } catch (_: Exception) {
            Toast.makeText(this, "Android не разрешил переключить VPN", Toast.LENGTH_LONG).show()
            refresh()
        }
    }
}
