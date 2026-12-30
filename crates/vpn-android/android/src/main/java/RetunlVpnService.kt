package app.retunl.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.IntentFilter
import android.content.Intent
import android.net.TrafficStats
import android.os.Process
import android.os.SystemClock
import androidx.core.content.ContextCompat
import org.json.JSONObject
import java.util.concurrent.TimeUnit
import java.util.concurrent.ScheduledFuture
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import io.nekohasekai.libbox.CommandServer
import io.nekohasekai.libbox.Libbox
import io.nekohasekai.libbox.OverrideOptions
import java.util.concurrent.Executors

/**
 * The main connection. Runs in its own process (":vpn"): it holds the tunnel
 * and sing-box, and outlives ReTunl's window. Starts and stops one at a time,
 * in order, on [work]; reports its state through [VpnState].
 */
class RetunlVpnService : VpnService() {
    companion object {
        const val ACTION_INFO = "app.retunl.vpn.INFO"
        const val ACTION_TILE_START = "app.retunl.vpn.TILE_START"
        const val ACTION_START = "app.retunl.vpn.START"
        const val ACTION_STOP = "app.retunl.vpn.STOP"
        const val EXTRA_ID = "id"
        private const val CHANNEL = "vpn"
        private const val NOTE = 1
        private const val INTERRUPTION_NOTE = 2
    }

    // These entry points only prepare data; they never initialize an Activity.
    private external fun prepareTile(dataDir: String): String
    private external fun tileAddresses(): String

    @Volatile var tun: ParcelFileDescriptor? = null
    private val work = Executors.newSingleThreadScheduledExecutor()
    private var server: CommandServer? = null
    private var current: String? = null
    @Volatile private var finished = true

    private var ticker: ScheduledFuture<*>? = null
    private var controllerPort = 0
    private var profile = ""
    private var addresses = ""
    private var speed = ""

    private val info = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            later {
                if (server != null && controllerPort == intent.getIntExtra("port", -1)) {
                    val name = intent.getStringExtra("profile").orEmpty().take(80)
                    if (profile != name) {
                        profile = name
                        current?.let { VpnState.write(this@RetunlVpnService, it, "running", profile = name) }
                    }
                    addresses = intent.getStringExtra("addresses").orEmpty()
                    refreshNote()
                }
            }
        }
    }

    private fun refreshNote() {
        if (finished || server == null) return
        val nm = getSystemService(NotificationManager::class.java)
        runCatching { nm.notify(NOTE, notification(true)) }
    }

    // The service outlives the webview. Measure ReTunl's UID only.
    private fun startTicker() {
        val uid = Process.myUid()
        var last = SystemClock.elapsedRealtime()
        var down = TrafficStats.getUidRxBytes(uid)
        var up = TrafficStats.getUidTxBytes(uid)
        if (down < 0 || up < 0) return
        ticker = work.scheduleWithFixedDelay({
            val now = SystemClock.elapsedRealtime()
            val rx = TrafficStats.getUidRxBytes(uid)
            val tx = TrafficStats.getUidTxBytes(uid)
            val dt = (now - last).coerceAtLeast(1)
            fun rate(bytes: Long): String {
                val kb = bytes.coerceAtLeast(0) * 1000.0 / dt / 1024
                return if (kb >= 1024) "%.1f МБ/с".format(kb / 1024) else "%.0f КБ/с".format(kb)
            }
            speed = "↓ ${rate(rx - down)}   ↑ ${rate(tx - up)}"
            last = now
            down = rx
            up = tx
            refreshNote()
        }, 3, 3, TimeUnit.SECONDS)
    }

    override fun onCreate() {
        super.onCreate()
        Boxes.setup(applicationContext, "libbox-vpn")
        Boxes.vpnService = this
        ContextCompat.registerReceiver(this, info, IntentFilter(ACTION_INFO), ContextCompat.RECEIVER_NOT_EXPORTED)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        val id = intent?.getStringExtra(EXTRA_ID)
        when (intent?.action) {
            ACTION_TILE_START -> {
                if (!finished) return START_NOT_STICKY
                finished = false
                foreground(connected = false)
                VpnState.write(this, "main", "starting")
                work.execute { start("main", fromTile = true) }
            }
            ACTION_START -> {
                // started with startForegroundService: in the foreground right away
                finished = false
                foreground(connected = false)
                if (id != null) work.execute { start(id) } else work.execute { stop(null, null) }
            }
            // «Отключить» in the notification has no id: whatever runs
            else -> work.execute { stop(id, null) }
        }
        return START_NOT_STICKY
    }

    override fun onRevoke() {
        work.execute { stop(null, "VPN выключили в настройках Android, или его занял другой VPN.") }
    }

    override fun onDestroy() {
        unregisterReceiver(info)
        ticker?.cancel(false)
        current?.let { recordStop(it, "Android остановил VPN-службу.") }
        server?.let { Boxes.close(it) }
        server = null
        current = null
        if (Boxes.vpnService === this) Boxes.vpnService = null
        closeTun()
        work.shutdownNow()
        super.onDestroy()
    }

    private fun start(id: String, fromTile: Boolean = false) {
        getSystemService(NotificationManager::class.java).cancel(INTERRUPTION_NOTE)
        ticker?.cancel(false)
        profile = ""
        addresses = ""
        speed = ""
        server?.let { Boxes.close(it) }
        server = null
        current = id
        try {
            val prepared = if (fromTile) {
                check(VpnService.prepare(this) == null) { "Нет разрешения на VPN" }
                System.loadLibrary("retunl_lib")
                JSONObject(prepareTile(dataDir.absolutePath)).also {
                    check(!it.has("error")) { it.getString("error") }
                    profile = it.getString("profile").take(80)
                }
            } else null
            val config = prepared?.getString("config") ?: VpnState.config(this).readText()
            if (fromTile) Libbox.checkConfig(config)
            controllerPort = JSONObject(config).optJSONObject("experimental")?.optJSONObject("clash_api")
                ?.optString("external_controller")?.substringAfterLast(':')?.toIntOrNull() ?: 0
            lateinit var s: CommandServer
            s = Libbox.newCommandServer(Boxes.Handler {
                // A late callback from the previous core must not stop its replacement.
                later { if (server === s) stop(id, "Ядро VPN запросило остановку службы.") }
            }, Platform(applicationContext, this))
            server = s
            s.startOrReloadService(config, OverrideOptions())
            VpnState.write(this, id, "running", profile = profile)
            foreground(connected = true)
            startTicker()
            if (prepared?.optBoolean("probe") == true) {
                Thread({
                    val measured = runCatching { tileAddresses() }.getOrNull() ?: return@Thread
                    later {
                        if (server === s) {
                            addresses = measured
                            refreshNote()
                        }
                    }
                }, "ReTunl-IP").start()
            }
        } catch (e: Throwable) {
            if (e !is Exception && e !is LinkageError) throw e
            Log.e("ReTunl", "start failed", e)
            server?.let { Boxes.close(it) }
            server = null
            current = null
            val reason = if (e is Exception) Boxes.message(e) else "Не удалось загрузить библиотеку ReTunl"
            VpnState.write(this, id, "failed", reason)
            if (fromTile) {
                android.os.Handler(mainLooper).post {
                    android.widget.Toast.makeText(this, reason.take(140), android.widget.Toast.LENGTH_LONG).show()
                }
            }
            finish()
        }
    }

    /** `id`: stop only that connection (null: whatever runs). `reason` makes it a failure. */
    private fun stop(id: String?, reason: String?) {
        val running = current
        if (id != null && running != null && id != running) return
        server?.let { Boxes.close(it) }
        server = null
        current = null
        (running ?: id)?.let { recordStop(it, reason) }
        finish()
    }

    private fun recordStop(id: String, reason: String?) {
        val previous = VpnState.read(this)?.takeIf { it.id == id && it.live } ?: return
        val state = when {
            reason == null -> "stopped"
            previous.state == "running" -> "interrupted"
            else -> "failed"
        }
        VpnState.write(this, id, state, reason)
        if (state != "interrupted" || reason == null) return
        // The WebView may be closed. Keep this separate from the foreground notification.
        runCatching {
            val note = NotificationCompat.Builder(this, CHANNEL)
                .setSmallIcon(R.drawable.ic_retunl_vpn)
                .setContentTitle("ReTunl · Соединение прервано")
                .setContentText(reason)
                .setStyle(NotificationCompat.BigTextStyle().bigText(reason))
                .setContentIntent(openApp())
                .setAutoCancel(true)
                .build()
            getSystemService(NotificationManager::class.java).notify(INTERRUPTION_NOTE, note)
        }
    }

    /** After the service is gone the queue refuses work: nothing is left to stop then. */
    private fun later(f: () -> Unit) {
        runCatching { work.execute(f) }
    }

    private fun finish() {
        ticker?.cancel(false)
        ticker = null
        if (finished) {
            stopSelf()
            return
        }
        finished = true
        closeTun()
        if (Build.VERSION.SDK_INT >= 24) stopForeground(STOP_FOREGROUND_REMOVE) else @Suppress("DEPRECATION") stopForeground(true)
        stopSelf()
    }

    private fun closeTun() {
        runCatching { tun?.close() }
        tun = null
    }

    private fun openApp() = packageManager.getLaunchIntentForPackage(packageName)?.let {
        PendingIntent.getActivity(this, 0, it, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    }

    private fun notification(connected: Boolean): Notification {
        val nm = getSystemService(NotificationManager::class.java)
        if (nm.getNotificationChannel(CHANNEL) == null) {
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL, "VPN-подключение", NotificationManager.IMPORTANCE_LOW).apply {
                    description = "Показывается, пока ReTunl подключён"
                    setShowBadge(false)
                }
            )
        }
        val open = openApp()
        val stop = PendingIntent.getService(
            this, 1, Intent(this, RetunlVpnService::class.java).setAction(ACTION_STOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        val detail = if (connected) listOf(speed, addresses).filter { it.isNotBlank() }.joinToString("\n") else ""
        return NotificationCompat.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.ic_retunl_vpn)
            .setContentTitle(when {
                !connected -> "ReTunl подключается…"
                profile.isBlank() -> "ReTunl подключён"
                else -> "ReTunl · $profile"
            })
            .setContentText(detail)
            .setStyle(NotificationCompat.BigTextStyle().bigText(detail))
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setOnlyAlertOnce(true)
            .setContentIntent(open)
            .setOngoing(true)
            .setShowWhen(false)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .addAction(0, "Отключить", stop)
            .build()
    }

    private fun foreground(connected: Boolean) {
        val n = notification(connected)
        if (Build.VERSION.SDK_INT >= 34) {
            startForeground(NOTE, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTE, n)
        }
    }
}
