package app.retunl.vpn

import android.app.ActivityManager
import android.app.ApplicationExitInfo
import android.os.Build
import android.content.Context
import android.content.Intent
import org.json.JSONObject
import java.io.File

/**
 * The main connection as both processes see it. The VPN service runs in its
 * own process (":vpn"), so closing ReTunl's window, or Android ending the
 * app's process, leaves the VPN on. The service writes its state to a small
 * file; the app reads it, and the next ReTunl window picks the connection up.
 */
internal object VpnState {
    class Value(val id: String, val state: String, val error: String?, val at: Long, val profile: String) {
        val live get() = state == "starting" || state == "running"
    }

    fun dir(ctx: Context) = File(ctx.filesDir, "vpn").apply { mkdirs() }

    /** The config the service runs: too big for an Intent. */
    fun config(ctx: Context) = File(dir(ctx), "config.json")

    private fun file(ctx: Context) = File(dir(ctx), "state.json")

    @Synchronized
    fun write(ctx: Context, id: String, state: String, error: String? = null, profile: String = "") {
        val o = JSONObject()
            .put("id", id)
            .put("state", state)
            .put("profile", profile.take(80))
            .put("error", error ?: JSONObject.NULL)
            .put("at", System.currentTimeMillis())
        val tmp = File(dir(ctx), "state.json.tmp")
        tmp.writeText(o.toString())
        if (tmp.renameTo(file(ctx))) {
            ctx.sendBroadcast(Intent(VpnTileService.CHANGED).setPackage(ctx.packageName))
        }
    }

    fun read(ctx: Context): Value? = runCatching {
        val o = JSONObject(file(ctx).readText())
        Value(
            o.getString("id"),
            o.getString("state"),
            if (o.isNull("error")) null else o.getString("error"),
            o.optLong("at"),
            o.optString("profile"),
        )
    }.getOrNull()

    /** Ignore exits of the UI or an earlier tunnel. Some devices keep no history. */
    fun processExitReason(ctx: Context, since: Long): String {
        val unknown = "Процесс VPN-службы завершился. Android не сообщил причину."
        if (Build.VERSION.SDK_INT < 30) return unknown
        val exit = runCatching {
            ctx.getSystemService(ActivityManager::class.java)
                .getHistoricalProcessExitReasons(ctx.packageName, 0, 10)
                .firstOrNull { it.processName == ctx.packageName + ":vpn" && it.timestamp >= since }
        }.getOrNull() ?: return unknown
        return when (exit.reason) {
            ApplicationExitInfo.REASON_LOW_MEMORY -> "Android остановил VPN-службу из-за нехватки памяти."
            ApplicationExitInfo.REASON_CRASH, ApplicationExitInfo.REASON_CRASH_NATIVE -> "Произошёл сбой VPN-службы."
            ApplicationExitInfo.REASON_ANR -> "VPN-служба перестала отвечать."
            ApplicationExitInfo.REASON_EXCESSIVE_RESOURCE_USAGE -> "Android остановил VPN-службу из-за высокого расхода ресурсов."
            ApplicationExitInfo.REASON_USER_REQUESTED -> "Android остановил VPN-службу по запросу пользователя."
            else -> unknown
        }
    }

    /** Is the VPN service's process running at all? */
    fun processAlive(ctx: Context): Boolean {
        val name = ctx.packageName + ":vpn"
        val am = ctx.getSystemService(ActivityManager::class.java)
        return am.runningAppProcesses?.any { it.processName == name } == true
    }
}
