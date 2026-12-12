package app.vigie.monitor

import android.app.usage.UsageEvents
import android.app.usage.UsageStatsManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.PowerManager
import androidx.core.content.ContextCompat

/**
 * État de l'appareil utile au contexte des alertes :
 * un accès micro écran allumé dans l'app au premier plan est normal, écran éteint il ne l'est pas.
 */
object DeviceState {
    @Volatile var screenOn: Boolean = true
        private set
    @Volatile var screenOffSince: Long = 0
        private set

    private val receiver = object : BroadcastReceiver() {
        override fun onReceive(c: Context, i: Intent) {
            when (i.action) {
                Intent.ACTION_SCREEN_ON -> screenOn = true
                Intent.ACTION_SCREEN_OFF -> { screenOn = false; screenOffSince = System.currentTimeMillis() }
            }
        }
    }

    fun register(ctx: Context) {
        screenOn = ctx.getSystemService(PowerManager::class.java).isInteractive
        ContextCompat.registerReceiver(ctx, receiver, IntentFilter().apply {
            addAction(Intent.ACTION_SCREEN_ON); addAction(Intent.ACTION_SCREEN_OFF)
        }, ContextCompat.RECEIVER_NOT_EXPORTED)
    }

    fun unregister(ctx: Context) = runCatching { ctx.unregisterReceiver(receiver) }

    /** Multiplicateur des intervalles : les analyses ralentissent écran éteint pour économiser la batterie. */
    fun idleFactor(): Int = if (screenOn) 1 else 4

    /** Écran éteint depuis plus de [ms] millisecondes. */
    fun screenOffFor(ms: Long) = !screenOn && System.currentTimeMillis() - screenOffSince > ms

    /** Paquet au premier plan (nécessite l'accès aux statistiques d'usage, accordé via root). */
    fun foregroundPackage(ctx: Context): String? {
        if (!screenOn) return null
        val usm = ctx.getSystemService(UsageStatsManager::class.java) ?: return null
        val now = System.currentTimeMillis()
        val ev = runCatching { usm.queryEvents(now - 60_000, now) }.getOrNull() ?: return null
        var last: String? = null
        val e = UsageEvents.Event()
        while (ev.hasNextEvent()) {
            ev.getNextEvent(e)
            if (e.eventType == UsageEvents.Event.ACTIVITY_RESUMED) last = e.packageName
        }
        return last
    }
}
