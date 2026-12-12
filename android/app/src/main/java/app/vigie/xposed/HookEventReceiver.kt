package app.vigie.xposed

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import app.vigie.VigieApp
import app.vigie.sensors.Sensor
import app.vigie.sensors.SensorPolicy
import kotlinx.coroutines.launch

/**
 * Reçoit les événements du hook system_server.
 * Protection : le manifeste exige UPDATE_APP_OPS_STATS (signature|privileged) de l'émetteur,
 * donc aucune app tierce ne peut injecter de faux événements.
 */
class HookEventReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, intent: Intent) {
        if (intent.action != ACTION) return
        val sensor = runCatching { Sensor.entries.first { it.op == intent.getStringExtra(EXTRA_OP) } }.getOrNull() ?: return
        val pkg = intent.getStringExtra(EXTRA_PKG) ?: return
        if (!Regex("^[a-zA-Z][\\w.]+$").matches(pkg)) return
        val app = ctx.applicationContext as VigieApp
        app.hookActive = true
        val pending = goAsync()
        app.scope.launch {
            try {
                SensorPolicy.evaluate(ctx, app, sensor, pkg,
                    running = intent.getBooleanExtra(EXTRA_START, false), background = false)
            } finally { pending.finish() }
        }
    }

    companion object {
        const val ACTION = "app.vigie.HOOK_EVENT"
        const val EXTRA_OP = "op"
        const val EXTRA_PKG = "pkg"
        const val EXTRA_UID = "uid"
        const val EXTRA_START = "start"
    }
}
