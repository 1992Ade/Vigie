package app.vigie.monitor

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import app.vigie.data.Prefs

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(ctx: Context, intent: Intent) {
        // Diffusion protégée, mais on vérifie quand même l'action reçue.
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        if (Prefs(ctx).protectionEnabled) MonitorService.start(ctx)
    }
}
