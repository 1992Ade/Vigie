package app.vigie.alert

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import app.vigie.R
import app.vigie.data.Event
import app.vigie.data.Severity
import app.vigie.ui.MainActivity

object Notifier {
    const val CH_SERVICE = "service"
    const val CH_ALERT = "alerts"
    const val CH_CRITICAL = "critical"
    const val SERVICE_ID = 1

    fun createChannels(ctx: Context) {
        val nm = ctx.getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(NotificationChannel(CH_SERVICE, "Surveillance active", NotificationManager.IMPORTANCE_MIN))
        nm.createNotificationChannel(NotificationChannel(CH_ALERT, "Alertes", NotificationManager.IMPORTANCE_HIGH))
        nm.createNotificationChannel(
            NotificationChannel(CH_CRITICAL, "Alertes critiques", NotificationManager.IMPORTANCE_HIGH).apply {
                setBypassDnd(true); enableVibration(true)
            }
        )
    }

    private fun openApp(ctx: Context) = PendingIntent.getActivity(
        ctx, 0, Intent(ctx, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )

    fun serviceNotification(ctx: Context, text: String) =
        NotificationCompat.Builder(ctx, CH_SERVICE)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle("Vigie surveille")
            .setContentText(text)
            .setOngoing(true)
            .setContentIntent(openApp(ctx))
            .build()

    fun alert(ctx: Context, e: Event) {
        if (e.severity < Severity.LOW) return
        val ch = if (e.severity >= Severity.HIGH) CH_CRITICAL else CH_ALERT
        val n = NotificationCompat.Builder(ctx, ch)
            .setSmallIcon(R.drawable.ic_shield)
            .setContentTitle("[${e.severity.label()}] ${e.title}")
            .setContentText(e.detail)
            .setStyle(NotificationCompat.BigTextStyle().bigText(e.detail))
            .setPriority(if (e.severity >= Severity.HIGH) NotificationCompat.PRIORITY_MAX else NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_ALARM)
            .setContentIntent(openApp(ctx))
            .setAutoCancel(true)
            .build()
        runCatching { NotificationManagerCompat.from(ctx).notify((e.ts % Int.MAX_VALUE).toInt(), n) }
    }
}

fun Severity.label() = when (this) {
    Severity.INFO -> "info"
    Severity.LOW -> "faible"
    Severity.MEDIUM -> "moyen"
    Severity.HIGH -> "élevé"
    Severity.CRITICAL -> "critique"
}
