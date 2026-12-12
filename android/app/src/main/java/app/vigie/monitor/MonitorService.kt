package app.vigie.monitor

import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import androidx.core.app.ServiceCompat
import androidx.lifecycle.LifecycleService
import androidx.lifecycle.lifecycleScope
import app.vigie.VigieApp
import app.vigie.alert.Notifier
import app.vigie.crash.CrashWatcher
import app.vigie.data.Severity
import app.vigie.data.Source
import app.vigie.integrity.AppIocScanner
import app.vigie.integrity.IntegrityScanner
import app.vigie.net.ConnectionMonitor
import app.vigie.root.Cmd
import app.vigie.root.Root
import app.vigie.sensors.SensorMonitor
import app.vigie.vpn.DnsVpnService
import app.vigie.wifi.WifiWatchdog
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Un détecteur tourne dans sa propre coroutine jusqu'à l'arrêt du service. */
interface Detector {
    val name: String
    suspend fun run()
}

/** Service au premier plan qui héberge tous les détecteurs. */
class MonitorService : LifecycleService() {
    private val jobs = java.util.Collections.synchronizedList(mutableListOf<Job>())
    private val app get() = application as VigieApp
    private var wifi: WifiWatchdog? = null
    private var sensors: SensorMonitor? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        super.onStartCommand(intent, flags, startId)
        ServiceCompat.startForeground(
            this, Notifier.SERVICE_ID,
            Notifier.serviceNotification(this, "Démarrage…"),
            ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE,
        )
        if (jobs.isEmpty()) startDetectors()
        return START_STICKY
    }

    private fun startDetectors() {
        DeviceState.register(this)
        lifecycleScope.launch(Dispatchers.Default) {
            // VPN DNS : seulement si l'utilisateur l'a déjà autorisé depuis l'interface.
            if (app.prefs.dnsFilterEnabled && VpnService.prepare(this@MonitorService) == null) {
                startService(Intent(this@MonitorService, DnsVpnService::class.java))
            }
            val w = WifiWatchdog(this@MonitorService, app).also { wifi = it }
            val s = SensorMonitor(this@MonitorService, app).also { sensors = it }
            launchAll(listOf(w, s, IocUpdater(app), AppIocScanner(this@MonitorService, app)))
            updateStatus("${jobs.size} modules actifs (sans root)")

            // Root : la première demande peut expirer avant que l'utilisateur réponde à son gestionnaire.
            // On réessaie pendant 10 minutes avant de conclure.
            var rooted = withContext(Dispatchers.IO) { Root.available() }
            var tries = 0
            var reported = false
            while (!rooted) {
                delay(if (tries++ < 40) 15_000 else 60_000)
                rooted = withContext(Dispatchers.IO) { Root.recheck() }
                if (!rooted && tries == 40 && !reported) {
                    reported = true
                    app.events.report(Source.SYSTEM, Severity.LOW, "no_root", "Accès root pas encore accordé",
                        "Seuls le filtrage DNS, la détection des apps espionnes, la surveillance Wi-Fi de base et les rappels " +
                            "caméra/micro fonctionnent. Accordez l'accès root à Vigie dans votre gestionnaire : les autres modules " +
                            "démarreront automatiquement.")
                }
            }
            app.events.report(Source.SYSTEM, Severity.INFO, "root_ok", "Accès root accordé", "Tous les modules sont actifs.")
            Root.ok(Cmd.grantUsageStats(packageName))
            launchAll(listOf(ConnectionMonitor(this@MonitorService, app), IntegrityScanner(this@MonitorService, app), CrashWatcher(app)))
            updateStatus("${jobs.size} modules actifs (root)")
        }
    }

    private fun launchAll(detectors: List<Detector>) {
        detectors.forEach { d ->
            jobs += lifecycleScope.launch(Dispatchers.Default) {
                runCatching { d.run() }.onFailure {
                    if (it is kotlinx.coroutines.CancellationException) throw it
                    app.events.report(Source.SYSTEM, Severity.LOW, "detector_crash:${d.name}",
                        "Le module « ${d.name} » s'est arrêté", it.toString())
                }
            }
        }
    }

    private fun updateStatus(text: String) {
        getSystemService(android.app.NotificationManager::class.java)
            .notify(Notifier.SERVICE_ID, Notifier.serviceNotification(this, text))
    }

    override fun onDestroy() {
        synchronized(jobs) { jobs.forEach { it.cancel() } }
        wifi?.close(); sensors?.close()
        DeviceState.unregister(this)
        super.onDestroy()
    }

    companion object {
        fun start(ctx: Context) = ctx.startForegroundService(Intent(ctx, MonitorService::class.java))
        fun stop(ctx: Context) {
            ctx.stopService(Intent(ctx, MonitorService::class.java))
            ctx.startService(Intent(ctx, DnsVpnService::class.java).setAction(DnsVpnService.ACTION_STOP))
        }
    }
}

/** Mise à jour quotidienne des indicateurs de compromission. */
private class IocUpdater(private val app: VigieApp) : Detector {
    override val name = "indicateurs"
    override suspend fun run() {
        app.iocs.loadCached()
        while (kotlinx.coroutines.currentCoroutineContext().isActive) {
            if (System.currentTimeMillis() - app.prefs.iocLastUpdate > 24 * 3600_000L) {
                runCatching { app.iocs.refresh() }.onFailure {
                    app.events.report(Source.SYSTEM, Severity.INFO, "ioc_update_failed",
                        "Mise à jour des indicateurs impossible", it.message ?: "")
                }
            }
            delay(3600_000L)
        }
    }
}
