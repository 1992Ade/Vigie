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

/** Un détecteur tourne dans sa propre coroutine jusqu'à l'arrêt du service. */
interface Detector {
    val name: String
    suspend fun run()
}

/** Service au premier plan qui héberge tous les détecteurs. */
class MonitorService : LifecycleService() {
    private val jobs = mutableListOf<Job>()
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
            val rooted = Root.available()
            if (rooted) Root.ok(Cmd.grantUsageStats(packageName))
            else app.events.report(Source.SYSTEM, Severity.LOW, "no_root", "Accès root indisponible",
                "Seuls le filtrage DNS, la surveillance Wi-Fi de base et les rappels caméra/micro fonctionnent.")

            // VPN DNS : seulement si l'utilisateur l'a déjà autorisé depuis l'interface.
            if (app.prefs.dnsFilterEnabled && VpnService.prepare(this@MonitorService) == null) {
                startService(Intent(this@MonitorService, DnsVpnService::class.java))
            }

            val w = WifiWatchdog(this@MonitorService, app).also { wifi = it }
            val s = SensorMonitor(this@MonitorService, app).also { sensors = it }
            val detectors = buildList<Detector> {
                add(w); add(s)
                add(IocUpdater(app))
                if (rooted) {
                    add(ConnectionMonitor(this@MonitorService, app))
                    add(IntegrityScanner(this@MonitorService, app))
                    add(CrashWatcher(app))
                }
            }
            detectors.forEach { d ->
                jobs += lifecycleScope.launch(Dispatchers.Default) {
                    runCatching { d.run() }.onFailure {
                        app.events.report(Source.SYSTEM, Severity.LOW, "detector_crash:${d.name}",
                            "Le module « ${d.name} » s'est arrêté", it.toString())
                    }
                }
            }
            updateStatus("${detectors.size} modules actifs" + if (rooted) " (root)" else " (sans root)")
        }
    }

    private fun updateStatus(text: String) {
        getSystemService(android.app.NotificationManager::class.java)
            .notify(Notifier.SERVICE_ID, Notifier.serviceNotification(this, text))
    }

    override fun onDestroy() {
        jobs.forEach { it.cancel() }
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
