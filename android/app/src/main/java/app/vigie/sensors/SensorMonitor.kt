package app.vigie.sensors

import android.content.Context
import android.hardware.camera2.CameraManager
import android.media.AudioManager
import android.media.AudioRecordingConfiguration
import android.os.Handler
import android.os.Looper
import app.vigie.VigieApp
import app.vigie.data.Severity
import app.vigie.data.Source
import app.vigie.monitor.Detector
import app.vigie.monitor.DeviceState
import app.vigie.root.Cmd
import app.vigie.root.Root
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withTimeoutOrNull

/** Capteur sensible surveillé, avec l'op AppOps correspondante. */
enum class Sensor(val op: String, val label: String) {
    CAMERA("CAMERA", "caméra"),
    MIC("RECORD_AUDIO", "micro"),
    FINE_LOCATION("FINE_LOCATION", "localisation précise"),
    COARSE_LOCATION("COARSE_LOCATION", "localisation approximative"),
}

/**
 * Accès caméra / micro / localisation.
 * - Sans root : rappels système (on sait qu'un accès a lieu, pas qui en est l'auteur).
 * - Avec root : historique AppOps, avec le paquet et l'heure exacte.
 * - Avec le module Vector : événements en temps réel (voir xposed/HookEventReceiver).
 */
class SensorMonitor(private val ctx: Context, private val app: VigieApp) : Detector {
    override val name = "capteurs"
    private val wake = Channel<Unit>(Channel.CONFLATED)
    private var pollCount = 0
    private val main = Handler(Looper.getMainLooper())
    private val cameraManager = ctx.getSystemService(CameraManager::class.java)
    private val audioManager = ctx.getSystemService(AudioManager::class.java)

    private val camCb = object : CameraManager.AvailabilityCallback() {
        override fun onCameraUnavailable(id: String) { wake.trySend(Unit) }
    }
    private val micCb = object : AudioManager.AudioRecordingCallback() {
        override fun onRecordingConfigChanged(configs: MutableList<AudioRecordingConfiguration>) {
            if (configs.isNotEmpty()) wake.trySend(Unit)
        }
    }

    override suspend fun run() {
        cameraManager.registerAvailabilityCallback(camCb, main)
        audioManager.registerAudioRecordingCallback(micCb, main)
        while (currentCoroutineContext().isActive) {
            val woke = withTimeoutOrNull(app.prefs.pollSeconds * 1000L) { wake.receive() } != null
            val rooted = Root.available()   // l'accès root peut être accordé après le démarrage
            // Avec le module Xposed, les accès arrivent en temps réel : pas de sondage coûteux.
            // Sinon on sonde (dumpsys appops est lourd) : à chaque rappel caméra/micro, et périodiquement pour la localisation.
            pollCount++
            if (rooted) {
                if (!app.hookActive && (woke || pollCount % (2 * DeviceState.idleFactor()) == 0)) pollAppOps()
            } else if (woke && !DeviceState.screenOn) {
                // Sans root on ne connaît pas l'auteur, mais un accès écran éteint mérite une alerte.
                app.events.report(Source.SENSOR, Severity.HIGH, "sensor_screen_off_anon",
                    "Caméra ou micro activé écran éteint", "Activez le root pour identifier l'application responsable.")
            }
        }
    }

    fun close() {
        runCatching { cameraManager.unregisterAvailabilityCallback(camCb) }
        runCatching { audioManager.unregisterAudioRecordingCallback(micCb) }
    }

    private suspend fun pollAppOps() {
        val windowMs = app.prefs.pollSeconds * 2000L * DeviceState.idleFactor() + 5_000
        for (sensor in Sensor.entries) {
            val out = Root.run(Cmd.dumpsysAppops(sensor.op))
            for (a in AppOpsParser.recentAccesses(out, windowMs)) {
                SensorPolicy.evaluate(ctx, app, sensor, a.pkg, a.running, a.background)
            }
        }
    }
}

/** Règle commune aux trois sources (rappels, AppOps, hooks Vector). */
object SensorPolicy {
    /** Paquets de la plateforme pour lesquels l'usage est attendu (appels, assistant système…). */
    private val EXPECTED = setOf("android", "com.android.phone", "com.android.systemui", "com.android.server.telecom",
        "com.android.bluetooth", "com.android.location.fused", "com.google.android.gms", "org.microg.gms.droidguard",
        "com.google.android.gms.location", "app.vigie")

    suspend fun evaluate(ctx: Context, app: VigieApp, sensor: Sensor, pkg: String, running: Boolean, background: Boolean) {
        if (pkg in EXPECTED) return
        val fg = DeviceState.foregroundPackage(ctx)
        val isLocation = sensor == Sensor.FINE_LOCATION || sensor == Sensor.COARSE_LOCATION
        val severity = when {
            !DeviceState.screenOn && !isLocation -> Severity.HIGH        // caméra/micro écran éteint
            !DeviceState.screenOn -> Severity.LOW                        // localisation en veille : fréquent mais à journaliser
            fg != null && fg != pkg && !isLocation -> Severity.MEDIUM    // caméra/micro par une app en arrière-plan
            fg != null && fg != pkg && background -> Severity.LOW
            else -> Severity.INFO                                        // usage visible par l'utilisateur
        }
        val where = when {
            !DeviceState.screenOn -> "écran éteint"
            fg == null -> "écran allumé, app au premier plan inconnue"
            fg != pkg -> "en arrière-plan"
            else -> "au premier plan"
        }
        app.events.report(Source.SENSOR, severity, "sensor_${sensor.name.lowercase()}",
            "${sensor.label.replaceFirstChar { it.uppercase() }} utilisée par ${pkg.substringAfterLast('.')}",
            "$pkg a accédé à : ${sensor.label} ($where${if (running) ", accès en cours" else ""}).",
            pkg = pkg, target = sensor.name)
    }
}

/**
 * Analyse de « dumpsys appops --op X ». Le format varie selon les versions d'Android :
 * on repère les blocs « Package xxx: » puis les lignes « Access: … (-1m2s3ms) » ou « Running start ».
 */
object AppOpsParser {
    data class Access(val pkg: String, val running: Boolean, val background: Boolean)

    private val PKG = Regex("""^\s*Package\s+([\w.]+):""")
    private val ACCESS = Regex("""Access:\s*\[([^\]]*)].*?\(-([0-9hmsd]+)\)""")
    private val RUNNING = Regex("""Running start at:|running=true""", RegexOption.IGNORE_CASE)

    fun recentAccesses(lines: List<String>, windowMs: Long): List<Access> {
        val out = LinkedHashMap<String, Access>()
        var pkg: String? = null
        for (l in lines) {
            PKG.find(l)?.let { pkg = it.groupValues[1]; return@let }
            val p = pkg ?: continue
            if (RUNNING.containsMatchIn(l)) out[p] = Access(p, true, out[p]?.background ?: false)
            ACCESS.find(l)?.let { m ->
                val age = parseDuration(m.groupValues[2])
                if (age in 0..windowMs) {
                    val state = m.groupValues[1]
                    val bg = state.startsWith("bg") || state.startsWith("cch") || state.startsWith("fgsvc")
                    out[p] = Access(p, out[p]?.running ?: false, bg || (out[p]?.background ?: false))
                }
            }
        }
        return out.values.toList()
    }

    /** « 1d2h3m4s5ms » -> millisecondes. */
    fun parseDuration(s: String): Long {
        var total = 0L
        Regex("""(\d+)(ms|d|h|m|s)""").findAll(s).forEach {
            val v = it.groupValues[1].toLong()
            total += when (it.groupValues[2]) {
                "d" -> v * 86_400_000; "h" -> v * 3_600_000; "m" -> v * 60_000; "s" -> v * 1000; else -> v
            }
        }
        return total
    }
}
