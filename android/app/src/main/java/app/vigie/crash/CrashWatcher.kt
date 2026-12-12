package app.vigie.crash

import app.vigie.VigieApp
import app.vigie.data.BaselineEntry
import app.vigie.data.Severity
import app.vigie.data.Source
import app.vigie.monitor.Detector
import app.vigie.root.Cmd
import app.vigie.root.Root
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive

/**
 * Plantages natifs des composants exposés à distance (média, Bluetooth, Wi-Fi, messagerie…).
 * Une tentative d'exploitation ratée laisse souvent un « tombstone » : signal faible isolé,
 * plus fort en série.
 */
class CrashWatcher(private val app: VigieApp) : Detector {
    override val name = "plantages"
    private val recent = ArrayDeque<Long>()

    override suspend fun run() {
        while (currentCoroutineContext().isActive) {
            runCatching { scanTombstones() }
            runCatching { scanDropbox() }
            delay(5 * 60_000L)
        }
    }

    private suspend fun lastSeen(key: String): Long = app.db.baseline().get(key)?.value?.toLongOrNull() ?: -1L
    private suspend fun setLastSeen(key: String, v: Long) = app.db.baseline().put(BaselineEntry(key, v.toString()))

    private suspend fun scanTombstones() {
        val key = "tombstones_last"
        val since = lastSeen(key)
        val files = Root.run(Cmd.listStat("/data/tombstones")).mapNotNull { l ->
            val f = l.split('|'); if (f.size == 3) Triple(f[0].toLong() * 1000, f[1], f[2]) else null
        }.filter { !it.third.endsWith(".pb") }
        val newest = files.maxOfOrNull { it.first } ?: return
        if (since < 0) { setLastSeen(key, newest); return }       // premier passage : référence seulement
        for ((ts, _, path) in files.filter { it.first > since }) {
            val head = Root.run(Cmd.cat(path)).take(40)
            val proc = head.firstNotNullOfOrNull { Regex(""">>> (\S+) <<<""").find(it)?.groupValues?.get(1) }
                ?: head.firstNotNullOfOrNull { Regex("""Cmdline: (\S+)""").find(it)?.groupValues?.get(1) }
                ?: "inconnu"
            val signal = head.firstNotNullOfOrNull { Regex("""signal \d+ \((\w+)\)""").find(it)?.groupValues?.get(1) } ?: "?"
            onCrash(ts, proc, "plantage natif ($signal)")
        }
        setLastSeen(key, newest)
    }

    /** DropBox : « system_server_crash@1702370000000.txt », « SYSTEM_TOMBSTONE@… ». */
    private suspend fun scanDropbox() {
        val key = "dropbox_last"
        val since = lastSeen(key)
        val entries = Root.run(Cmd.listStat("/data/system/dropbox")).mapNotNull { l ->
            val name = l.substringAfterLast('/')
            val m = Regex("""^([A-Za-z_]+)@(\d+)""").find(name) ?: return@mapNotNull null
            m.groupValues[1] to m.groupValues[2].toLong()
        }
        val newest = entries.maxOfOrNull { it.second } ?: return
        if (since < 0) { setLastSeen(key, newest); return }
        for ((tag, ts) in entries.filter { it.second > since }) {
            when (tag) {
                "system_server_crash", "system_server_native_crash" -> onCrash(ts, "system_server", tag)
                "SYSTEM_TOMBSTONE" -> Unit   // déjà couvert par /data/tombstones avec plus de détails
            }
        }
        setLastSeen(key, newest)
    }

    private suspend fun onCrash(ts: Long, proc: String, what: String) {
        val sensitive = SENSITIVE.any { proc.contains(it) }
        if (!sensitive) {
            app.events.report(Source.CRASH, Severity.INFO, "crash_other", "Plantage : $proc", what, target = proc)
            return
        }
        recent.addLast(ts)
        while (recent.isNotEmpty() && ts - recent.first() > 3600_000L) recent.removeFirst()
        val burst = recent.size >= 3
        app.events.report(
            Source.CRASH, if (burst) Severity.HIGH else Severity.MEDIUM,
            if (burst) "crash_burst" else "crash_sensitive",
            if (burst) "Plantages répétés de composants exposés" else "Plantage d'un composant exposé",
            "$proc : $what." + if (burst) " ${recent.size} plantages de ce type en une heure : " +
                "cela peut indiquer des tentatives d'exploitation à distance." else "",
            target = proc,
        )
    }

    companion object {
        /** Processus qui traitent des données venant de l'extérieur (fichiers reçus, ondes radio, web). */
        val SENSITIVE = listOf(
            "mediaserver", "media.extractor", "media.codec", "media.swcodec", "mediaswcodec", "media.metrics",
            "cameraserver", "audioserver", "surfaceflinger", "system_server",
            "com.android.bluetooth", "android.hardware.bluetooth", "wpa_supplicant", "android.hardware.wifi",
            "com.android.networkstack", "netd", "rild", "com.android.phone", "com.android.nfc",
            "com.android.messaging", "com.google.android.apps.messaging", "foundation.e.message",
            "com.android.chrome", "org.mozilla", "com.android.webview", "com.google.android.webview",
            "com.whatsapp", "org.telegram", "org.thoughtcrime.securesms",
        )
    }
}
