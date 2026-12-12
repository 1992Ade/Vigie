package app.vigie.monitor

import app.vigie.VigieApp
import app.vigie.alert.Notifier
import app.vigie.data.Event
import app.vigie.data.Severity
import app.vigie.data.Source

/**
 * Point de passage unique de tous les détecteurs :
 * dédoublonnage -> journal chiffré -> notification -> réaction éventuelle.
 */
class EventLog(private val app: VigieApp) {

    /** Fenêtre de dédoublonnage par gravité : une même alerte n'est pas répétée en rafale. */
    private fun window(s: Severity) = when (s) {
        Severity.CRITICAL -> 60_000L
        Severity.HIGH -> 5 * 60_000L
        else -> 30 * 60_000L
    }

    suspend fun report(
        source: Source,
        severity: Severity,
        rule: String,
        title: String,
        detail: String = "",
        pkg: String? = null,
        target: String? = null,
    ) {
        val dao = app.db.events()
        val last = dao.lastTs(rule, target ?: "", pkg ?: "")
        val now = System.currentTimeMillis()
        if (last != null && now - last < window(severity)) return

        val e = Event(ts = now, source = source, severity = severity, rule = rule,
            title = title, detail = detail, pkg = pkg, target = target)
        dao.insert(e)
        Notifier.alert(app, e)
        if (source != Source.RESPONSE) app.responder.handle(e)
    }
}
