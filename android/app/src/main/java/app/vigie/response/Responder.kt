package app.vigie.response

import android.content.Intent
import app.vigie.VigieApp
import app.vigie.data.BlockedDomain
import app.vigie.data.Event
import app.vigie.data.Severity
import app.vigie.data.Source
import app.vigie.root.Cmd
import app.vigie.root.Root
import app.vigie.sensors.Sensor
import app.vigie.vpn.DnsVpnService

/** Réactions possibles. Chacune a un seuil de gravité réglable (désactivée par défaut). */
enum class Action(val label: String, val description: String) {
    BLOCK_DOMAIN("Bloquer le domaine", "Ajoute le domaine ou l'IP en cause à la liste de blocage DNS."),
    REVOKE_SENSOR("Retirer l'accès au capteur", "Retire à l'app la permission caméra, micro ou localisation utilisée."),
    FORCE_STOP("Arrêter l'application", "Force l'arrêt de l'app en cause."),
    WIFI_OFF("Couper le Wi-Fi", "Désactive le Wi-Fi (bascule sur les données mobiles)."),
    AIRPLANE("Mode avion", "Coupe toutes les radios."),
}

/**
 * Réponses graduées. Garde-fous : on n'agit jamais sur Vigie elle-même ni sur la plateforme,
 * et chaque action est journalisée.
 */
class Responder(private val app: VigieApp) {

    private val protectedPkgs = setOf("app.vigie", "android", "com.android.systemui", "com.android.phone",
        "system", "root", "com.android.settings")

    private fun enabled(a: Action, s: Severity): Boolean {
        val t = app.prefs.autoThreshold(a.name) ?: return false
        return s >= t
    }

    suspend fun handle(e: Event) {
        val pkg = e.pkg?.takeIf { it !in protectedPkgs && !it.startsWith("uid:") && it != "inconnu" }

        if (e.target != null && (e.source == Source.DNS || e.rule.startsWith("ioc_")) && enabled(Action.BLOCK_DOMAIN, e.severity))
            blockDomain(e.target, "Réaction automatique : ${e.title}")

        if (e.source == Source.SENSOR && pkg != null && enabled(Action.REVOKE_SENSOR, e.severity)) {
            val sensor = runCatching { Sensor.valueOf(e.target ?: "") }.getOrNull()
            if (sensor != null && Root.ok(Cmd.appopsDeny(pkg, sensor.op)))
                log(Severity.INFO, "Accès ${sensor.label} retiré à $pkg", e)
        }

        if (pkg != null && e.source in setOf(Source.SENSOR, Source.NETWORK, Source.DNS) && enabled(Action.FORCE_STOP, e.severity)) {
            if (Root.ok(Cmd.forceStop(pkg))) log(Severity.INFO, "$pkg arrêtée", e)
        }

        if (e.source == Source.WIFI && enabled(Action.WIFI_OFF, e.severity)) {
            if (Root.ok(Cmd.wifiOff())) log(Severity.MEDIUM, "Wi-Fi coupé", e)
        }

        if (enabled(Action.AIRPLANE, e.severity)) {
            if (Root.ok(Cmd.airplaneOn())) log(Severity.HIGH, "Mode avion activé", e)
        }
    }

    suspend fun blockDomain(domain: String, reason: String) {
        app.db.blocks().add(BlockedDomain(domain.lowercase(), reason))
        runCatching { app.startService(Intent(app, DnsVpnService::class.java).setAction(DnsVpnService.ACTION_RELOAD)) }
    }

    /** Bouton panique : coupe toutes les communications immédiatement. */
    suspend fun panic(reboot: Boolean = false) {
        val ok = Root.ok(Cmd.airplaneOn())
        if (!ok) Root.ok(Cmd.wifiOff())
        app.events.report(Source.RESPONSE, Severity.HIGH, "panic", "Mode panique déclenché",
            if (ok) "Mode avion activé." else "Root indisponible : activez le mode avion manuellement.")
        if (reboot) Root.ok(Cmd.reboot())
    }

    private suspend fun log(s: Severity, what: String, cause: Event) =
        app.events.report(Source.RESPONSE, s, "response:${cause.rule}", what,
            "Suite à : ${cause.title}", pkg = cause.pkg, target = cause.target)
}
