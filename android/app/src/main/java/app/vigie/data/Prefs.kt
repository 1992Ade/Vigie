package app.vigie.data

import android.content.Context
import android.content.SharedPreferences

/** Réglages de l'app. Les réactions automatiques sont désactivées par défaut (sauf notification). */
class Prefs(ctx: Context) {
    private val p: SharedPreferences = ctx.getSharedPreferences("vigie", Context.MODE_PRIVATE)

    var protectionEnabled: Boolean
        get() = p.getBoolean("protection", false)
        set(v) = p.edit().putBoolean("protection", v).apply()

    var dnsFilterEnabled: Boolean
        get() = p.getBoolean("dns_filter", true)
        set(v) = p.edit().putBoolean("dns_filter", v).apply()

    /** Résolveur amont utilisé par le VPN DNS (par défaut Quad9, qui filtre aussi les domaines malveillants). */
    var upstreamDns: String
        get() = p.getString("upstream_dns", "9.9.9.9")!!
        set(v) = p.edit().putString("upstream_dns", v).apply()

    var iocLastUpdate: Long
        get() = p.getLong("ioc_last", 0)
        set(v) = p.edit().putLong("ioc_last", v).apply()

    var iocCount: Int
        get() = p.getInt("ioc_count", 0)
        set(v) = p.edit().putInt("ioc_count", v).apply()

    /** Seuil à partir duquel une réaction automatique est appliquée (null = désactivée). */
    fun autoThreshold(action: String): Severity? =
        p.getString("auto_$action", null)?.let { runCatching { Severity.valueOf(it) }.getOrNull() }

    fun setAutoThreshold(action: String, s: Severity?) =
        p.edit().apply { if (s == null) remove("auto_$action") else putString("auto_$action", s.name) }.apply()

    /** Gravité minimale pour notifier (le journal garde tout). Par défaut : moyen. */
    var notifyMin: Severity
        get() = p.getString("notify_min", null)?.let { runCatching { Severity.valueOf(it) }.getOrNull() } ?: Severity.MEDIUM
        set(v) = p.edit().putString("notify_min", v.name).apply()

    /** Alertes autorisées par l'utilisateur : clés « règle|paquet-ou-cible ». */
    var allowed: Set<String>
        get() = p.getStringSet("allowed", emptySet())!!.toSet()
        set(v) = p.edit().putStringSet("allowed", v).apply()

    /** Période de scan (secondes) des modules par sondage. */
    var pollSeconds: Int
        get() = p.getInt("poll_s2", 30)
        set(v) = p.edit().putInt("poll_s2", v.coerceIn(10, 300)).apply()
}
